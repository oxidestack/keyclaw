//! Secondary indexes on the live in-memory tables: owner column value -> row positions, so a realm's
//! model build and a keyed select or write read only the rows they need instead of scanning tables that hold every
//! realm. At 500 realms a role create spent ~30 ms rebuilding one realm from whole-table scans.
//!
//! Only the store's own tables (the dev stores' `store::Backend::Memory`) are indexed; any other [`Tables`] (a
//! PostgreSQL load, an import staging copy) is scanned as before. An index is built on first use and then kept:
//! appended rows are picked up on the next use (rows only ever get appended at the end), and the store reports every
//! in-place update ([`on_update`]) and removal ([`on_delete`]) it makes. A wholesale replacement of the live tables
//! calls [`clear`].
//!
//! Debug builds check every indexed answer against a scan (the test suites run with them), so a missed maintenance path
//! fails a test instead of serving a stale model.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

use super::{Table, Tables};

/// One column's index: value (as text, as `store::matches` compares) -> ascending row positions, for rows `0..len`.
#[derive(Default)]
struct Column {
    len: usize,
    map: HashMap<String, Vec<u32>>,
}

impl Column {
    /// Indexes the rows appended since the last use.
    fn catch_up(&mut self, table: &Table, at: usize) {
        for (pos, row) in table.rows.iter().enumerate().skip(self.len) {
            if let Some(k) = key(&row[at]) {
                self.map.entry(k.into_owned()).or_default().push(pos as u32);
            }
        }
        self.len = table.rows.len();
    }
}

/// table -> column -> index.
type Indexes = HashMap<String, HashMap<String, Column>>;

static INDEXES: Mutex<Option<Indexes>> = Mutex::new(None);

/// The address of the live tables (inside the installed store's mutex), 0 when the store is not a memory one.
static LIVE: AtomicUsize = AtomicUsize::new(0);

fn indexes() -> std::sync::MutexGuard<'static, Option<Indexes>> {
    INDEXES.lock().unwrap_or_else(|e| e.into_inner())
}

/// Marks `tables` as the store's live tables (called once the memory store is installed).
pub fn set_live(tables: &Tables) {
    LIVE.store(tables as *const Tables as usize, Ordering::SeqCst);
    clear();
}

/// Whether `tables` are the store's live tables (and the caller therefore holds the store's lock).
pub fn is_live(tables: &Tables) -> bool {
    let live = LIVE.load(Ordering::SeqCst);
    live != 0 && live == tables as *const Tables as usize
}

/// Drops every index: the live tables were replaced wholesale.
pub fn clear() {
    *indexes() = None;
    *groups() = None;
}

/// The value as the store compares it (`store::text`): null has no key.
pub fn key(v: &Value) -> Option<Cow<'_, str>> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(Cow::Borrowed(s)),
        Value::Bool(b) => Some(Cow::Borrowed(if *b { "true" } else { "false" })),
        other => Some(Cow::Owned(other.to_string())),
    }
}

/// The columns worth an index: ids and the owner references a realm's rows hang from.
pub fn indexable(table: &str, column: &str) -> bool {
    column == "id"
        || column.ends_with("_id")
        || matches!(
            column,
            "composite" | "child_role" | "client" | "parent_flow" | "auth_flow_id" | "parent_group"
        )
        || (table == "realm" && column == "name")
        // `IDX_GROUP_ATT_BY_NAME_VALUE`: a group attribute query (`groups?q=`) reads the rows by name and value
        || (table == "group_attribute" && matches!(column, "name" | "value"))
        // A role by name (`RealmModel.getRole`, `ClientModel.getRole`): the unique key's leading column, so a lookup
        // reads the roles of that name instead of the realm's every role.
        || (table == "keycloak_role" && column == "name")
        // `UK_RU8TT6T700S9V50BU18WS5HA6` / `IDX_USER_EMAIL`: `getUserByUsername` and `getUserByEmail` read the users of
        // that name or email, not every user of the realm.
        // `getServiceAccount` (every `client_credentials` token): the user linked to a client, not a scan of the realm's
        // users.
        || (table == "user_entity"
            && matches!(column, "username" | "email" | "service_account_client_link"))
}

/// The positions of `table`'s rows whose `column` equals `value`, ascending; `None` when `tables` are not the live
/// tables or the column is not indexed (the caller scans).
pub fn positions(tables: &Tables, table: &Table, column: &str, value: &str) -> Option<Vec<u32>> {
    if !is_live(tables) || !indexable(&table.name, column) {
        return None;
    }
    let at = table.columns.iter().position(|c| c == column)?;
    let mut guard = indexes();
    let col = guard
        .get_or_insert_with(Default::default)
        .entry(table.name.clone())
        .or_default()
        .entry(column.to_owned())
        .or_default();
    col.catch_up(table, at);
    let found = col.map.get(value).cloned().unwrap_or_default();
    drop(guard);
    #[cfg(debug_assertions)]
    {
        let scanned: Vec<u32> = table
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| key(&r[at]).as_deref() == Some(value))
            .map(|(p, _)| p as u32)
            .collect();
        assert_eq!(
            found, scanned,
            "index of {}.{column} = {value:?} disagrees with a scan",
            table.name
        );
    }
    Some(found)
}

/// The store set `table`'s row `pos` column `column` from `old` to `new` in place.
pub fn on_update(table: &str, column: &str, pos: usize, old: &Value, new: &Value) {
    if table == GROUP_TABLE && GROUP_COLUMNS.contains(&column) && old != new {
        if let Some(g) = groups().as_mut()
            && pos < g.rows.len()
        {
            g.dirty.push(pos);
        }
    }
    let mut guard = indexes();
    let Some(col) = guard
        .as_mut()
        .and_then(|t| t.get_mut(table))
        .and_then(|t| t.get_mut(column))
    else {
        return;
    };
    if pos >= col.len || key(old) == key(new) {
        return;
    }
    let pos = pos as u32;
    if let Some(k) = key(old)
        && let Some(list) = col.map.get_mut(k.as_ref())
    {
        if let Ok(i) = list.binary_search(&pos) {
            list.remove(i);
        }
        if list.is_empty() {
            col.map.remove(k.as_ref());
        }
    }
    if let Some(k) = key(new) {
        let list = col.map.entry(k.into_owned()).or_default();
        if let Err(i) = list.binary_search(&pos) {
            list.insert(i, pos);
        }
    }
}

/// The store removed `table`'s rows at `removed` (ascending positions before the removal): every later position moves
/// down by the number of removed rows before it.
pub fn on_delete(table: &str, removed: &[usize]) {
    if removed.is_empty() {
        return;
    }
    if table == GROUP_TABLE
        && let Some(g) = groups().as_mut()
    {
        g.remove(removed);
    }
    let mut guard = indexes();
    let Some(columns) = guard.as_mut().and_then(|t| t.get_mut(table)) else {
        return;
    };
    for col in columns.values_mut() {
        col.map.retain(|_, list| {
            list.retain_mut(|p| {
                let pos = *p as usize;
                match removed.binary_search(&pos) {
                    Ok(_) => false,
                    Err(before) => {
                        *p = (pos - before) as u32;
                        true
                    }
                }
            });
            !list.is_empty()
        });
        let len = col.len;
        col.len = len - removed.partition_point(|&p| p < len);
    }
}

/// The table the group index covers.
const GROUP_TABLE: &str = "keycloak_group";

/// The columns a group's place in the group index depends on.
const GROUP_COLUMNS: [&str; 4] = ["realm_id", "parent_group", "type", "name"];

/// Where a group sits: its realm, its parent (`""` for a top-level group, whose `PARENT_GROUP` is blank, as
/// `GroupEntity.TOP_PARENT_ID` reads it) and its `TYPE`.
#[derive(Clone, PartialEq, Eq, Hash)]
struct GroupKey {
    realm: String,
    parent: String,
    kind: i64,
}

/// A name ordered as H2 orders `KEYCLOAK_GROUP.NAME` (Java `String.compareTo`): by UTF-16 code units.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct JavaName(Box<[u16]>);

/// The group index's entry for one row: its insertion sequence number (rows are only appended and removals keep the
/// order, so sequence order is physical order) and where it sits (`None`: no realm, not indexed).
struct GroupRow {
    seq: u64,
    at: Option<(GroupKey, JavaName)>,
}

/// The live `KEYCLOAK_GROUP` rows of each (realm, parent, type), ordered by name in H2's order with ties in physical
/// order, as `ORDER BY NAME` reads them on the dev stores. A page or a count is read without a pass over
/// the realm's rows. Kept like the column indexes: appends caught up on use, in-place updates of [`GROUP_COLUMNS`]
/// re-keyed on use, removals applied as the store reports them.
#[derive(Default)]
struct Groups {
    /// One entry per indexed row position (`0..rows.len()`), ascending `seq`.
    rows: Vec<GroupRow>,
    next_seq: u64,
    sets: HashMap<GroupKey, BTreeSet<(JavaName, u64)>>,
    /// (realm, type) -> every such row, whatever its parent, in the same order: a name search over the realm's
    /// groups (`searchForGroupByNameStream`, `ORDER BY NAME`) walks it.
    realms: HashMap<(String, i64), BTreeSet<(JavaName, u64)>>,
    /// Indexed positions whose key columns were updated since the last use.
    dirty: Vec<usize>,
}

static GROUPS: Mutex<Option<Groups>> = Mutex::new(None);

fn groups() -> std::sync::MutexGuard<'static, Option<Groups>> {
    GROUPS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The positions of `KEYCLOAK_GROUP`'s columns the group index reads: realm, parent, name, type (absent: 0).
type GroupCols = (usize, usize, usize, Option<usize>);

fn group_cols(table: &Table) -> Option<GroupCols> {
    let col = |n: &str| table.columns.iter().position(|c| c == n);
    Some((
        col("realm_id")?,
        col("parent_group")?,
        col("name")?,
        col("type"),
    ))
}

fn group_entry(
    row: &[Value],
    (realm, parent, name, kind): GroupCols,
) -> Option<(GroupKey, JavaName)> {
    let realm = key(&row[realm])?.into_owned();
    let parent = match key(&row[parent]) {
        Some(p) if !p.trim().is_empty() => p.into_owned(),
        _ => String::new(),
    };
    let kind = kind.map_or(0, |k| row[k].as_i64().unwrap_or(0));
    let name = JavaName(
        row[name]
            .as_str()
            .unwrap_or_default()
            .encode_utf16()
            .collect(),
    );
    Some((
        GroupKey {
            realm,
            parent,
            kind,
        },
        name,
    ))
}

impl Groups {
    fn link(&mut self, at: &(GroupKey, JavaName), seq: u64) {
        self.sets
            .entry(at.0.clone())
            .or_default()
            .insert((at.1.clone(), seq));
        self.realms
            .entry((at.0.realm.clone(), at.0.kind))
            .or_default()
            .insert((at.1.clone(), seq));
    }

    fn unlink(&mut self, at: (GroupKey, JavaName), seq: u64) {
        let realm = (at.0.realm.clone(), at.0.kind);
        let entry = (at.1, seq);
        if let Some(set) = self.sets.get_mut(&at.0) {
            set.remove(&entry);
            if set.is_empty() {
                self.sets.remove(&at.0);
            }
        }
        if let Some(set) = self.realms.get_mut(&realm) {
            set.remove(&entry);
            if set.is_empty() {
                self.realms.remove(&realm);
            }
        }
    }

    /// Re-keys the updated rows and indexes the appended ones.
    fn sync(&mut self, table: &Table, cols: GroupCols) {
        if table.rows.len() < self.rows.len() {
            // Rows went missing without a reported removal: start again.
            *self = Groups::default();
        }
        let mut dirty = std::mem::take(&mut self.dirty);
        dirty.sort_unstable();
        dirty.dedup();
        for pos in dirty {
            let seq = self.rows[pos].seq;
            if let Some(old) = self.rows[pos].at.take() {
                self.unlink(old, seq);
            }
            let at = group_entry(&table.rows[pos], cols);
            if let Some(at) = &at {
                self.link(at, seq);
            }
            self.rows[pos].at = at;
        }
        for row in &table.rows[self.rows.len()..] {
            let seq = self.next_seq;
            self.next_seq += 1;
            let at = group_entry(row, cols);
            if let Some(at) = &at {
                self.link(at, seq);
            }
            self.rows.push(GroupRow { seq, at });
        }
    }

    /// The store removed the rows at `removed` (ascending positions before the removal).
    fn remove(&mut self, removed: &[usize]) {
        let len = self.rows.len();
        for &pos in removed.iter().take_while(|&&p| p < len) {
            let seq = self.rows[pos].seq;
            if let Some(at) = self.rows[pos].at.take() {
                self.unlink(at, seq);
            }
        }
        let mut pos = 0;
        let mut next = removed.iter().peekable();
        self.rows.retain(|_| {
            let gone = next.next_if_eq(&&pos).is_some();
            pos += 1;
            !gone
        });
        self.dirty.retain_mut(|p| match removed.binary_search(p) {
            Ok(_) => false,
            Err(before) => {
                *p -= before;
                true
            }
        });
    }

    fn position(&self, seq: u64) -> usize {
        self.rows
            .binary_search_by_key(&seq, |r| r.seq)
            .expect("an indexed group row")
    }
}

/// Runs `f` on the group index brought up to date with the live `table`; `None` when `tables` are not the live tables
/// or the table lacks a column the index reads (the caller scans).
fn with_groups<T>(tables: &Tables, table: &Table, f: impl FnOnce(&Groups) -> T) -> Option<T> {
    if !is_live(tables) || table.name != GROUP_TABLE {
        return None;
    }
    let cols = group_cols(table)?;
    let mut guard = groups();
    let g = guard.get_or_insert_with(Default::default);
    g.sync(table, cols);
    Some(f(g))
}

/// The positions of one page of `realm`'s groups of type `kind` under `parent` (`None`: the top-level ones), ordered
/// by name as H2 orders them (`String.compareTo`, ties in physical order), the first `skip` left out and at most
/// `take` of them (`None`: all). `None` when the caller must scan (see [`with_groups`]).
pub fn group_page(
    tables: &Tables,
    table: &Table,
    realm: &str,
    parent: Option<&str>,
    kind: i64,
    skip: usize,
    take: Option<usize>,
) -> Option<Vec<usize>> {
    let key = GroupKey {
        realm: realm.to_owned(),
        parent: parent.unwrap_or_default().to_owned(),
        kind,
    };
    with_groups(tables, table, |g| {
        g.sets.get(&key).map_or_else(Vec::new, |set| {
            set.iter()
                .skip(skip)
                .take(take.unwrap_or(usize::MAX))
                .map(|(_, seq)| g.position(*seq))
                .collect()
        })
    })
}

/// How many of `realm`'s groups of type `kind` there are, only the top-level ones when `top`. `None` when the caller
/// must scan (see [`with_groups`]).
pub fn group_count(
    tables: &Tables,
    table: &Table,
    realm: &str,
    kind: i64,
    top: bool,
) -> Option<usize> {
    with_groups(tables, table, |g| {
        if top {
            let key = GroupKey {
                realm: realm.to_owned(),
                parent: String::new(),
                kind,
            };
            g.sets.get(&key).map_or(0, BTreeSet::len)
        } else {
            g.realms
                .get(&(realm.to_owned(), kind))
                .map_or(0, BTreeSet::len)
        }
    })
}

/// Which of a realm's groups [`group_walk`] reads.
#[derive(Clone, Copy, Debug)]
pub enum GroupScope<'a> {
    /// The groups under a parent (`None`: the top-level ones).
    Under(Option<&'a str>),
    /// Every group of the realm, whatever its parent.
    Realm,
}

/// Calls `visit` with the positions of `realm`'s groups of type `kind` in `scope`, only those named exactly `name` when
/// given, ordered by name as H2 orders them (`String.compareTo`, ties in physical order), until it answers false. Reads
/// only the entries visited (an exact name is a range of the ordered set). `None` when the caller must scan (see
/// [`with_groups`]); `visit` must not use the group index.
pub fn group_walk(
    tables: &Tables,
    table: &Table,
    realm: &str,
    kind: i64,
    scope: GroupScope<'_>,
    name: Option<&str>,
    mut visit: impl FnMut(usize) -> bool,
) -> Option<()> {
    with_groups(tables, table, |g| {
        let set = match scope {
            GroupScope::Under(parent) => g.sets.get(&GroupKey {
                realm: realm.to_owned(),
                parent: parent.unwrap_or_default().to_owned(),
                kind,
            }),
            GroupScope::Realm => g.realms.get(&(realm.to_owned(), kind)),
        };
        let Some(set) = set else { return };
        let entries: Box<dyn Iterator<Item = &(JavaName, u64)>> = match name {
            Some(n) => {
                let n = JavaName(n.encode_utf16().collect());
                Box::new(set.range((n.clone(), 0)..=(n, u64::MAX)))
            }
            None => Box::new(set.iter()),
        };
        for (_, seq) in entries {
            if !visit(g.position(*seq)) {
                return;
            }
        }
    })
}

/// How many of `realm`'s groups of type `kind` sit under `parent` (`None`: top level). `None` when the caller must scan
/// (see [`with_groups`]).
pub fn group_children_count(
    tables: &Tables,
    table: &Table,
    realm: &str,
    parent: Option<&str>,
    kind: i64,
) -> Option<usize> {
    let key = GroupKey {
        realm: realm.to_owned(),
        parent: parent.unwrap_or_default().to_owned(),
        kind,
    };
    with_groups(tables, table, |g| g.sets.get(&key).map_or(0, BTreeSet::len))
}
