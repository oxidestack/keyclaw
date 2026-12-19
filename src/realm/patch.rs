//! Per-write patches of a realm's built model. A scoped reload rebuilt the whole touched realm, and its
//! roles were most of that: a role create or a realm update in a realm of 5000 roles spent 7-11 ms rebuilding every role
//! with its composites. An admin write now says what it changed ([`plan`]):
//! - only roles (`KEYCLOAK_ROLE`, `COMPOSITE_ROLE`): the roles it names are read again and replaced in the realm's
//!   persistent role map ([`roles`]); everything else is shared with the previous build;
//! - anything else: the realm is rebuilt, keeping the parts of its previous build (roles, clients, client scopes, keys)
//!   whose tables the write did not touch ([`Keep`]).
//!
//! Every patch reads the rows of what it refreshes from the store after the write, so concurrent writes converge: the
//! last refresh of an entity reads its latest rows, whatever order the writes committed in. Debug builds compare each
//! patched realm with a build from the tables ([`check`]) and each kept part with the part built from the rows.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value;

use super::{ClientScope, ClientSlots, Key, Realm, Tables, model};
use crate::store::Write;

/// What a set of admin writes needs done to the touched realm's model.
#[derive(Debug, PartialEq)]
pub enum Plan {
    /// No table the models are built from changed.
    Nothing,
    /// Only roles and clients the writes name changed: refresh them, keep the rest of the model.
    Patch(Touched),
    /// Rebuild the realm, keeping the parts named.
    Rebuild(Keep),
}

/// What a patchable change touched, and what a rebuild would keep when the patch cannot apply after all (a client or
/// mapper the model does not place, [`ClientChanges::resolve`]).
#[derive(Debug, PartialEq)]
pub struct Touched {
    pub roles: Roles,
    pub clients: ClientChanges,
    pub keep: Keep,
}

/// Parts of a realm's model a rebuild can take from the previous build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keep(u8);

impl Keep {
    pub const NOTHING: Keep = Keep(0);
    pub const ROLES: Keep = Keep(1);
    pub const CLIENTS: Keep = Keep(2);
    pub const CLIENT_SCOPES: Keep = Keep(4);
    pub const KEYS: Keep = Keep(8);
    pub const ALL: Keep = Keep(15);

    pub fn has(self, part: Keep) -> bool {
        self.0 & part.0 == part.0
    }

    fn without(self, part: Keep) -> Keep {
        Keep(self.0 & !part.0)
    }

    #[cfg(test)]
    fn with(self, part: Keep) -> Keep {
        Keep(self.0 | part.0)
    }
}

/// The parts of a realm's previous build a rebuild keeps (each shared, not copied).
#[derive(Default)]
pub struct Kept {
    pub roles: Option<model::Roles>,
    pub clients: Option<(super::Clients, Arc<ClientSlots>)>,
    pub client_scopes: Option<Arc<Vec<ClientScope>>>,
    pub keys: Option<Vec<Key>>,
}

impl Kept {
    pub fn of(realm: &Realm, keep: Keep) -> Kept {
        Kept {
            roles: keep.has(Keep::ROLES).then(|| realm.roles.clone()),
            clients: keep
                .has(Keep::CLIENTS)
                .then(|| (realm.clients.clone(), realm.client_slots.clone())),
            client_scopes: keep
                .has(Keep::CLIENT_SCOPES)
                .then(|| realm.client_scopes.clone()),
            keys: keep.has(Keep::KEYS).then(|| realm.keys.clone()),
        }
    }
}

/// The parts a write to `table` changes (beyond the realm row and its side tables, which every rebuild reads).
fn parts(table: &str) -> Keep {
    match table {
        "keycloak_role" | "composite_role" => Keep::ROLES,
        "client"
        | "client_attributes"
        | "client_auth_flow_bindings"
        | "web_origins"
        | "redirect_uris"
        | "client_scope_client"
        | "scope_mapping" => Keep::CLIENTS,
        "client_scope" | "client_scope_attributes" | "client_scope_role_mapping" => {
            Keep::CLIENT_SCOPES
        }
        // A mapper belongs to a client or to a client scope.
        "protocol_mapper" | "protocol_mapper_config" => {
            Keep(Keep::CLIENTS.0 | Keep::CLIENT_SCOPES.0)
        }
        "component" | "component_config" => Keep::KEYS,
        _ => Keep::NOTHING,
    }
}

/// The roles a role-only change touched.
#[derive(Debug, Default, PartialEq)]
pub struct Roles {
    /// Role ids whose `KEYCLOAK_ROLE` row or composites changed.
    pub ids: BTreeSet<String>,
    /// Child role ids whose `COMPOSITE_ROLE` rows were deleted by child: every composite holding one changed too.
    pub children: BTreeSet<String>,
}

impl Roles {
    /// Every role id to refresh in `realm`: the touched ids plus the composites that held a deleted child (a scan of the
    /// realm's roles, done for a role delete only).
    pub fn resolve(&self, realm: &Realm) -> BTreeSet<String> {
        let mut ids = self.ids.clone();
        if !self.children.is_empty() {
            ids.extend(
                realm
                    .roles
                    .values()
                    .filter(|r| r.composites.iter().any(|c| self.children.contains(c)))
                    .map(|r| r.id.clone()),
            );
        }
        ids
    }

    /// Adds what the role write `w` touched; `false` when its shape does not name the roles.
    fn add(&mut self, w: &Write) -> bool {
        let added = match (w.table(), w) {
            ("keycloak_role", Write::Insert { values, .. }) => {
                column(values, "id").map(|id| self.ids.insert(id))
            }
            // A changed id would leave the old id's role behind and miss the new one.
            ("keycloak_role", Write::Update { key, set, .. })
                if !set.iter().any(|(c, _)| *c == "id") =>
            {
                column(key, "id").map(|id| self.ids.insert(id))
            }
            ("keycloak_role", Write::Delete { key, .. }) => {
                column(key, "id").map(|id| self.ids.insert(id))
            }
            (
                "keycloak_role",
                Write::DeleteIn {
                    column: "id",
                    values,
                    ..
                },
            )
            | (
                "composite_role",
                Write::DeleteIn {
                    column: "composite",
                    values,
                    ..
                },
            ) => {
                self.ids.extend(values.iter().cloned());
                Some(true)
            }
            (
                "composite_role",
                Write::DeleteIn {
                    column: "child_role",
                    values,
                    ..
                },
            ) => {
                self.children.extend(values.iter().cloned());
                Some(true)
            }
            ("composite_role", Write::Insert { values, .. }) => {
                column(values, "composite").map(|id| self.ids.insert(id))
            }
            ("composite_role", Write::Delete { key, .. }) => {
                match (column(key, "composite"), column(key, "child_role")) {
                    (Some(id), _) => Some(self.ids.insert(id)),
                    (None, Some(child)) => Some(self.children.insert(child)),
                    (None, None) => None,
                }
            }
            _ => None,
        };
        added.is_some()
    }
}

/// The clients a change to the client tables touched, as its writes name them.
#[derive(Debug, Default, PartialEq)]
pub struct ClientChanges {
    /// Client ids whose `CLIENT` row or a side row keyed by `client_id` changed.
    pub ids: BTreeSet<String>,
    /// Client ids whose `CLIENT` row was inserted, in write order: the dev store appends a row, so the client goes last.
    pub inserted: Vec<String>,
    /// Protocol mappers written by their own id: their client is found in the model.
    pub mappers: BTreeSet<String>,
    /// Mappers these writes inserted for a client (in `ids`): config rows name them by id.
    pub new_mappers: BTreeSet<String>,
    /// Role ids whose `SCOPE_MAPPING` rows were deleted by role: every client mapping one changed.
    pub scope_roles: BTreeSet<String>,
    /// Role ids whose `CLIENT_SCOPE_ROLE_MAPPING` rows were deleted by role: no client scope may map one, or the client
    /// scopes changed too.
    pub client_scope_roles: BTreeSet<String>,
}

/// The tables keyed by `client_id` that a client's model reads beside its `CLIENT` row.
const CLIENT_SIDE_TABLES: [&str; 6] = [
    "client_attributes",
    "client_auth_flow_bindings",
    "web_origins",
    "redirect_uris",
    "client_scope_client",
    "scope_mapping",
];

/// The clients [`ClientChanges`] resolved against a realm's model.
#[derive(Debug, Default, PartialEq)]
pub struct Resolved {
    /// Every client to read again: the named ones and the owners of the mappers and scope mappings written.
    pub ids: BTreeSet<String>,
    /// The inserted ones among them, in write order.
    pub inserted: Vec<String>,
}

impl ClientChanges {
    pub fn is_empty(&self) -> bool {
        *self == ClientChanges::default()
    }

    /// The clients of `realm` to read again; `None` when a write reaches something the model does not place on one of
    /// its clients (a client scope's mapper or role mapping, a mapper it does not hold).
    pub fn resolve(&self, realm: &Realm) -> Option<Resolved> {
        let mut ids = self.ids.clone();
        for m in self
            .mappers
            .iter()
            .filter(|m| !self.new_mappers.contains(*m))
        {
            let owner = realm
                .clients
                .iter()
                .find(|c| c.mappers.iter().any(|x| x.id == *m))?;
            ids.insert(owner.id.clone());
        }
        if !self.scope_roles.is_empty() {
            ids.extend(
                realm
                    .clients
                    .iter()
                    .filter(|c| {
                        c.scope_mappings
                            .iter()
                            .any(|r| self.scope_roles.contains(r))
                    })
                    .map(|c| c.id.clone()),
            );
        }
        if realm.client_scopes.iter().any(|s| {
            s.scope_mappings
                .iter()
                .any(|r| self.client_scope_roles.contains(r))
        }) {
            return None;
        }
        Some(Resolved {
            ids,
            inserted: self.inserted.clone(),
        })
    }

    /// Adds what the client-part write `w` touched; `false` when its shape does not name the clients it reaches.
    fn add(&mut self, w: &Write) -> bool {
        let table = w.table();
        let changes = |set: &[(&'static str, Value)], cols: &[&str]| {
            set.iter().any(|(c, _)| cols.contains(c))
        };
        let added = match (table, w) {
            ("client", Write::Insert { values, .. }) => column(values, "id").map(|id| {
                self.inserted.push(id.clone());
                self.ids.insert(id)
            }),
            // A changed id would leave the old id's client behind and miss the new one.
            ("client", Write::Update { key, set, .. }) if !changes(set, &["id", "realm_id"]) => {
                column(key, "id").map(|id| self.ids.insert(id))
            }
            ("client", Write::Delete { key, .. }) => {
                column(key, "id").map(|id| self.ids.insert(id))
            }
            (
                "client",
                Write::DeleteIn {
                    column: "id",
                    values,
                    ..
                },
            ) => {
                self.ids.extend(values.iter().cloned());
                Some(true)
            }
            ("scope_mapping", Write::Delete { key, .. }) if column(key, "client_id").is_none() => {
                column(key, "role_id").map(|r| self.scope_roles.insert(r))
            }
            (
                "scope_mapping",
                Write::DeleteIn {
                    column: "role_id",
                    values,
                    ..
                },
            ) => {
                self.scope_roles.extend(values.iter().cloned());
                Some(true)
            }
            (t, Write::Insert { values, .. }) if CLIENT_SIDE_TABLES.contains(&t) => {
                column(values, "client_id").map(|id| self.ids.insert(id))
            }
            (t, Write::Update { key, set, .. })
                if CLIENT_SIDE_TABLES.contains(&t) && !changes(set, &["client_id"]) =>
            {
                column(key, "client_id").map(|id| self.ids.insert(id))
            }
            (t, Write::Delete { key, .. }) if CLIENT_SIDE_TABLES.contains(&t) => {
                column(key, "client_id").map(|id| self.ids.insert(id))
            }
            (
                t,
                Write::DeleteIn {
                    column: "client_id",
                    values,
                    ..
                },
            ) if CLIENT_SIDE_TABLES.contains(&t) => {
                self.ids.extend(values.iter().cloned());
                Some(true)
            }
            // A client's mapper: `client_id` set, no `client_scope_id` (`model::protocol_mappers`).
            ("protocol_mapper", Write::Insert { values, .. })
                if column(values, "client_scope_id").is_none() =>
            {
                match (column(values, "id"), column(values, "client_id")) {
                    (Some(id), Some(client)) => {
                        self.new_mappers.insert(id);
                        Some(self.ids.insert(client))
                    }
                    _ => None,
                }
            }
            ("protocol_mapper", Write::Update { key, set, .. })
                if !changes(set, &["id", "client_id", "client_scope_id"]) =>
            {
                column(key, "id").map(|id| self.mappers.insert(id))
            }
            ("protocol_mapper", Write::Delete { key, .. }) => {
                match (column(key, "id"), column(key, "client_id")) {
                    (Some(id), _) => Some(self.mappers.insert(id)),
                    (None, Some(client)) if column(key, "client_scope_id").is_none() => {
                        Some(self.ids.insert(client))
                    }
                    _ => None,
                }
            }
            (
                "protocol_mapper",
                Write::DeleteIn {
                    column: "id",
                    values,
                    ..
                },
            )
            | (
                "protocol_mapper_config",
                Write::DeleteIn {
                    column: "protocol_mapper_id",
                    values,
                    ..
                },
            ) => {
                self.mappers.extend(values.iter().cloned());
                Some(true)
            }
            (
                "protocol_mapper",
                Write::DeleteIn {
                    column: "client_id",
                    values,
                    ..
                },
            ) => {
                self.ids.extend(values.iter().cloned());
                Some(true)
            }
            ("protocol_mapper_config", Write::Insert { values: key, .. })
            | ("protocol_mapper_config", Write::Update { key, .. })
            | ("protocol_mapper_config", Write::Delete { key, .. }) => {
                column(key, "protocol_mapper_id").map(|id| self.mappers.insert(id))
            }
            ("client_scope_role_mapping", Write::Delete { key, .. })
                if column(key, "scope_id").is_none() =>
            {
                column(key, "role_id").map(|r| self.client_scope_roles.insert(r))
            }
            _ => None,
        };
        added.is_some()
    }
}

/// The text a key value is compared as (`store::text`).
fn text(v: &Value) -> Option<String> {
    super::index::key(v).map(|k| k.into_owned())
}

fn column(pairs: &[(&'static str, Value)], name: &str) -> Option<String> {
    pairs
        .iter()
        .find(|(c, _)| *c == name)
        .and_then(|(_, v)| text(v))
}

/// The plan for `writes`; `model_table` tells whether the models are built from a table. With `clients`, writes to
/// the client tables that name their clients patch them too (the dev stores, whose row order the patch knows: an
/// insert appends, an update stays in place); otherwise they rebuild the realm.
pub fn plan(writes: &[Write], model_table: impl Fn(&str) -> bool, clients: bool) -> Plan {
    let mut roles = Roles::default();
    let mut touched_clients = ClientChanges::default();
    let (mut any, mut patchable) = (false, true);
    let mut keep = Keep::ALL;
    for w in writes {
        let table = w.table();
        if !model_table(table) {
            continue;
        }
        any = true;
        let touched = parts(table);
        keep = keep.without(touched);
        if touched == Keep::ROLES {
            patchable &= roles.add(w);
        } else if clients && (touched.has(Keep::CLIENTS) || table == "client_scope_role_mapping") {
            patchable &= touched_clients.add(w);
        } else {
            // The realm row and its side tables, or another part.
            patchable = false;
        }
        match (table, w) {
            ("client", Write::Update { .. }) => {}
            // A client created or removed changes which client roles the realm holds.
            ("client", _) => keep = keep.without(Keep::ROLES),
            // A rename reaches the keys' certificates (`keys::load` takes the realm name).
            ("realm", Write::Update { set, .. }) if set.iter().any(|(c, _)| *c == "name") => {
                keep = keep.without(Keep::KEYS)
            }
            _ => {}
        }
    }
    if !any {
        Plan::Nothing
    } else if patchable {
        Plan::Patch(Touched {
            roles,
            clients: touched_clients,
            keep,
        })
    } else {
        Plan::Rebuild(keep)
    }
}

/// `old` with the roles `ids` read again from `tables` (a role whose row is gone, or no longer the realm's, drops
/// out), and the default role's brief representation when it is one of them. Everything else is shared with `old`.
pub fn roles(old: &Realm, tables: &Tables, ids: &BTreeSet<String>) -> Realm {
    let mut roles = old.roles.clone();
    for id in ids {
        // `model::roles`: the realm's roles, and its clients' roles.
        let row = tables
            .rows_where("keycloak_role", "id", id)
            .into_iter()
            .find(|r| {
                r.opt("realm_id") == Some(old.id.as_str())
                    || r.opt("client")
                        .is_some_and(|c| old.client_slots.by_id.contains_key(c))
            });
        match row {
            Some(r) => {
                roles.insert(id.clone(), model::role(tables, &r));
            }
            None => {
                roles.remove(id);
            }
        }
    }
    let mut realm = old.clone();
    realm.serial = super::next_serial();
    realm.roles = roles;
    if let Some(default) = old.column_str("default_role").filter(|d| ids.contains(*d)) {
        realm.rows.default_role = model::default_role_brief(tables, default);
    }
    realm
}

/// The rows [`roles`] reads for `ids`, from the store (`KEYCLOAK_ROLE` by id, `COMPOSITE_ROLE` by composite).
pub async fn role_rows(ids: &BTreeSet<String>) -> Result<Tables, String> {
    let mut out = Tables::default();
    for id in ids {
        for (table, col) in [("keycloak_role", "id"), ("composite_role", "composite")] {
            select_into(&mut out, table, col, id).await?;
        }
    }
    Ok(out)
}

/// The rows [`clients`] reads for the clients `ids`, from the store: each one's `CLIENT` row, side rows and mappers
/// with their config, and the `KEYCLOAK_ROLE` rows it holds. Each select holds the dev store's tables lock for itself
/// only, so readers wait for no build.
pub async fn client_rows(ids: &BTreeSet<String>) -> Result<Tables, String> {
    let mut out = Tables::default();
    for id in ids {
        select_into(&mut out, "client", "id", id).await?;
        for table in CLIENT_SIDE_TABLES
            .iter()
            .copied()
            .chain(["protocol_mapper"])
        {
            select_into(&mut out, table, "client_id", id).await?;
        }
        select_into(&mut out, "keycloak_role", "client", id).await?;
    }
    let mappers: Vec<String> = out
        .rows("protocol_mapper")
        .iter()
        .map(|m| m.str("id").to_owned())
        .collect();
    for m in &mappers {
        select_into(&mut out, "protocol_mapper_config", "protocol_mapper_id", m).await?;
    }
    Ok(out)
}

/// Appends the store's rows of `table` whose `col` is `value` to `out`.
async fn select_into(
    out: &mut Tables,
    table: &str,
    col: &'static str,
    value: &str,
) -> Result<(), String> {
    let rows = crate::store::backend()
        .select(table, &[(col, Value::String(value.to_owned()))])
        .await?
        .0;
    match out.table_mut(table) {
        Some(_) if rows.rows.is_empty() => {}
        Some(t) if t.rows.is_empty() => *t = rows,
        Some(t) if t.columns == rows.columns => t.rows.extend(rows.rows),
        Some(_) => return Err(format!("{table}: columns changed between two selects")),
        None => out.0.push(super::Table {
            name: table.to_owned(),
            columns: rows.columns,
            rows: rows.rows,
        }),
    }
    Ok(())
}

/// `old` with the clients `resolved` names built again from `tables` ([`client_rows`]): one whose row is in place is
/// replaced where it stands (the dev store updates a row in place), one whose row is gone drops out, and an inserted one
/// goes where its row stands among the realm's clients: `row_of` gives a client's row position in the store's `CLIENT`
/// table (the dev store appends, so this is the end unless a concurrent create patched first). Every other client, and
/// every other part of the model, is shared with `old`. `None` when the model does not place a client the rows hold (a
/// slot mismatch, or a row neither inserted nor modelled): the caller rebuilds.
pub fn clients(
    old: &Realm,
    tables: &Tables,
    resolved: &Resolved,
    row_of: impl Fn(&str) -> Option<usize>,
) -> Option<Realm> {
    if old.clients.len() != old.client_slots.by_id.len() {
        return None;
    }
    let rows: Vec<super::Row> = tables
        .rows("client")
        .into_iter()
        .filter(|r| {
            r.opt("realm_id") == Some(old.id.as_str()) && resolved.ids.contains(r.str("id"))
        })
        .collect();
    let owners: std::collections::HashSet<&str> = rows.iter().map(|r| r.str("id")).collect();
    let mut mappers = model::protocol_mappers(tables, &owners);
    let mut built: std::collections::HashMap<String, model::Client> =
        model::clients(tables, &rows, &mut mappers)
            .into_iter()
            .map(|c| (c.id.clone(), c))
            .collect();
    let mut clients = old.clients.clone();
    let mut slots = (*old.client_slots).clone();
    let mut reslot = false;
    let mut removed: Vec<usize> = Vec::new();
    for id in &resolved.ids {
        let at = old.client_slots.by_id.get(id).copied();
        let inserted = resolved.inserted.contains(id);
        match (at, inserted) {
            // Re-inserted: its row moved to the end.
            (Some(at), true) => removed.push(at),
            (Some(at), false) => match built.remove(id) {
                Some(c) => {
                    reslot |= c.client_id != clients[at].client_id;
                    clients.set(at, c);
                }
                None => removed.push(at),
            },
            (None, true) => {}
            // A row the model never held and these writes did not insert.
            (None, false) if built.contains_key(id) => return None,
            (None, false) => {}
        }
    }
    removed.sort_unstable();
    for at in removed.iter().rev() {
        clients.remove(*at);
    }
    reslot |= !removed.is_empty();
    let mut inserted: Vec<(Option<usize>, model::Client)> = Vec::new();
    for id in &resolved.inserted {
        if let Some(c) = built.remove(id) {
            inserted.push((row_of(id), c));
        }
    }
    // In row order; a client whose row is gone again (a later write removed it, and its patch will) goes last.
    inserted.sort_by_key(|(row, _)| row.unwrap_or(usize::MAX));
    for (row, c) in inserted {
        // Past every client whose row stands after its own: normally none.
        let mut at = clients.len();
        while at > 0
            && row.is_some_and(|row| row_of(&clients[at - 1].id).is_some_and(|other| other > row))
        {
            at -= 1;
        }
        if at == clients.len() && !reslot {
            slots.by_id.entry(c.id.clone()).or_insert(at);
            slots.by_client_id.entry(c.client_id.clone()).or_insert(at);
        } else {
            reslot = true;
        }
        clients.insert(at, c);
    }
    if reslot {
        slots = ClientSlots::of(&clients);
    }
    let mut realm = old.clone();
    realm.serial = super::next_serial();
    realm.clients = clients;
    realm.client_slots = Arc::new(slots);
    Some(realm)
}

/// How long after its commit a write's model install may take (it waits for the store's lock, a few ms at most).
#[cfg(debug_assertions)]
const IN_FLIGHT: std::time::Duration = std::time::Duration::from_secs(10);

/// The verdict of a comparison of the model with the rows: equal clears the noted commits; a difference passes while a
/// commit is in flight (a concurrent writer committed its rows and has not installed its model yet: the rows run ahead
/// of the model for a moment, which is not corruption), and is `Err` otherwise.
#[cfg(debug_assertions)]
fn settle(found: Result<(), String>) -> Result<(), String> {
    let equal = found.is_ok();
    let verdict = verdict(found, || crate::store::commit_in_flight(IN_FLIGHT));
    if equal {
        crate::store::settled();
    }
    verdict
}

/// [`settle`] without the store: equal passes; a difference passes only when `in_flight()`.
#[cfg(debug_assertions)]
fn verdict(found: Result<(), String>, in_flight: impl FnOnce() -> bool) -> Result<(), String> {
    match found {
        Err(e) if !in_flight() => Err(e),
        _ => Ok(()),
    }
}

/// `Err(message)` unless the condition holds.
#[cfg(debug_assertions)]
macro_rules! ensure {
    ($cond:expr, $($msg:tt)+) => {
        if !$cond {
            return Err(format!($($msg)+));
        }
    };
}

/// Debug builds: a patched realm equals a build from `tables` in what the patch touched (roles, the default role) and
/// in what it shared (clients, client scopes, realm columns and attributes).
#[cfg(debug_assertions)]
pub fn check(patched: &Realm, tables: &Tables) {
    if let Err(e) = settle(compare(patched, tables)) {
        panic!("{e}");
    }
}

#[cfg(debug_assertions)]
fn compare(patched: &Realm, tables: &Tables) -> Result<(), String> {
    let Some(built) = Realm::from_tables(tables, &patched.name) else {
        return Err(format!(
            "realm {}: patched, but not in the tables",
            patched.name
        ));
    };
    if built.roles != patched.roles {
        let differ: Vec<&String> = built
            .roles
            .keys()
            .filter(|k| built.roles.get(*k) != patched.roles.get(*k))
            .collect();
        let extra: Vec<&String> = patched
            .roles
            .keys()
            .filter(|k| !built.roles.contains_key(*k))
            .collect();
        return Err(format!(
            "realm {}: patched roles differ from a build: {differ:?} / extra {extra:?}",
            patched.name
        ));
    }
    ensure!(
        built.rows.default_role == patched.rows.default_role,
        "realm {}: default role",
        patched.name
    );
    same_parts(
        &patched.name,
        tables,
        &patched.id,
        &patched.clients,
        &patched.client_scopes,
    )?;
    ensure!(
        built.columns == patched.columns,
        "realm {}: columns",
        patched.name
    );
    ensure!(
        built.attributes == patched.attributes,
        "realm {}: attributes",
        patched.name
    );
    same_keys(&patched.name, &patched.keys, &built.keys)
}

/// Debug builds: kept clients and client scopes equal the ones the realm's rows build.
#[cfg(debug_assertions)]
pub fn assert_same_parts(
    name: &str,
    tables: &Tables,
    realm_id: &str,
    clients: &super::Clients,
    client_scopes: &[ClientScope],
) {
    if let Err(e) = settle(same_parts(name, tables, realm_id, clients, client_scopes)) {
        panic!("{e}");
    }
}

#[cfg(debug_assertions)]
fn same_parts(
    name: &str,
    tables: &Tables,
    realm_id: &str,
    clients: &super::Clients,
    client_scopes: &[ClientScope],
) -> Result<(), String> {
    let clients: Vec<model::Client> = clients.iter().cloned().collect();
    let rows = tables.rows_where("client", "realm_id", realm_id);
    let scope_rows = tables.rows_where("client_scope", "realm_id", realm_id);
    let mut owners: std::collections::HashSet<&str> = rows.iter().map(|c| c.str("id")).collect();
    owners.extend(scope_rows.iter().map(|s| s.str("id")));
    let mut mappers = model::protocol_mappers(tables, &owners);
    let built = model::clients(tables, &rows, &mut mappers);
    ensure!(
        built == clients,
        "realm {name}: kept clients differ from a build: {}",
        clients_difference(&built, &clients)
    );
    let scope_ids: Vec<&str> = scope_rows.iter().map(|s| s.str("id")).collect();
    let kept_ids: Vec<&str> = client_scopes.iter().map(|s| s.id.as_str()).collect();
    ensure!(
        scope_ids == kept_ids,
        "realm {name}: kept client scopes {kept_ids:?}, rows {scope_ids:?}"
    );
    for s in client_scopes {
        let attributes: std::collections::HashMap<String, String> = tables
            .rows_where("client_scope_attributes", "scope_id", &s.id)
            .iter()
            .map(|a| (a.str("name").to_owned(), a.str("value").to_owned()))
            .collect();
        ensure!(
            attributes == s.attributes,
            "realm {name}: client scope {} attributes",
            s.id
        );
        let mapper_ids: Vec<String> = mappers
            .remove(&s.id)
            .unwrap_or_default()
            .into_iter()
            .map(|m| m.id)
            .collect();
        let kept: Vec<String> = s.mappers.iter().map(|m| m.id.clone()).collect();
        ensure!(
            mapper_ids == kept,
            "realm {name}: client scope {} mappers",
            s.id
        );
    }
    Ok(())
}

/// Debug builds: where the clients a build gives (`built`) and the kept ones first part, for the assertion's message.
#[cfg(debug_assertions)]
fn clients_difference(built: &[model::Client], kept: &[model::Client]) -> String {
    let ids = |c: &[model::Client]| c.iter().map(|c| c.client_id.clone()).collect::<Vec<_>>();
    if ids(built) != ids(kept) {
        return format!("built {:?}, kept {:?}", ids(built), ids(kept));
    }
    let Some((b, k)) = built.iter().zip(kept).find(|(b, k)| b != k) else {
        return "none found".to_owned();
    };
    // Field by field through `Debug`: `Client` has no other generic view of its fields.
    let fields = |c: &model::Client| -> Vec<String> {
        let text = format!("{c:#?}");
        text.lines().map(str::to_owned).collect()
    };
    let (fb, fk) = (fields(b), fields(k));
    let first = fb
        .iter()
        .zip(&fk)
        .position(|(x, y)| x != y)
        .unwrap_or(fb.len().min(fk.len()));
    let window = |f: &[String]| f[first.saturating_sub(3)..(first + 3).min(f.len())].join("\n");
    format!(
        "client {}: built\n{}\nkept\n{}",
        b.client_id,
        window(&fb),
        window(&fk)
    )
}

/// Debug builds: kept keys equal the ones the realm's components load.
#[cfg(debug_assertions)]
pub fn assert_same_keys(name: &str, kept: &[Key], built: &[Key]) {
    if let Err(e) = settle(same_keys(name, kept, built)) {
        panic!("{e}");
    }
}

#[cfg(debug_assertions)]
fn same_keys(name: &str, kept: &[Key], built: &[Key]) -> Result<(), String> {
    let brief = |keys: &[Key]| -> Vec<(String, String, String, String, i64)> {
        keys.iter()
            .map(|k| {
                (
                    k.provider_id.clone(),
                    k.kid.clone(),
                    k.algorithm.clone(),
                    k.key_use.clone(),
                    k.priority,
                )
            })
            .collect()
    };
    ensure!(
        brief(kept) == brief(built),
        "realm {name}: kept keys differ from a load"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn all(_: &str) -> bool {
        true
    }

    #[test]
    fn role_insert_is_a_role_patch() {
        let writes = vec![
            Write::Insert {
                table: "keycloak_role",
                values: vec![("id", json!("r1")), ("name", json!("x"))],
            },
            Write::Insert {
                table: "admin_event_entity",
                values: vec![("id", json!("e"))],
            },
        ];
        let model = |t: &str| t != "admin_event_entity";
        let Plan::Patch(Touched { roles: r, .. }) = plan(&writes, model, false) else {
            panic!()
        };
        assert_eq!(r.ids.into_iter().collect::<Vec<_>>(), ["r1"]);
    }

    #[test]
    fn composite_writes_name_their_composite_or_child() {
        let writes = vec![
            Write::Insert {
                table: "composite_role",
                values: vec![("composite", json!("p")), ("child_role", json!("c"))],
            },
            Write::DeleteIn {
                table: "composite_role",
                column: "child_role",
                values: vec!["gone".into()],
            },
            Write::Delete {
                table: "keycloak_role",
                key: vec![("id", json!("gone"))],
            },
        ];
        let Plan::Patch(Touched { roles: r, .. }) = plan(&writes, all, false) else {
            panic!()
        };
        assert_eq!(r.ids.iter().collect::<Vec<_>>(), ["gone", "p"]);
        assert_eq!(r.children.iter().collect::<Vec<_>>(), ["gone"]);
    }

    #[test]
    fn other_writes_keep_the_parts_they_leave_alone() {
        let put = vec![Write::Update {
            table: "realm",
            key: vec![("id", json!("r"))],
            set: vec![("display_name", json!("n"))],
        }];
        assert_eq!(plan(&put, all, false), Plan::Rebuild(Keep::ALL));
        let rename = vec![Write::Update {
            table: "realm",
            key: vec![("id", json!("r"))],
            set: vec![("name", json!("n"))],
        }];
        assert_eq!(
            plan(&rename, all, false),
            Plan::Rebuild(Keep::ALL.without(Keep::KEYS))
        );
        let client = vec![Write::Insert {
            table: "client",
            values: vec![("id", json!("c"))],
        }];
        assert_eq!(
            plan(&client, all, false),
            Plan::Rebuild(Keep::CLIENT_SCOPES.with(Keep::KEYS))
        );
        let client_update = vec![Write::Update {
            table: "client",
            key: vec![("id", json!("c"))],
            set: vec![],
        }];
        assert_eq!(
            plan(&client_update, all, false),
            Plan::Rebuild(Keep::ALL.without(Keep::CLIENTS))
        );
        let mapper = vec![Write::Insert {
            table: "protocol_mapper",
            values: vec![("id", json!("m"))],
        }];
        assert_eq!(
            plan(&mapper, all, false),
            Plan::Rebuild(Keep::ROLES.with(Keep::KEYS))
        );
        let mixed = vec![
            put[0].clone(),
            Write::Insert {
                table: "keycloak_role",
                values: vec![("id", json!("x"))],
            },
        ];
        assert_eq!(
            plan(&mixed, all, false),
            Plan::Rebuild(Keep::ALL.without(Keep::ROLES))
        );
        assert_eq!(plan(&put, |_| false, false), Plan::Nothing);
    }

    #[test]
    fn unknown_role_write_shapes_rebuild_the_roles() {
        let by_name = vec![Write::Delete {
            table: "keycloak_role",
            key: vec![("name", json!("x"))],
        }];
        assert_eq!(
            plan(&by_name, all, false),
            Plan::Rebuild(Keep::ALL.without(Keep::ROLES))
        );
        let new_id = vec![Write::Update {
            table: "keycloak_role",
            key: vec![("id", json!("a"))],
            set: vec![("id", json!("b"))],
        }];
        assert_eq!(
            plan(&new_id, all, false),
            Plan::Rebuild(Keep::ALL.without(Keep::ROLES))
        );
    }

    /// A client create (its row, side rows, a mapper with its config) and a delete name their clients: on the dev
    /// stores they patch the realm's model instead of rebuilding every client.
    #[test]
    fn client_writes_that_name_their_clients_are_a_patch() {
        let create = vec![
            Write::Insert {
                table: "client",
                values: vec![("id", json!("c1")), ("client_id", json!("app"))],
            },
            Write::Insert {
                table: "client_attributes",
                values: vec![
                    ("client_id", json!("c1")),
                    ("name", json!("a")),
                    ("value", json!("v")),
                ],
            },
            Write::Insert {
                table: "client_scope_client",
                values: vec![("client_id", json!("c1")), ("scope_id", json!("s"))],
            },
            Write::Insert {
                table: "protocol_mapper",
                values: vec![("id", json!("m1")), ("client_id", json!("c1"))],
            },
            Write::Insert {
                table: "protocol_mapper_config",
                values: vec![("protocol_mapper_id", json!("m1")), ("name", json!("k"))],
            },
            Write::Insert {
                table: "admin_event_entity",
                values: vec![("id", json!("e"))],
            },
        ];
        let model = |t: &str| t != "admin_event_entity";
        let Plan::Patch(t) = plan(&create, model, true) else {
            panic!()
        };
        assert_eq!(t.roles, Roles::default());
        assert_eq!(t.clients.ids.iter().collect::<Vec<_>>(), ["c1"]);
        assert_eq!(t.clients.inserted, ["c1"]);
        assert_eq!(t.clients.new_mappers.iter().collect::<Vec<_>>(), ["m1"]);
        assert_eq!(t.clients.mappers.iter().collect::<Vec<_>>(), ["m1"]);
        // What a rebuild would keep, should the patch not apply (a mapper may be a client scope's too).
        assert_eq!(t.keep, Keep::KEYS);
        // The database stores rebuild.
        assert_eq!(plan(&create, model, false), Plan::Rebuild(Keep::KEYS));

        let delete = vec![
            Write::Delete {
                table: "composite_role",
                key: vec![("child_role", json!("r1"))],
            },
            Write::Delete {
                table: "scope_mapping",
                key: vec![("role_id", json!("r1"))],
            },
            Write::Delete {
                table: "client_scope_role_mapping",
                key: vec![("role_id", json!("r1"))],
            },
            Write::Delete {
                table: "keycloak_role",
                key: vec![("id", json!("r1"))],
            },
            Write::Delete {
                table: "scope_mapping",
                key: vec![("client_id", json!("c1"))],
            },
            Write::Delete {
                table: "protocol_mapper_config",
                key: vec![("protocol_mapper_id", json!("m0"))],
            },
            Write::Delete {
                table: "protocol_mapper",
                key: vec![("id", json!("m0"))],
            },
            Write::Delete {
                table: "client",
                key: vec![("id", json!("c1"))],
            },
        ];
        let Plan::Patch(t) = plan(&delete, all, true) else {
            panic!()
        };
        assert_eq!(t.roles.ids.iter().collect::<Vec<_>>(), ["r1"]);
        assert_eq!(t.roles.children.iter().collect::<Vec<_>>(), ["r1"]);
        assert_eq!(t.clients.ids.iter().collect::<Vec<_>>(), ["c1"]);
        assert!(t.clients.inserted.is_empty());
        assert_eq!(t.clients.mappers.iter().collect::<Vec<_>>(), ["m0"]);
        assert_eq!(t.clients.scope_roles.iter().collect::<Vec<_>>(), ["r1"]);
        assert_eq!(
            t.clients.client_scope_roles.iter().collect::<Vec<_>>(),
            ["r1"]
        );
    }

    /// Client writes whose shape hides the clients they reach, and writes to other parts, still rebuild.
    #[test]
    fn client_writes_that_hide_their_clients_rebuild() {
        let rebuilds = |w: Write| matches!(plan(&[w], all, true), Plan::Rebuild(_));
        assert!(rebuilds(Write::Update {
            table: "client",
            key: vec![("id", json!("a"))],
            set: vec![("id", json!("b"))],
        }));
        assert!(rebuilds(Write::Delete {
            table: "client",
            key: vec![("client_id", json!("app"))],
        }));
        assert!(rebuilds(Write::Insert {
            table: "protocol_mapper",
            values: vec![("id", json!("m")), ("client_scope_id", json!("s"))],
        }));
        assert!(rebuilds(Write::Insert {
            table: "client_scope_role_mapping",
            values: vec![("scope_id", json!("s")), ("role_id", json!("r"))],
        }));
        assert!(rebuilds(Write::Update {
            table: "realm",
            key: vec![("id", json!("r"))],
            set: vec![("display_name", json!("n"))],
        }));
        assert!(!rebuilds(Write::Update {
            table: "client",
            key: vec![("id", json!("a"))],
            set: vec![("enabled", json!(false))],
        }));
    }

    #[test]
    fn store_names_every_model_table() {
        for t in [
            "keycloak_role",
            "composite_role",
            "client",
            "client_attributes",
            "client_auth_flow_bindings",
            "web_origins",
            "redirect_uris",
            "client_scope_client",
            "scope_mapping",
            "client_scope",
            "client_scope_attributes",
            "client_scope_role_mapping",
            "protocol_mapper",
            "protocol_mapper_config",
            "component",
            "component_config",
            "realm",
            "user_entity",
        ] {
            assert_eq!(
                crate::store::MODEL_PART_TABLES.contains(&t),
                parts(t) != Keep::NOTHING,
                "{t}"
            );
        }
        assert_eq!(
            crate::store::MODEL_PART_TABLES.len(),
            ["keycloak_role"; 16].len()
        );
    }

    #[cfg(debug_assertions)]
    fn scope_rows() -> Tables {
        Tables(vec![super::super::Table {
            name: "client_scope".to_owned(),
            columns: vec!["id".to_owned(), "realm_id".to_owned()],
            rows: vec![vec![json!("s1"), json!("r")]],
        }])
    }

    /// A model that differs from its rows with no commit in flight is a real mismatch: it fails.
    #[cfg(debug_assertions)]
    #[test]
    fn a_quiescent_mismatch_fails_the_check() {
        let found = same_parts(
            "r",
            &scope_rows(),
            "r",
            &super::super::Clients::default(),
            &[],
        );
        let err = found.clone().unwrap_err();
        assert!(err.contains("kept client scopes"), "{err}");
        assert_eq!(verdict(found, || false), Err(err));
    }

    /// The same difference while a concurrent write has committed its rows and not installed its model passes, and
    /// equal rows and model always pass.
    #[cfg(debug_assertions)]
    #[test]
    fn a_mismatch_in_the_in_flight_window_passes() {
        let found = same_parts(
            "r",
            &scope_rows(),
            "r",
            &super::super::Clients::default(),
            &[],
        );
        assert_eq!(verdict(found, || true), Ok(()));
        assert_eq!(verdict(Ok(()), || false), Ok(()));
        // Not asked when equal.
        assert_eq!(verdict(Ok(()), || unreachable!()), Ok(()));
    }
}
