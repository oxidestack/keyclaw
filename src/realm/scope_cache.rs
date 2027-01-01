//! What upstream's realm cache still shows of a removed client scope. `RealmCacheSession` caches the scope ids of a
//! client's default and optional lists when they are first read, and removing a client scope does not invalidate those
//! lists: a scope created again under the removed id applies to every client whose list was already read, although its
//! `CLIENT_SCOPE_CLIENT` rows are gone (oracle: `tests/scenarios/client_scope_recreated.json`; upstream's
//! `PermissionsTest.clientScopes` relies on it when the scope it recreates is `roles`). A write to the client, a read
//! of the list while the scope is missing and `clear-realm-cache` end that, as they reload the list upstream.
//!
//! [`written`] sees every committed write, as upstream's `ClientAdapter` setters each invalidate the client: a protocol
//! mapper written by its id alone, and a node registration, which rebuilds no realm model, end the list too.
//!
//! Bounded by the clients: one entry per client whose lists were read, naming at most the scopes the client held at its
//! last write. Removing the client, or its realm, writes the client's rows and so drops the entry.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, RwLock};

use crate::store::Write;

/// One client's lists, by `default as usize` (optional, default).
#[derive(Default)]
struct Lists {
    read: [bool; 2],
    /// Removed scopes a list still names, with the list's `default`.
    removed: Vec<(String, bool)>,
}

/// By client id. Holds an entry for each client whose scopes were read.
static CLIENTS: LazyLock<RwLock<HashMap<String, Lists>>> = LazyLock::new(RwLock::default);

/// The tables whose rows `CachedClient` and its queries are built from, by their `client_id` column.
const CLIENT_TABLES: [&str; 8] = [
    "client_attributes",
    "client_auth_flow_bindings",
    "client_node_registrations",
    "client_scope_client",
    "protocol_mapper",
    "redirect_uris",
    "scope_mapping",
    "web_origins",
];

/// Reads the `default` list of `client`: the removed scope ids it still names. `resolves` says whether an id is a scope
/// now; one that is not makes upstream load the list from the database again, which ends the removed ids.
pub fn read(client: &str, default: bool, resolves: impl Fn(&str) -> bool) -> Vec<String> {
    let list = default as usize;
    {
        let clients = CLIENTS.read().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = clients.get(client)
            && l.read[list]
            && !l.removed.iter().any(|(_, d)| *d == default)
        {
            return Vec::new();
        }
    }
    let mut clients = CLIENTS.write().unwrap_or_else(|e| e.into_inner());
    let lists = clients.entry(client.to_owned()).or_default();
    lists.read[list] = true;
    let held = || {
        lists
            .removed
            .iter()
            .filter(|(_, d)| *d == default)
            .map(|(id, _)| id)
    };
    if held().all(|id| resolves(id)) {
        return held().cloned().collect();
    }
    lists.removed.retain(|(_, d)| *d != default);
    Vec::new()
}

/// A client scope was removed: the lists already read keep naming it. `holders` are the clients whose rows held it.
pub fn scope_removed<'a>(scope: &str, holders: impl Iterator<Item = (&'a str, bool)>) {
    let mut clients = CLIENTS.write().unwrap_or_else(|e| e.into_inner());
    for (client, default) in holders {
        if let Some(l) = clients.get_mut(client)
            && l.read[default as usize]
            && !l.removed.iter().any(|(id, _)| id == scope)
        {
            l.removed.push((scope.to_owned(), default));
        }
    }
}

/// Drops the lists of the clients `writes` change, as their invalidation does. `mapper_client` is the client a protocol
/// mapper belongs to (none for a client scope's mapper, whose change leaves the clients cached).
pub fn written(writes: &[Write], mapper_client: impl Fn(&str) -> Option<String>) {
    // Called on every commit: nothing to drop costs one lock and no allocation.
    if CLIENTS.read().unwrap_or_else(|e| e.into_inner()).is_empty() {
        return;
    }
    let mut changed = HashSet::new();
    let mut mapper_owners = Vec::new();
    for w in writes {
        if w.table() == "protocol_mapper"
            && let Write::Update { key, .. } | Write::Delete { key, .. } = w
        {
            mapper_owners.extend(
                key.iter()
                    .filter(|(c, _)| *c == "id")
                    .filter_map(|(_, v)| mapper_client(v.as_str()?)),
            );
        }
        let column = match w.table() {
            "client" => "id",
            t if CLIENT_TABLES.contains(&t) => "client_id",
            _ => continue,
        };
        match w {
            Write::Insert { values: named, .. } | Write::Update { key: named, .. } => changed
                .extend(
                    named
                        .iter()
                        .filter(|(c, _)| *c == column)
                        .filter_map(|(_, v)| v.as_str()),
                ),
            Write::Delete { key, .. } => changed.extend(
                key.iter()
                    .filter(|(c, _)| *c == column)
                    .filter_map(|(_, v)| v.as_str()),
            ),
            Write::DeleteIn {
                column: c, values, ..
            } if *c == column => changed.extend(values.iter().map(String::as_str)),
            Write::DeleteIn { .. } => {}
        }
    }
    changed.extend(mapper_owners.iter().map(String::as_str));
    if changed.is_empty() {
        return;
    }
    let mut clients = CLIENTS.write().unwrap_or_else(|e| e.into_inner());
    for client in changed {
        clients.remove(client);
    }
}

/// `clear-realm-cache`.
pub fn clear() {
    CLIENTS.write().unwrap_or_else(|e| e.into_inner()).clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // One test: the state is process-wide.
    #[test]
    fn a_read_list_keeps_a_removed_scope_until_reloaded() {
        let there = |_: &str| true;
        let gone = |_: &str| false;
        assert!(read("warm", true, there).is_empty());
        scope_removed("s", [("warm", true), ("cold", true)].into_iter());
        assert!(read("cold", true, there).is_empty());
        assert_eq!(read("warm", true, there), ["s"]);
        assert!(read("warm", false, there).is_empty());
        // Read while missing: gone for good.
        assert!(read("warm", true, gone).is_empty());
        assert!(read("warm", true, there).is_empty());
        scope_removed("s", [("warm", true)].into_iter());
        let nobody = |_: &str| None;
        let update = |table, id| Write::Update {
            table,
            key: vec![("id", json!(id))],
            set: vec![],
        };
        written(&[update("client", "warm")], nobody);
        assert!(read("warm", true, there).is_empty());
        scope_removed("s", [("warm", true)].into_iter());
        // A client scope's mapper leaves the client's lists; the client's own mapper does not.
        written(&[update("protocol_mapper", "m")], nobody);
        assert_eq!(read("warm", true, there), ["s"]);
        written(&[update("protocol_mapper", "m")], |_| {
            Some("warm".to_owned())
        });
        assert!(read("warm", true, there).is_empty());
        // Removing a client, or a realm's clients, leaves no entry behind.
        written(
            &[Write::DeleteIn {
                table: "client",
                column: "id",
                values: vec!["warm".to_owned(), "cold".to_owned()],
            }],
            nobody,
        );
        let clients = CLIENTS.read().unwrap();
        assert!(!clients.contains_key("warm") && !clients.contains_key("cold"));
    }
}
