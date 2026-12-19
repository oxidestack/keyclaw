//! `ConfigSyncEventListener` (`org.keycloak.broker.provider.mappersync`): when a role is renamed, a client's
//! `clientId` changes or a group's path changes, the identity-provider mapper configs that reference the old value are
//! rewritten in the same transaction.
//!
//! The three synchronisers find their mappers with `IdentityProviderStorageProvider.getMappersStream(Map)`, whose JPA
//! form joins `IDP_MAPPER_CONFIG` on the key and compares the value: equality, or, for a value ending in `*`, `LIKE`
//! after `%` → `\%`, `_` → `\_` and every `*` → `%`. Hibernate renders that `LIKE` with `escape ''` (H2 and
//! PostgreSQL), so the backslashes are literal: `%`/`_` in the previous value never match an unescaped value, and a
//! `*` in it is a wildcard (the oracle rewrites `/sXYt/z` when group `s*t` is renamed). Mappers of every type and
//! every identity provider of the realm are searched; only the config key matters.
//!
//! Oracle has its own branch (`JpaIdentityProviderStorageProvider.java:466-479`): `DBMS_LOB.INSTR(value, prefix) = 1`
//! for a value ending in `*` (the `*` dropped, no escaping, any inner `*`, `%` or `_` literal), `DBMS_LOB.COMPARE = 0`
//! otherwise.
//!
//! Each function takes the realm's mappers as stored and returns the `IDP_MAPPER_CONFIG` updates, applied in the
//! order Keycloak flushes them: the group synchroniser's sub-path query runs after its exact-path updates, so a new
//! path under the previous one is rewritten twice (`/k` renamed `k/z` gives `/k/z/z`), as on the oracle.

use serde_json::json;

use crate::realm::idps::IdpMapper;
use crate::store::Write;

/// `ConfigConstants.ROLE`.
const ROLE: &str = "role";
/// `ConfigConstants.GROUP`.
const GROUP: &str = "group";

/// The database family's form of `getMappersStream`'s value predicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    /// `LIKE` after escaping (PostgreSQL, MySQL, SQL Server, H2).
    Like,
    /// Oracle: a literal prefix search.
    Oracle,
}

impl Vendor {
    /// The vendor of the running store.
    pub fn current() -> Self {
        match crate::store::backend() {
            crate::store::Backend::Database(crate::store::Database::Oracle(_)) => Vendor::Oracle,
            _ => Vendor::Like,
        }
    }
}

/// The mappers' config values for one key, updated as the synchroniser goes, and the writes it made.
struct Pass<'a> {
    realm: &'a str,
    key: &'static str,
    vendor: Vendor,
    /// `(mapper, current value)` for every mapper that has the key.
    values: Vec<(&'a IdpMapper, String)>,
    writes: Vec<Write>,
}

impl<'a> Pass<'a> {
    fn new(vendor: Vendor, realm: &'a str, mappers: &'a [IdpMapper], key: &'static str) -> Self {
        let values = mappers
            .iter()
            .filter_map(|m| {
                m.config
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| (m, v.clone()))
            })
            .collect();
        Pass {
            realm,
            key,
            vendor,
            values,
            writes: Vec::new(),
        }
    }

    /// `getMappersStream(Map.of(key, search))`, then `put(key, rewrite(current))` and `updateMapper` on each.
    fn rewrite(&mut self, search: &str, rewrite: impl Fn(&str) -> String) {
        for (m, value) in self.values.iter_mut() {
            if !matches(self.vendor, value, search) {
                continue;
            }
            let new = rewrite(value);
            log_processed(self.key, value, &new, self.realm, m);
            self.writes.push(Write::Update {
                table: "idp_mapper_config",
                key: vec![("idp_mapper_id", json!(m.id)), ("name", json!(self.key))],
                set: vec![("value", json!(new))],
            });
            *value = new;
        }
    }
}

/// `JpaIdentityProviderStorageProvider.getMappersStream`'s value predicate.
fn matches(vendor: Vendor, value: &str, search: &str) -> bool {
    if let (Vendor::Oracle, Some(prefix)) = (vendor, search.strip_suffix('*')) {
        value.starts_with(prefix)
    } else if search.ends_with('*') {
        let pattern = search
            .replace('%', "\\%")
            .replace('_', "\\_")
            .replace('*', "%");
        crate::admin::roles::like(value, &pattern)
    } else {
        value == search
    }
}

/// `ConfigSynchronizer.logEventProcessed`.
fn log_processed(key: &str, previous: &str, new: &str, realm: &str, m: &IdpMapper) {
    let message = format!(
        "Reference of type '{key}' changed from '{previous}' to '{new}' in realm '{realm}'. Adjusting the reference \
         from mapper '{}' of IDP '{}'.",
        m.name.as_deref().unwrap_or("null"),
        m.idp_alias.as_deref().unwrap_or("null"),
    );
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Info,
        category: "org.keycloak.broker.provider.mappersync.ConfigSynchronizer",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &message,
    });
}

/// `KeycloakModelUtils.buildRoleQualifier`.
fn role_qualifier(client_id: Option<&str>, role: &str) -> String {
    match client_id {
        None => role.to_owned(),
        Some(c) => format!("{c}.{role}"),
    }
}

/// `RoleConfigPropertyByRoleNameSynchronizer`: a realm role (`client_id` `None`) or a client role renamed; mappers
/// whose `role` is exactly the old qualifier get the new one.
pub fn role_renamed(
    vendor: Vendor,
    realm: &str,
    mappers: &[IdpMapper],
    client_id: Option<&str>,
    previous: &str,
    new: &str,
) -> Vec<Write> {
    let mut pass = Pass::new(vendor, realm, mappers, ROLE);
    let new = role_qualifier(client_id, new);
    pass.rewrite(&role_qualifier(client_id, previous), |_| new.clone());
    pass.writes
}

/// `RoleConfigPropertyByClientIdSynchronizer`: a client's `clientId` changed; mappers whose `role` matches
/// `<previous>.*` keep the part after the last `.` (`KeycloakModelUtils.parseRole`) under the new client id. `new` is
/// `None` when the update's representation carried no `clientId`: upstream still publishes the event, and
/// `buildRoleQualifier(null, role)` leaves the bare role name.
pub fn client_id_changed(
    vendor: Vendor,
    realm: &str,
    mappers: &[IdpMapper],
    previous: &str,
    new: Option<&str>,
) -> Vec<Write> {
    let mut pass = Pass::new(vendor, realm, mappers, ROLE);
    pass.rewrite(&format!("{previous}.*"), |current| {
        let role = current.rfind('.').map_or(current, |i| &current[i + 1..]);
        role_qualifier(new, role)
    });
    pass.writes
}

/// `GroupConfigPropertyByPathSynchronizer`: a group renamed or moved; mappers whose `group` is the previous path get
/// the new one, then those matching `<previous>/*` get the new path followed by their value past the previous path's
/// length.
pub fn group_path_changed(
    vendor: Vendor,
    realm: &str,
    mappers: &[IdpMapper],
    previous: &str,
    new: &str,
) -> Vec<Write> {
    let mut pass = Pass::new(vendor, realm, mappers, GROUP);
    pass.rewrite(previous, |_| new.to_owned());
    // `currentGroupPath.substring(previousPath.length())`: UTF-16 units.
    let cut = previous.encode_utf16().count();
    pass.rewrite(&format!("{previous}/*"), |current| {
        let units: Vec<u16> = current.encode_utf16().collect();
        format!(
            "{new}{}",
            String::from_utf16_lossy(units.get(cut..).unwrap_or_default())
        )
    });
    pass.writes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapper(id: &str, key: &str, value: &str) -> IdpMapper {
        IdpMapper {
            id: id.to_owned(),
            name: Some(id.to_owned()),
            idp_alias: Some("ext".to_owned()),
            mapper: Some("m".to_owned()),
            config: vec![
                (key.to_owned(), value.to_owned()),
                ("syncMode".to_owned(), "INHERIT".to_owned()),
            ],
        }
    }

    /// The `(mapper id, new value)` of each write.
    fn updates(writes: &[Write]) -> Vec<(String, String)> {
        writes
            .iter()
            .map(|w| match w {
                Write::Update { table, key, set } => {
                    assert_eq!(*table, "idp_mapper_config");
                    (
                        key[0].1.as_str().unwrap().to_owned(),
                        set[0].1.as_str().unwrap().to_owned(),
                    )
                }
                _ => panic!("not an update"),
            })
            .collect()
    }

    #[test]
    fn role_rename_matches_the_exact_qualifier() {
        let ms = [
            mapper("a", "role", "r1"),
            mapper("b", "role", "r1x"),
            mapper("c", "role", "app.r1"),
            mapper("d", "group", "r1"),
        ];
        assert_eq!(
            updates(&role_renamed(Vendor::Like, "x", &ms, None, "r1", "r2")),
            [("a".into(), "r2".into())]
        );
        assert_eq!(
            updates(&role_renamed(
                Vendor::Like,
                "x",
                &ms,
                Some("app"),
                "r1",
                "r2"
            )),
            [("c".into(), "app.r2".into())]
        );
    }

    #[test]
    fn client_id_change_keeps_the_part_after_the_last_dot() {
        let ms = [
            mapper("a", "role", "app.r"),
            mapper("b", "role", "app.c.dot"),
            mapper("c", "role", "apps.r"),
            mapper("d", "role", "app"),
        ];
        assert_eq!(
            updates(&client_id_changed(
                Vendor::Like,
                "x",
                &ms,
                "app",
                Some("new")
            )),
            [("a".into(), "new.r".into()), ("b".into(), "new.dot".into())]
        );
        // `_` in the previous client id is escaped with a literal backslash: nothing matches.
        let ms = [mapper("a", "role", "a_b.r")];
        assert!(client_id_changed(Vendor::Like, "x", &ms, "a_b", Some("n")).is_empty());
    }

    #[test]
    fn client_update_without_client_id_drops_the_prefix() {
        // `RepresentationToModel.updateClient` publishes the event with a null new client id when the representation
        // has none; `buildRoleQualifier(null, role)` is the bare role name.
        let ms = [
            mapper("a", "role", "app.r"),
            mapper("b", "role", "app.c.dot"),
            mapper("c", "role", "r"),
        ];
        assert_eq!(
            updates(&client_id_changed(Vendor::Like, "x", &ms, "app", None)),
            [("a".into(), "r".into()), ("b".into(), "dot".into())]
        );
    }

    #[test]
    fn group_path_change_follows_the_oracle() {
        let ms = [
            mapper("a", "group", "/g"),
            mapper("b", "group", "/g/sub"),
            mapper("c", "group", "/gx"),
            mapper("d", "group", "/sXYt/z"),
            mapper("e", "group", "/a_c/q"),
        ];
        assert_eq!(
            updates(&group_path_changed(Vendor::Like, "x", &ms, "/g", "/g2")),
            [("a".into(), "/g2".into()), ("b".into(), "/g2/sub".into())]
        );
        // `*` is a wildcard and the tail is cut at the previous path's length.
        assert_eq!(
            updates(&group_path_changed(Vendor::Like, "x", &ms, "/s*t", "/st2")),
            [("d".into(), "/st2t/z".into())]
        );
        assert!(group_path_changed(Vendor::Like, "x", &ms, "/a_c", "/a2").is_empty());
        // The sub-path pass sees the exact pass's write.
        let ms = [mapper("k", "group", "/k"), mapper("q", "group", "/k/q")];
        assert_eq!(
            updates(&group_path_changed(Vendor::Like, "x", &ms, "/k", "/k/z")),
            [
                ("k".into(), "/k/z".into()),
                ("k".into(), "/k/z/z".into()),
                ("q".into(), "/k/z/q".into())
            ]
        );
    }

    #[test]
    fn oracle_searches_a_literal_prefix() {
        // `DBMS_LOB.INSTR(value, '/s*t/') = 1`: the trailing `*` is dropped, an inner `*` is literal.
        let ms = [
            mapper("a", "group", "/sXYt/z"),
            mapper("b", "group", "/s*t/z"),
            mapper("c", "group", "/s*t"),
        ];
        assert_eq!(
            updates(&group_path_changed(
                Vendor::Oracle,
                "x",
                &ms,
                "/s*t",
                "/st2"
            )),
            [("c".into(), "/st2".into()), ("b".into(), "/st2/z".into())]
        );
        // `%` and `_` are not escaped, so they are literal too.
        let ms = [
            mapper("a", "role", "a_b.r"),
            mapper("b", "role", "a%b.r"),
            mapper("c", "role", "axb.r"),
        ];
        assert_eq!(
            updates(&client_id_changed(
                Vendor::Oracle,
                "x",
                &ms,
                "a_b",
                Some("n")
            )),
            [("a".into(), "n.r".into())]
        );
        assert_eq!(
            updates(&client_id_changed(
                Vendor::Oracle,
                "x",
                &ms,
                "a%b",
                Some("n")
            )),
            [("b".into(), "n.r".into())]
        );
        // Without a trailing `*` the comparison is equality.
        let ms = [mapper("a", "role", "r1"), mapper("b", "role", "r1x")];
        assert_eq!(
            updates(&role_renamed(Vendor::Oracle, "x", &ms, None, "r1", "r2")),
            [("a".into(), "r2".into())]
        );
    }
}
