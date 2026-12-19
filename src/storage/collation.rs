//! The order of `ORDER BY <text column>` in the store's own collation.
//!
//! Keycloak orders user lists by username and organizations by name in the JPA query
//! (`JpaUserProvider.java:713`, `:757`, `:776`, `:809`; `JpaOrganizationProvider.java:300`, `:396`), so the order is
//! the database's: on PostgreSQL the collation of the column, which the schema leaves at the database default
//! (`LC_COLLATE`, typically `en_US.utf8`: case and punctuation weigh less than letters), and on the dev stores H2's
//! default, Java `String.compareTo` (UTF-16 code units). keyclaw filters in memory, so it asks PostgreSQL to sort
//! the keys it kept: the same comparison the oracle's query makes, whatever the database's collation is. MariaDB/MySQL
//!  sort them the same way, in the database's default collation, the one Keycloak's tables take.

use crate::store::{self, Backend};

/// Sorts `items` ascending by `key` as the store's `ORDER BY` would; equal keys keep their order.
pub async fn sort_by_key<T>(items: &mut Vec<T>, key: impl Fn(&T) -> &str) -> Result<(), String> {
    match store::backend() {
        Backend::Memory(_) => {
            items.sort_by(|a, b| key(a).encode_utf16().cmp(key(b).encode_utf16()));
            Ok(())
        }
        Backend::Database(store::Database::Postgres(store::Postgres { client, .. })) => {
            if items.len() < 2 {
                return Ok(());
            }
            let keys: Vec<&str> = items.iter().map(&key).collect();
            let rows = client
                .lock()
                .await
                .query(
                    "SELECT (t.i - 1)::int4 FROM unnest($1::text[]) WITH ORDINALITY AS t(k, i) ORDER BY t.k, t.i",
                    &[&keys],
                )
                .await
                .map_err(|e| e.to_string())?;
            reorder(
                items,
                rows.iter().map(|r| r.get::<_, i32>(0) as usize).collect(),
            );
            Ok(())
        }
        Backend::Database(store::Database::MySql(m)) => {
            let keys: Vec<Vec<&str>> = items.iter().map(|i| vec![key(i)]).collect();
            let order = m.sort_order(&keys).await?;
            reorder(items, order);
            Ok(())
        }
        Backend::Database(store::Database::MsSql(m)) => {
            let keys: Vec<Vec<&str>> = items.iter().map(|i| vec![key(i)]).collect();
            let order = m.sort_order(&keys).await?;
            reorder(items, order);
            Ok(())
        }
        Backend::Database(store::Database::Oracle(m)) => {
            let keys: Vec<Vec<&str>> = items.iter().map(|i| vec![key(i)]).collect();
            let order = m.sort_order(&keys).await?;
            reorder(items, order);
            Ok(())
        }
    }
}

/// Puts `items` in `order` (positions into `items`).
fn reorder<T>(items: &mut Vec<T>, order: Vec<usize>) {
    let mut slots: Vec<Option<T>> = items.drain(..).map(Some).collect();
    items.extend(
        order
            .into_iter()
            .filter_map(|i| slots.get_mut(i).and_then(Option::take)),
    );
}

/// Sorts `items` ascending by `first`, then by `second`, as the store's `ORDER BY a, b` would; equal key pairs keep
/// their order (`searchForClientRolesStream`, `JpaRealmProvider.java:396`: clientId, then role name).
pub async fn sort_by_keys<T>(
    items: &mut Vec<T>,
    first: impl Fn(&T) -> &str,
    second: impl Fn(&T) -> &str,
) -> Result<(), String> {
    match store::backend() {
        Backend::Memory(_) => {
            items.sort_by(|a, b| {
                first(a)
                    .encode_utf16()
                    .cmp(first(b).encode_utf16())
                    .then_with(|| second(a).encode_utf16().cmp(second(b).encode_utf16()))
            });
            Ok(())
        }
        Backend::Database(store::Database::Postgres(store::Postgres { client, .. })) => {
            if items.len() < 2 {
                return Ok(());
            }
            let firsts: Vec<&str> = items.iter().map(&first).collect();
            let seconds: Vec<&str> = items.iter().map(&second).collect();
            let rows = client
                .lock()
                .await
                .query(
                    "SELECT (t.i - 1)::int4 FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS t(a, b, i) \
                     ORDER BY t.a, t.b, t.i",
                    &[&firsts, &seconds],
                )
                .await
                .map_err(|e| e.to_string())?;
            reorder(
                items,
                rows.iter().map(|r| r.get::<_, i32>(0) as usize).collect(),
            );
            Ok(())
        }
        Backend::Database(store::Database::MySql(m)) => {
            let keys: Vec<Vec<&str>> = items.iter().map(|i| vec![first(i), second(i)]).collect();
            let order = m.sort_order(&keys).await?;
            reorder(items, order);
            Ok(())
        }
        Backend::Database(store::Database::MsSql(m)) => {
            let keys: Vec<Vec<&str>> = items.iter().map(|i| vec![first(i), second(i)]).collect();
            let order = m.sort_order(&keys).await?;
            reorder(items, order);
            Ok(())
        }
        Backend::Database(store::Database::Oracle(m)) => {
            let keys: Vec<Vec<&str>> = items.iter().map(|i| vec![first(i), second(i)]).collect();
            let order = m.sort_order(&keys).await?;
            reorder(items, order);
            Ok(())
        }
    }
}
