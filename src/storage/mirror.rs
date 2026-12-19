//! The durable mirror the memory backend writes through to (`store.rs`): the database a `start` loads
//! whole into the in-memory tables and commits every write to before applying it in memory, in commit order. One
//! adapter: the dev-file store's H2 database. MariaDB/MySQL started here and left for the
//! database-read store (`store::Database::MySql`), where nodes read each other's writes.
//!
//! Its interface is what the memory backend and the read model need from a database they mirror: one request's writes
//! committed as a unit with the in-memory apply after the commit ([`Mirror::write`]), the writers' order
//! ([`Mirror::order`]), the boot transaction's end, and the whole database read back ([`Mirror::load_all`]).

use crate::realm::Tables;
use crate::store::Write;

use super::h2::{AfterCommit, Order};

#[derive(Clone, Copy)]
pub(crate) enum Mirror {
    H2(&'static super::h2::Store),
}

/// The installed mirror: the dev-file store's; none on dev-mem and the database-read stores.
pub(crate) fn installed() -> Option<Mirror> {
    super::h2::store().map(Mirror::H2)
}

impl Mirror {
    /// Writers share it from submitting their writes until their in-memory apply; a reload of the whole read model
    /// takes it alone.
    pub fn order(&self) -> &'static Order {
        match self {
            Mirror::H2(h2) => &h2.order,
        }
    }

    /// Commits `tables` and then `writes` as one unit, runs `after` once committed (in commit order), then answers.
    pub async fn write(
        &self,
        tables: Option<Tables>,
        writes: Vec<Write>,
        after: AfterCommit,
    ) -> Result<(), String> {
        match self {
            Mirror::H2(h2) => h2.write(tables, writes, after).await,
        }
    }

    /// Commits the boot transaction; nothing when none is open.
    pub async fn commit_boot(&self) -> Result<(), String> {
        match self {
            Mirror::H2(h2) => h2.commit_boot().await,
        }
    }

    /// Rolls the boot transaction back; nothing when none is open.
    pub async fn roll_back_boot(&self) -> Result<(), String> {
        match self {
            Mirror::H2(h2) => h2.roll_back_boot().await,
        }
    }

    /// Every table of the database, typed for the read model.
    pub async fn load_all(&self) -> Result<Tables, String> {
        match self {
            Mirror::H2(h2) => h2.call(|s| s.load_all()).await?,
        }
    }
}
