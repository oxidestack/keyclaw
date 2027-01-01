//! `KEYCLOAK_JDBC_PING2` (`org/keycloak/jgroups/protocol/KEYCLOAK_JDBC_PING2.java`): JGroups' `JDBC_PING2` over the
//! `JGROUPS_PING` table, never leaving the table without a row another node could find. The protocol itself is the
//! jgroups crate's; what Keycloak's subclass overrides is [`Hooks`]. [`ClusterHealth`] is `JdbcPingClusterHealthImpl`,
//! which reads the same table to tell a node on the losing side of a partition.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use jgroups::protocols::discovery::Responses;
use jgroups::protocols::discovery::file_ping::{FilePing, FilePingConfig, PingHooks};
use jgroups::protocols::discovery::jdbc_ping2::{self, JdbcPing2Config};
use jgroups::protocols::discovery::ping_data::PingData;
use jgroups::protocols::discovery::ping_table::{PingConnection, PingTable, TableError};
use jgroups::stack::{BoxFuture, ProtocolClass, add_protocol, protocol_id};
use jgroups::util::name_cache;
use jgroups::wire::address::Address;
use jgroups::wire::view::View;

use crate::logging::{self, Level};

const CLASS: &str = "org.keycloak.jgroups.protocol.KEYCLOAK_JDBC_PING2";

/// `ClassConfigurator.addProtocol((short) 1025, KEYCLOAK_JDBC_PING2.class)`: the id its messages carry on the wire.
const ID: i16 = 1025;

/// The protocol over `table`, whose name in SQL is `name` (`JGroupsConfigurator.getProtocolConfigurations`).
pub fn class(name: &str, table: Arc<dyn PingTable>) -> ProtocolClass {
    let class = jdbc_ping2::class_with_hooks(CLASS, settings(name), table, Arc::new(Hooks));
    // The registry gives the class its id by name; the class a stack is given is its own, with its own table. A
    // second registration is refused and changes nothing.
    if protocol_id(CLASS) != ID {
        let _ = add_protocol(ID, class.clone());
    }
    class
}

fn settings(table: &str) -> JdbcPing2Config {
    JdbcPing2Config {
        file_ping: FilePingConfig {
            // Stale rows go when the view changes.
            remove_all_data_on_view_change: true,
            // A merge happens even after the info writer is done.
            write_data_on_find: true,
            register_shutdown_hook: false,
            ..FilePingConfig::default()
        },
        // Keycloak's schema has the table.
        initialize_sql: None,
        clear_sql: format!("DELETE from {table} WHERE cluster_name=?"),
        delete_single_sql: format!("DELETE from {table} WHERE address=?"),
        insert_single_sql: format!("INSERT INTO {table} values (?, ?, ?, ?, ?)"),
        select_all_pingdata_sql: format!(
            "SELECT address, name, ip, coord FROM {table} WHERE cluster_name=?"
        ),
        ..JdbcPing2Config::default()
    }
}

/// What `KEYCLOAK_JDBC_PING2` overrides.
struct Hooks;

/// `toUUID`: the table holds the address without what an `ExtendedUUID` adds to it.
fn to_uuid(address: &Address) -> Address {
    match address {
        Address::ExtendedUuid {
            most_sig_bits,
            least_sig_bits,
            ..
        } => Address::uuid(*most_sig_bits, *least_sig_bits),
        other => other.clone(),
    }
}

/// The rows of `cluster`; a failure is logged and the protocol carries on without them.
async fn read(ping: &FilePing, cluster: &str) -> Option<Vec<PingData>> {
    match ping.read_from_db(cluster).await {
        Ok(rows) => Some(rows),
        Err(e) => {
            log_error(ping, "failed reading from the DB", &e.0);
            None
        }
    }
}

fn log_error(ping: &FilePing, what: &str, error: &str) {
    logging::log_lazy(Level::Error, CLASS, "jgroups", 0, || {
        format!("{}: {what}: {error}", ping.local_address().print_name())
    });
}

/// `addDiscoveryResponseToCaches`.
async fn learn(ping: &FilePing, row: &PingData) {
    if let Some(member) = &row.sender {
        ping.add_to_caches(
            member,
            row.logical_name.as_deref(),
            row.physical_addr.as_ref(),
        )
        .await;
    }
}

/// A row's place in the table: which member it is of and whether that member coordinates.
fn any_coordinator(rows: &[PingData]) -> bool {
    rows.iter().any(PingData::is_coord)
}

fn same_members(one: &[PingData], two: &[PingData]) -> bool {
    let within =
        |a: &[PingData], b: &[PingData]| a.iter().all(|x| b.iter().any(|y| y.sender == x.sender));
    within(one, two) && within(two, one)
}

impl PingHooks for Hooks {
    fn address(&self, local: Address) -> Address {
        to_uuid(&local)
    }

    /// The rows are learned before any is removed: a member that the coordinator lists and this node cannot address
    /// yet would be left out of a cluster several nodes start at once. Obsolete rows are removed one by one, never the
    /// whole table, which another node would read as empty and found a second cluster. Keycloak's branch for a former
    /// coordinator runs only without `remove_all_data_on_view_change`, which Keycloak always sets.
    fn handle_view<'a>(
        &'a self,
        ping: &'a FilePing,
        view: &'a View,
        old: Option<&'a View>,
        _coord_changed: bool,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let Some(cluster) = ping.cluster_name() else {
                return;
            };
            for row in read(ping, &cluster).await.iter().flatten() {
                if row.sender.as_ref() != Some(ping.local_address()) {
                    learn(ping, row).await;
                }
            }
            if !ping.is_coord() {
                return;
            }
            // `update_store_on_view_change` is on: every view is written.
            ping.write_all(&View::diff(old, view).1).await;
            // `removeAllNotInCurrentView`.
            for row in read(ping, &cluster).await.iter().flatten() {
                if let Some(member) = row.sender.as_ref().filter(|m| !view.contains_member(m)) {
                    learn(ping, row).await;
                    self.remove(ping, &cluster, member).await;
                }
            }
            ping.start_info_writer();
        })
    }

    /// The first discovery announces this node and writes its row before it looks for a coordinator; while there is
    /// none it reads again until no node is added, so that nodes starting at once see each other.
    fn find_members<'a>(
        &'a self,
        ping: &'a FilePing,
        cluster: &'a str,
        initial_discovery: bool,
    ) -> BoxFuture<'a, Responses> {
        Box::pin(async move {
            if initial_discovery && let Some(mut rows) = read(ping, cluster).await {
                let physical = ping.context().transport().local_address().clone();
                let mut found = Responses::new(0, false);
                // A `(starting)` row has no port yet: nobody to tell.
                for row in rows.iter().filter(|row| {
                    !matches!(row.physical_addr, Some(Address::IpAddress { port: 0, .. }))
                }) {
                    found.add_response(row.clone(), false);
                }
                ping.send_discovery_response(&found, physical.clone()).await;
                let local = ping.local_address();
                let name = name_cache::get(local);
                let own =
                    PingData::full(Some(local.clone()), true, name.as_deref(), Some(physical))
                        .coord(ping.is_coord());
                self.write(ping, std::slice::from_ref(&own), cluster).await;
                while !any_coordinator(&rows) {
                    let Some(now) = read(ping, cluster).await else {
                        break;
                    };
                    if same_members(&now, &rows) {
                        break;
                    }
                    rows = now;
                }
            }
            ping.default_find_members(cluster, initial_discovery).await
        })
    }

    /// Keycloak refuses it: a node that reads the emptied table would take itself for the first.
    fn remove_all<'a>(&'a self, ping: &'a FilePing, _cluster: &'a str) -> BoxFuture<'a, ()> {
        log_error(
            ping,
            "the discovery table is never cleared",
            "not implemented",
        );
        Box::pin(std::future::ready(()))
    }

    /// A row that is missing is written by the next discovery, whether the info writer runs or not.
    fn is_info_writer_running(&self, _ping: &FilePing) -> bool {
        false
    }

    /// Delete and insert in one transaction, so that no reader misses the row between them.
    fn write_to_db<'a>(
        &'a self,
        ping: &'a FilePing,
        data: &'a PingData,
        cluster: &'a str,
    ) -> BoxFuture<'a, Result<(), TableError>> {
        Box::pin(async move {
            let member = data
                .sender
                .as_ref()
                .ok_or_else(|| TableError("a row without a member".into()))?;
            let _lock = ping.lock_table().await;
            let mut connection = ping.connection().await?;
            connection.begin().await?;
            let mut written = self.delete(ping, &mut *connection, cluster, member).await;
            if written.is_ok() {
                written = self.insert(ping, &mut *connection, data, cluster).await;
            }
            match written {
                Ok(()) => connection.commit().await,
                Err(e) => connection.rollback().await.and(Err(e)),
            }
        })
    }

    fn insert<'a>(
        &'a self,
        ping: &'a FilePing,
        connection: &'a mut dyn PingConnection,
        data: &'a PingData,
        cluster: &'a str,
    ) -> BoxFuture<'a, Result<(), TableError>> {
        Box::pin(async move {
            let mut data = data.clone();
            data.sender = data.sender.as_ref().map(to_uuid);
            ping.default_insert(connection, &data, cluster).await
        })
    }

    fn delete<'a>(
        &'a self,
        ping: &'a FilePing,
        connection: &'a mut dyn PingConnection,
        cluster: &'a str,
        address: &'a Address,
    ) -> BoxFuture<'a, Result<(), TableError>> {
        Box::pin(async move {
            ping.default_delete(connection, cluster, &to_uuid(address))
                .await
        })
    }

    fn error(&self, what: &str, error: &str) {
        logging::log_lazy(Level::Error, CLASS, "jgroups", 0, || {
            format!("{what}: {error}")
        });
    }
}

/// `KEYCLOAK_JDBC_PING2.HealthStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthStatus {
    /// No partition, or this node is on its winning side.
    Healthy,
    /// This node's coordinator is not the one that wins: it should stop answering requests.
    Unhealthy,
    /// No row of a coordinator.
    NoCoordinator,
    /// The table cannot be read.
    Error,
}

/// `healthStatus()` of a node in `view`: of the coordinators in the table the one with the lowest address wins.
fn health_status(rows: Result<Vec<PingData>, TableError>, view: Option<&View>) -> HealthStatus {
    let (Ok(rows), Some(own)) = (rows, view.and_then(View::coord)) else {
        return HealthStatus::Error;
    };
    let coordinators = rows.iter().filter(|row| row.is_coord());
    match coordinators
        .filter_map(|row| row.sender.as_ref())
        .min_by(|a, b| a.compare_to(b))
    {
        None => HealthStatus::NoCoordinator,
        Some(winner) if winner == own => HealthStatus::Healthy,
        Some(_) => HealthStatus::Unhealthy,
    }
}

/// `JdbcPingClusterHealthImpl`: the last answer of the table, healthy until it says otherwise.
pub struct ClusterHealth {
    healthy: AtomicBool,
    checking: AtomicBool,
}

impl Default for ClusterHealth {
    fn default() -> ClusterHealth {
        ClusterHealth {
            healthy: AtomicBool::new(true),
            checking: AtomicBool::new(false),
        }
    }
}

impl ClusterHealth {
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    /// `checkHealth`, unless one is running.
    pub async fn check(&self, ping: &FilePing) {
        /// Ends the check however it ends.
        struct Checking<'a>(&'a AtomicBool);
        impl Drop for Checking<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        if self.checking.swap(true, Ordering::Acquire) {
            return;
        }
        let _checking = Checking(&self.checking);
        let rows = match ping.cluster_name() {
            Some(cluster) => ping.read_from_db(&cluster).await,
            None => return,
        };
        self.update(health_status(rows, ping.view().as_ref()));
    }

    /// A database that cannot be read changes nothing: the database's own readiness check reports it.
    fn update(&self, status: HealthStatus) {
        const CATEGORY: &str = "org.keycloak.infinispan.health.impl.JdbcPingClusterHealthImpl";
        let log = |level, message: &str| {
            logging::log_lazy(level, CATEGORY, "jgroups", 0, || message.to_owned())
        };
        match status {
            HealthStatus::Healthy => {
                log(Level::Debug, "Set cluster health status to healthy");
                self.healthy.store(true, Ordering::Relaxed);
            }
            HealthStatus::NoCoordinator | HealthStatus::Unhealthy => {
                if status == HealthStatus::NoCoordinator {
                    log(
                        Level::Warn,
                        "Unable to check the cluster health because no coordinator has been found.",
                    );
                }
                log(Level::Debug, "Set cluster health status to unhealthy");
                self.healthy.store(false, Ordering::Relaxed);
            }
            HealthStatus::Error => log(
                Level::Debug,
                "Error querying the database. Skip updating the cluster health status.",
            ),
        }
    }
}

#[cfg(test)]
mod tests;
