//! The node's JGroups channel: made and connected where Keycloak's first session starts the cache container, closed
//! when the server stops. A connected node has a row in `JGROUPS_PING` and is a member of the cluster's view.
//!
//! No cache runs on it yet. Infinispan asks the view's coordinator for the cluster's topology, and a Keycloak node that
//! starts under a coordinator that does not answer never gets up; any member coordinates once the ones before it have
//! gone. The channel is therefore off unless [`OPTION`] turns it on.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use jgroups::channel::JChannel;
use jgroups::conf::Properties;
use jgroups::protocols::discovery::file_ping::FilePing;
use jgroups::protocols::discovery::ping_table::PingTable;
use jgroups::protocols::gms::MembershipListener;
use jgroups::stack::{BoxFuture, ProtocolStack};
use jgroups::wire::address::Address;
use jgroups::wire::view::View;

use tokio::sync::watch;

use super::jdbc_ping::{self, ClusterHealth};
use super::mtls;
use crate::config::{Config, caches};
use crate::logging::{self, Level, Record};
use crate::storage::postgres::url::Datasource;

/// keyclaw's own option, `false` by default: joins the cluster of the database.
pub const OPTION: &str = "spi-cache-embedded--default--experimental-channel";

/// Infinispan's default cluster name (`TransportConfiguration.CLUSTER_NAME`), which Keycloak keeps.
const CLUSTER: &str = "ISPN";

/// Infinispan 15.0.19's stack `tcp`, verbatim: what Keycloak's `jdbc-ping` extends.
const TCP_STACK: &str = include_str!("default-jgroups-tcp.xml");

/// How long a stop waits for the coordinator's answer and for the database before the process ends anyway. The row
/// then stays, as after a crash, and the next coordinator removes it.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

const CONFIGURATOR: &str = "org.keycloak.spi.infinispan.impl.embedded.JGroupsConfigurator";
const CLUSTER_LOG: &str = "org.infinispan.CLUSTER";

struct Member {
    channel: JChannel,
    health: ClusterHealth,
    /// `None` without mTLS.
    certificates: Option<mtls::Manager>,
}

static MEMBER: RwLock<Option<Arc<Member>>> = RwLock::new(None);

fn member() -> Option<Arc<Member>> {
    MEMBER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Whether this start joins a cluster: [`OPTION`] is on and the cache container has a transport, which `start-dev`,
/// `export`, `import` and `--cache=local` do not give it.
pub fn enabled(config: &Config) -> bool {
    let on = config
        .value(OPTION)
        .or_else(|| config.value(&OPTION.replace("--", "-")));
    on.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        && !crate::config::remote_infinispan(config)
        && caches::clustered(config)
}

/// What [`OPTION`] cannot be combined with yet, as the start's failure. A node that would form a cluster of its own on
/// a database other nodes use is refused: with the lower address it makes them report themselves unhealthy.
pub fn check(config: &Config) -> Result<(), Vec<String>> {
    if !enabled(config) {
        return Ok(());
    }
    let refused = |why: String| Err(vec![format!("{OPTION}=true {why}")]);
    let stack = caches::jgroups_stack_name(config);
    if stack != "jdbc-ping" {
        return refused(format!(
            "needs cache-stack=jdbc-ping: keyclaw does not run the stack '{stack}' yet"
        ));
    }
    match config.value("db").as_deref() {
        Some("postgres") => Ok(()),
        db => refused(format!(
            "needs db=postgres: keyclaw has no discovery table on '{}' yet",
            db.unwrap_or("dev-file")
        )),
    }
}

/// Takes the node's address and joins the cluster; nothing when it has joined. A node that finds no coordinator, or
/// gets no answer from the one in the table, ends as the coordinator of its own cluster; only a channel that cannot be
/// made (an address that cannot be bound, a table that cannot be written) fails.
pub async fn start(config: &Config, ds: &Datasource) -> Result<(), Vec<String>> {
    if member().is_some() {
        return Ok(());
    }
    let qualifier = ds.qualifier();
    // The certificate first, as the oracle's providers start before its channel: a row that cannot be read ends the
    // start before anything is written.
    let tls = mtls::open(config, &qualifier).await?;
    let address = super::address::prepare(&qualifier, CLUSTER)
        .await
        .map_err(|e| vec![e])?;
    logging::info(CONFIGURATOR, "main", "JGroups JDBC_PING discovery enabled.");
    let failed = |e: String| {
        // Printed twice, as the oracle does: the exception is wrapped in one with its own message.
        let cause = "ISPN000541: Error while trying to create a channel using the specified configuration 'jdbc-ping'";
        vec![cause.to_owned(), cause.to_owned(), e]
    };
    let table = format!("{qualifier}JGROUPS_PING");
    let stack = stack(properties(config), &table, Arc::new(super::table::Postgres));
    let mut builder = JChannel::builder(stack.map_err(failed)?)
        .name(super::node_name())
        .address_generator(move |_| address.clone());
    if let Some(tls) = &tls {
        logging::info(CONFIGURATOR, "main", "JGroups Encryption enabled (mTLS).");
        builder = builder.socket_factory(tls.sockets());
    }
    let channel = builder.build().await.map_err(|e| failed(e.to_string()))?;
    let (views, viewed) = watch::channel(None);
    channel
        .gms()
        .add_membership_listener(Arc::new(Views(views)));
    let certificates = tls.map(|tls| tls.start(viewed));
    logging::info(
        CLUSTER_LOG,
        "main",
        &format!("ISPN000078: Starting JGroups channel `{CLUSTER}` with stack `jdbc-ping`"),
    );
    if let Err(e) = channel.connect(CLUSTER).await {
        channel.close().await;
        if let Some(certificates) = &certificates {
            certificates.stop();
        }
        return Err(vec![
            "Unable to start JGroups Channel".to_owned(),
            e.to_string(),
        ]);
    }
    logging::info(
        CLUSTER_LOG,
        "main",
        &format!(
            "ISPN000079: Channel `{CLUSTER}` local address is `{}`, physical addresses are `[{}]`",
            channel.local_address().print_name(),
            channel.physical_address().print_name()
        ),
    );
    *MEMBER.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(Member {
        channel,
        health: ClusterHealth::default(),
        certificates,
    }));
    Ok(())
}

/// Leaves the cluster and removes the node's row; nothing when it is in none.
pub async fn stop() {
    let member = MEMBER.write().unwrap_or_else(|e| e.into_inner()).take();
    let Some(member) = member else { return };
    logging::info(
        CLUSTER_LOG,
        "Shutdown thread",
        &format!("ISPN000080: Disconnecting JGroups channel `{CLUSTER}`"),
    );
    if tokio::time::timeout(STOP_TIMEOUT, member.channel.close())
        .await
        .is_err()
    {
        logging::log(&Record {
            level: Level::Warn,
            category: CLUSTER_LOG,
            logger_class: "org.jboss.logging.Logger",
            thread: "Shutdown thread",
            thread_id: 0,
            message: "The JGroups channel did not close in time; the next coordinator removes this node's discovery row.",
        });
    }
    if let Some(certificates) = &member.certificates {
        certificates.stop();
    }
}

/// `InfinispanConnectionProviderFactory.isClusterHealthy`: starts a check of the table and answers with the last one's
/// result. `None` without a channel.
pub fn healthy() -> Option<bool> {
    let member = member()?;
    let healthy = member.health.is_healthy();
    if let Some(ping) = member.channel.stack().find::<FilePing>() {
        tokio::spawn(async move { member.health.check(&ping).await });
    }
    Some(healthy)
}

/// The JVM system properties JGroups reads, with `cache-embedded-network-*` over the ones set with `-D`
/// (`JGroupsConfigurator.SystemProperties`, its WARN on a conflict included).
fn properties(config: &Config) -> Properties {
    const NETWORK: [(&str, &str, Option<&str>); 4] = [
        (
            "cache-embedded-network-bind-address",
            "jgroups.bind_addr",
            Some("jgroups.bind.address"),
        ),
        (
            "cache-embedded-network-bind-port",
            "jgroups.bind_port",
            Some("jgroups.bind.port"),
        ),
        (
            "cache-embedded-network-external-address",
            "jgroups.external_addr",
            None,
        ),
        (
            "cache-embedded-network-external-port",
            "jgroups.external_port",
            None,
        ),
    ];
    let mut properties: Properties = config
        .system_properties
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (option, property, alternative) in NETWORK {
        let Some(value) = config.mapped_value(option).filter(|v| !v.is_empty()) else {
            continue;
        };
        for set in [Some(property), alternative].into_iter().flatten() {
            if properties.remove(set).is_some() {
                logging::log(&Record {
                    level: Level::Warn,
                    category: CONFIGURATOR,
                    logger_class: "org.jboss.logging.Logger",
                    thread: "main",
                    thread_id: 1,
                    message: &format!(
                        "Conflicting system property '{set}' and CLI arg '{option}' set, utilising CLI value '{value}'"
                    ),
                });
            }
        }
        properties.insert(property.to_owned(), value);
    }
    // Keycloak sets this one on the protocol, over any property: its JVM runs virtual threads.
    properties.insert(
        "jgroups.bundler.type".to_owned(),
        "per-destination".to_owned(),
    );
    properties
}

/// Keycloak's stack `jdbc-ping`: Infinispan's `tcp` with the discovery table in the place of `MPING`.
fn stack(
    properties: Properties,
    table_name: &str,
    table: Arc<dyn PingTable>,
) -> Result<ProtocolStack, String> {
    let mut stack = ProtocolStack::from_xml_with_properties(TCP_STACK, properties)
        .map_err(|e| e.to_string())?;
    stack
        .replace("MPING", jdbc_ping::class(table_name, table))
        .map_err(|e| e.to_string())?;
    Ok(stack)
}

/// Infinispan's record of every view (`JGroupsTransport.receiveClusterView`), and the view's news for the certificate's
/// manager.
struct Views(watch::Sender<mtls::Coordinator>);

impl MembershipListener for Views {
    fn view_accepted<'a>(
        &'a self,
        view: &'a View,
        merged: Option<&'a [View]>,
    ) -> BoxFuture<'a, ()> {
        let text = match merged {
            None => format!(
                "ISPN000094: Received new cluster view for channel {CLUSTER}: {}",
                print(view)
            ),
            Some(parts) => format!(
                "ISPN000093: Received new, MERGED cluster view for channel {CLUSTER}: MergeView::{}, {} subgroups: {}",
                print(view),
                parts.len(),
                parts.iter().map(print).collect::<Vec<_>>().join(", ")
            ),
        };
        logging::info(CLUSTER_LOG, "jgroups", &text);
        let coordinates = view
            .members
            .first()
            .is_some_and(|first| first.print_name() == super::node_name());
        self.0.send_replace(Some(coordinates));
        Box::pin(std::future::ready(()))
    }
}

/// `View.toString`: `[creator|id] (size) [members]`.
fn print(view: &View) -> String {
    let members: Vec<String> = view.members.iter().map(Address::print_name).collect();
    format!(
        "[{}|{}] ({}) [{}]",
        view.creator().map(Address::print_name).unwrap_or_default(),
        view.view_id.id,
        members.len(),
        members.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use jgroups::protocols::discovery::ping_table::MemoryPingTable;

    #[test]
    fn what_the_channel_needs() {
        let config = |options: &[(&str, &str)]| Config {
            cli: options
                .iter()
                .map(|(k, v)| (format!("kc.{k}"), (*v).to_owned()))
                .collect(),
            ..Config::default()
        };
        let on = (OPTION, "true");
        assert!(!enabled(&config(&[("db", "postgres")])), "off by default");
        assert!(!enabled(&config(&[on, ("cache", "local")])));
        assert_eq!(check(&config(&[("db", "mysql")])), Ok(()));
        let plain = ("cache-embedded-mtls-enabled", "false");
        assert_eq!(check(&config(&[on, ("db", "postgres")])), Ok(()));
        assert_eq!(check(&config(&[on, plain, ("db", "postgres")])), Ok(()));
        for (options, needs) in [
            (&[on, ("db", "mysql")][..], "db=postgres"),
            (
                &[on, plain, ("db", "postgres"), ("cache-stack", "tcp")],
                "cache-stack=jdbc-ping",
            ),
        ] {
            let refused = check(&config(options)).unwrap_err();
            assert!(refused[0].contains(needs), "{refused:?}");
        }
    }

    /// The protocols and the attributes the oracle prints for a `jdbc-ping` channel
    /// (`tests/process/jgroups_debug_records.golden.json`), those that differ from JGroups' defaults.
    #[test]
    fn the_stack_is_keycloaks() {
        let properties =
            Properties::from([("jgroups.bundler.type".into(), "per-destination".into())]);
        let stack = stack(properties, "JGROUPS_PING", Arc::new(MemoryPingTable::new())).unwrap();
        assert_eq!(
            stack.names(),
            [
                "TCP",
                "RED",
                "KEYCLOAK_JDBC_PING2",
                "MERGE3",
                "FD_SOCK2",
                "FD_ALL3",
                "VERIFY_SUSPECT2",
                "NAKACK2",
                "UNICAST3",
                "STABLE",
                "GMS",
                "UFC",
                "MFC",
                "FRAG4"
            ]
        );
        let attributes = stack.effective_attributes().unwrap();
        let get = |protocol: &str, name: &str| {
            let of = attributes
                .iter()
                .find(|p| p.name.ends_with(protocol))
                .unwrap();
            of.get(name).map(str::to_owned)
        };
        for (protocol, name, value) in [
            ("TCP", "bundler_type", "per-destination"),
            ("TCP", "bind_port", "7800"),
            ("TCP", "port_range", "10"),
            ("TCP", "sock_conn_timeout", "300"),
            ("FD_SOCK2", "offset", "50000"),
            ("MERGE3", "min_interval", "10000"),
            ("MERGE3", "max_interval", "30000"),
            ("GMS", "join_timeout", "2000"),
            ("UFC", "max_credits", "4000000"),
            ("FRAG4", "frag_size", "60000"),
        ] {
            assert_eq!(
                get(protocol, name).as_deref(),
                Some(value),
                "{protocol} {name}"
            );
        }
    }
}
