//! Ports of `org/keycloak/jgroups/protocol/JdbcPing2Test.java`, over a table in memory.

use std::time::{Duration, Instant};

use jgroups::channel::JChannel;
use jgroups::protocols::discovery::ping_table::MemoryPingTable;
use jgroups::stack::ProtocolStack;

use super::*;

/// `testClusterHealth`.
#[test]
fn cluster_health() {
    let health = ClusterHealth::default();
    let (low, high) = (Address::uuid(0, 0), Address::uuid(0, 1));
    let coordinators = |of: &[&Address]| -> Result<Vec<PingData>, TableError> {
        Ok(of
            .iter()
            .map(|a| PingData::new(Some((*a).clone()), true).coord(true))
            .collect())
    };
    let view = |coord: &Address| View::create(coord.clone(), 0, vec![coord.clone()]);
    let check = |rows, coord: &Address, status, healthy| {
        let answer = health_status(rows, Some(&view(coord)));
        assert_eq!(answer, status);
        health.update(answer);
        assert_eq!(health.is_healthy(), healthy, "{status:?}");
    };

    // A database failure changes nothing, before the first answer and after an unhealthy one.
    let failure = || Err(TableError("Induced".into()));
    check(failure(), &low, HealthStatus::Error, true);
    check(coordinators(&[]), &low, HealthStatus::NoCoordinator, false);
    check(failure(), &low, HealthStatus::Error, false);
    check(coordinators(&[&low]), &low, HealthStatus::Healthy, true);
    // The higher address loses, alone or beside the lower one.
    check(coordinators(&[&low]), &high, HealthStatus::Unhealthy, false);
    check(
        coordinators(&[&high, &low]),
        &low,
        HealthStatus::Healthy,
        true,
    );
    check(
        coordinators(&[&high, &low]),
        &high,
        HealthStatus::Unhealthy,
        false,
    );
    // A member that does not coordinate does not count.
    let member = vec![PingData::new(Some(low.clone()), true)];
    check(Ok(member), &low, HealthStatus::NoCoordinator, false);
}

/// `jdbc-h2.xml` with the discovery put in by the test. The jgroups crate has neither `FRAG3` nor `STATE_TRANSFER`:
/// `FRAG4` is what Keycloak's own stack fragments with, and nothing here transfers a state.
const STACK: &str = r#"<config xmlns="urn:org:jgroups">
    <TCP bind_addr="127.0.0.1" bind_port="0" recv_buf_size="150000" send_buf_size="640000" sock_conn_timeout="300ms"/>
    <MPING/>
    <MERGE3 min_interval="2000" max_interval="4000"/>
    <FD_ALL3 timeout="40s" interval="5s"/>
    <VERIFY_SUSPECT2/>
    <pbcast.NAKACK2 use_mcast_xmit="false" xmit_interval="500ms"/>
    <UNICAST3 xmit_interval="500ms"/>
    <pbcast.STABLE desired_avg_gossip="5s" max_bytes="1000000"/>
    <pbcast.GMS print_local_addr="false" join_timeout="3s" max_join_attempts="5"/>
    <UFC max_credits="2M" min_threshold="0.40"/>
    <MFC max_credits="2M" min_threshold="0.4"/>
    <FRAG4 frag_size="60000"/>
</config>"#;

const CLUSTER: &str = "jdbc-test";

/// A round of `testConcurrentStartupMultipleTimes`: eight nodes that start at once end in one view, and the ones that
/// stop take their rows with them. Upstream ignores its hundred rounds for the time they take; one is enough here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_startup() {
    const NODES: usize = 8;
    let table = Arc::new(MemoryPingTable::new());
    let mut channels = Vec::new();
    for i in 1..=NODES {
        let mut stack = ProtocolStack::from_xml(STACK).unwrap();
        stack
            .replace("MPING", class("JGROUPS_PING", table.clone()))
            .unwrap();
        let channel = JChannel::builder(stack)
            .name(&i.to_string())
            .build()
            .await
            .unwrap();
        channels.push(Arc::new(channel));
    }
    let connecting: Vec<_> = channels
        .iter()
        .cloned()
        .map(|channel| tokio::spawn(async move { channel.connect(CLUSTER).await }))
        .collect();
    for connected in connecting {
        connected.await.unwrap().unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let mut views = Vec::new();
        for channel in &channels {
            views.push(channel.view().await);
        }
        if views[0].as_ref().is_some_and(|v| v.members.len() == NODES)
            && views.iter().all(|v| v == &views[0])
        {
            break;
        }
        assert!(Instant::now() < deadline, "no common view: {views:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let rows = table.rows(CLUSTER);
    assert_eq!(rows.iter().filter(|r| r.coord).count(), 1, "{rows:?}");

    // The coordinator last, as the original closes them.
    let coord = channels[0].view().await.and_then(|v| v.coord().cloned());
    let (last, members): (Vec<_>, Vec<_>) = channels
        .into_iter()
        .partition(|c| Some(c.local_address()) == coord.as_ref());
    for channel in members.into_iter().chain(last) {
        channel.close().await;
    }
    assert_eq!(table.rows(CLUSTER).len(), 0);
}
