//! The cluster harness's own tests (the harness is `tests/cluster_support`): two oracle nodes on one
//! PostgreSQL form a cluster, and the session flow across them is the reference every later cluster test
//! is judged against. Opt-in, `KEYCLOAK_RS_CLUSTER=1` (it starts containers): see `cluster_support` and the project's
//! commands table.
//!
//! The flow's golden, `tests/cluster/session-refresh-logout.golden.json`, is recorded from the two-oracle run
//! (`KEYCLOAK_RS_RECORD=1 KEYCLOAK_RS_CLUSTER=1 cargo test --test cluster two_oracle_session_flow`). The same flow on one
//! oracle node, on one keycloak-rs node and on two keycloak-rs nodes is compared with it: a single node must answer as
//! the pair does. The brief expected the two-rs run red until 1664; it is green today, because keycloak-rs keeps its
//! sessions in the database and reads them from it on every request. What 1664 changes (an embedded cache holding them,
//! joined to the oracle's cluster) is not visible in this flow; each child of 0500 adds the flow that shows its own cache.

mod cluster_support;

use cluster_support::broker_logout::{self, Between};
use cluster_support::{Cluster, Kind, check_golden, enabled, session_flow};

const FLOW: &str = "session-refresh-logout";

/// Runs the broker logout flow on `kinds` and checks its golden.
fn logout_flow(tag: &str, kinds: &[Kind], between: Between, golden: &str) {
    let mut cluster = Cluster::start(tag, kinds);
    cluster.wait_view(kinds.len());
    let actual = broker_logout::flow(&mut cluster, between);
    check_golden(golden, &actual);
}

#[test]
fn two_oracle_nodes_form_one_cluster() {
    if !enabled("two_oracle_nodes_form_one_cluster") {
        return;
    }
    let cluster = Cluster::start("form", &[Kind::Oracle, Kind::Oracle]);
    cluster.wait_view(2);
    let rows = cluster.jgroups_rows_of_first();
    assert_eq!(rows.len(), 2, "two JGROUPS_PING rows: {rows:?}");
    assert_eq!(
        rows.iter().filter(|r| r.1).count(),
        1,
        "one coord: {rows:?}"
    );
    for node in &cluster.nodes {
        let health = node.management("/health/ready");
        assert_eq!(health.status, 200, "{}", health.body);
        assert!(
            health.body.contains("Keycloak cluster health check"),
            "{}",
            health.body
        );
    }
}

#[test]
fn two_oracle_session_flow() {
    if !enabled("two_oracle_session_flow") {
        return;
    }
    let cluster = Cluster::start("flow2", &[Kind::Oracle, Kind::Oracle]);
    cluster.wait_view(2);
    let actual = session_flow(&cluster.nodes[0], &cluster.nodes[1]);
    check_golden(FLOW, &actual);
}

#[test]
fn one_oracle_session_flow() {
    if !enabled("one_oracle_session_flow") {
        return;
    }
    let cluster = Cluster::start("flow1", &[Kind::Oracle]);
    let actual = session_flow(&cluster.nodes[0], &cluster.nodes[0]);
    check_golden(FLOW, &actual);
}

#[test]
fn one_rs_session_flow() {
    if !enabled("one_rs_session_flow") {
        return;
    }
    let cluster = Cluster::start("flow1rs", &[Kind::Rs]);
    let actual = session_flow(&cluster.nodes[0], &cluster.nodes[0]);
    check_golden(FLOW, &actual);
}

#[test]
fn two_rs_session_flow() {
    if !enabled("two_rs_session_flow") {
        return;
    }
    let cluster = Cluster::start("flow2rs", &[Kind::Rs, Kind::Rs]);
    let actual = session_flow(&cluster.nodes[0], &cluster.nodes[1]);
    check_golden(FLOW, &actual);
}

#[test]
fn two_oracle_logout_across_nodes() {
    if enabled("two_oracle_logout_across_nodes") {
        let kinds = [Kind::Oracle, Kind::Oracle];
        logout_flow("out2", &kinds, Between::OtherNode, "logout-across-nodes");
    }
}

#[test]
fn one_oracle_logout_across_a_restart() {
    if enabled("one_oracle_logout_across_a_restart") {
        let kinds = [Kind::Oracle];
        logout_flow("outr", &kinds, Between::Restart, "logout-across-restart");
    }
}

/// keycloak-rs keeps the logout session (`authenticationSessions`) in one node's memory, so across nodes the
/// provider's return has no redirect URI and ends on the "You are logged out" page, where the oracle pair redirects
/// (`docs/divergences.md`). Everything else, the user session's state first, is the oracle's.
#[test]
fn two_rs_logout_across_nodes() {
    if !enabled("two_rs_logout_across_nodes") {
        return;
    }
    let mut cluster = Cluster::start("out2rs", &[Kind::Rs, Kind::Rs]);
    let actual = broker_logout::flow(&mut cluster, Between::OtherNode);
    let mut expected = cluster_support::golden("logout-across-nodes");
    let after_restart = cluster_support::golden("logout-across-restart");
    expected["03 provider's return"] = after_restart["03 provider's return"].clone();
    assert_eq!(expected, actual, "actual:\n{actual:#}");
}

#[test]
fn one_rs_logout_across_a_restart() {
    if enabled("one_rs_logout_across_a_restart") {
        let kinds = [Kind::Rs];
        logout_flow("outrrs", &kinds, Between::Restart, "logout-across-restart");
    }
}
