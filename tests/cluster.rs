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
use cluster_support::saml_logout;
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

/// What the tests read of `JGROUPS_PING`: address, name, cluster, whether `ip` is the node's own `<address>:7800`,
/// coordinator.
fn rows(cluster: &Cluster, schema: &str) -> Vec<String> {
    cluster.sql(&format!(
        "SELECT address, name, cluster_name, ip ~ '^[0-9.]+:7800$', coord FROM {schema}jgroups_ping ORDER BY address"
    ))
}

/// The row of the member with sequence number `sequence` whose node is `node`; its name is the host's and a number.
fn assert_row(row: &str, sequence: u32, node: &str, coord: &str) {
    let start = format!("uuid://00000000-0000-0000-0000-{sequence:012x}|{node}-");
    let number = row
        .strip_prefix(&start)
        .and_then(|rest| rest.strip_suffix(&format!("|ISPN|t|{coord}")));
    assert!(
        number.is_some_and(|n| n.parse::<u16>().is_ok()),
        "{row} is not member {sequence} of {node}, coord {coord}"
    );
}

fn sequence(cluster: &Cluster, schema: &str) -> String {
    cluster
        .sql(&format!(
            "SELECT value, version FROM {schema}server_config WHERE server_config_key='JGROUPS_ADDRESS_SEQUENCE'"
        ))
        .concat()
}

/// Polls `rows` until `done` takes them; the limit is well over the minute failure detection needs at worst.
fn wait_rows(cluster: &Cluster, schema: &str, done: impl Fn(&[String]) -> bool) -> Vec<String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        let now = rows(cluster, schema);
        if done(&now) {
            return now;
        }
        assert!(std::time::Instant::now() < deadline, "rows stay {now:?}");
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// keyclaw joins the cluster of a running Keycloak: its address is the sequence's next value, its row has the shape of
/// Keycloak's, and both have the other in their view, which takes the other's row. A clean stop removes its row; after
/// a kill Keycloak, the coordinator, does.
#[test]
fn a_member_joins_an_oracle_node() {
    if !enabled("a_member_joins_an_oracle_node") {
        return;
    }
    let mut cluster = Cluster::start_with(
        "mixed",
        &[Kind::Oracle, Kind::Member],
        None,
        &["--cache-embedded-mtls-enabled=false"],
    );
    cluster.wait_view(2);
    let names: Vec<String> = cluster.nodes.iter().map(|n| n.name.clone()).collect();
    let now = rows(&cluster, "");
    assert_eq!(now.len(), 2, "{now:?}");
    assert_row(&now[0], 1, &names[0], "t");
    assert_row(&now[1], 2, &names[1], "f");
    assert_eq!(sequence(&cluster, ""), "2|2");

    cluster.stop(1, false);
    let now = rows(&cluster, "");
    assert_eq!(now.len(), 1, "the row goes with a clean stop: {now:?}");
    assert_row(&now[0], 1, &names[0], "t");

    cluster.restart(1);
    let now = wait_rows(&cluster, "", |r| r.len() == 2);
    assert_row(&now[1], 3, &names[1], "f");
    assert_eq!(sequence(&cluster, ""), "3|3");

    cluster.stop(1, true);
    let now = wait_rows(&cluster, "", |r| r.len() == 1);
    assert_row(&now[0], 1, &names[0], "t");
}

/// Two keyclaw nodes, in the schema of `JdbcPingCustomSchemaTest` (`CREATE SCHEMA KEYCLOAK`, `--db-schema=KEYCLOAK`):
/// the one that is left after a kill coordinates and removes the other's row, and the last one leaves none.
#[test]
fn two_members_form_a_cluster_in_a_case_sensitive_schema() {
    if !enabled("two_members_form_a_cluster_in_a_case_sensitive_schema") {
        return;
    }
    let schema = "KEYCLOAK.";
    let cluster = Cluster::start_with(
        "members",
        &[Kind::Member, Kind::Member],
        Some("CREATE SCHEMA KEYCLOAK"),
        &[
            "--cache-embedded-mtls-enabled=false",
            "--db-schema=KEYCLOAK",
        ],
    );
    let names: Vec<&str> = cluster.nodes.iter().map(|n| n.name.as_str()).collect();
    let now = wait_rows(&cluster, schema, |r| r.len() == 2);
    assert_row(&now[0], 1, names[0], "t");
    assert_row(&now[1], 2, names[1], "f");
    for node in &cluster.nodes {
        let view = node.log();
        assert!(
            view.contains("ISPN000094") && view.contains("] (2) ["),
            "{view}"
        );
        assert_eq!(node.management("/health/ready").status, 200);
    }

    cluster.stop(0, true);
    let now = wait_rows(&cluster, schema, |r| r.len() == 1 && r[0].ends_with("|t"));
    assert_row(&now[0], 2, names[1], "t");

    cluster.stop(1, false);
    assert_eq!(rows(&cluster, schema), Vec::<String>::new());
    assert_eq!(sequence(&cluster, schema), "2|2");
}

/// Runs the SAML logout flows on `kinds` and checks their golden.
fn saml_flow(tag: &str, kinds: &[Kind], between: Between, golden: &str) {
    let mut cluster = Cluster::start(tag, kinds);
    cluster.wait_view(kinds.len());
    let actual = saml_logout::flow(&mut cluster, between);
    check_golden(golden, &actual);
}

#[test]
fn two_oracle_saml_logout_across_nodes() {
    if enabled("two_oracle_saml_logout_across_nodes") {
        let kinds = [Kind::Oracle, Kind::Oracle];
        saml_flow(
            "s1780n",
            &kinds,
            Between::OtherNode,
            "saml-logout-across-nodes",
        );
    }
}

#[test]
fn one_oracle_saml_logout_across_a_restart() {
    if enabled("one_oracle_saml_logout_across_a_restart") {
        let kinds = [Kind::Oracle];
        saml_flow(
            "s1780r",
            &kinds,
            Between::Restart,
            "saml-logout-across-restart",
        );
    }
}

#[test]
fn one_rs_saml_logout_across_a_restart() {
    if enabled("one_rs_saml_logout_across_a_restart") {
        let kinds = [Kind::Rs];
        saml_flow(
            "s1780rrs",
            &kinds,
            Between::Restart,
            "saml-logout-across-restart",
        );
    }
}

/// keycloak-rs keeps the logout session and the artifacts (`authenticationSessions`, the single-use store) in one
/// node's memory, so its other node answers as a restarted server does (`docs/divergences.md`), where the oracle pair
/// finishes the logouts. The user sessions' notes and the client sessions' actions are in the database.
#[test]
fn two_rs_saml_logout_across_nodes() {
    if enabled("two_rs_saml_logout_across_nodes") {
        let kinds = [Kind::Rs, Kind::Rs];
        saml_flow(
            "s1780nrs",
            &kinds,
            Between::OtherNode,
            "saml-logout-across-restart",
        );
    }
}
