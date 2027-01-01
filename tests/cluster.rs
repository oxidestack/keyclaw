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
    let mut cluster = Cluster::start("mixed", &[Kind::Oracle]);
    let row = certificate_row(&cluster, "");
    cluster.add(Kind::Member, &[]);
    cluster.wait_view(2);
    let names: Vec<String> = cluster.nodes.iter().map(|n| n.name.clone()).collect();
    let now = rows(&cluster, "");
    assert_eq!(now.len(), 2, "{now:?}");
    assert_row(&now[0], 1, &names[0], "t");
    assert_row(&now[1], 2, &names[1], "f");
    assert_eq!(sequence(&cluster, ""), "2|2");
    assert_eq!(
        certificate_row(&cluster, ""),
        row,
        "the member uses Keycloak's certificate"
    );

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
    let mut cluster = Cluster::start_with("members", &[], Some("CREATE SCHEMA KEYCLOAK"), &[]);
    // A first node makes the schema. What it leaves is taken away, for two nodes to start at once as on an empty
    // database, and agree on one certificate.
    cluster.add(Kind::Member, &["--db-schema=KEYCLOAK"]);
    cluster.stop(0, false);
    cluster.nodes.clear();
    cluster.sql(
        "DELETE FROM KEYCLOAK.server_config WHERE server_config_key IN ('crt_jgroups', 'JGROUPS_ADDRESS_SEQUENCE')",
    );
    cluster.add_members_together(2, &["--db-schema=KEYCLOAK"]);
    let now = wait_rows(&cluster, schema, |r| r.len() == 2);
    // Which of the two takes the first address is chance.
    let holder = |row: &str| usize::from(row.contains(&format!("|{}-", cluster.nodes[1].name)));
    let (first, second) = (holder(&now[0]), holder(&now[1]));
    assert_ne!(first, second, "{now:?}");
    assert_row(&now[0], 1, &cluster.nodes[first].name, "t");
    assert_row(&now[1], 2, &cluster.nodes[second].name, "f");
    for node in &cluster.nodes {
        assert!(saw_view(node, 2), "{}", node.log());
        assert_eq!(node.management("/health/ready").status, 200);
    }

    cluster.stop(first, true);
    let now = wait_rows(&cluster, schema, |r| r.len() == 1 && r[0].ends_with("|t"));
    assert_row(&now[0], 2, &cluster.nodes[second].name, "t");

    cluster.stop(second, false);
    assert_eq!(rows(&cluster, schema), Vec::<String>::new());
    assert_eq!(sequence(&cluster, schema), "2|2");
}

/// The certificate's row: a digest of the value, and the version.
fn certificate_row(cluster: &Cluster, schema: &str) -> String {
    cluster
        .sql(&format!(
            "SELECT md5(value), version FROM {schema}server_config WHERE server_config_key='crt_jgroups'"
        ))
        .concat()
}

/// Whether the node has seen a view of `size` members.
fn saw_view(node: &cluster_support::Node, size: usize) -> bool {
    node.log().contains(&format!("] ({size}) ["))
}

/// A Keycloak node takes the certificate keyclaw wrote into an empty database, and leaves the row as it is. The member
/// is stopped while it starts: no Keycloak node starts while a keyclaw node coordinates the view.
#[test]
fn an_oracle_node_uses_the_certificate_a_member_wrote() {
    if !enabled("an_oracle_node_uses_the_certificate_a_member_wrote") {
        return;
    }
    let mut cluster = Cluster::start("memberfirst", &[Kind::Member]);
    let row = certificate_row(&cluster, "");
    assert!(row.ends_with("|0"), "{row}");
    cluster.stop(0, false);
    cluster.add(Kind::Oracle, &[]);
    cluster.restart(0);
    cluster.wait_view(2);
    assert_eq!(certificate_row(&cluster, ""), row);
}

/// A node that does not have the cluster's certificate is not let in, by Keycloak and by keyclaw: the other node's view
/// stays its own, and the stranger ends as a cluster of one.
#[test]
fn a_node_without_the_certificate_is_refused_by_both() {
    if !enabled("a_node_without_the_certificate_is_refused_by_both") {
        return;
    }
    for (tag, member_of) in [
        ("refusedbyoracle", Kind::Oracle),
        ("refusedbymember", Kind::Member),
    ] {
        let stranger = match member_of {
            Kind::Oracle => Kind::Member,
            _ => Kind::Oracle,
        };
        let mut cluster = Cluster::start(tag, &[member_of]);
        cluster.add(stranger, &["--cache-embedded-mtls-enabled=false"]);
        for node in &cluster.nodes {
            assert!(saw_view(node, 1), "{}", node.log());
            assert!(!saw_view(node, 2), "{}", node.log());
        }
        assert_eq!(cluster.nodes[0].management("/health/ready").status, 200);
        if member_of == Kind::Member {
            // The refusals are in keyclaw's log, under JGroups' category.
            let log = cluster.nodes[0].log();
            assert!(
                log.lines().any(|line| line.contains("WARN")
                    && line.contains("[org.jgroups.protocols.TCP]")
                    && line.contains("JGRP000006")),
                "{log}"
            );
        }
    }
}

/// The coordinator replaces a certificate that comes due while it runs, and keeps its view; the node that holds the old
/// one reads the new one, and a Keycloak node joins with it.
#[test]
fn a_certificate_is_rotated_without_losing_the_view() {
    if !enabled("a_certificate_is_rotated_without_losing_the_view") {
        return;
    }
    let mut cluster = Cluster::start("rotation", &[Kind::Member]);
    cluster.stop(0, false);
    // 90 seconds short of the rotation period of 30 days.
    cluster.sql(
        "UPDATE server_config SET value = regexp_replace(value, '\"generatedMillis\":[0-9]+', '\"generatedMillis\":' \
         || (extract(epoch from now()) * 1000 - 30 * 86400000::bigint + 90000)::bigint) \
         WHERE server_config_key='crt_jgroups'",
    );
    let old = certificate_row(&cluster, "");
    cluster.restart(0);
    cluster.add(Kind::Member, &[]);
    assert!(saw_view(&cluster.nodes[1], 2), "{}", cluster.nodes[1].log());
    assert_eq!(certificate_row(&cluster, ""), old, "not due yet");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    while certificate_row(&cluster, "") == old {
        assert!(
            std::time::Instant::now() < deadline,
            "{}",
            cluster.nodes[0].log()
        );
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let rotated = certificate_row(&cluster, "");
    let log = cluster.nodes[0].log();
    assert!(log.contains("Rotating JGroups certificate"), "{log}");

    // The new certificate lets a newcomer in, and nobody is suspected: after the three the views only grow.
    cluster.add(Kind::Member, &[]);
    assert!(saw_view(&cluster.nodes[2], 3), "{}", cluster.nodes[2].log());
    assert_eq!(certificate_row(&cluster, ""), rotated);
    std::thread::sleep(std::time::Duration::from_secs(60));
    for node in &cluster.nodes {
        let log = node.log();
        let last = log.rfind("ISPN000094").expect("a view");
        assert!(
            log[last..].lines().next().unwrap().contains("] (3) ["),
            "{log}"
        );
        assert_eq!(node.management("/health/ready").status, 200);
    }

    // Keycloak takes the row keyclaw rotated, and the two talk with it.
    for i in 0..3 {
        cluster.stop(i, false);
    }
    cluster.add(Kind::Oracle, &[]);
    assert_eq!(certificate_row(&cluster, ""), rotated);
    cluster.restart(0);
    assert!(saw_view(&cluster.nodes[3], 2), "{}", cluster.nodes[3].log());
}

/// The key store and trust store of `keytool`, as an operator makes them, serve a Keycloak node and a member alike; the
/// database gets no certificate.
#[test]
fn the_key_and_trust_stores_serve_both() {
    if !enabled("the_key_and_trust_stores_serve_both") {
        return;
    }
    let stores = cluster_support::Stores::make();
    let mounts = stores.mounts();
    let mounts: Vec<&str> = mounts.iter().map(String::as_str).collect();
    let options = [
        "--cache-embedded-mtls-key-store-file=/stores/keys.p12",
        "--cache-embedded-mtls-key-store-password=password",
        "--cache-embedded-mtls-trust-store-file=/stores/trust.p12",
        "--cache-embedded-mtls-trust-store-password=password",
    ];
    let mut cluster = Cluster::start("stores", &[]);
    cluster.add_with(Kind::Oracle, &options, &mounts);
    cluster.add_with(Kind::Member, &options, &mounts);
    cluster.wait_view(2);
    assert!(saw_view(&cluster.nodes[1], 2), "{}", cluster.nodes[1].log());
    assert_eq!(certificate_row(&cluster, ""), "");
}

/// A node's two cluster ports, as a peer without the certificate finds them, on Keycloak and on keyclaw alike. `TCP`'s
/// asks for a client certificate and lets nobody in without one. `FD_SOCK2`'s is in the clear on Keycloak too: JGroups'
/// socket factories do not encrypt the channels it listens on. What a stranger gets there is a connection that the view
/// does not change for.
#[test]
fn a_peer_without_the_certificate_gets_into_neither_port() {
    if !enabled("a_peer_without_the_certificate_gets_into_neither_port") {
        return;
    }
    let ports = ["-p", "127.0.0.1::7800", "-p", "127.0.0.1::57800"];
    let mut cluster = Cluster::start("ports", &[]);
    cluster.add_with(Kind::Oracle, &[], &ports);
    cluster.add_with(Kind::Member, &[], &ports);
    cluster.wait_view(2);
    for node in &cluster.nodes {
        let transport = node.published_port("7800/tcp");
        let refusal = stranger::handshake(transport);
        assert!(
            refusal.contains("CertificateRequired"),
            "{:?}: {refusal}",
            node.kind
        );
        // The same without TLS: a TLS alert (21) and the end.
        let answer = stranger::send(transport, &stranger::hello());
        assert_eq!(
            answer.map(|a| a.first().copied()),
            Some(Some(21)),
            "{:?}",
            node.kind
        );

        let detection = node.published_port("57800/tcp");
        // TLS is not spoken here: a `ClientHello` is a wrong cookie, and the connection ends without a byte.
        let refusal = stranger::handshake(detection);
        assert!(
            !refusal.contains("CertificateRequired"),
            "{:?}: {refusal}",
            node.kind
        );
        assert_eq!(
            stranger::send(detection, b"XXXXXXXXXXXXXXXX"),
            Some(Vec::new()),
            "{:?}",
            node.kind
        );
        // JGroups' opening in the clear is taken: the connection stays, and says nothing.
        assert_eq!(
            stranger::send(detection, &stranger::hello()),
            None,
            "{:?}",
            node.kind
        );
    }
    for node in &cluster.nodes {
        let log = node.log();
        let last = log.rfind("ISPN000094").expect("a view");
        assert!(
            log[last..].lines().next().unwrap().contains("] (2) ["),
            "{log}"
        );
        assert_eq!(node.management("/health/ready").status, 200);
    }
}

/// A peer that holds no certificate.
mod stranger {
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

    const WAIT: Duration = Duration::from_secs(5);

    fn connect(port: u16) -> TcpStream {
        let socket = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        socket.set_read_timeout(Some(WAIT)).expect("timeout");
        socket
    }

    /// `FD_SOCK2`'s and `TCP`'s opening: the cookie, the version 5.3.16, the sender's address.
    pub fn hello() -> Vec<u8> {
        let address = [4, 10, 9, 8, 7, 0x1e, 0x78];
        let version: u16 = 5 << 11 | 3 << 6 | 16;
        let mut hello = b"bela".to_vec();
        hello.extend(version.to_be_bytes());
        hello.extend((address.len() as u16).to_be_bytes());
        hello.extend(address);
        hello
    }

    /// What comes back for `data`: `None` when the connection is still open and silent after [`WAIT`].
    pub fn send(port: u16, data: &[u8]) -> Option<Vec<u8>> {
        let mut socket = connect(port);
        socket.write_all(data).expect("write");
        let mut answer = Vec::new();
        match socket.read_to_end(&mut answer) {
            Ok(_) => Some(answer),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                (!answer.is_empty()).then_some(answer)
            }
            Err(_) => Some(answer),
        }
    }

    /// Takes whatever certificate the server shows: what is tried is whether the server takes the client.
    #[derive(Debug)]
    struct Trusting;

    impl ServerCertVerifier for Trusting {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ED25519,
            ]
        }
    }

    /// Why a TLS 1.3 client without a certificate gets no byte from the port.
    pub fn handshake(port: u16) -> String {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Trusting))
            .with_no_client_auth();
        let name = ServerName::try_from("jgroups").expect("name");
        let mut tls = ClientConnection::new(Arc::new(config), name).expect("client");
        let mut socket = connect(port);
        let mut stream = rustls::Stream::new(&mut tls, &mut socket);
        // A server's refusal of the client arrives after the client's own end of the handshake.
        let mut byte = [0];
        match stream
            .write_all(&hello())
            .and_then(|()| stream.read_exact(&mut byte))
        {
            Ok(()) => panic!("port {port} answered a client without a certificate"),
            Err(e) => format!("{e:?}"),
        }
    }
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
