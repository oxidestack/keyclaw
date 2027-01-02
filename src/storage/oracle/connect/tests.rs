use std::io::{Read, Write};
use std::sync::Mutex;

use rustls::pki_types::CertificateDer;

use super::*;
use crate::trust_anchors::tests::{TLS12, TLS13, certificates, fixture, server_config, tls_server};

/// Whether a session with a server that presents `name` starts, trusting the `trust.p12` beside it.
fn takes(name: &str) -> bool {
    let (port, server) = tls_server(name, Vec::new(), 0);
    // The server closes after the handshake.
    assert!(
        open_blocking(&datasource(
            port,
            &format!("tcps://localhost:{port}/svc"),
            name,
            ""
        ))
        .is_err()
    );
    server.join().unwrap()
}

fn datasource(port: u16, address: &str, cert: &str, more: &str) -> Datasource {
    let url = format!(
        "jdbc:oracle:thin:@{}?javax.net.ssl.trustStore={}&javax.net.ssl.trustStorePassword=password{more}",
        address.replace("{port}", &port.to_string()),
        fixture(cert).with_file_name("trust.p12").display()
    );
    Datasource::parse(url, "u".into(), "p".into()).unwrap()
}

#[test]
fn a_server_is_checked_against_the_certificates_that_may_issue() {
    assert!(takes("by_ca.pem"));
    assert!(!takes("by_notca.pem"));
    assert!(!takes("by_pinned.pem"));
}

/// The system's certificates are trusted when the URL names no store, and only then.
#[test]
fn a_named_trust_store_is_the_only_one() {
    let now = rustls::pki_types::UnixTime::now();
    let taken = |server: &CertificateDer<'_>, named: Option<TrustAnchors>| {
        let mut material = TlsMaterial::default();
        material.named = named;
        (material.chain_check().0)(server, &[], now).is_ok()
    };
    let named = || Some(TrustAnchors::new(certificates("trust.pem")));
    assert!(taken(&certificates("by_ca.pem")[0], named()));
    assert!(!taken(&certificates("by_ca.pem")[0], None));
    // One the system trusts, presented by the server itself.
    let system = rustls_native_certs::load_native_certs().certs;
    let server = system
        .iter()
        .find(|cert| TrustAnchors::system().check_server(cert, &[], now).is_ok())
        .expect("the system trusts a certificate");
    assert!(taken(server, None));
    assert!(!taken(server, named()));
}

/// A TLS listener that presents `cert` to any number of connections and answers each first packet with `reply`:
/// its port, and how many connections sent it one.
fn listener(cert: &str, reply: Option<Vec<u8>>) -> (u16, Arc<Mutex<usize>>) {
    listener_with(server_config(cert, cert, rustls::ALL_VERSIONS), reply)
}

fn listener_with(
    config: Arc<rustls::ServerConfig>,
    reply: Option<Vec<u8>>,
) -> (u16, Arc<Mutex<usize>>) {
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(0));
    let count = Arc::clone(&asked);
    std::thread::spawn(move || {
        while let Ok((tcp, _)) = socket.accept() {
            let session = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
            let mut stream = rustls::StreamOwned::new(session, tcp);
            if !matches!(stream.read(&mut [0; 4096]), Ok(n) if n > 0) {
                continue;
            }
            *count.lock().unwrap() += 1;
            if let Some(reply) = &reply {
                let _ = stream.write_all(reply);
                let _ = stream.flush();
                // Until the client is done with the answer.
                let _ = stream.read(&mut [0; 4096]);
            }
        }
    });
    (port, asked)
}

/// Whether a session with a server that presents `server-names/<cert>.pem` gets as far as its first packet, and the
/// refusal. What `ojdbc17` 23.26.4.0.0 does with the same certificates and URLs.
fn asks(cert: &str, address: &str, more: &str) -> (bool, String) {
    let cert = format!("../server-names/{cert}.pem");
    let (port, asked) = listener(&cert, None);
    let Err(Failure(lines)) = open_blocking(&datasource(port, address, &cert, more)) else {
        panic!("the connection is open");
    };
    let asked = *asked.lock().unwrap() > 0;
    (asked, lines.join("\n"))
}

const EASY: &str = "tcps://localhost:{port}/svc";

/// A trusted certificate is the server's only with its private key.
#[test]
fn a_server_signs_the_handshake_with_the_key_of_its_certificate() {
    let cert = "../server-names/cn_localhost.pem";
    for versions in [TLS12, TLS13] {
        for (key, taken) in [(cert, true), ("../server-names/other.pem", false)] {
            let (port, asked) = listener_with(server_config(cert, key, versions), None);
            assert!(open_blocking(&datasource(port, EASY, cert, "")).is_err());
            assert_eq!(*asked.lock().unwrap() > 0, taken, "{versions:?} {key}");
        }
    }
}

#[test]
fn a_server_certificate_names_the_host() {
    for (cert, named) in [
        ("other", false),
        ("cn_localhost", true),
        ("cn_localhost_other_san", true),
        ("san_localhost", true),
        ("address", false),
        ("service", false),
        ("two_cns", true),
        ("two_cns_other_first", false),
        ("no_cn", false),
        ("pinned_other", false),
    ] {
        assert_eq!(asks(cert, EASY, "").0, named, "{cert}");
    }
    assert!(asks("address", "tcps://127.0.0.1:{port}/svc", "").0);
    for (cert, named) in [
        ("wildcard", true),
        ("wildcard_within", true),
        ("wildcard_other", false),
    ] {
        assert_eq!(
            asks(cert, "tcps://127.0.0.1:{port}/svc", "").0,
            named,
            "{cert}"
        );
    }
    assert!(!asks("wildcard_alone", EASY, "").0);
    let no_service = "tcps://localhost:{port}";
    assert!(!asks("other", no_service, "").0);

    let texts = |cert| {
        let (_, text) = asks(cert, EASY, "");
        let id = text.split("CONNECTION_ID=").nth(1).unwrap();
        let id = id[..id.find(')').unwrap()].to_owned();
        text.replace(&id, "-")
    };
    let line = |names: &str| {
        let line = format!(
            "ORA-17965: Host name(s): \"localhost\" does not match the CN: {names} of the server's certificate (CONNECTION_ID=-)\nhttps://docs.oracle.com/error-help/db/ora-17965/"
        );
        format!("Failed to obtain JDBC connection\n{line}\n{line}")
    };
    assert_eq!(
        texts("other"),
        line(r#""other.example" or SAN(s): "[other.example]""#)
    );
    assert_eq!(
        texts("address"),
        line(r#""other.example" or SAN(s): "[127.0.0.1]""#)
    );
    assert_eq!(texts("service"), line(r#""svc" or SAN(s): "null""#));
}

#[test]
fn the_url_decides_whether_the_host_is_checked() {
    let on_or_off = |value: &str| format!("&oracle.net.ssl_server_dn_match={value}");
    for value in ["true", "ON", "Yes"] {
        assert!(!asks("other", EASY, &on_or_off(value)).0, "{value}");
    }
    for value in ["false", "off", "no"] {
        assert!(asks("other", EASY, &on_or_off(value)).0, "{value}");
    }
    assert!(asks("other", EASY, "&SSL_SERVER_DN_MATCH=false").0);

    let descriptor = |security: &str| {
        format!(
            "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=localhost)(PORT={{port}}))(CONNECT_DATA=(SERVICE_NAME=svc)){security})"
        )
    };
    let (on, off) = (on_or_off("true"), on_or_off("false"));
    for (security, more, checks) in [
        ("", "", false),
        ("", &*off, false),
        ("", &*on, true),
        ("(SECURITY=(SSL_SERVER_DN_MATCH=off))", &*on, false),
        ("(SECURITY=(SSL_SERVER_DN_MATCH=yes))", "", true),
        ("(SECURITY=(SSL_SERVER_DN_MATCH=yes))", &*off, true),
    ] {
        assert_eq!(
            !asks("other", &descriptor(security), more).0,
            checks,
            "{security} {more}"
        );
        assert!(
            asks("cn_localhost", &descriptor(security), more).0,
            "{security} {more}"
        );
    }
}

#[test]
fn a_distinguished_name_is_checked_instead_of_the_host() {
    let descriptor = "(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=localhost)(PORT={port}))(CONNECT_DATA=(SERVICE_NAME=svc))(SECURITY=(SSL_SERVER_CERT_DN=CN=other.example,O=test)))";
    let property = "&oracle.net.ssl_server_cert_dn=\"CN=other.example, O=test\"";
    let short = "&ssl_server_cert_dn=\"cn=other.example,o=test\"";
    for (address, more) in [(descriptor, ""), (EASY, property), (EASY, short)] {
        assert!(asks("other", address, more).0, "{address} {more}");
        let (asked, text) = asks("cn_localhost", address, more);
        assert!(!asked, "{address} {more}");
        assert!(
            text.contains("does not match the DN, \"CN=localhost, O=test\""),
            "{text}"
        );
    }
    // Switched off, the distinguished name is not asked for either.
    assert!(
        asks(
            "cn_localhost",
            descriptor,
            "&oracle.net.ssl_server_dn_match=false"
        )
        .0
    );
}

/// A listener may send the client elsewhere: the checks of the first address hold for the second.
#[test]
fn a_redirect_keeps_the_checks() {
    let redirect = |to: &str| {
        let data = format!("{to}\0(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=svc)))");
        let size = |n: usize| u16::try_from(n).unwrap().to_be_bytes();
        // `REDIRECT` with the length of the data, then the data in a packet of its own.
        let mut packets = size(10).to_vec();
        packets.extend([0, 0, 5, 0, 0, 0]);
        packets.extend(size(data.len()));
        packets.extend(size(10 + data.len()));
        packets.extend([0, 0, 6, 0, 0, 0, 0, 0]);
        packets.extend(data.into_bytes());
        packets
    };
    let follow = |to: &str, target: &str| {
        let target = format!("../server-names/{target}.pem");
        let (second, asked) = listener(&target, None);
        let first = "../server-names/cn_localhost.pem";
        let reply = redirect(&to.replace("{port}", &second.to_string()));
        let (port, _) = listener(first, Some(reply));
        let Err(Failure(lines)) = open_blocking(&datasource(port, EASY, first, "")) else {
            panic!("the connection is open");
        };
        let asked = *asked.lock().unwrap() > 0;
        (asked, lines.join("\n"))
    };
    let tcps = "(ADDRESS=(PROTOCOL=TCPS)(HOST=127.0.0.1)(PORT={port}))";
    // The certificate names the address it was sent to, or the configured host.
    for cert in ["address", "cn_localhost"] {
        let (asked, text) = follow(tcps, cert);
        assert!(asked, "{cert}: {text}");
    }
    let (asked, text) = follow(tcps, "other");
    assert!(!asked);
    assert!(
        text.contains("Host name(s): \"localhost, 127.0.0.1\" does not"),
        "{text}"
    );

    for (to, refusal) in [
        (
            "(ADDRESS=(PROTOCOL=TCP)(HOST=localhost)(PORT={port}))",
            "ORA-17962",
        ),
        ("(ADDRESS=(HOST=localhost)(PORT={port}))", "ORA-17962"),
        (
            "(ADDRESS=(PROTOCOL=TCPS)(HOST=localhost)(PORT={port})(SECURITY=(SSL_SERVER_DN_MATCH=off)))",
            "ORA-17963",
        ),
        ("localhost:{port}", "ORA-17964"),
    ] {
        let (asked, text) = follow(to, "cn_localhost");
        assert!(!asked, "{to}");
        assert!(text.contains(refusal), "{to}: {text}");
    }
}

/// With `ssl_allow_weak_dn_match` the service may stand for the host, and the check waits for the listener's answer.
#[test]
fn a_server_certificate_may_name_the_service() {
    assert!(!asks("service", EASY, "&oracle.net.ssl_allow_weak_dn_match=false").0);
    let weak = "&oracle.net.ssl_allow_weak_dn_match=true";
    // An `ACCEPT` of protocol version 319 without options.
    let mut accept = vec![0, 45, 0, 0, 2, 0, 0, 0, 1, 63];
    accept.resize(45, 0);
    accept[34] = 32; // the packet size
    for (cert, service, named) in [
        ("service", "svc", true),
        ("cn_localhost", "svc", true),
        ("other", "svc", false),
        ("wildcard", "svc.0.0.1", true),
        ("wildcard", "svc.0.0.2", false),
    ] {
        let cert = format!("../server-names/{cert}.pem");
        let (port, _) = listener(&cert, Some(accept.clone()));
        let address = format!("tcps://localhost:{port}/{service}");
        let Err(Failure(lines)) = open_blocking(&datasource(port, &address, &cert, weak)) else {
            panic!("the connection is open");
        };
        let text = lines.join("\n");
        assert_eq!(
            !text.contains(&format!("ORA-17966: Neither host name(s): \"localhost\" nor service name: \"{service}\" matches the CN")),
            named,
            "{text}"
        );
    }
}

#[test]
fn java_date_is_dates_to_string() {
    assert_eq!(java_date(1_609_459_200), "Fri Jan 01 00:00:00 GMT 2021");
    assert_eq!(java_date(0), "Thu Jan 01 00:00:00 GMT 1970");
    assert_eq!(java_date(1_795_265_465), "Sat Nov 21 12:51:05 GMT 2026");
}

#[test]
fn expired_certificate_text() {
    let lines = certificate_lines(
        "invalid peer certificate: certificate expired: verification time 1795265465 (UNIX), but certificate is not valid after 1609459200 (185806265 seconds ago)",
        7,
    )
    .unwrap();
    assert_eq!(lines.len(), 8);
    assert_eq!(
        lines.last().unwrap(),
        "NotAfter: Fri Jan 01 00:00:00 GMT 2021"
    );
    assert!(lines[0].starts_with(
        "ORA-17002: I/O error: IO Error (certificate_expired) PKIX path validation failed"
    ));
    assert!(certificate_lines("invalid peer certificate: Other(NotValidForName)", 0).is_none());
}

/// A listener that keeps what came to it as the option table writes it.
fn kept() -> (u16, Arc<Mutex<Option<&'static str>>>) {
    let config = server_config("by_ca.pem", "by_ca.pem", rustls::ALL_VERSIONS);
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let kept = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&kept);
    std::thread::spawn(move || {
        while let Ok((tcp, _)) = socket.accept() {
            let mut first = [0];
            match tcp.peek(&mut first) {
                Ok(1) if first[0] == 0x16 => {
                    *slot.lock().unwrap() = Some("refused");
                    let seen = crate::trust_anchors::tests::verdict(tcp, &config);
                    *slot.lock().unwrap() = Some(seen);
                }
                Ok(1) => *slot.lock().unwrap() = Some("plain"),
                _ => {}
            }
        }
    });
    (port, kept)
}

/// The URLs of the table that are refused here before anything is sent, where the driver goes on: a trust store that
/// cannot be read or opened while the driver asks another address first or trusts nothing, a trust store in an option the
/// driver does not know, and a protocol that is not spoken here.
fn refused_here(url: &str) -> bool {
    let absent = url.contains("trustStore={absent}");
    (absent && url.contains("TCPS") && url.contains("(PROTOCOL=TCP)"))
        || [
            "ssl.truststore={absent}",
            "ssl.truststore={other}",
            "TRUSTSTORE={absent}",
            "PROTOCOL=WSS",
        ]
        .iter()
        .any(|part| url.contains(part))
        || url.ends_with("?javax.net.ssl.trustStore={trust}")
}

/// Every line of the table `ojdbc17` itself answered (`tests/oracle/tls-options/TlsOptions.java`): which listener was
/// asked, with or without TLS, and whether the certificate was taken.
#[test]
fn an_address_and_its_options_are_read_as_ojdbc_does() {
    use crate::trust_anchors::tests::{fill, option_table};
    let mut wrong = Vec::new();
    let table = option_table("oracle/tls-options/golden.jsonl");
    for row in &table {
        let given = row["url"].as_str().unwrap();
        let (one, first) = kept();
        let (two, second) = kept();
        let url = fill(given)
            .replace("{1}", &one.to_string())
            .replace("{2}", &two.to_string());
        let url = format!("jdbc:oracle:thin:@{url}");
        let lines = match Datasource::parse(url, "u".into(), "p".into()) {
            Ok(ds) => match open_blocking(&ds) {
                Ok(_) => panic!("{given} is open"),
                Err(Failure(lines)) => lines,
            },
            Err(line) => vec![line],
        };
        // The listener is done with the client before it takes another one.
        for port in [one, two] {
            drop(std::net::TcpStream::connect(("127.0.0.1", port)).unwrap());
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        let got = [*first.lock().unwrap(), *second.lock().unwrap()];
        let want = [row["first"].as_str(), row["second"].as_str()];
        let expected = if refused_here(given) {
            [None, None]
        } else {
            want
        };
        // The driver does not know a protocol in quotes. Here it is TLS with all its checks.
        let quoted = given.contains("\"TCPS\"") && want == [None, None] && got[0].is_some();
        if got != expected && !quoted {
            wrong.push(format!(
                "{given}\n  {got:?}, the driver {want:?}: {}",
                lines.join(" | ")
            ));
        }
    }
    assert!(table.len() > 140, "{}", table.len());
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// A server that answers the start of TLS with a packet of the protocol without it gets nothing else.
#[test]
fn a_server_without_tls_gets_nothing_but_the_start_of_it() {
    let descriptor = "(DESCRIPTION = (ADDRESS = (PROTOCOL = TCPS)(HOST = localhost)(PORT = {port}))(CONNECT_DATA = (SERVICE_NAME = svc)))";
    // `REFUSE` and `RESEND`, and nothing at all.
    for reply in [
        &[0, 12, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0][..],
        &[0, 8, 0, 0, 11, 0, 0, 0],
        &[],
    ] {
        for address in [EASY, descriptor] {
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = socket.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut tcp, _) = socket.accept().unwrap();
                let mut head = [0; 5];
                tcp.read_exact(&mut head).unwrap();
                let size = u16::from_be_bytes([head[3], head[4]]);
                tcp.read_exact(&mut vec![0; size.into()]).unwrap();
                let _ = tcp.write_all(reply);
                let _ = tcp.shutdown(std::net::Shutdown::Write);
                let mut rest = Vec::new();
                let _ = tcp.read_to_end(&mut rest);
                (head[0], rest)
            });
            assert!(open_blocking(&datasource(port, address, "by_ca.pem", "")).is_err());
            let (first, rest) = server.join().unwrap();
            assert_eq!(first, 0x16, "{address}");
            // At most a TLS alert.
            assert!(rest.is_empty() || rest[0] == 0x15, "{address}: {rest:?}");
        }
    }
}

/// The driver itself does not start TLS without a check of the chain.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the driver without the opener's checks"
)]
fn no_tls_without_a_check_of_the_chain() {
    let (port, asked) = listener("by_ca.pem", None);
    let config = Config::default()
        .set_credentials("u", "p")
        .set_connect_string(&format!("tcps://localhost:{port}/svc"))
        .unwrap();
    let error = oracledb::connect(config).err().unwrap().to_string();
    assert!(
        error.contains("needs a check of the server's certificate chain"),
        "{error}"
    );
    assert_eq!(*asked.lock().unwrap(), 0);
}
