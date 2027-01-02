use std::io::{Read, Write};
use std::sync::Mutex;

use super::*;

/// The oracle's record for a refused login (`MssqlDistTest#testWrongUsername`).
#[test]
fn login_failure_record_names_the_vendor_code_and_state() {
    assert_eq!(
        jdbc_error_message(18456),
        "HHH000247: ErrorCode: 18456, SQLState: S0001"
    );
}

/// Whether a strict session with a server that presents `name` starts, trusting `trust-anchors/trust.p12`.
async fn takes(name: &str) -> bool {
    use crate::trust_anchors::tests::{fixture, tls_server};
    let (port, server) = tls_server(name, Vec::new(), 0);
    let url = format!(
        "jdbc:sqlserver://localhost:{port};encrypt=strict;trustStore={};trustStorePassword=password",
        fixture("trust.p12").display()
    );
    let ds = Datasource::parse(url, Some("sa".into()), Some("x".into())).unwrap();
    // The server closes after the handshake.
    assert!(open(&ds).await.is_err());
    server.join().unwrap()
}

#[tokio::test]
async fn a_server_is_checked_against_the_certificates_that_may_issue() {
    assert!(takes("by_ca.pem").await);
    assert!(!takes("by_notca.pem").await);
    assert!(!takes("by_pinned.pem").await);
}

/// TLS records inside pre-login packets while the handshake goes on, bare after it.
struct Wrapped {
    tcp: std::net::TcpStream,
    left: usize,
}

impl Read for Wrapped {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            let mut first = [0];
            if self.tcp.peek(&mut first)? == 0 || first[0] != 0x12 {
                return self.tcp.read(buf);
            }
            let mut head = [0; 8];
            self.tcp.read_exact(&mut head)?;
            self.left = usize::from(u16::from_be_bytes([head[2], head[3]])) - 8;
        }
        let most = buf.len().min(self.left);
        let n = self.tcp.read(&mut buf[..most])?;
        self.left -= n;
        Ok(n)
    }
}

impl Write for Wrapped {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let most = buf.len().min(4000);
        let size = u16::try_from(most + 8).unwrap().to_be_bytes();
        let mut packet = vec![0x12, 1, size[0], size[1], 0, 0, 0, 0];
        packet.extend(&buf[..most]);
        self.tcp.write_all(&packet)?;
        Ok(most)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// A listener that answers the pre-login with `encryption` and keeps what came behind it, as the option table writes
/// it.
fn kept(encryption: u8) -> (u16, Arc<Mutex<Option<&'static str>>>) {
    use crate::trust_anchors::tests::{TLS12, server_config, verdict};
    let config = server_config("by_ca.pem", "by_ca.pem", rustls::ALL_VERSIONS);
    let wrapped = server_config("by_ca.pem", "by_ca.pem", TLS12);
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let kept = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&kept);
    std::thread::spawn(move || {
        let keep = |seen| *slot.lock().unwrap() = Some(seen);
        while let Ok((mut tcp, _)) = socket.accept() {
            let mut head = [0; 8];
            if !matches!(tcp.peek(&mut head[..1]), Ok(1)) {
                continue;
            }
            if head[0] == 0x16 {
                keep("refused");
                keep(verdict(tcp, &config));
                continue;
            }
            tcp.read_exact(&mut head).unwrap();
            let size = usize::from(u16::from_be_bytes([head[2], head[3]])) - 8;
            tcp.read_exact(&mut vec![0; size]).unwrap();
            let mut answer = vec![4, 1, 0, 26, 0, 0, 0, 0];
            answer.extend([0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 16, 0, 0x10, 0, 0, 0]);
            answer.push(encryption);
            tcp.write_all(&answer).unwrap();
            match tcp.peek(&mut head[..1]) {
                Ok(1) if head[0] == 0x10 => keep("plain"),
                Ok(1) => {
                    keep("refused");
                    keep(verdict(Wrapped { tcp, left: 0 }, &wrapped));
                }
                _ => {}
            }
        }
    });
    (port, kept)
}

/// Every line of the table `mssql-jdbc` itself answered (`tests/mssql/tls-options/TlsOptions.java`): what it does with a
/// server of each ENCRYPTION value.
#[tokio::test]
async fn the_tls_options_are_read_as_the_driver_does() {
    use crate::trust_anchors::tests::{fill, option_table};
    let mut wrong = Vec::new();
    let table = option_table("mssql/tls-options/golden.jsonl");
    for row in &table {
        let given = row["properties"].as_str().unwrap();
        for (encryption, server) in ["off", "on", "none", "required"].into_iter().enumerate() {
            let (port, seen) = kept(encryption as u8);
            let url = format!("jdbc:sqlserver://localhost:{port}{}", fill(given));
            let lines = match Datasource::parse(url, Some("u".into()), Some("p".into())) {
                Ok(ds) => match open(&ds).await {
                    Ok(_) => panic!("{given} is open"),
                    Err(Failure(lines)) => lines,
                },
                Err(line) => vec![line],
            };
            // The listener is done with the client before it takes another one.
            drop(std::net::TcpStream::connect(("127.0.0.1", port)).unwrap());
            tokio::time::sleep(std::time::Duration::from_millis(3)).await;
            let got = *seen.lock().unwrap();
            let want = row[server].as_str();
            // What no certificate can satisfy ends it before the server is asked.
            let sooner = ["{absent}", "hostNameInCertificate=;"];
            // Another driver's name for the option, beside one that switches TLS off.
            let other = [
                ";sslMode=strict",
                ";useSSL=true",
                ";encryption=strict",
                ";ssl=true",
                ";Encrypt Connection=true",
            ];
            let stricter = match (want, got) {
                // A server that has no TLS is asked for it all the same.
                (Some("plain"), got) => got != Some("plain"),
                (Some("refused"), None) => sooner.iter().any(|part| given.contains(part)),
                // The listener speaks TLS 1.2 inside the pre-login packets.
                (Some("taken"), Some("refused")) => {
                    given.contains("encrypt=true;sslProtocol=TLSv1.3")
                }
                _ => false,
            } || (got.is_none() && other.iter().any(|part| given.starts_with(part)));
            if got != want && !stricter {
                wrong.push(format!(
                    "{given} at {server}\n  {got:?}, the driver {want:?}: {}",
                    lines.join(" | ")
                ));
            }
        }
    }
    assert!(table.len() > 150, "{}", table.len());
    assert!(
        wrong.is_empty(),
        "{} differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// With `encrypt=strict` a server that answers the start of TLS with a pre-login packet gets nothing else. What the
/// other modes do with a server without TLS is the `none` column of the table above.
#[tokio::test]
async fn a_server_without_tls_gets_nothing_but_the_start_of_it() {
    for more in ["", ";trustServerCertificate=true"] {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = socket.accept().unwrap();
            let mut head = [0; 5];
            tcp.read_exact(&mut head).unwrap();
            let size = u16::from_be_bytes([head[3], head[4]]);
            tcp.read_exact(&mut vec![0; size.into()]).unwrap();
            let _ = tcp.write_all(&[4, 1, 0, 9, 0, 0, 0, 0, 0xff]);
            let _ = tcp.shutdown(std::net::Shutdown::Write);
            let mut rest = Vec::new();
            let _ = tcp.read_to_end(&mut rest);
            (head[0], rest)
        });
        let url = format!("jdbc:sqlserver://localhost:{port};encrypt=strict{more}");
        let ds = Datasource::parse(url, Some("sa".into()), Some("x".into())).unwrap();
        assert!(open(&ds).await.is_err());
        let (first, rest) = server.join().unwrap();
        assert_eq!(first, 0x16);
        // At most a TLS alert.
        assert!(rest.is_empty() || rest[0] == 0x15, "{rest:?}");
    }
}

/// `sslProtocol` is the one version the client offers.
#[tokio::test]
async fn the_url_limits_the_tls_version() {
    use crate::trust_anchors::tests::{TLS12, TLS13, fixture, server_config, verdict};
    for (server, version, want) in [
        (TLS12, "TLSv1.2", "taken"),
        (TLS12, "TLSv1.3", "refused"),
        (TLS13, "TLSv1.3", "taken"),
        (TLS13, "TLSv1.2", "refused"),
        (TLS12, "TLS", "taken"),
        (TLS13, "TLS", "taken"),
    ] {
        let config = server_config("by_ca.pem", "by_ca.pem", server);
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let listener = std::thread::spawn(move || verdict(socket.accept().unwrap().0, &config));
        let url = format!(
            "jdbc:sqlserver://localhost:{port};encrypt=strict;sslProtocol={version};trustStore={};trustStorePassword=password",
            fixture("trust.p12").display()
        );
        let ds = Datasource::parse(url, Some("sa".into()), Some("x".into())).unwrap();
        assert!(open(&ds).await.is_err());
        assert_eq!(listener.join().unwrap(), want, "{version}");
    }
}
