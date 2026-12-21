//! The static-file seam: an in-process HTTP responder a scenario starts, serving fixed bodies at fixed
//! paths, so a URL the server fetches on a client's behalf (a CIBA `request_uri` naming a signed request object) can be
//! the same bytes for the oracle and keyclaw. It answers `GET` (and `POST`, whose body it does not read: canned OCSP
//! answers) with the body and its content type, `404` for any other path, and closes the connection after each answer. Started with a TLS acceptor (scenario field `http_files_tls`) it serves the same over HTTPS, and `{{files-url}}` in a served body reads as `https://` plus the
//! request's `Host` (`http://` without TLS), the address the fetching server used: a discovery document naming its
//! own `jwks_uri`.
#![allow(dead_code)] // the process and image harnesses include `common` without using the responder

use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

/// A running responder on `127.0.0.1`; dropped with the scenario.
pub struct Files {
    pub port: u16,
    /// Every request received since the last [`Files::take_requests`]: `(path, Authorization header)`.
    requests: Requests,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Files {
    fn drop(&mut self) {
        self.task.abort();
    }
}

type Requests = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;

/// One served file: its content type and bytes.
pub struct File {
    pub content_type: String,
    pub body: Vec<u8>,
}

impl Files {
    /// `tls`: serve over TLS with that acceptor ([`tls_acceptor`]).
    pub async fn start(
        files: HashMap<String, File>,
        tls: Option<tokio_rustls::TlsAcceptor>,
    ) -> Files {
        let listener = TcpListener::bind("0.0.0.0:0")
            .await
            .expect("bind the file responder");
        let port = listener.local_addr().unwrap().port();
        let files = Arc::new(files);
        let requests = Requests::default();
        let log = requests.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let files = files.clone();
                let log = log.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    match tls {
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                let _ = serve(stream, &files, "https", &log).await;
                            }
                        }
                        None => {
                            let _ = serve(stream, &files, "http", &log).await;
                        }
                    }
                });
            }
        });
        Files {
            port,
            requests,
            task,
        }
    }

    /// The requests received since the previous call, in order, and forgets them.
    pub fn take_requests(&self) -> Vec<(String, Option<String>)> {
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

/// The responder's TLS server: the certificate chain and private key of a PEM under `tests/fixtures/`, ALPN
/// `http/1.1`.
pub fn tls_acceptor(fixture: &str) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let pem =
        std::fs::read(&path).unwrap_or_else(|e| panic!("http_files_tls {}: {e}", path.display()));
    let chain = rustls::pki_types::CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|e| panic!("http_files_tls {fixture}: {e}"));
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&pem)
        .unwrap_or_else(|e| panic!("http_files_tls {fixture}: {e}"));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap_or_else(|e| panic!("http_files_tls {fixture}: {e}"));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    files: &HashMap<String, File>,
    scheme: &str,
    log: &Requests,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut buf).await?;
        if n == 0 || head.len() > 65536 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&head);
    let mut line = text.lines().next().unwrap_or("").split(' ');
    let (method, target) = (line.next().unwrap_or(""), line.next().unwrap_or(""));
    let path = target.split('?').next().unwrap_or("");
    let host = text
        .lines()
        .skip(1)
        .find_map(|l| {
            l.split_once(':')
                .filter(|(n, _)| n.eq_ignore_ascii_case("host"))
        })
        .map_or("", |(_, v)| v.trim());
    let authorization = text.lines().skip(1).find_map(|l| {
        l.split_once(':')
            .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.trim().to_owned())
    });
    log.lock().unwrap().push((path.to_owned(), authorization));
    // A request body (an OCSP request) is read to its end before the answer, so the close sends no reset.
    let length: usize = text
        .lines()
        .skip(1)
        .find_map(|l| {
            l.split_once(':')
                .filter(|(n, _)| n.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
        })
        .unwrap_or(0);
    let header_end = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(0) + 4;
    let mut received = head.len() - header_end;
    while received < length {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        received += n;
    }
    let answer = match files.get(path) {
        // `POST` too: an OCSP request gets the path's canned answer whatever it carries.
        Some(file) if method == "GET" || method == "POST" => {
            let body = substitute_url(&file.body, &format!("{scheme}://{host}"));
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                file.content_type,
                body.len()
            )
            .into_bytes();
            out.extend_from_slice(&body);
            out
        }
        _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    };
    stream.write_all(&answer).await?;
    stream.shutdown().await
}

/// `{{files-url}}` in a served body replaced by `url`; other bytes unchanged.
fn substitute_url(body: &[u8], url: &str) -> Vec<u8> {
    const PLACEHOLDER: &[u8] = b"{{files-url}}";
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(at) = rest
        .windows(PLACEHOLDER.len())
        .position(|w| w == PLACEHOLDER)
    {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(url.as_bytes());
        rest = &rest[at + PLACEHOLDER.len()..];
    }
    out.extend_from_slice(rest);
    out
}
