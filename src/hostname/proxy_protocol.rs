//! `proxy-protocol-enabled` (`quarkus.http.proxy.use-proxy-protocol`): each connection on the main interface starts
//! with an HAProxy PROXY header, decoded as Netty's `HAProxyMessageDecoder` does and applied as Vert.x's
//! `HAProxyMessageCompletionHandler` does: the proxied source becomes the connection's remote address, its host text
//! kept as written (`010.001.002.004` stays so, a v2 IPv6 source is Netty's uncompressed hex groups). A connection
//! whose first bytes are not a valid header, or that has not sent one within 10 seconds (Vert.x's
//! `proxyProtocolTimeout`), is closed without an answer. Measured on the oracle.
//!
//! Hand-written rather than the `ppp` crate: Netty's v1 grammar takes addresses Rust's parsers refuse (leading
//! zeros), and the remote host is the header's text, which a parsed `IpAddr` loses.

use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Vert.x `HttpServerOptions.DEFAULT_PROXY_PROTOCOL_TIMEOUT`.
pub const TIMEOUT: Duration = Duration::from_secs(10);

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// Netty `HAProxyMessageDecoder.V1_MAX_LENGTH`: the line, CRLF included.
const V1_MAX_LENGTH: usize = 108;

/// The proxied client of one connection.
#[derive(Debug, PartialEq)]
pub enum Source {
    /// A TCP source: its host as the header gives it, and that host as an address.
    Proxied { host: String, address: IpAddr },
    /// `UNKNOWN` (v1), `LOCAL` or an unspecified family (v2): the connection's own peer stays the remote address.
    Local,
}

/// Reads exactly the PROXY header off `stream`, leaving the bytes after it for HTTP. `None`: close the connection.
pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Source> {
    let mut head = [0u8; 12];
    stream.read_exact(&mut head).await.ok()?;
    if &head == V2_SIGNATURE {
        let mut fixed = [0u8; 4];
        stream.read_exact(&mut fixed).await.ok()?;
        let len = u16::from_be_bytes([fixed[2], fixed[3]]) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.ok()?;
        return v2(fixed[0], fixed[1], &payload);
    }
    if !head.starts_with(b"PROXY") {
        return None;
    }
    let mut line = head.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() >= V1_MAX_LENGTH {
            return None;
        }
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.ok()?;
        line.push(byte[0]);
    }
    line.truncate(line.len() - 2);
    v1(std::str::from_utf8(&line).ok()?)
}

/// `HAProxyMessage.decodeHeader(String)`: `PROXY UNKNOWN ...`, or `PROXY TCP4|TCP6 src dst srcport dstport`.
fn v1(header: &str) -> Option<Source> {
    let parts: Vec<&str> = header.split(' ').collect();
    if parts.len() < 2 || parts[0] != "PROXY" {
        return None;
    }
    let ipv6 = match parts[1] {
        "UNKNOWN" => return Some(Source::Local),
        "TCP4" => false,
        "TCP6" => true,
        _ => return None,
    };
    if parts.len() != 6 {
        return None;
    }
    let source = address(parts[2], ipv6)?;
    address(parts[3], ipv6)?;
    port(parts[4])?;
    port(parts[5])?;
    Some(Source::Proxied {
        host: parts[2].to_owned(),
        address: source,
    })
}

/// `HAProxyMessage.checkAddress` (Netty `NetUtil.isValidIpV4Address`/`isValidIpV6Address`).
fn address(text: &str, ipv6: bool) -> Option<IpAddr> {
    if ipv6 {
        return text.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6);
    }
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (octet, part) in octets.iter_mut().zip(&parts) {
        if !(1..=3).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *octet = u8::try_from(part.parse::<u16>().ok()?).ok()?;
    }
    Some(IpAddr::from(octets))
}

/// `HAProxyMessage.portStringToInt`: a decimal integer in 0..=65535.
fn port(text: &str) -> Option<u16> {
    text.parse::<i32>().ok().and_then(|p| u16::try_from(p).ok())
}

/// The v2 binary header after its signature: version 2, `LOCAL` (0) or `PROXY` (1); TCP over IPv4 or IPv6 carries
/// the source, `UNSPEC` and `LOCAL` keep the peer, every other transport (UDP, UNIX sockets) is refused by Vert.x.
fn v2(version_command: u8, family: u8, payload: &[u8]) -> Option<Source> {
    if version_command >> 4 != 2 {
        return None;
    }
    match version_command & 0x0f {
        0 => return Some(Source::Local),
        1 => {}
        _ => return None,
    }
    match family {
        0x00 => Some(Source::Local),
        0x11 => {
            let a: [u8; 4] = payload.get(..4)?.try_into().ok()?;
            payload.get(..12)?;
            Some(Source::Proxied {
                host: format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
                address: IpAddr::from(a),
            })
        }
        0x21 => {
            let a: [u8; 16] = payload.get(..16)?.try_into().ok()?;
            payload.get(..36)?;
            // Netty `HAProxyMessage.ipBytesToString`: eight hex groups, no `::` compression, no leading zeros.
            let host = a
                .chunks(2)
                .map(|g| format!("{:x}", u16::from_be_bytes([g[0], g[1]])))
                .collect::<Vec<_>>()
                .join(":");
            Some(Source::Proxied {
                host,
                address: IpAddr::from(a),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(bytes: &[u8]) -> (Option<Source>, Vec<u8>) {
        let mut stream = bytes;
        let source = read(&mut stream).await;
        (source, stream.to_vec())
    }

    fn proxied(host: &str, address: &str) -> Option<Source> {
        Some(Source::Proxied {
            host: host.into(),
            address: address.parse().unwrap(),
        })
    }

    const GET: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

    #[tokio::test]
    async fn v1_headers_as_the_oracle_takes_them() {
        let cases: &[(&[u8], Option<Source>)] = &[
            (
                b"PROXY TCP4 10.1.2.3 5.6.7.8 1111 80\r\n",
                proxied("10.1.2.3", "10.1.2.3"),
            ),
            (
                b"PROXY TCP6 fec0::1 ::1 1111 80\r\n",
                proxied("fec0::1", "fec0::1"),
            ),
            (
                b"PROXY TCP6 fec0:0::3 ::1 1 2\r\n",
                proxied("fec0:0::3", "fec0::3"),
            ),
            (
                b"PROXY TCP4 010.001.002.004 5.6.7.8 1 2\r\n",
                proxied("010.001.002.004", "10.1.2.4"),
            ),
            (b"PROXY UNKNOWN\r\n", Some(Source::Local)),
            (b"PROXY TCP4 999.1.1.1 5.6.7.8 1 2\r\n", None),
            (b"PROXY FOO\r\n", None),
            (b"PROXY TCP4 10.1.2.3 5.6.7.8 1111\r\n", None),
        ];
        for (header, expected) in cases {
            let (source, rest) = parse(&[*header, GET].concat()).await;
            assert_eq!(&source, expected, "{}", String::from_utf8_lossy(header));
            if source.is_some() {
                assert_eq!(rest, GET);
            }
        }
    }

    #[tokio::test]
    async fn no_header_or_an_overlong_line_closes() {
        assert_eq!(parse(GET).await.0, None);
        let long = format!("PROXY TCP4 {}\r\n", "1".repeat(120));
        assert_eq!(parse(long.as_bytes()).await.0, None);
    }

    fn v2_header(command: u8, family: u8, addresses: &[u8]) -> Vec<u8> {
        let mut h = V2_SIGNATURE.to_vec();
        h.push(0x20 | command);
        h.push(family);
        h.extend_from_slice(&(addresses.len() as u16).to_be_bytes());
        h.extend_from_slice(addresses);
        h
    }

    #[tokio::test]
    async fn v2_headers_as_the_oracle_takes_them() {
        let v4 = [192, 168, 7, 6, 5, 6, 7, 8, 0x08, 0xae, 0, 80];
        let (source, rest) = parse(&[v2_header(1, 0x11, &v4), GET.to_vec()].concat()).await;
        assert_eq!(source, proxied("192.168.7.6", "192.168.7.6"));
        assert_eq!(rest, GET);
        let mut v6 = Vec::new();
        v6.extend_from_slice(&"fec0::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        v6.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&[0, 1, 0, 2]);
        let (source, _) = parse(&v2_header(1, 0x21, &v6)).await;
        assert_eq!(source, proxied("fec0:0:0:0:0:0:0:2", "fec0::2"));
        let (source, rest) = parse(&[v2_header(0, 0x00, &[]), GET.to_vec()].concat()).await;
        assert_eq!(source, Some(Source::Local));
        assert_eq!(rest, GET);
        assert_eq!(parse(&v2_header(1, 0x12, &v4)).await.0, None);
        assert_eq!(parse(&v2_header(1, 0x11, &v4[..8])).await.0, None);
    }
}
