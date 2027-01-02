//-----------------------------------------------------------------------------
// Copyright (c) 2026, Oracle and/or its affiliates.
//
// This software is dual-licensed to you under the Universal Permissive License
// (UPL) 1.0 as shown at https://oss.oracle.com/licenses/upl and Apache License
// 2.0 as shown at http://www.apache.org/licenses/LICENSE-2.0. You may choose
// either license.
//
// If you elect to accept the software under the Apache License, Version 2.0,
// the following applies:
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//-----------------------------------------------------------------------------

//-----------------------------------------------------------------------------
// transport.rs
//
// Defines the structures and methods used for managing the transport used for
// sending and receiving messages.
//-----------------------------------------------------------------------------

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(windows)]
use std::os::windows::io::AsRawSocket;

use pkcs8::DecodePrivateKey;
use rustls::ClientConfig as TlsClientConfig;
use rustls::ClientConnection as TlsClientConnection;
use rustls::StreamOwned as TlsStream;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use rustls::sign::CertifiedKey;

use std::cmp::min;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;

use crate::config::Address;
use crate::config::ChainCheck;
use crate::config::Config;
use crate::constants;
use crate::error::Error;
use crate::error::ServerNameMismatch;
use crate::packet::Packet;

enum LowLevelTransport {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TlsClientConnection, TcpStream>>),
}

impl LowLevelTransport {
    /// Flushes all data to the low level transport.
    fn flush(&mut self) -> Result<(), Error> {
        match self {
            Self::Tcp(s) => Ok(s.flush()?),
            Self::Tls(s) => Ok(s.flush()?),
        }
    }

    /// Returns the read timeout associated with the low level transport.
    pub(crate) fn get_read_timeout(
        &self,
    ) -> Result<Option<std::time::Duration>, Error> {
        match self {
            Self::Tcp(s) => Ok(s.read_timeout()?),
            Self::Tls(s) => Ok(s.sock.read_timeout()?),
        }
    }

    /// Neogtiate TLS
    fn negotiate_tls(
        self,
        server_name: &str,
        config: &Config,
        name_check: Option<&ServerNameCheck>,
    ) -> Result<Self, Error> {
        let mut resolver = CustomClientCertResolver::new();
        if let Some(wallet_location) = config.wallet_location() {
            resolver.populate(
                wallet_location,
                config.get_wallet_password_bytes(),
            )?;
        }
        let tls_config =
            resolver.get_tls_config(config.server_chain_check().cloned())?;
        let tls_server_name: rustls::pki_types::ServerName =
            server_name.to_string().try_into().map_err(|_| {
                rustls::Error::General(format!(
                    "invalid server name {server_name}"
                ))
            })?;
        let conn = rustls::ClientConnection::new(
            Arc::new(tls_config),
            tls_server_name,
        )?;
        let stream = match self {
            Self::Tcp(stream) => stream,
            Self::Tls(orig_stream) => {
                let (_, stream) = orig_stream.into_parts();
                stream
            }
        };
        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
        if let Some(check) = name_check {
            // the handshake is otherwise driven by the first read or write;
            // the certificate is only known once it is complete
            while tls_stream.conn.is_handshaking() {
                tls_stream.conn.complete_io(&mut tls_stream.sock)?;
            }
            // where the service name may stand for the host, ojdbc asks once
            // the listener has accepted (`Transport::check_names`)
            if !check.allow_service {
                check.verify(
                    tls_stream.conn.peer_certificates(),
                    server_name,
                )?;
            }
        }
        Ok(Self::Tls(Box::new(tls_stream)))
    }

    /// Reads bytes from the low level transport and returns the number of
    /// bytes read.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Tcp(s) => Ok(s.read(buf)?),
            Self::Tls(s) => Ok(s.read(buf)?),
        }
    }

    /// Sets the read and write timeouts for the low level transport.
    pub(crate) fn set_timeout(
        &self,
        duration: Option<std::time::Duration>,
    ) -> Result<(), Error> {
        let stream = match self {
            Self::Tcp(s) => s,
            Self::Tls(s) => &s.sock,
        };
        stream.set_read_timeout(duration)?;
        Ok(stream.set_write_timeout(duration)?)
    }

    /// Shuts down the low-level transport.
    fn shutdown(&mut self) -> Result<(), Error> {
        let stream = match self {
            Self::Tcp(s) => s,
            Self::Tls(s) => {
                s.conn.send_close_notify();
                s.flush()?;
                &mut s.sock
            }
        };
        let _ = stream.shutdown(std::net::Shutdown::Both);
        Ok(())
    }

    /// Writes bytes to the low level transport.
    fn write_all(&mut self, data: &[u8]) -> Result<(), Error> {
        match self {
            Self::Tcp(s) => Ok(s.write_all(data)?),
            Self::Tls(s) => Ok(s.write_all(data)?),
        }
    }
}

pub(crate) struct Transport {
    low_level_transport: Option<LowLevelTransport>,
    socket_num: String,
    max_packet_size: usize,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    residual_bytes: usize,
    last_packet_bytes: usize,
    full_packet_size: bool,
    print_packets: bool,
    op_num: usize,
    name_check: Option<ServerNameCheck>,
}

/// The name check of ojdbc (`oracle.net.nt.DNVerifier`), made after the chain,
/// validity and signature checks of `OjdbcServerVerifier`: the certificate's
/// subject is the configured distinguished name, or the certificate names the
/// host that was connected to or the one that was configured (they differ
/// after a redirect), or the service where that is allowed.
#[derive(Clone, Debug)]
pub(crate) struct ServerNameCheck {
    /// The host of the configured address.
    pub(crate) host: String,
    pub(crate) server_dn: Option<String>,
    pub(crate) allow_service: bool,
    pub(crate) service: Option<String>,
    pub(crate) connection_id: String,
}

impl ServerNameCheck {
    fn verify(
        &self,
        chain: Option<&[CertificateDer<'static>]>,
        connected: &str,
    ) -> Result<(), Error> {
        use x509_cert::der::Decode;
        let cert = chain
            .and_then(|c| c.first())
            .and_then(|c| x509_cert::Certificate::from_der(c).ok());
        if let Some(expected) = &self.server_dn {
            let rdns = cert
                .map(|c| c.tbs_certificate.subject.0)
                .unwrap_or_default();
            let names: Vec<_> =
                rdns.iter().rev().map(ToString::to_string).collect();
            let actual = names.join(", ");
            return if dn_equal(expected, &actual) {
                Ok(())
            } else {
                Err(Error::server_dn_mismatch(
                    expected,
                    &actual,
                    &self.connection_id,
                ))
            };
        }
        let common_name = cert.as_ref().and_then(common_name);
        let alt_names = cert.as_ref().and_then(alt_names);
        let names = |wanted: &str| {
            alt_names
                .iter()
                .flatten()
                .chain(&common_name)
                .any(|name| name_matches(name, wanted))
        };
        let service = self.service.as_ref().filter(|_| self.allow_service);
        if names(connected)
            || names(&self.host)
            || service.is_some_and(|s| names(s))
        {
            return Ok(());
        }
        Err(Error::server_name_mismatch(ServerNameMismatch {
            hosts: if self.host == connected {
                self.host.clone()
            } else {
                format!("{}, {connected}", self.host)
            },
            service: service.cloned(),
            common_name: common_name.unwrap_or_else(|| "null".to_owned()),
            alt_names: alt_names.map_or_else(
                || "null".to_owned(),
                |names| format!("[{}]", names.join(", ")),
            ),
            connection_id: self.connection_id.clone(),
        }))
    }
}

/// The first common name of the subject.
fn common_name(cert: &x509_cert::Certificate) -> Option<String> {
    let common_name =
        x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3");
    cert.tbs_certificate
        .subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .find(|a| a.oid == common_name)
        .map(|a| String::from_utf8_lossy(a.value.value()).into_owned())
}

/// The DNS names and addresses among the subject alternative names; `None`
/// when the certificate has no such extension.
fn alt_names(cert: &x509_cert::Certificate) -> Option<Vec<String>> {
    use x509_cert::ext::pkix::SubjectAltName;
    use x509_cert::ext::pkix::name::GeneralName;
    let (_, names) = cert.tbs_certificate.get::<SubjectAltName>().ok()??;
    let text = |name: &GeneralName| match name {
        GeneralName::DnsName(name) => Some(name.as_str().to_owned()),
        GeneralName::IpAddress(ip) => {
            let bytes = ip.as_bytes();
            if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
                return Some(std::net::Ipv4Addr::from(v4).to_string());
            }
            // Java writes every group of an IPv6 address
            let v6 = <[u8; 16]>::try_from(bytes).ok()?;
            let groups = std::net::Ipv6Addr::from(v6).segments();
            Some(groups.map(|g| format!("{g:x}")).join(":"))
        }
        _ => None,
    };
    Some(names.0.iter().filter_map(text).collect())
}

/// `DNVerifier.compare`: the same name whatever the case, or one that differs
/// in the first label only, where the certificate's has a `*`.
fn name_matches(certified: &str, wanted: &str) -> bool {
    let (certified, wanted) = (certified.to_lowercase(), wanted.to_lowercase());
    if certified == wanted {
        return true;
    }
    let (Some((pattern, domain)), Some((label, wanted_domain))) =
        (certified.split_once('.'), wanted.split_once('.'))
    else {
        return false;
    };
    if pattern.is_empty() || label.is_empty() || domain != wanted_domain {
        return false;
    }
    pattern.split_once('*').is_some_and(|(start, end)| {
        label.starts_with(start) && label.ends_with(end)
    })
}

/// Whether two distinguished names are the same name: attribute types and
/// values compared without case, spaces around `=` and `,` ignored.
fn dn_equal(a: &str, b: &str) -> bool {
    fn norm(dn: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut esc = false;
        let mut parts = Vec::new();
        for ch in dn.chars() {
            if esc {
                cur.push(ch);
                esc = false;
            } else if ch == '\\' {
                cur.push(ch);
                esc = true;
            } else if ch == ',' || ch == ';' {
                parts.push(std::mem::take(&mut cur));
            } else {
                cur.push(ch);
            }
        }
        parts.push(cur);
        for p in parts {
            if let Some((k, v)) = p.split_once('=') {
                out.push((
                    k.trim().to_ascii_lowercase(),
                    v.trim().trim_matches('"').to_lowercase(),
                ));
            }
        }
        out
    }
    norm(a) == norm(b)
}

/// The server certificate check of ojdbc: the chain must lead to
/// a trusted root, the names are checked after it ([`ServerNameCheck`], by
/// ojdbc's own rules and not webpki's), and a trusted certificate that is
/// itself a root
/// (self-signed, `CA:TRUE`) is accepted as the server's. `WebPkiServerVerifier`
/// does the chain, validity and signature work; only the two errors the JVM
/// does not raise are absorbed.
#[derive(Debug)]
struct OjdbcServerVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    /// DER of the `subject` and `subjectPublicKeyInfo` of every trust anchor.
    anchors: Vec<(Vec<u8>, Vec<u8>)>,
    /// The caller's check of the chain, asked first.
    chain: Option<ChainCheck>,
}

impl OjdbcServerVerifier {
    fn new(
        roots: Arc<rustls::RootCertStore>,
        provider: Arc<CryptoProvider>,
        chain: Option<ChainCheck>,
    ) -> Result<Self, Error> {
        let anchors = roots
            .roots
            .iter()
            .map(|a| {
                (
                    a.subject.as_ref().to_vec(),
                    a.subject_public_key_info.as_ref().to_vec(),
                )
            })
            .collect();
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            roots, provider,
        )
        .build()
        .map_err(|e| {
            Error::from(rustls::Error::General(format!(
                "cannot build the certificate verifier: {e}"
            )))
        })?;
        Ok(Self {
            inner,
            anchors,
            chain,
        })
    }

    /// For an end entity that is a trust anchor itself: checks its validity
    /// period at `now`, as the JVM does for a trusted certificate.
    fn trusted_end_entity(
        &self,
        end_entity: &CertificateDer<'_>,
        now: rustls::pki_types::UnixTime,
    ) -> Option<Result<(), rustls::Error>> {
        use x509_cert::der::{Decode, Encode};
        let cert = x509_cert::Certificate::from_der(end_entity).ok()?;
        let subject = cert.tbs_certificate.subject.to_der().ok()?;
        let spki = cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .ok()?;
        // webpki's TrustAnchor holds the content of the two fields, without
        // their SEQUENCE header
        let strip = |der: &[u8]| -> Vec<u8> {
            let len_octets = match der.get(1) {
                Some(&b) if b & 0x80 != 0 => 1 + (b & 0x7f) as usize,
                _ => 1,
            };
            der.get(1 + len_octets..).unwrap_or_default().to_vec()
        };
        let key = (strip(&subject), strip(&spki));
        if !self.anchors.contains(&key) {
            return None;
        }
        let v = &cert.tbs_certificate.validity;
        let now = now.as_secs();
        let before = v.not_before.to_unix_duration().as_secs();
        let after = v.not_after.to_unix_duration().as_secs();
        Some(if now < before {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ))
        } else if now > after {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ))
        } else {
            Ok(())
        })
    }
}

impl rustls::client::danger::ServerCertVerifier for OjdbcServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error>
    {
        use rustls::CertificateError as C;
        if let Some(check) = &self.chain {
            (check.0)(end_entity, intermediates, now)?;
        }
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(rustls::Error::InvalidCertificate(
                C::NotValidForName | C::NotValidForNameContext { .. },
            )) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Err(e @ rustls::Error::InvalidCertificate(_))
                if is_ca_used_as_end_entity(&e) =>
            {
                match self.trusted_end_entity(end_entity, now) {
                    Some(Ok(())) => {
                        Ok(rustls::client::danger::ServerCertVerified::assertion())
                    }
                    Some(Err(expired)) => Err(expired),
                    None => Err(e),
                }
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
    {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// webpki's `CaUsedAsEndEntity` reaches rustls as `CertificateError::Other`
/// (rustls has no variant of its own); its text names the error.
fn is_ca_used_as_end_entity(e: &rustls::Error) -> bool {
    matches!(
        e,
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(o))
            if format!("{o:?}").contains("CaUsedAsEndEntity")
    )
}

// a custom client certificate resolver is required because the client
// certificates supplied by Oracle Database are v1 certificates and rustls will
// not accept anything less than v3 certificates
#[derive(Debug)]
struct CustomClientCertResolver {
    provider: Arc<CryptoProvider>,
    key: Option<Arc<CertifiedKey>>,
    root_store: Option<rustls::RootCertStore>,
}

// how many bytes should be included for each line of packet output
const BYTES_PER_LINE: usize = 8;

// PEM file header/footers
const PEM_ENCRYPTED_PRIVATE_KEY_HEADER: &str =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const PEM_ENCRYPTED_PRIVATE_KEY_FOOTER: &str =
    "-----END ENCRYPTED PRIVATE KEY-----";
const PEM_UNENCRYPTED_PRIVATE_KEY_HEADER: &str = "-----BEGIN PRIVATE KEY-----";

/// Returns the character to use for the given byte when displaying packet
/// data.
fn display_char(byte: u8) -> char {
    let ch = byte as char;
    if ch.is_ascii_alphanumeric() || ch.is_ascii_punctuation() {
        ch
    } else {
        '.'
    }
}

/// Returns a string representation of the socket number. Platform specific
/// methods are used for this purpose.
#[cfg(unix)]
fn get_socket_num(stream: &TcpStream) -> String {
    stream.as_raw_fd().to_string()
}

#[cfg(windows)]
fn get_socket_num(stream: &TcpStream) -> String {
    stream.as_raw_socket().to_string()
}

/// Prints packet data in a way convenient for debugging.
fn print_packet(operation: &str, data: &[u8]) {
    let mut hex_values = Vec::<String>::with_capacity(BYTES_PER_LINE);
    let mut display_values = Vec::<char>::with_capacity(BYTES_PER_LINE);
    let mut output_lines = Vec::<String>::new();
    let mut offset: usize = 0;
    output_lines.push(String::from(operation));
    while offset < data.len() {
        hex_values.clear();
        display_values.clear();
        let end_index = min(offset + BYTES_PER_LINE, data.len());
        let line_data = &data[offset..end_index];
        for byte in line_data.iter() {
            hex_values.push(format!("{:02X}", byte));
            display_values.push(display_char(*byte));
        }
        while hex_values.len() < BYTES_PER_LINE {
            hex_values.push(String::from("  "));
            display_values.push(' ');
        }
        let hex_data = hex_values.join(" ");
        let display_data = display_values.iter().collect::<String>();
        let line = format!("{:0>4} : {} |{}|", offset, hex_data, display_data);
        output_lines.push(line);
        offset += BYTES_PER_LINE;
    }
    println!("{}\n", output_lines.join("\n"));
}

impl Transport {
    /// Extracts a packet from the data that has been received from the
    /// database. If insufficient bytes have been read, None is returned which
    /// signals that the caller should wait for some more bytes to be received.
    fn extract_packet(&mut self) -> Option<Packet> {
        if self.residual_bytes <= 4 {
            return None;
        }
        self.last_packet_bytes = self.get_packet_size();
        if self.residual_bytes < self.last_packet_bytes {
            return None;
        }
        self.residual_bytes -= self.last_packet_bytes;
        let packet_buf = &self.read_buf[0..self.last_packet_bytes];
        if self.print_packets {
            self.op_num += 1;
            let header = self.get_op_header("Receiving packet");
            print_packet(&header, packet_buf);
        }
        Some(Packet::new(packet_buf))
    }

    /// Returns the op header used when displaying packet data.
    fn get_op_header(&self, op: &str) -> String {
        let formatted_date =
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.6f");

        format!(
            "{} {} [op {}] on socket {}",
            formatted_date, op, self.op_num, self.socket_num
        )
    }

    /// Returns the size of the packet by examining the packet header. The
    /// first few packets use a 16-bit packet size but once negotiation is
    /// complete a 32-bit packet size is used.
    fn get_packet_size(&self) -> usize {
        if self.full_packet_size {
            let buf = &self.read_buf[0..4];
            u32::from_be_bytes(buf.try_into().unwrap()) as usize
        } else {
            let buf = &self.read_buf[0..2];
            u16::from_be_bytes(buf.try_into().unwrap()) as usize
        }
    }

    /// Attempts to read a packet from the stream, if it is connected. The
    /// number of bytes read is returned.
    fn read_packet(&mut self) -> Result<usize, Error> {
        let buf = &mut self.read_buf[self.residual_bytes..];
        self.low_level_transport
            .as_mut()
            .ok_or_else(Error::not_connected)
            .and_then(|t| t.read(buf))
    }

    /// Writes a packet to the stream, if the stream is currently connected.
    fn write_packet(&mut self) -> Result<(), Error> {
        if self.low_level_transport.is_none() {
            return Err(Error::not_connected());
        }
        let data = &self.write_buf[..];
        if self.print_packets {
            self.op_num += 1;
            let header = self.get_op_header("Sending packet");
            print_packet(&header, data);
        }
        if let Some(t) = self.low_level_transport.as_mut() {
            t.write_all(data)?;
        }
        Ok(())
    }

    /// Closes the TCP connection to the database.
    pub(crate) fn close(&mut self) -> Result<(), Error> {
        if self.print_packets {
            self.op_num += 1;
            let header = self.get_op_header("Disconnecting transport");
            println!("{}\n", header);
        }
        self.low_level_transport
            .take()
            .ok_or_else(Error::not_connected)
            .and_then(|mut t| t.shutdown())
    }

    /// Establishes a TCP connection to the database.
    pub(crate) fn connect(
        &mut self,
        stream: TcpStream,
        address: &Address,
        config: &Config,
        name_check: Option<ServerNameCheck>,
    ) -> Result<(), Error> {
        self.name_check = name_check;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(None)?;
        self.socket_num = get_socket_num(&stream);
        self.low_level_transport = Some(LowLevelTransport::Tcp(stream));
        if address.protocol() == "tcps" {
            self.negotiate_tls(address.host(), config)?;
        }
        Ok(())
    }

    /// Returns the read timeout associated with the transport.
    pub(crate) fn get_read_timeout(
        &self,
    ) -> Result<Option<std::time::Duration>, Error> {
        self.low_level_transport
            .as_ref()
            .ok_or_else(Error::not_connected)
            .and_then(|t| t.get_read_timeout())
    }

    /// Negotiates TLS on the connection.
    pub(crate) fn negotiate_tls(
        &mut self,
        server_name: &str,
        config: &Config,
    ) -> Result<(), Error> {
        if config.server_chain_check().is_none() {
            return Err(Error::server_chain_unchecked());
        }
        if self.print_packets {
            self.op_num += 1;
            let header = self.get_op_header("Negotiate TLS");
            println!("{}\n", header);
        }
        let low_level_transport = self.low_level_transport.take().unwrap();
        self.low_level_transport =
            Some(low_level_transport.negotiate_tls(
                server_name,
                config,
                self.name_check.as_ref(),
            )?);
        Ok(())
    }

    /// The name check of a server whose certificate may name the service,
    /// once `host` has accepted the connection and before the login.
    pub(crate) fn check_names(&self, host: &str) -> Result<(), Error> {
        match (&self.name_check, &self.low_level_transport) {
            (Some(check), Some(LowLevelTransport::Tls(s)))
                if check.allow_service =>
            {
                check.verify(s.conn.peer_certificates(), host)
            }
            _ => Ok(()),
        }
    }

    /// Creates a new empty transport.
    pub(crate) fn new() -> Self {
        Self {
            low_level_transport: None,
            socket_num: String::new(),
            max_packet_size: 0,
            read_buf: Vec::new(),
            write_buf: Vec::new(),
            residual_bytes: 0,
            last_packet_bytes: 0,
            full_packet_size: false,
            print_packets: env::var_os("RSO_DEBUG_PACKETS").is_some(),
            op_num: 0,
            name_check: None,
        }
    }

    /// Reads data from the database and returns a single packet, or an error
    /// indicating that the connection is no longer valid.
    pub(crate) fn receive_packet(&mut self) -> Result<Packet, Error> {
        if self.residual_bytes > 0 && self.last_packet_bytes > 0 {
            let start_pos = self.last_packet_bytes;
            let end_pos = self.last_packet_bytes + self.residual_bytes;
            self.read_buf.copy_within(start_pos..end_pos, 0);
            self.last_packet_bytes = 0;
        }
        loop {
            if let Some(packet) = self.extract_packet() {
                return Ok(packet);
            }
            let num_bytes = self.read_packet()?;
            if num_bytes == 0 {
                self.low_level_transport = None;
                break;
            }
            self.residual_bytes += num_bytes;
        }
        Err(Error::dead_connection())
    }

    pub(crate) fn send_packets(
        &mut self,
        packet_type: u8,
        packet_flags: u8,
        data_flags: u16,
        mut data: &[u8],
    ) -> Result<(), Error> {
        let mut header_size = 8;
        if packet_type == constants::PACKET_TYPE_DATA {
            header_size += 2;
        }
        let max_data_size = self.max_packet_size - header_size;
        loop {
            let packet_data_size = min(max_data_size, data.len());
            let packet_data = &data[..packet_data_size];
            data = &data[packet_data_size..];
            let packet_size = packet_data.len() + header_size;
            self.write_buf.clear();
            if self.full_packet_size {
                let value: u32 = packet_size.try_into().unwrap();
                self.write_buf.extend(value.to_be_bytes());
            } else {
                let value: u16 = packet_size.try_into().unwrap();
                self.write_buf.extend(value.to_be_bytes());
                self.write_buf.push(0);
                self.write_buf.push(0);
            }
            self.write_buf.push(packet_type);
            self.write_buf.push(packet_flags);
            self.write_buf.push(0);
            self.write_buf.push(0);
            if packet_type == constants::PACKET_TYPE_DATA {
                self.write_buf.extend(data_flags.to_be_bytes());
            }
            self.write_buf.extend(packet_data);
            self.write_packet()?;
            if data.is_empty() {
                break;
            }
        }
        self.low_level_transport
            .as_mut()
            .ok_or_else(Error::not_connected)
            .and_then(|t| t.flush())
    }

    /// Sets the maximum packet size for the transport since it may vary for
    /// each description that is specified in the connect string.
    pub(crate) fn set_max_packet_size(&mut self, size: usize) {
        self.read_buf.resize(size, 0);
        self.write_buf.clear();
        self.write_buf.reserve_exact(size);
        self.max_packet_size = size;
    }

    /// Sets the read and write timeouts for the transport.
    pub(crate) fn set_timeout(
        &self,
        duration: Option<std::time::Duration>,
    ) -> Result<(), Error> {
        self.low_level_transport
            .as_ref()
            .ok_or_else(Error::not_connected)
            .and_then(|t| t.set_timeout(duration))
    }

    /// Indicates that the full packet size should be used for all subsequent
    /// packets sent on the transport.
    pub(crate) fn set_full_packet_size(&mut self) {
        self.full_packet_size = true;
    }

    /// Returns whether this transport is currently wrapped in TLS.
    pub(crate) fn uses_tls(&self) -> bool {
        matches!(self.low_level_transport, Some(LowLevelTransport::Tls(_)))
    }
}

impl CustomClientCertResolver {
    /// Creates a new empty structure and returns it.
    fn new() -> Self {
        Self {
            provider: CryptoProvider::get_default().cloned().unwrap_or_else(
                || Arc::new(rustls::crypto::ring::default_provider()),
            ),
            key: None,
            root_store: Some({
                let mut store = rustls::RootCertStore::empty();
                for cert in rustls_native_certs::load_native_certs().certs {
                    let _ = store.add(cert);
                }
                store
            }),
        }
    }

    /// Returns the TLS configuration to use when connecting to the database.
    fn get_tls_config(
        mut self,
        chain: Option<ChainCheck>,
    ) -> Result<TlsClientConfig, Error> {
        let root_store = Arc::new(self.root_store.take().unwrap());
        let verifier = OjdbcServerVerifier::new(
            root_store,
            self.provider.clone(),
            chain,
        )?;
        Ok(TlsClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_cert_resolver(Arc::new(self)))
    }

    /// Populates the certified key with the contents of the wallet defined in
    /// the configuration, if one was defined. If the wallet does not contain a
    /// private key, then the certificates that are contained in the wallet are
    /// returned directly and used as part of the certificate roots used to
    /// validate the server certificate instead.
    fn populate(
        &mut self,
        wallet_location: &str,
        wallet_password: Vec<u8>,
    ) -> Result<(), Error> {
        let file_name = Path::new(wallet_location).join("ewallet.pem");
        let contents = fs::read_to_string(&file_name).map_err(|e| {
            Error::wallet_missing(e, file_name.display().to_string())
        })?;

        // retrieve any certificates
        let mut certs: Vec<CertificateDer> = Vec::new();
        for result in CertificateDer::pem_slice_iter(contents.as_bytes()) {
            certs.push(result?);
        }

        // if an encrypted private key is found, the pkcs8 crate is
        // required to decrypt it using the wallet password
        let mut private_key: Option<PrivateKeyDer> = None;
        if let Some(start_pos) =
            contents.find(PEM_ENCRYPTED_PRIVATE_KEY_HEADER)
            && let Some(end_pos) =
                contents.find(PEM_ENCRYPTED_PRIVATE_KEY_FOOTER)
        {
            let part = &contents
                [start_pos..end_pos + PEM_ENCRYPTED_PRIVATE_KEY_FOOTER.len()];
            let (_label, doc) = pkcs8::SecretDocument::from_pem(part)
                .map_err(|e| {
                    Error::wallet_private_key_invalid(e.to_string())
                })?;
            let decrypted_key =
                pkcs8::SecretDocument::from_pkcs8_encrypted_der(
                    doc.as_bytes(),
                    wallet_password,
                )
                .map_err(|e| {
                    Error::wallet_password_missing_or_invalid(
                        file_name.display().to_string(),
                        e.to_string(),
                    )
                })?;
            private_key = Some(PrivateKeyDer::Pkcs8(
                decrypted_key.as_bytes().to_vec().into(),
            ));

        // for the unencrypted private key, the rustls crate can be used
        } else if contents.contains(PEM_UNENCRYPTED_PRIVATE_KEY_HEADER) {
            private_key = Some(
                PrivateKeyDer::from_pem_slice(contents.as_bytes()).map_err(
                    |e| Error::wallet_private_key_invalid(e.to_string()),
                )?,
            );
        }

        // if a private key was found, setup the certified key to pass to the
        // server
        if let Some(key) = private_key {
            let signing_key =
                self.provider.key_provider.load_private_key(key)?;
            self.key = Some(Arc::new(CertifiedKey::new(certs, signing_key)));
        } else {
            // the named certificates are the only trusted ones
            let root_store =
                self.root_store.insert(rustls::RootCertStore::empty());
            for cert in &certs {
                root_store.add(cert.clone())?;
            }
        }

        Ok(())
    }
}

impl rustls::client::ResolvesClientCert for CustomClientCertResolver {
    fn resolve(
        &self,
        _acceptable_issuers: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.key.clone()
    }

    fn has_certs(&self) -> bool {
        self.key.is_some()
    }
}
