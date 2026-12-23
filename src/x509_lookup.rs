//! The `x509cert-lookup` SPI behind a TLS-terminating proxy: `--spi-x509cert-lookup--provider=haproxy|apache|nginx|
//! rfc9440` (`services/x509/*ClientCertificateLookup`) read the client certificate chain from request headers instead
//! of the TLS connection (`VertxClientCertificateLookup`, [`crate::tls::client_certificates`]).
//!
//! The lookup is lazy: a request carries its headers in a task-local scope (only when a header provider is
//! configured, so the default costs nothing), and the first caller that wants the chain parses it once.

use std::sync::{Arc, OnceLock};

use crate::config::Config;
use crate::http1::Request;

/// Why a lookup produced no chain, by the Java exception that decides what the caller does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// A `GeneralSecurityException`: the callers log it and carry on as without a certificate (the client authenticator
    /// answers `attempted`).
    Security(String),
    /// A runtime exception (`URLDecoder`'s `IllegalArgumentException`): not caught by the callers.
    Runtime(String),
}

/// `X509ClientCertificateLookup.getCertificateChain`: the DER chain, end entity first; empty for none, `Err` for an
/// exception.
pub type Outcome = Result<Vec<Vec<u8>>, Failure>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    HaProxy,
    Apache,
    Nginx,
    NginxTrusted,
    Rfc9440,
}

/// One provider's resolved options (the factory's `init(Config.Scope)`).
#[derive(Debug, Clone)]
struct Provider {
    kind: Kind,
    client_cert: String,
    chain_prefix: Option<String>,
    chain_header: String,
    chain_length: i32,
    url_encoded: bool,
}

static PROVIDER: OnceLock<Option<Provider>> = OnceLock::new();
static PROXY_TRUSTED_ADDRESSES: OnceLock<bool> = OnceLock::new();

/// Reads the provider's options once the server's configuration is resolved (the factory's `init`).
pub fn install(options: &Config) {
    let _ = PROVIDER.set(resolve(options));
    let _ = PROXY_TRUSTED_ADDRESSES.set(
        options
            .value("proxy-trusted-addresses")
            .is_some_and(|v| !v.is_empty()),
    );
}

fn provider() -> Option<&'static Provider> {
    PROVIDER.get()?.as_ref()
}

fn resolve(options: &Config) -> Option<Provider> {
    let id = options.value("spi-x509cert-lookup--provider")?;
    let scope = |name: &str| options.value(&format!("spi-x509cert-lookup--{id}--{name}"));
    let int = |name: &str, default: i32| {
        scope(name)
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(default)
    };
    let boolean =
        |name: &str, default: bool| scope(name).map_or(default, |v| v.eq_ignore_ascii_case("true"));
    let kind = match id.as_str() {
        "haproxy" => Kind::HaProxy,
        "apache" => Kind::Apache,
        "nginx" if boolean("trust-proxy-verification", false) => Kind::NginxTrusted,
        "nginx" => Kind::Nginx,
        "rfc9440" => Kind::Rfc9440,
        _ => return None,
    };
    Some(if kind == Kind::Rfc9440 {
        Provider {
            kind,
            client_cert: scope("ssl-client-cert").unwrap_or_else(|| "Client-Cert".into()),
            chain_prefix: None,
            chain_header: scope("ssl-cert-chain").unwrap_or_else(|| "Client-Cert-Chain".into()),
            chain_length: int("certificate-chain-length", 1),
            url_encoded: false,
        }
    } else {
        Provider {
            kind,
            client_cert: scope("ssl-client-cert").unwrap_or_default(),
            chain_prefix: scope("ssl-cert-chain-prefix"),
            chain_header: String::new(),
            chain_length: int("certificate-chain-length", 1),
            url_encoded: boolean("cert-is-url-encoded", true),
        }
    })
}

/// A request's headers and the chain parsed from them, once.
pub struct Lookup {
    headers: Vec<(String, String)>,
    trusted: bool,
    outcome: OnceLock<Outcome>,
}

tokio::task_local! {
    static CURRENT: Arc<Lookup>;
}

/// The lookup state of `request`: `None` when no header provider is configured (the TLS chain then stands).
pub fn capture(request: &Request) -> Option<Arc<Lookup>> {
    provider()?;
    // `QuarkusHttpRequest.isProxyTrusted`.
    let trusted = !PROXY_TRUSTED_ADDRESSES.get().copied().unwrap_or(false)
        || request
            .header(crate::hostname::TRUSTED_PROXY_HEADER)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    Some(Arc::new(Lookup {
        headers: request.headers.clone(),
        trusted,
        outcome: OnceLock::new(),
    }))
}

/// Runs `f` with `lookup` as the current request's certificate source.
pub async fn with<F: std::future::Future>(lookup: Option<Arc<Lookup>>, f: F) -> F::Output {
    match lookup {
        Some(lookup) => CURRENT.scope(lookup, f).await,
        None => f.await,
    }
}

/// The current request reads its certificates from headers (a header provider is configured).
pub fn active() -> bool {
    CURRENT.try_with(|_| ()).is_ok()
}

/// The current request's header lookup, `None` outside a request or without a header provider.
pub fn current() -> Option<Outcome> {
    CURRENT
        .try_with(|l| {
            l.outcome
                .get_or_init(|| {
                    provider().map_or(Ok(Vec::new()), |p| chain(p, &l.headers, l.trusted))
                })
                .clone()
        })
        .ok()
}

fn header<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn chain(p: &Provider, headers: &[(String, String)], trusted: bool) -> Outcome {
    // `isProxyTrusted` false: `getCertificateChain` is `null`.
    if !trusted {
        return Ok(Vec::new());
    }
    if p.kind == Kind::Rfc9440 {
        return rfc9440(p, headers);
    }
    let mut chain = Vec::new();
    if let Some(cert) = certificate_from_header(p, headers, &p.client_cert)? {
        build_chain(p, headers, &mut chain, cert)?;
    }
    Ok(chain)
}

/// `AbstractClientCertificateFromHttpHeadersLookup.buildChain`; the plain nginx provider's own override keeps the
/// end entity alone (it rebuilds the chain from the Keycloak truststore, whose roots are not read here).
fn build_chain(
    p: &Provider,
    headers: &[(String, String)],
    chain: &mut Vec<Vec<u8>>,
    cert: Vec<u8>,
) -> Result<(), Failure> {
    chain.push(cert);
    if p.kind == Kind::Nginx {
        return Ok(());
    }
    for i in 0..p.chain_length.max(0) {
        let name = format!("{}_{i}", p.chain_prefix.as_deref().unwrap_or("null"));
        // A `GeneralSecurityException` is logged and skipped; a runtime exception is not caught.
        match certificate_from_header(p, headers, &name) {
            Ok(Some(cert)) => chain.push(cert),
            Ok(None) | Err(Failure::Security(_)) => {}
            Err(runtime) => return Err(runtime),
        }
    }
    Ok(())
}

/// `getCertificateFromHttpHeader` (and `NginxProxyTrusted`'s override).
fn certificate_from_header(
    p: &Provider,
    headers: &[(String, String)],
    name: &str,
) -> Result<Option<Vec<u8>>, Failure> {
    let mut value = header(headers, name).map(str::to_owned);
    // `trimDoubleQuotes`.
    if let Some(v) = &value
        && v.len() > 1
        && v.starts_with('"')
        && v.ends_with('"')
    {
        value = Some(v[1..v.len() - 1].to_owned());
    }
    let Some(value) = value.filter(|v| !v.trim_matches(|c: char| c <= ' ').is_empty()) else {
        return Ok(None);
    };
    let der = decode(p, &value)?;
    if p.kind == Kind::NginxTrusted && header(headers, "ssl-client-verify") != Some("SUCCESS") {
        return Ok(None);
    }
    Ok(Some(der))
}

/// `decodeCertificateFromPem` of each provider.
fn decode(p: &Provider, value: &str) -> Result<Vec<u8>, Failure> {
    let mut pem = value.to_owned();
    if matches!(p.kind, Kind::Nginx | Kind::NginxTrusted) && p.url_encoded {
        pem = url_decode(&pem)?;
    }
    if matches!(p.kind, Kind::Apache | Kind::Nginx) && pem.starts_with(BEGIN_CERT) {
        pem = pem
            .replace(BEGIN_CERT, "")
            .replace(END_CERT, "")
            .replace("\r\n", "")
            .replace('\n', "");
        pem = java_trim(&pem).to_owned();
    }
    pem_to_certificate(&pem)
}

const BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
const END_CERT: &str = "-----END CERTIFICATE-----";

fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// `PemUtilsProvider.decodeCertificate`: `removeBeginEnd`, MIME base64, then the certificate factory.
fn pem_to_certificate(pem: &str) -> Result<Vec<u8>, Failure> {
    let fail = |m: &str| Failure::Security(format!("org.keycloak.common.util.PemException: {m}"));
    let stripped = remove_begin_end(pem);
    let der = mime_base64(&stripped).ok_or_else(|| fail("java.lang.IllegalArgumentException"))?;
    certificate(&der).ok_or_else(|| fail("java.security.cert.CertificateException"))?;
    Ok(der)
}

/// `PemUtilsProvider.removeBeginEnd`: the greedy `-----BEGIN (.*)-----` and `-----END (.*)----` per line.
fn remove_begin_end(pem: &str) -> String {
    use std::sync::LazyLock;
    static BEGIN: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new("-----BEGIN (.*)-----").expect("static"));
    static END: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new("-----END (.*)----").expect("static"));
    let a = BEGIN.replace_all(pem, "");
    let b = END.replace_all(&a, "");
    java_trim(&b.replace("\r\n", "").replace('\n', "")).to_owned()
}

/// `Base64.getMimeDecoder().decode`: characters outside the alphabet are skipped; `None` where Java throws.
fn mime_base64(s: &str) -> Option<Vec<u8>> {
    fn sextet(b: u8) -> Option<u32> {
        Some(match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let src = s.as_bytes();
    let mut out = Vec::new();
    let (mut bits, mut shift, mut sp) = (0u32, 18i32, 0usize);
    while sp < src.len() {
        let b = src[sp];
        sp += 1;
        match sextet(b) {
            Some(v) => {
                bits |= v << shift;
                shift -= 6;
                if shift < 0 {
                    out.extend([(bits >> 16) as u8, (bits >> 8) as u8, bits as u8]);
                    shift = 18;
                    bits = 0;
                }
            }
            None if b == b'=' => {
                let second = if shift == 6 {
                    let eq = src.get(sp) == Some(&b'=');
                    sp += 1;
                    eq
                } else {
                    true
                };
                if (shift == 6 && !second) || shift == 18 {
                    return None;
                }
                break;
            }
            None => {}
        }
    }
    match shift {
        6 => out.push((bits >> 16) as u8),
        0 => out.extend([(bits >> 16) as u8, (bits >> 8) as u8]),
        12 => return None,
        _ => {}
    }
    // The MIME decoder skips whatever follows that is not base64; anything else is an error.
    if src[sp.min(src.len())..]
        .iter()
        .any(|b| sextet(*b).is_some())
    {
        return None;
    }
    Some(out)
}

/// The DER is an X.509 certificate (`CertificateFactory.generateCertificate`).
fn certificate(der: &[u8]) -> Option<()> {
    use crate::crypto::der::Reader;
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, signatureAlgorithm SEQUENCE, signature BIT STRING }
    let body = Reader::new(der).sequence()?;
    let mut parts = Reader::new(body);
    let (tbs_tag, _, tbs) = parts.read()?;
    let (alg_tag, _, _) = parts.read()?;
    let (sig_tag, _, _) = parts.read()?;
    if (tbs_tag, alg_tag, sig_tag) != (0x30, 0x30, 0x03) {
        return None;
    }
    // version (optional), serial, signature, issuer, validity, subject, subjectPublicKeyInfo.
    let mut fields = Reader::new(tbs);
    let mut count = 0;
    while fields.read().is_some() {
        count += 1;
    }
    (count >= 6).then_some(())
}

/// `java.net.URLDecoder.decode(s, UTF_8)`: `+` is a space, `%XX` a byte; a malformed escape throws.
fn url_decode(s: &str) -> Result<String, Failure> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
                let (Some(h), Some(l)) = (hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) else {
                    return Err(Failure::Runtime(if i + 2 >= bytes.len() {
                        "URLDecoder: Incomplete trailing escape (%) pattern".into()
                    } else {
                        "URLDecoder: Illegal hex characters in escape (%) pattern".into()
                    }));
                };
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// `Rfc9440ClientCertificateLookup.getCertificateChain` after the trust check.
fn rfc9440(p: &Provider, headers: &[(String, String)]) -> Outcome {
    let violation = |rfc: &str, section: &str, details: &str| {
        Failure::Security(format!(
            "org.keycloak.services.x509.Rfc9440ClientCertificateLookup$Rfc{rfc}ViolationException: Violation of RFC {rfc} (see section {section}): {details}"
        ))
    };
    let byte_sequence = |value: &str| -> Result<Vec<u8>, Failure> {
        if value.len() < 2 || !value.starts_with(':') || !value.ends_with(':') {
            return Err(violation(
                "8941",
                "3.3.5",
                "value is not encoded as byte sequence",
            ));
        }
        let der = mime_base64(&value[1..value.len() - 1]).ok_or_else(|| {
            violation(
                "9440",
                "2.1",
                "value does not contain base64 encoded content",
            )
        })?;
        certificate(&der).ok_or_else(|| {
            violation(
                "9440",
                "2.1",
                "value does not contain DER encoded certificate",
            )
        })?;
        Ok(der)
    };
    let values = |name: &str| -> Vec<&str> {
        headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    };
    let client = values(&p.client_cert);
    if client.is_empty() {
        return Ok(Vec::new());
    }
    if client.len() > 1 {
        return Err(violation(
            "9440",
            "2.2",
            "client cert header must occur at most once",
        ));
    }
    let mut chain = vec![byte_sequence(client[0])?];
    let mut encoded: Vec<String> = Vec::new();
    for value in values(&p.chain_header) {
        encoded.extend(split_list(value));
    }
    if encoded.len() as i64 > i64::from(p.chain_length) {
        return Err(Failure::Security(format!(
            "java.security.GeneralSecurityException: The amount of certificates in the chain header {} is bigger than the configured limit of {}.",
            encoded.len(),
            p.chain_length
        )));
    }
    for e in &encoded {
        chain.push(byte_sequence(e)?);
    }
    Ok(chain)
}

/// `value.split(",\\s*")`: no comma is the whole value; trailing empty strings are dropped, as `String.split` does.
fn split_list(value: &str) -> Vec<String> {
    if !value.contains(',') {
        return vec![value.to_owned()];
    }
    let mut parts: Vec<String> = Vec::new();
    let mut rest = value;
    while let Some(i) = rest.find(',') {
        parts.push(rest[..i].to_owned());
        // `\s` is ASCII whitespace in Java's default regex.
        rest = rest[i + 1..].trim_start_matches([' ', '\t', '\n', '\x0B', '\x0C', '\r']);
    }
    parts.push(rest.to_owned());
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}
