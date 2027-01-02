//! The wire half of the `ldap` provider: what `LDAPContextManager` and `LDAPOperationManager` do through JNDI's LDAP
//! service provider (`federation/ldap/src/main/java/org/keycloak/storage/ldap/idm/store/ldap/`), carried by the `ldap3`
//! crate. A connection is opened per operation (JNDI's pool is an optimisation, not behaviour), bound with the
//! configured credentials (`authType` `simple`) or anonymously (`none`), and closed afterwards. `ldaps://` URLs and
//! StartTLS (`startTls`) run over rustls; the trust store is the outgoing one (the `TruststoreProvider`) unless
//! `useTruststoreSpi` says `never`, as `LDAPUtil.shouldUseTruststoreSpi` decides.

use std::collections::BTreeMap;
use std::time::Duration;

use ldap3::controls::{MakeCritical, RawControl};
use ldap3::{
    DerefAliases, LdapConnAsync, LdapConnSettings, LdapError, Scope, SearchEntry, SearchOptions,
};

use crate::tracing_provider::{Throwable, start_span_async};

/// The tracers of `LDAPContextManager` and `LDAPOperationManager`'s spans: `startSpan(Class, ...)` names the tracer
/// after the class's full name.
const CONTEXT_MANAGER: &str = "org.keycloak.storage.ldap.idm.store.ldap.LDAPContextManager";
const OPERATION_MANAGER: &str = "org.keycloak.storage.ldap.idm.store.ldap.LDAPOperationManager";

/// How to reach and bind to the directory (`LDAPConfig`'s connection half).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `connectionUrl`, which may name several space-separated URLs tried in order.
    pub urls: Vec<String>,
    /// `bindDn` / `bindCredential` for a `simple` bind; `None` binds anonymously (`authType` `none`).
    pub bind: Option<(String, String)>,
    /// `connectionTimeout` (`com.sun.jndi.ldap.connect.timeout`), milliseconds.
    pub connect_timeout: Option<Duration>,
    /// `readTimeout` (`com.sun.jndi.ldap.read.timeout`), milliseconds.
    pub read_timeout: Option<Duration>,
    /// `startTls`: negotiate TLS on a plain connection (`LDAPContextManager.startTLS`).
    pub start_tls: bool,
    /// `useTruststoreSpi` (`always`, `ldapsOnly`, `never`); `None` when unset.
    pub use_truststore_spi: Option<String>,
    /// `LDAPConfig.getBinaryAttributeNames`: the LDAP attributes of the `user-attribute-ldap-mapper`s with
    /// `is.binary.attribute`, whose values are bytes in the directory and base64 text here.
    pub binary: Vec<String>,
    /// `referral` other than `follow` or `throw`: JNDI then ignores referrals and sends `ManageDsaIT` with a search.
    pub manage_dsa_it: bool,
}

impl Settings {
    fn tls(&self) -> bool {
        self.start_tls || self.urls.join(" ").to_lowercase().contains("ldaps://")
    }

    /// The TLS set-up of an `ldaps` or StartTLS connection (`LDAPUtil.shouldUseTruststoreSpi`): the truststore SPI's
    /// unless `never`, which leaves the JVM's default trust, the system certificate store.
    fn tls_config(&self) -> Result<std::sync::Arc<rustls::ClientConfig>, Failure> {
        if self.use_truststore_spi.as_deref() == Some("never") {
            crate::outgoing::system_client_config()
        } else {
            crate::outgoing::trust().directory_client_config()
        }
        .map_err(Failure::Naming)
    }
}

/// Why an operation failed, in the `javax.naming` exception classes `LDAPServerCapabilitiesManager.getErrorCode`
/// distinguishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// `CommunicationException` caused by a `ConnectException` (refused).
    ConnectionFailed(String),
    /// `CommunicationException` caused by an `UnknownHostException`.
    UnknownHost(String),
    /// `CommunicationException` caused by a `SocketException` (reset).
    SocketReset(String),
    /// Another `CommunicationException` (timeouts, a closed stream).
    Communication(String),
    /// `CommunicationException` caused by an `SSLHandshakeException` (an untrusted certificate, a failed handshake).
    SslHandshake(String),
    /// `AuthenticationException` (result code 49 and friends).
    Authentication(String),
    /// `NameNotFoundException` (result code 32).
    NameNotFound(String),
    /// `InvalidNameException` (result code 34) or an unparsable URL (`MalformedURLException` root).
    MalformedUrl(String),
    /// Any other `NamingException`.
    Naming(String),
}

impl Failure {
    /// The `NamingException` Keycloak's tracing records (`tracing.error(e)`): its class and message.
    fn thrown(&self) -> Throwable {
        let class = match self {
            Failure::ConnectionFailed(_)
            | Failure::UnknownHost(_)
            | Failure::SocketReset(_)
            | Failure::SslHandshake(_)
            | Failure::Communication(_) => "javax.naming.CommunicationException",
            Failure::Authentication(_) => "javax.naming.AuthenticationException",
            Failure::NameNotFound(_) => "javax.naming.NameNotFoundException",
            Failure::MalformedUrl(m) if m.starts_with("[LDAP: error code 34") => {
                "javax.naming.InvalidNameException"
            }
            Failure::MalformedUrl(_) | Failure::Naming(_) => "javax.naming.NamingException",
        };
        Throwable::new(class, self.message())
    }

    /// The failure as Java prints it: the `NamingException`'s `toString()`, then the line of each cause under it,
    /// which a log record shows as `Caused by:` lines. `address` is the `host:port` JNDI names in a
    /// `CommunicationException`. A handshake that StartTLS negotiates (`start_tls`) is wrapped in an
    /// `AuthenticationException` (`LDAPContextManager.startTLS`).
    pub fn java_text(&self, address: &str, start_tls: bool) -> Vec<String> {
        let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
        let root: Vec<String> = match self {
            Failure::ConnectionFailed(_) => {
                vec!["java.net.ConnectException: Connection refused".into()]
            }
            Failure::UnknownHost(_) => {
                vec![format!("java.net.UnknownHostException: {host}")]
            }
            Failure::SslHandshake(_) => self.handshake_causes(host, start_tls),
            _ => Vec::new(),
        };
        let Some(first) = root.first() else {
            return vec![self.thrown().stack_trace.trim_end().to_owned()];
        };
        let top = if start_tls && matches!(self, Failure::SslHandshake(_)) {
            format!(
                "javax.naming.AuthenticationException: Could not negotiate TLS [Root exception is {first}]"
            )
        } else {
            format!("javax.naming.CommunicationException: {address} [Root exception is {first}]")
        };
        std::iter::once(top).chain(root).collect()
    }

    /// A search's failure: JNDI's `NameNotFoundException` names what it could not resolve.
    fn searching(self, base: &str) -> Failure {
        match self {
            Failure::NameNotFound(m) => {
                Failure::NameNotFound(format!("{m}; remaining name '{base}'"))
            }
            other => other,
        }
    }

    /// The JDK's chain for a failed handshake with `host`, its `SSLHandshakeException` first: an untrusted
    /// certificate, an expired one and one that names another host (which StartTLS' own verifier words differently)
    /// read as the JDK words them; another failure keeps the TLS library's words.
    pub fn handshake_causes(&self, host: &str, start_tls: bool) -> Vec<String> {
        const NO_PATH: &str = "sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid \
                               certification path to requested target";
        let message = self.message();
        if let Some(not_after) = expired_at(message) {
            const INVALID: &str = "PKIX path validation failed: java.security.cert.CertPathValidatorException: \
                                   validity check failed";
            return vec![
                format!("javax.net.ssl.SSLHandshakeException: (certificate_expired) {INVALID}"),
                format!("sun.security.validator.ValidatorException: {INVALID}"),
                "java.security.cert.CertPathValidatorException: validity check failed".to_owned(),
                format!(
                    "java.security.cert.CertificateExpiredException: NotAfter: {}",
                    crate::java::date_string(not_after.saturating_mul(1000))
                ),
            ];
        }
        // The truststore's host name verifier, or the TLS library's own check without it.
        if message.contains("PeerUnverified") || message.contains("not valid for name") {
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            let mismatch = if bare.parse::<std::net::IpAddr>().is_ok() {
                format!("No subject alternative names matching IP address {bare} found")
            } else {
                format!("No subject alternative DNS name matching {bare} found.")
            };
            let thrown = if start_tls {
                format!(
                    "javax.net.ssl.SSLPeerUnverifiedException: hostname of the server '{bare}' does not match the \
                     hostname in the server's certificate."
                )
            } else {
                format!("javax.net.ssl.SSLHandshakeException: (certificate_unknown) {mismatch}")
            };
            return vec![
                thrown,
                format!("java.security.cert.CertificateException: {mismatch}"),
            ];
        }
        if !message.contains("UnknownIssuer") {
            return vec![format!(
                "javax.net.ssl.SSLHandshakeException: {}",
                self.message()
            )];
        }
        vec![
            format!(
                "javax.net.ssl.SSLHandshakeException: (certificate_unknown) PKIX path building failed: {NO_PATH}"
            ),
            format!(
                "sun.security.validator.ValidatorException: PKIX path building failed: {NO_PATH}"
            ),
            NO_PATH.to_owned(),
        ]
    }

    /// `LDAPServerCapabilitiesManager.getErrorCode`.
    pub fn error_code(&self) -> &'static str {
        match self {
            // `ConnectException` and `NoRouteToHostException` are `SocketException`s, the last root cause tested.
            Failure::ConnectionFailed(_) => "SocketReset",
            Failure::UnknownHost(_) => "UnknownHost",
            Failure::SocketReset(_) => "SocketReset",
            Failure::SslHandshake(_) => "SSLHandshakeFailed",
            Failure::Communication(_) => "CommunicationError",
            Failure::Authentication(_) => "AuthenticationFailure",
            Failure::NameNotFound(_) => "NameNotFound",
            Failure::MalformedUrl(_) => "MalformedURL",
            Failure::Naming(_) => "NamingError",
        }
    }

    /// `LDAPQuery.getResultList`: a `NameNotFoundException`, `CommunicationException` or `AuthenticationException`
    /// makes the directory unavailable (`StorageUnavailableException`), anything else is a `ModelException`.
    pub fn unavailable(&self) -> bool {
        !matches!(self, Failure::Naming(_) | Failure::MalformedUrl(_))
    }

    /// `paginatedSearchLDAP`'s catch around `initPagination`: a `CommunicationException` or `NameNotFoundException`
    /// while the connection opens ends the paged search with no entries; anything else is thrown.
    pub fn ends_paged_search(&self) -> bool {
        matches!(
            self,
            Failure::ConnectionFailed(_)
                | Failure::UnknownHost(_)
                | Failure::SocketReset(_)
                | Failure::SslHandshake(_)
                | Failure::Communication(_)
                | Failure::NameNotFound(_)
        )
    }

    pub fn message(&self) -> &str {
        match self {
            Failure::ConnectionFailed(m)
            | Failure::UnknownHost(m)
            | Failure::SocketReset(m)
            | Failure::SslHandshake(m)
            | Failure::Communication(m)
            | Failure::Authentication(m)
            | Failure::NameNotFound(m)
            | Failure::MalformedUrl(m)
            | Failure::Naming(m) => m,
        }
    }
}

/// A TLS failure rustls reports through `io::Error`: the certificate was not accepted or the handshake was refused.
fn is_handshake_failure(e: &std::io::Error) -> bool {
    let text = e.to_string().to_lowercase();
    text.contains("invalid peer certificate")
        || text.contains("received fatal alert")
        || text.contains("handshake")
        || text.contains("tls")
        || text.contains("certificate")
}

/// The `notAfter` (seconds) of the expired certificate a handshake was refused for, from rustls' words.
fn expired_at(message: &str) -> Option<i64> {
    let (_, rest) = message.split_once("certificate is not valid after ")?;
    rest.split_once(' ')?.0.parse().ok()
}

fn classify(e: LdapError) -> Failure {
    use std::io::ErrorKind;
    match e {
        LdapError::Io { source } => match source.kind() {
            ErrorKind::ConnectionRefused => {
                Failure::ConnectionFailed(format!("Connection refused: {source}"))
            }
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe => {
                Failure::SocketReset(source.to_string())
            }
            _ if is_handshake_failure(&source) => {
                Failure::SslHandshake(format!("PKIX path building failed: {source}"))
            }
            _ if source.to_string().contains("failed to lookup address")
                || source.to_string().contains("nodename nor servname")
                || source.to_string().contains("Name or service not known") =>
            {
                Failure::UnknownHost(source.to_string())
            }
            _ => Failure::Communication(source.to_string()),
        },
        LdapError::Timeout { elapsed } => {
            Failure::Communication(format!("connect timed out: {elapsed}"))
        }
        LdapError::UrlParsing { source } => Failure::MalformedUrl(source.to_string()),
        LdapError::UnknownScheme(s) => Failure::MalformedUrl(format!("Not an LDAP URL: {s}")),
        LdapError::LdapResult { result } => match result.rc {
            7 | 8 | 13 | 48 | 49 | 50 => Failure::Authentication(format!(
                "[LDAP: error code {} - {}]",
                result.rc, result.text
            )),
            32 => Failure::NameNotFound(format!("[LDAP: error code 32 - {}]", result.text)),
            34 => Failure::MalformedUrl(format!("[LDAP: error code 34 - {}]", result.text)),
            51..=53 => Failure::Communication(format!(
                "[LDAP: error code {} - {}]",
                result.rc, result.text
            )),
            rc => Failure::Naming(format!("[LDAP: error code {rc} - {}]", result.text)),
        },
        LdapError::EndOfStream | LdapError::ResultRecv { .. } | LdapError::OpSend { .. } => {
            Failure::Communication("connection closed".into())
        }
        other => Failure::Naming(other.to_string()),
    }
}

/// `LDAPOperationManager.execute(operation, context, ...)`: the operation's work in its span, with the context's
/// `java.naming.provider.url` and the `LdapOperation`'s `toString()` as it reads before the work runs (a search's
/// `resultSize` is still 0).
fn execute<'a, T: Send + 'a, F: std::future::Future<Output = Result<T, Failure>> + Send + 'a>(
    provider_url: String,
    operation: String,
    work: impl FnOnce() -> F + Send + 'a,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, Failure>> + Send + 'a>> {
    start_span_async(
        OPERATION_MANAGER,
        "execute",
        vec![
            ("java.naming.provider.url", provider_url),
            ("operation", operation),
        ],
        work,
        |r| r.as_ref().err().map(Failure::thrown),
    )
}

/// An open, bound connection (`LDAPContextManager.getLdapContext`).
pub struct Connection {
    ldap: ldap3::Ldap,
    read_timeout: Option<Duration>,
    /// The context's `java.naming.provider.url`: the configured `connectionUrl`.
    provider_url: String,
    /// `Settings::binary`.
    binary: Vec<String>,
    /// `Settings::manage_dsa_it`.
    manage_dsa_it: bool,
}

/// `LDAPContextManager.createLdapContext`: the first URL that connects, then the bind, in its span.
pub async fn connect(settings: &Settings) -> Result<Connection, Failure> {
    start_span_async(
        CONTEXT_MANAGER,
        "createLdapContext",
        Vec::new(),
        move || {
            connect_as(
                settings,
                settings
                    .bind
                    .as_ref()
                    .map(|(d, p)| (d.as_str(), p.as_str())),
            )
        },
        |r| r.as_ref().err().map(Failure::thrown),
    )
    .await
}

async fn connect_as(
    settings: &Settings,
    bind: Option<(&str, &str)>,
) -> Result<Connection, Failure> {
    let mut last = Failure::MalformedUrl("Invalid URL: empty connection URL".into());
    for url in &settings.urls {
        let mut conn_settings = LdapConnSettings::new();
        if let Some(t) = settings.connect_timeout {
            conn_settings = conn_settings.set_conn_timeout(t);
        }
        if settings.start_tls {
            conn_settings = conn_settings.set_starttls(true);
        }
        if settings.tls() {
            conn_settings = conn_settings.set_config(settings.tls_config()?);
        }
        match LdapConnAsync::with_settings(conn_settings, url).await {
            Ok((conn, ldap)) => {
                ldap3::drive!(conn);
                let mut c = Connection {
                    ldap,
                    read_timeout: settings.read_timeout,
                    provider_url: settings.urls.join(" "),
                    binary: settings.binary.clone(),
                    manage_dsa_it: settings.manage_dsa_it,
                };
                if let Some((dn, password)) = bind {
                    c.timed();
                    let bound = c
                        .ldap
                        .simple_bind(dn, password)
                        .await
                        .and_then(|r| r.success());
                    if let Err(e) = bound {
                        let _ = c.ldap.unbind().await;
                        return Err(classify(e));
                    }
                }
                if settings.start_tls && bind.is_none() {
                    // `startTLS` re-sets the environment's authentication to `none`, and JNDI then binds
                    // anonymously, which a directory without anonymous access refuses.
                    c.timed();
                    let bound = c.ldap.simple_bind("", "").await.and_then(|r| r.success());
                    if let Err(e) = bound {
                        let _ = c.ldap.unbind().await;
                        return Err(classify(e));
                    }
                }
                if settings.start_tls {
                    // `LDAPContextManager.startTLS` ends with `ldapContext.lookup("")`, which fails when the
                    // directory refuses the (anonymous) connection.
                    c.timed();
                    let looked = c
                        .ldap
                        .search("", Scope::Base, "(objectClass=*)", Vec::<String>::new())
                        .await
                        .and_then(|r| r.success());
                    if let Err(e) = looked {
                        let _ = c.ldap.unbind().await;
                        return Err(classify(e));
                    }
                }
                return Ok(c);
            }
            Err(e) => {
                last = classify(e);
                if settings.start_tls && matches!(last, Failure::SslHandshake(_)) {
                    log_negotiation_failure(&last, url);
                }
                if settings.start_tls && !matches!(last, Failure::SslHandshake(_)) {
                    // `startTLS` wraps every failure of the negotiation in an `AuthenticationException`.
                    if let Failure::Communication(m) | Failure::Naming(m) = &last {
                        last = Failure::Authentication(format!("Could not negotiate TLS: {m}"));
                    }
                }
            }
        }
    }
    Err(last)
}

/// `LDAPContextManager.startTLS`: `logger.error("Could not negotiate TLS", e)`.
fn log_negotiation_failure(e: &Failure, url: &str) {
    let authority = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = authority.split('/').next().unwrap_or_default();
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => host,
        _ => authority,
    };
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.storage.ldap.idm.store.ldap.LDAPContextManager",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!(
            "Could not negotiate TLS: {}",
            e.handshake_causes(host, true).join("\nCaused by: ")
        ),
    });
}

/// One entry of a search result (`LDAPObject` before mapping): its DN and attributes, names compared ignoring case.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    pub dn: String,
    /// Lower-cased attribute name to its values.
    pub attributes: BTreeMap<String, Vec<String>>,
}

impl Entry {
    pub fn values(&self, name: &str) -> Option<&[String]> {
        self.attributes.get(&name.to_lowercase()).map(Vec::as_slice)
    }

    /// `LDAPObject.getAttributeAsString`: the first value.
    pub fn first(&self, name: &str) -> Option<&str> {
        self.values(name)
            .and_then(|v| v.first())
            .map(String::as_str)
    }
}

fn scope_of(scope: i32) -> Scope {
    match scope {
        0 => Scope::Base,
        1 => Scope::OneLevel,
        _ => Scope::Subtree,
    }
}

/// `LDAPIdentityStore.populateAttributedType`: the entry with its attribute names lower-cased and string values
/// `trim()`med. The values of a `binary` attribute (the context's `java.naming.ldap.attributes.binary`, matched
/// ignoring case) are bytes, whatever they hold, and are kept as their base64 text (`Base64.getEncoder`); a non-UTF-8
/// value of any other attribute is not text and is left out.
fn entry_of(e: ldap3::ResultEntry, binary: &[String]) -> Entry {
    use base64::Engine;
    let e = SearchEntry::construct(e);
    let is_binary = |k: &str| binary.iter().any(|b| b.eq_ignore_ascii_case(k));
    let encode = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
    let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in e.attrs {
        if is_binary(&k) {
            attributes
                .entry(k.to_lowercase())
                .or_default()
                .extend(v.iter().map(|v| encode(v.as_bytes())));
        } else {
            attributes
                .entry(k.to_lowercase())
                .or_default()
                .extend(v.into_iter().map(|v| java_trim(&v).to_owned()));
        }
    }
    for (k, v) in e.bin_attrs {
        if is_binary(&k) {
            attributes
                .entry(k.to_lowercase())
                .or_default()
                .extend(v.iter().map(|v| encode(v)));
        }
    }
    Entry {
        dn: e.dn,
        attributes,
    }
}

/// `LDAPIdentityStore.createBinaryBasicAttribute`: the value of a binary attribute is base64 text
/// (`Base64.getMimeDecoder`, which skips characters outside the alphabet), written as the bytes it decodes to; a value
/// that does not decode is dropped (upstream logs a warning and ignores the update).
fn binary_value(value: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine;
    let clean: Vec<u8> = value
        .iter()
        .copied()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        .collect();
    base64::engine::general_purpose::STANDARD.decode(clean).ok()
}

impl Connection {
    fn timed(&mut self) {
        if let Some(t) = self.read_timeout {
            self.ldap.with_timeout(t);
        }
    }

    /// The next search as JNDI sends it: aliases always dereferenced, `ManageDsaIT` while referrals are ignored, then
    /// `paged`.
    fn search_request(&mut self, paged: Option<RawControl>) -> &mut ldap3::Ldap {
        let mut controls = Vec::with_capacity(2);
        if self.manage_dsa_it {
            controls.push(ldap3::controls::ManageDsaIt.into());
        }
        controls.extend(paged);
        self.ldap
            .with_search_options(SearchOptions::new().deref(DerefAliases::Always))
            .with_controls(controls)
    }

    /// `LDAPOperationManager.search` (or `lookupById`, as `operation` names it), in its `execute` span.
    pub async fn search(
        &mut self,
        base: &str,
        scope: i32,
        filter: &str,
        attributes: &[String],
        operation: String,
    ) -> Result<Vec<Entry>, Failure> {
        let url = self.provider_url.clone();
        execute(url, operation, move || {
            self.search_entries(base, scope, filter, attributes)
        })
        .await
    }

    async fn search_entries(
        &mut self,
        base: &str,
        scope: i32,
        filter: &str,
        attributes: &[String],
    ) -> Result<Vec<Entry>, Failure> {
        self.timed();
        let (entries, _) = self
            .search_request(None)
            .search(base, scope_of(scope), filter, attributes.to_vec())
            .await
            .and_then(|r| r.success())
            .map_err(|e| classify(e).searching(base))?;
        Ok(entries
            .into_iter()
            .map(|e| entry_of(e, &self.binary))
            .collect())
    }

    /// One page of a paged search (`LDAPOperationManager.search` with `PagedResultsControl`, RFC 2696): up to `size`
    /// entries after `cookie` (empty for the first page), and the cookie of the next page (empty when this was the
    /// last: `PaginationContext.hasNextPage`).
    #[allow(clippy::too_many_arguments)]
    pub async fn search_page(
        &mut self,
        base: &str,
        scope: i32,
        filter: &str,
        attributes: &[String],
        size: i32,
        cookie: Vec<u8>,
        operation: String,
    ) -> Result<(Vec<Entry>, Vec<u8>), Failure> {
        let url = self.provider_url.clone();
        let binary = self.binary.clone();
        execute(url, operation, move || async move {
            self.timed();
            let paged = ldap3::controls::PagedResults { size, cookie };
            let (entries, result) = self
                .search_request(Some(paged.critical().into()))
                .search(base, scope_of(scope), filter, attributes.to_vec())
                .await
                .and_then(|r| r.success())
                .map_err(|e| classify(e).searching(base))?;
            let next = result
                .ctrls
                .iter()
                .find_map(|c| match c {
                    ldap3::controls::Control(
                        Some(ldap3::controls::ControlType::PagedResults),
                        raw,
                    ) => Some(raw.parse::<ldap3::controls::PagedResults>().cookie),
                    _ => None,
                })
                .unwrap_or_default();
            Ok((
                entries.into_iter().map(|e| entry_of(e, &binary)).collect(),
                next,
            ))
        })
        .await
    }

    /// `LDAPOperationManager.createSubContext`: the entry added, then its `uuid_attribute` read back (a base search
    /// of the new entry); `Ok(None)` when the entry has no such attribute ("Could not retrieve identifier").
    pub async fn add(
        &mut self,
        dn: &str,
        attributes: Vec<(String, Vec<String>)>,
        uuid_attribute: &str,
    ) -> Result<Option<String>, Failure> {
        let binary = self.binary.clone();
        let attrs: Vec<(Vec<u8>, std::collections::HashSet<Vec<u8>>)> = attributes
            .into_iter()
            .map(|(n, v)| {
                let values = if binary.contains(&n) {
                    v.iter()
                        .filter_map(|v| binary_value(v.as_bytes()))
                        .collect()
                } else {
                    v.into_iter().map(String::into_bytes).collect()
                };
                (n.into_bytes(), values)
            })
            .collect();
        let operation = format!(
            "LdapOperation: create\n dn: {dn}\n attributesSize: {}",
            attrs.len()
        );
        let url = self.provider_url.clone();
        execute(url, operation, move || async move {
            self.timed();
            self.ldap
                .add(dn, attrs)
                .await
                .and_then(|r| r.success())
                .map_err(classify)?;
            let found = self
                .search_entries(dn, 0, "(objectclass=*)", &[uuid_attribute.to_owned()])
                .await?;
            Ok(found
                .first()
                .and_then(|e| e.first(uuid_attribute))
                .map(str::to_owned))
        })
        .await
    }

    /// `LDAPOperationManager.removeEntry`.
    pub async fn delete(&mut self, dn: &str) -> Result<(), Failure> {
        let url = self.provider_url.clone();
        execute(
            url,
            format!("LdapOperation: remove\n dn: {dn}"),
            move || async move {
                self.timed();
                self.ldap
                    .delete(dn)
                    .await
                    .and_then(|r| r.success())
                    .map(|_| ())
                    .map_err(classify)
            },
        )
        .await
    }

    /// `LDAPOperationManager.modifyAttributes` with one `REPLACE_ATTRIBUTE` item per attribute, values as bytes (no
    /// values removes it). `ldap3` carries a modification's values in a set, so the first value is the replace and
    /// each further one an add of its own, keeping the values in order as JNDI's ordered attribute sends them.
    pub async fn replace(
        &mut self,
        dn: &str,
        attributes: Vec<(String, Vec<Vec<u8>>)>,
    ) -> Result<(), Failure> {
        let operation = format!(
            "LdapOperation: modify\n dn: {dn}\n modificationsSize: {}",
            attributes.len()
        );
        let mut mods: Vec<ldap3::Mod<Vec<u8>>> = Vec::new();
        for (n, v) in attributes {
            // A binary attribute's values are base64 text (`createBinaryBasicAttribute`).
            let v: Vec<Vec<u8>> = if self.binary.contains(&n) {
                v.iter().filter_map(|v| binary_value(v)).collect()
            } else {
                v
            };
            let name = n.into_bytes();
            let mut values = v.into_iter();
            mods.push(ldap3::Mod::Replace(
                name.clone(),
                values.next().into_iter().collect(),
            ));
            for value in values {
                mods.push(ldap3::Mod::Add(name.clone(), [value].into_iter().collect()));
            }
        }
        let url = self.provider_url.clone();
        execute(url, operation, move || async move {
            self.timed();
            self.ldap
                .modify(dn, mods)
                .await
                .and_then(|r| r.success())
                .map(|_| ())
                .map_err(classify)
        })
        .await
    }

    /// `LDAPIdentityStore.addMemberToGroup`: one `ADD_ATTRIBUTE` of `value` to `attribute`; a value the entry holds
    /// already (result code 20, `AttributeInUseException`) is no error.
    pub async fn add_value(
        &mut self,
        dn: &str,
        attribute: &str,
        value: &str,
    ) -> Result<(), Failure> {
        let operation = format!("LdapOperation: modify\n dn: {dn}\n modificationsSize: 1");
        let mods = vec![ldap3::Mod::Add(
            attribute.as_bytes().to_vec(),
            [value.as_bytes().to_vec()].into_iter().collect(),
        )];
        let url = self.provider_url.clone();
        execute(url, operation, move || async move {
            self.timed();
            match self.ldap.modify(dn, mods).await {
                Ok(r) if r.rc == 20 => Ok(()),
                Ok(r) => r.success().map(|_| ()).map_err(classify),
                Err(e) => Err(classify(e)),
            }
        })
        .await
    }

    /// `LDAPIdentityStore.removeMemberFromGroup`: one `REMOVE_ATTRIBUTE` of `value` from `attribute`; a value the
    /// entry does not hold (result code 16, `NoSuchAttributeException`) is no error; when removing the last member
    /// violates the schema (code 65), the same modify also adds the empty membership placeholder.
    pub async fn remove_value(
        &mut self,
        dn: &str,
        attribute: &str,
        value: &str,
        placeholder: &str,
    ) -> Result<(), Failure> {
        let operation = format!("LdapOperation: modify\n dn: {dn}\n modificationsSize: 1");
        let name = attribute.as_bytes().to_vec();
        let removal = ldap3::Mod::Delete(
            name.clone(),
            [value.as_bytes().to_vec()].into_iter().collect(),
        );
        let refill = ldap3::Mod::Add(
            name,
            [placeholder.as_bytes().to_vec()].into_iter().collect(),
        );
        let url = self.provider_url.clone();
        execute(url, operation, move || async move {
            self.timed();
            match self.ldap.modify(dn, vec![removal.clone()]).await {
                Ok(r) if r.rc == 16 => Ok(()),
                Ok(r) if r.rc == 65 => self
                    .ldap
                    .modify(dn, vec![removal, refill])
                    .await
                    .and_then(|r| r.success())
                    .map(|_| ())
                    .map_err(classify),
                Ok(r) => r.success().map(|_| ()).map_err(classify),
                Err(e) => Err(classify(e)),
            }
        })
        .await
    }

    /// `LdapContext.rename` within the same parent (JNDI's `java.naming.ldap.deleteRDN` default: the old RDN value
    /// goes): the entry `dn` gets the RDN `new_rdn`. `Ok(false)` when an entry already holds the new name (result
    /// code 68, `NameAlreadyBoundException`).
    pub async fn rename(&mut self, dn: &str, new_rdn: &str) -> Result<bool, Failure> {
        let new_dn = match dn.split_once(',') {
            Some((_, parent)) => format!("{new_rdn},{parent}"),
            None => new_rdn.to_owned(),
        };
        let operation = format!("LdapOperation: renameEntry\n oldDn: {dn}\n newDn: {new_dn}");
        let url = self.provider_url.clone();
        execute(url, operation, move || async move {
            self.timed();
            match self.ldap.modifydn(dn, new_rdn, true, None).await {
                Ok(r) if r.rc == 68 => Ok(false),
                Ok(r) => r.success().map(|_| true).map_err(classify),
                Err(e) => Err(classify(e)),
            }
        })
        .await
    }

    /// `LDAPOperationManager.passwordModifyExtended` (RFC 3062): the user's DN and the new password.
    /// Keycloak's operation is a lambda, whose `toString()` is the JVM's `<class>$$Lambda/0x<address>@<hash>`: the
    /// span reads the class part only.
    pub async fn password_modify(&mut self, dn: &str, password: &str) -> Result<(), Failure> {
        let operation = format!("{OPERATION_MANAGER}$$Lambda");
        let url = self.provider_url.clone();
        execute(url, operation, move || async move {
            self.timed();
            self.ldap
                .extended(ldap3::exop::PasswordModify {
                    user_id: Some(dn),
                    old_pass: None,
                    new_pass: Some(password),
                })
                .await
                .and_then(|r| r.success())
                .map(|_| ())
                .map_err(classify)
        })
        .await
    }

    /// An anonymous simple bind on the open connection (`LdapContext.reconnect(null)`).
    pub async fn anonymous_bind(&mut self) -> Result<(), Failure> {
        self.timed();
        self.ldap
            .simple_bind("", "")
            .await
            .and_then(|r| r.success())
            .map(|_| ())
            .map_err(classify)
    }

    pub async fn close(mut self) {
        let _ = self.ldap.unbind().await;
    }
}

/// `LDAPOperationManager.authenticate`: a fresh connection bound as `dn` with `password`; an empty password fails
/// without asking the directory ("Empty password used").
/// The bind runs in `LDAPOperationManager.authenticate`'s span (no `createLdapContext` one: Keycloak opens its own
/// `InitialLdapContext`); the empty password fails before it.
pub async fn authenticate(settings: &Settings, dn: &str, password: &str) -> Result<(), Failure> {
    if password.is_empty() {
        return Err(Failure::Authentication("Empty password used".into()));
    }
    start_span_async(
        OPERATION_MANAGER,
        "authenticate",
        Vec::new(),
        move || async move {
            let c = connect_as(settings, Some((dn, password))).await?;
            c.close().await;
            Ok(())
        },
        |r| r.as_ref().err().map(Failure::thrown),
    )
    .await
}

/// RFC 4515 value escaping (`EscapeStrategy.DEFAULT`): `\`, `*`, `(`, `)` and NUL become `\XX`.
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

/// `String.trim()`: every leading and trailing character up to U+0020.
pub fn java_trim(value: &str) -> &str {
    value.trim_matches(|c: char| c <= ' ')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sun.security.util.HostnameChecker` words a DNS name and an IP address differently; no oracle reaches a
    /// directory under the address keyclaw dials, so the IP form is pinned here.
    #[test]
    fn a_name_mismatch_reads_as_the_jdk_words_it() {
        let e = Failure::SslHandshake("certificate not valid for name \"x\"".into());
        assert_eq!(
            e.handshake_causes("ldap.example.org", false)[1],
            "java.security.cert.CertificateException: No subject alternative DNS name matching ldap.example.org found."
        );
        assert_eq!(
            e.handshake_causes("127.0.0.1", false)[1],
            "java.security.cert.CertificateException: No subject alternative names matching IP address 127.0.0.1 found"
        );
    }

    /// Without the truststore SPI a directory is checked against the system's trust roots that may issue.
    #[test]
    fn never_checks_against_the_system_roots_that_may_issue() {
        // The roots are read once per process, so the connections run in one of their own.
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--ignored",
                "ldap::directory::tests::never_child",
            ])
            .env(
                "SSL_CERT_FILE",
                crate::trust_anchors::tests::fixture("trust.pem"),
            )
            .env_remove("SSL_CERT_DIR")
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success() && out.contains("1 passed"), "{out}");
    }

    #[tokio::test]
    #[ignore = "run by never_checks_against_the_system_roots_that_may_issue"]
    async fn never_child() {
        for (name, taken) in [
            ("by_ca.pem", true),
            ("pinned.pem", true),
            ("by_notca.pem", false),
            ("by_pinned.pem", false),
        ] {
            let (port, server) = crate::trust_anchors::tests::tls_server(name, Vec::new(), 0);
            let settings = Settings {
                urls: vec![format!("ldaps://localhost:{port}")],
                bind: None,
                connect_timeout: Some(Duration::from_secs(10)),
                read_timeout: None,
                start_tls: false,
                use_truststore_spi: Some("never".into()),
                binary: Vec::new(),
                manage_dsa_it: false,
            };
            // The server closes after the handshake.
            let _ = connect(&settings).await;
            assert_eq!(server.join().unwrap(), taken, "{name}");
        }
    }
}
