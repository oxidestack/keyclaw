//! Keycloak's `EmailSenderProvider`: `DefaultEmailSenderProvider`
//! (`services/src/main/java/org/keycloak/email/DefaultEmailSenderProvider.java`) with its three authenticators
//! (`DefaultEmailAuthenticator`, `PasswordAuthEmailAuthenticator`, `TokenAuthEmailAuthenticator`). Given a realm's
//! `smtpServer` map it sends one message over SMTP as Jakarta Mail 2.1.1 / Angus Mail 2.0.4 do: the message bytes are
//! built by [`mime`], the SMTP conversation runs on [`smtp`] (the connection, `EHLO` with its `HELO` fallback,
//! `STARTTLS`, the `timeout` and `writeTimeout` socket timeouts, `LOGIN`, `PLAIN`, `DIGEST-MD5`, `NTLM` and `XOAUTH2`)
//! with the commands Angus's `SMTPTransport` sends (`MAIL FROM:<..>` with ` SMTPUTF8` under `allowutf8`, one
//! `RCPT TO`, `DATA`, `QUIT`).

pub mod event;
pub mod mime;
pub mod smtp;
pub mod templates;

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use smtp::{Connection as SmtpConnection, Mechanism, Timeouts};

/// `EmailException.getMessage()` for every failure while talking to the server
/// (`DefaultEmailSenderProvider.send`, `:98`).
pub const SEND_FAILED: &str = "Error when attempting to send the email to the server. More information is available in the server log.";

/// What `send` and `validate` fail with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// An `EmailException` with its message.
    Email(String),
    /// A runtime exception that escapes the provider (Keycloak's own callers answer it as a server error).
    Unexpected(String),
}

impl Error {
    pub fn message(&self) -> &str {
        match self {
            Error::Email(m) | Error::Unexpected(m) => m,
        }
    }
}

/// A Java exception and its causes as the log prints them, outermost first: each entry is one throwable's
/// `toString()` (a `MessagingException`'s includes its `nested exception is:` lines), the log writes the first after
/// the message and the others as `Caused by:` lines.
pub type Chain = Vec<String>;

/// A failed [`send_traced`]: what [`send`] fails with, and the exception the provider threw it for as its cause, when
/// it has one (`DefaultEmailSenderProvider.send` wraps what it caught in the [`SEND_FAILED`] `EmailException`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub error: Error,
    pub cause: Option<Chain>,
}

/// The chain as the log prints it after a record's message: `<toString>` and a `Caused by: <toString>` line per cause.
pub fn chain_text(chain: &[String]) -> String {
    chain.join("\nCaused by: ")
}

/// What a caller's log prints for a failed [`send_traced`]: the `EmailException` `toString()` and the cause chain as
/// `Caused by:` lines (`logger.error(msg, e)`).
pub fn failure_text(failure: &Failure) -> String {
    let head = match &failure.error {
        Error::Email(m) => format!("{EMAIL_EXCEPTION}: {m}"),
        Error::Unexpected(m) => m.clone(),
    };
    match &failure.cause {
        Some(cause) => format!("{head}\nCaused by: {}", chain_text(cause)),
        None => head,
    }
}

const EMAIL_EXCEPTION: &str = "org.keycloak.email.EmailException";

/// `new EmailException(message, cause)`.
/// A vault read's failure as `AbstractVaultProvider` rethrows it: `RuntimeException(e)`, `e` the thrown text.
fn runtime_exception(thrown: &str) -> String {
    format!("java.lang.RuntimeException: {thrown}")
}

fn email_exception(message: &str, cause: Chain) -> Chain {
    let mut chain = vec![format!("{EMAIL_EXCEPTION}: {message}")];
    chain.extend(cause);
    chain
}

/// Angus Mail's `MailConnectException` for a socket that did not connect (`SocketFetcher` → `SocketConnectException`),
/// its `toString()` carrying the nested exception, which is also its cause.
fn mail_connect(host: &str, port: u16, timeout: i32, cause: String) -> Chain {
    vec![
        format!(
            "org.eclipse.angus.mail.util.MailConnectException: Couldn't connect to host, port: {host}, {port}; timeout {timeout};\n  nested exception is:\n\t{cause}"
        ),
        cause,
    ]
}

/// The exception chain JSSE throws for a failed handshake, wrapped as Angus Mail's `SocketFetcher` wraps it: an `ssl`
/// server's socket fails to connect (`Could not connect to SMTP host: <host>, port: <port>;`), a `STARTTLS` upgrade
/// fails to convert (`Could not convert socket to TLS;`); the wrapper's text names the first cause as nested
/// (`sun.security...` class names and texts are the oracle's, JDK 21).
fn tls_failure(fault: &smtp::TlsFault, host: &str, port: u16, implicit: bool) -> Chain {
    use rustls::CertificateError as C;
    const SSL: &str = "javax.net.ssl.SSLHandshakeException";
    const PKIX_BUILD: &str = "PKIX path building failed: sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target";
    const NO_PATH: &str = "sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target";
    let causes: Vec<String> = match fault {
        smtp::TlsFault::Certificate(C::UnknownIssuer) => vec![
            format!("{SSL}: (certificate_unknown) {PKIX_BUILD}"),
            format!("sun.security.validator.ValidatorException: {PKIX_BUILD}"),
            NO_PATH.to_owned(),
        ],
        smtp::TlsFault::Certificate(expired @ (C::Expired | C::ExpiredContext { .. })) => {
            const VALIDATION: &str = "PKIX path validation failed: java.security.cert.CertPathValidatorException: validity check failed";
            let mut chain = vec![
                format!("{SSL}: (certificate_expired) {VALIDATION}"),
                format!("sun.security.validator.ValidatorException: {VALIDATION}"),
                "java.security.cert.CertPathValidatorException: validity check failed".to_owned(),
            ];
            if let C::ExpiredContext { not_after, .. } = expired {
                chain.push(format!(
                    "java.security.cert.CertificateExpiredException: NotAfter: {}",
                    java_date(not_after.as_secs() as i64)
                ));
            }
            chain
        }
        smtp::TlsFault::Certificate(early @ (C::NotValidYet | C::NotValidYetContext { .. })) => {
            const VALIDATION: &str = "PKIX path validation failed: java.security.cert.CertPathValidatorException: validity check failed";
            let mut chain = vec![
                format!("{SSL}: (bad_certificate) {VALIDATION}"),
                format!("sun.security.validator.ValidatorException: {VALIDATION}"),
                "java.security.cert.CertPathValidatorException: validity check failed".to_owned(),
            ];
            if let C::NotValidYetContext { not_before, .. } = early {
                chain.push(format!(
                    "java.security.cert.CertificateNotYetValidException: NotBefore: {}",
                    java_date(not_before.as_secs() as i64)
                ));
            }
            chain
        }
        smtp::TlsFault::Certificate(C::NotValidForName | C::NotValidForNameContext { .. }) => {
            // `HostnameChecker`: an IP address is matched against IP subject alternative names.
            let text = if host.parse::<std::net::IpAddr>().is_ok() {
                format!("No subject alternative names matching IP address {host} found")
            } else {
                format!("No subject alternative DNS name matching {host} found")
            };
            vec![
                format!("{SSL}: (certificate_unknown) {text}."),
                format!("java.security.cert.CertificateException: {text}."),
            ]
        }
        smtp::TlsFault::NotTls => {
            vec!["javax.net.ssl.SSLException: Unsupported or unrecognized SSL message".to_owned()]
        }
        smtp::TlsFault::Terminated => vec![
            format!("{SSL}: Remote host terminated the handshake"),
            "java.io.EOFException: SSL peer shut down incorrectly".to_owned(),
        ],
        smtp::TlsFault::Certificate(other) => vec![format!("{SSL}: (bad_certificate) {other:?}")],
        smtp::TlsFault::Other(text) => vec![format!("{SSL}: {text}")],
    };
    let head = if implicit {
        format!("{MESSAGING}: Could not connect to SMTP host: {host}, port: {port};")
    } else {
        format!("{MESSAGING}: Could not convert socket to TLS;")
    };
    let mut chain = vec![format!("{head}\n  nested exception is:\n\t{}", causes[0])];
    chain.extend(causes);
    chain
}

/// `java.util.Date.toString()` in the oracle's `GMT` zone.
fn java_date(secs: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let c = crate::crypto::civil(secs);
    format!(
        "{} {} {:02} {:02}:{:02}:{:02} GMT {}",
        DAYS[secs.div_euclid(86_400).rem_euclid(7) as usize],
        MONTHS[(c.month - 1) as usize],
        c.day,
        c.hour,
        c.minute,
        c.second,
        c.year
    )
}

/// Where in the session a failure came, for the exception Angus Mail throws for it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// `EHLO` / `HELO` (the greeting is told apart by [`smtp::Error::Greeting`]).
    Hello,
    Auth,
    MailFrom,
    RcptTo,
    Data,
    Message,
}

const ANGUS: &str = "org.eclipse.angus.mail.smtp";
const MESSAGING: &str = "jakarta.mail.MessagingException";

/// A failed read or write on the open connection: `SMTPTransport.readServerResponse`'s `MessagingException` around the
/// `IOException` (a read timeout is `SocketTimeoutException: Read timed out`).
fn network_failure(e: &std::io::Error) -> Chain {
    use std::io::ErrorKind;
    let inner = match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            "java.net.SocketTimeoutException: Read timed out".to_owned()
        }
        ErrorKind::ConnectionReset => "java.net.SocketException: Connection reset".to_owned(),
        ErrorKind::BrokenPipe => "java.net.SocketException: Broken pipe".to_owned(),
        _ => java_socket_error(e),
    };
    vec![
        format!("{MESSAGING}: Exception reading response;\n  nested exception is:\n\t{inner}"),
        inner,
    ]
}

/// The exception chain Angus Mail throws for a failure of the open session at `step`, as its `toString`s print it.
/// The server's own text is `lastServerResponse`: the reply as sent and a newline (`[EOF]` for a closed connection).
fn session_failure(e: &smtp::Error, step: Step, host: &str, port: u16) -> Chain {
    let inner = match e {
        smtp::Error::Greeting(inner) => inner,
        e => e,
    };
    if let smtp::Error::Network(io) = inner {
        let reading = network_failure(io);
        return if step == Step::Auth {
            // `AuthenticationFailedException` wraps the `MessagingException` (empty message, nested text only).
            let mut chain = vec![format!(
                "jakarta.mail.AuthenticationFailedException: ;\n  nested exception is:\n\t{}",
                reading[0]
            )];
            chain.extend(reading);
            chain
        } else {
            reading
        };
    }
    let Some((code, raw)) = e.server_response() else {
        return vec![e.to_string()];
    };
    if matches!(e, smtp::Error::Greeting(_)) {
        return vec![format!(
            "{MESSAGING}: Got bad greeting from SMTP host: {host}, port: {port}, response: {raw}"
        )];
    }
    match step {
        Step::Hello => vec![format!("{MESSAGING}: {raw}")],
        Step::Auth => vec![format!("jakarta.mail.AuthenticationFailedException: {raw}")],
        // `mailFrom`: these refusals are also thrown as the sender's own exception, nested.
        Step::MailFrom if matches!(code, 501 | 503 | 550 | 551 | 553) => {
            let nested = format!("{ANGUS}.SMTPSenderFailedException: {raw}");
            vec![
                format!(
                    "{ANGUS}.SMTPSendFailedException: {raw};\n  nested exception is:\n\t{nested}"
                ),
                nested,
            ]
        }
        // `rcptTo`: a 4xx or 5xx refusal fails the send as "Invalid Addresses", the address's exception nested.
        Step::RcptTo if (400..=599).contains(&code) => {
            let nested = format!("{ANGUS}.SMTPAddressFailedException: {raw}");
            vec![
                format!(
                    "jakarta.mail.SendFailedException: Invalid Addresses;\n  nested exception is:\n\t{nested}"
                ),
                nested,
            ]
        }
        Step::RcptTo => vec![format!("{ANGUS}.SMTPAddressFailedException: {raw}")],
        Step::MailFrom | Step::Data | Step::Message => {
            vec![format!("{ANGUS}.SMTPSendFailedException: {raw}")]
        }
    }
}

/// The `java.net` exception the JDK's socket connect throws for an OS error (`sun.nio.ch.Net.handleSocketError`
/// classes, `strerror` texts as glibc words them; a timed-out connect with a timeout is `SocketTimeoutException`).
fn java_socket_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::ConnectionRefused => "java.net.ConnectException: Connection refused".into(),
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            "java.net.SocketTimeoutException: Connect timed out".into()
        }
        ErrorKind::HostUnreachable => "java.net.NoRouteToHostException: No route to host".into(),
        ErrorKind::NetworkUnreachable => "java.net.SocketException: Network is unreachable".into(),
        _ => {
            let text = e.to_string();
            let text = text
                .rfind(" (os error ")
                .map_or(text.as_str(), |i| &text[..i])
                .to_owned();
            format!("java.net.SocketException: {text}")
        }
    }
}

/// A realm's `smtpServer` map (`Map<String, String>`; a key mapped to `null` reads as absent through `get`).
#[derive(Debug, Clone, Default)]
pub struct SmtpConfig(pub BTreeMap<String, Option<String>>);

impl SmtpConfig {
    pub fn from_pairs<'a>(
        pairs: impl IntoIterator<Item = (&'a String, &'a Option<String>)>,
    ) -> SmtpConfig {
        SmtpConfig(
            pairs
                .into_iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.as_deref())
    }

    fn is_true(&self, key: &str) -> bool {
        self.get(key) == Some("true")
    }

    /// `config.getOrDefault(key, default)`: a key present with `null` gives `null`, not the default.
    fn get_or(&self, key: &str, default: &'static str) -> Option<String> {
        match self.0.get(key) {
            Some(v) => v.clone(),
            None => Some(default.to_owned()),
        }
    }
}

/// The realm the provider runs for: the token cache is per realm id, vault references resolve per realm name.
pub struct RealmContext<'a> {
    pub id: &'a str,
    pub name: &'a str,
}

const CONFIG_ALLOW_UTF8: &str = "allowutf8";

fn invalid_address(address: &str) -> String {
    format!(
        "Invalid address '{address}'. If the address contains UTF-8 characters in the local part please ensure the SMTP server supports the SMTPUTF8 extension and enable 'Allow UTF-8' in the email realm configuration."
    )
}

fn invalid_sender(from: Option<&str>) -> String {
    format!(
        "Invalid sender address '{}'. If the address contains UTF-8 characters in the local part please ensure the SMTP server supports the SMTPUTF8 extension and enable 'Allow UTF-8' in the email realm configuration.",
        from.unwrap_or("null")
    )
}

/// `SMTPUtil.convertIDNEmailAddress`: the domain through `IDN.toASCII` (flags 0), the local part as it is; `None`
/// where `IDN.toASCII` throws. All-ASCII labels pass unchanged (IDNA 2003 skips nameprep for them, so no case
/// folding); others are nameprepped and punycoded, here by UTS 46 after [`nameprep_deviations`], which leaves the
/// two agreeing on the oracle's answers (scenario `smtp_idna2003_mapping`).
pub fn convert_idn_email(email: &str) -> Option<String> {
    let Some(at) = email.rfind('@') else {
        return Some(email.to_owned());
    };
    let (local, domain) = (&email[..at], &email[at + 1..]);
    let mut out = String::with_capacity(email.len() + 8);
    out.push_str(local);
    out.push('@');
    let labels: Vec<&str> = domain
        .split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
        .collect();
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            if label.len() > 63 {
                return None;
            }
            out.push_str(label);
        } else {
            let ascii = idna::domain_to_ascii(&nameprep_deviations(label)).ok()?;
            if ascii.len() > 63 || ascii.contains('.') {
                return None;
            }
            out.push_str(&ascii);
        }
    }
    Some(out)
}

/// The UTS 46 deviation characters as IDNA 2003 nameprep (RFC 3491, tables B.1 and B.2) maps them, where UTS 46
/// non-transitional processing keeps them: `ß` folds to `ss`, final `ς` to `σ`, ZWNJ and ZWJ map to nothing.
/// A label left all-ASCII by this then goes out without `xn--`, as `IDN.toASCII` does after nameprep.
fn nameprep_deviations(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        match c {
            '\u{df}' => out.push_str("ss"),
            '\u{3c2}' => out.push('\u{3c3}'),
            '\u{200c}' | '\u{200d}' => {}
            c => out.push(c),
        }
    }
    out
}

/// `DefaultEmailSenderProvider.convertEmail`.
fn convert_email(email: Option<&str>, allowutf8: bool) -> Option<String> {
    let email = email?;
    if !crate::user_profile::valid_email(email, 64) {
        return None;
    }
    if allowutf8 {
        return Some(email.to_owned());
    }
    convert_idn_email(email).filter(|c| c.is_ascii())
}

/// `DefaultEmailSenderProvider.checkFromAddress`: only a missing `from` is refused (the converted address may be
/// `null`; `send` then fails on it).
fn check_from(config: &SmtpConfig, allowutf8: bool) -> Result<Option<String>, Error> {
    let from = config.get("from");
    let converted = convert_email(from, allowutf8);
    if from.is_none() {
        return Err(Error::Email(invalid_sender(from)));
    }
    Ok(converted)
}

/// `EmailSenderProvider.validate` (through `SMTPUtil.checkSMTPConfiguration`, which skips an empty map).
pub fn validate(config: &SmtpConfig) -> Result<(), Error> {
    if config.0.is_empty() {
        return Ok(());
    }
    check_from(config, config.is_true(CONFIG_ALLOW_UTF8)).map(|_| ())
}

/// `toInternetAddress(email, displayName)`: blank display names are dropped. `new InternetAddress(email)` parses the
/// address; anything but a plain address (white space, angle brackets, a group) is refused as Jakarta Mail's strict
/// parser refuses it, a narrower check than the parser's.
fn internet_address(email: &str, display_name: Option<&str>) -> Result<mime::Address, Error> {
    if email.trim().is_empty() {
        return Err(Error::Email("Please provide a valid address".into()));
    }
    let personal = display_name.filter(|d| !d.trim().is_empty());
    if personal.is_none()
        && (email.contains(|c: char| c.is_whitespace() || "<>,;:\"()[]".contains(c))
            || !email.contains('@'))
    {
        return Err(Error::Email("Invalid email address format".into()));
    }
    Ok(mime::Address {
        address: email.to_owned(),
        personal: personal.map(str::to_owned),
    })
}

fn is_not_blank(s: Option<&str>) -> bool {
    s.is_some_and(|s| !s.trim().is_empty())
}

/// `EmailSenderProvider.send(config, address, subject, textBody, htmlBody)`. Blocking: callers on the async runtime
/// run it through [`crate::outgoing::blocking`].
pub fn send(
    config: &SmtpConfig,
    realm: &RealmContext,
    address: &str,
    subject: &str,
    text: Option<&str>,
    html: Option<&str>,
) -> Result<(), Error> {
    send_traced(config, realm, address, subject, text, html).map_err(|f| f.error)
}

/// [`send`], keeping the cause of a send failure for callers that log it (`testSMTPConnection`).
pub fn send_traced(
    config: &SmtpConfig,
    realm: &RealmContext,
    address: &str,
    subject: &str,
    text: Option<&str>,
    html: Option<&str>,
) -> Result<(), Failure> {
    let plain = |error: Error| Failure { error, cause: None };
    let allowutf8 = config.is_true(CONFIG_ALLOW_UTF8);
    let converted = convert_email(Some(address), allowutf8)
        .ok_or_else(|| plain(Error::Email(invalid_address(address))))?;
    // `props.setProperty("mail.from", from)` with a `null` converted address throws.
    let from = check_from(config, allowutf8)
        .map_err(plain)?
        .ok_or_else(|| plain(Error::Unexpected("NullPointerException: mail.from".into())))?;
    // `buildEmailProperties`: `setProperty` of a key present with a `null` value throws as well.
    for key in ["host", "timeout", "connectionTimeout", "writeTimeout"] {
        if config.0.get(key).is_some_and(Option::is_none) {
            return Err(plain(Error::Unexpected(format!(
                "NullPointerException: {key}"
            ))));
        }
    }
    let display = config.get("fromDisplayName");
    let from_address = internet_address(&from, display).map_err(plain)?;
    let reply_to = if is_not_blank(config.get("replyTo")) {
        internet_address(
            config.get("replyTo").unwrap(),
            config.get("replyToDisplayName"),
        )
        .map_err(plain)?
    } else {
        internet_address(&from, display).map_err(plain)?
    };
    let message = mime::Message {
        from: from_address,
        reply_to,
        to: &converted,
        subject,
        text,
        html,
        allowutf8,
        mail_from: &from,
    };
    let bytes = mime::render(&message, crate::clock::system_millis());
    let envelope_from = config
        .get("envelopeFrom")
        .filter(|e| !e.trim().is_empty())
        .unwrap_or(&from)
        .to_owned();
    let result = match bytes {
        Some(bytes) => transport(config, realm, &envelope_from, &converted, &bytes, allowutf8),
        None => Err(vec!["Empty multipart: multipart/alternative".to_owned()]),
    };
    // `ServicesLogger.failedToSendEmail(e)`, then the `EmailException` around `e`.
    result.map_err(|cause| {
        log_error(&format!(
            "KC-SERVICES0029: Failed to send email: {}",
            chain_text(&cause)
        ));
        Failure {
            error: Error::Email(SEND_FAILED.into()),
            cause: Some(cause),
        }
    })
}

fn log_error(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// A Java `Integer.parseInt` property in milliseconds (`PropUtil.getIntProperty`: unparsable means unset); 0 or
/// unset is no timeout.
fn millis(value: Option<String>) -> Option<Duration> {
    let ms: i64 = value?.trim().parse().ok()?;
    (ms > 0).then(|| Duration::from_millis(ms as u64))
}

enum Auth {
    None,
    Basic,
    Token,
}

/// `selectAuthenticatorBasedOnConfig`: `authType` upper-cased into `AuthenticatorType` (`valueOf` throws for an
/// unknown name).
fn authenticator(config: &SmtpConfig) -> Result<Auth, Chain> {
    if !config.is_true("auth") {
        return Ok(Auth::None);
    }
    match config
        .get_or("authType", "basic")
        .map(|t| t.to_uppercase())
        .as_deref()
    {
        Some("NONE") => Ok(Auth::None),
        Some("BASIC") => Ok(Auth::Basic),
        Some("TOKEN") => Ok(Auth::Token),
        other => Err(vec![format!(
            "java.lang.IllegalArgumentException: No enum constant org.keycloak.email.EmailAuthenticator.AuthenticatorType.{}",
            other.unwrap_or("null")
        )]),
    }
}

/// The TLS parameters of `mail.smtp.ssl.*`: the outgoing trust store, the host name checked unless
/// `tls-hostname-verifier=ANY` (`setupTruststore`).
fn tls(host: &str) -> Result<smtp::Tls, String> {
    Ok(smtp::Tls {
        config: crate::outgoing::trust().client_config()?,
        name: host.to_owned(),
    })
}

/// One `Transport.connect`: TCP (or implicit TLS), greeting, `EHLO`, `STARTTLS` when configured and offered. A
/// socket that does not connect fails as Angus Mail's `MailConnectException`; the other failures keep the client's text.
fn connect(config: &SmtpConfig) -> Result<SmtpConnection, Chain> {
    let host = config.get("host").unwrap_or("localhost").to_owned();
    let port: u16 = config
        .get("port")
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or(25);
    // `PropUtil.getIntProperty(props, "mail.smtp.connectiontimeout", -1)`: `Integer.parseInt`, -1 when unparsable.
    let connect_timeout = config
        .get_or("connectionTimeout", "10000")
        .and_then(|t| t.parse::<i32>().ok())
        .unwrap_or(-1);
    let ssl = config.is_true("ssl");
    let starttls = config.is_true("starttls");
    let tls_parameters = if ssl || starttls {
        Some(tls(&host).map_err(|e| vec![e])?)
    } else {
        None
    };
    // Resolved here so that an unknown host reads as the JDK's `UnknownHostException` (an unresolved
    // `InetSocketAddress`'s connect).
    let addresses: Vec<std::net::SocketAddr> =
        std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
            .map(Iterator::collect)
            .unwrap_or_default();
    if addresses.is_empty() {
        return Err(mail_connect(
            &host,
            port,
            connect_timeout,
            format!("java.net.UnknownHostException: {host}"),
        ));
    }
    let hello = smtp::local_host_name();
    let timeouts = Timeouts {
        connect: millis(config.get_or("connectionTimeout", "10000")),
        read: millis(config.get_or("timeout", "10000")),
        write: millis(config.get_or("writeTimeout", "10000")),
    };
    let mut conn = SmtpConnection::connect(
        addresses.as_slice(),
        &host,
        timeouts,
        &hello,
        tls_parameters.as_ref(),
        ssl,
    )
    .map_err(|e| match e.connect_error() {
        // The socket's connect; TLS and greeting failures come later.
        Some(io) => mail_connect(&host, port, connect_timeout, java_socket_error(io)),
        None => match &e {
            smtp::Error::Tls(fault) => tls_failure(fault, &host, port, true),
            _ => session_failure(&e, Step::Hello, &host, port),
        },
    })?;
    if starttls && !ssl && !conn.is_encrypted() && conn.supports("STARTTLS") {
        conn.starttls(tls_parameters.as_ref().unwrap())
            .map_err(|e| match &e {
                smtp::Error::Tls(fault) => tls_failure(fault, &host, port, false),
                e => session_failure(e, Step::Hello, &host, port),
            })?;
    }
    Ok(conn)
}

/// `Service.connect`'s user when none is given: `mail.smtp.user`, `mail.user`, then the JVM's `user.name` (the OS
/// account the server runs as).
fn os_user_name() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_default()
}

/// The connect step of the selected `EmailAuthenticator`, then the message.
fn transport(
    config: &SmtpConfig,
    realm: &RealmContext,
    envelope_from: &str,
    recipient: &str,
    data: &[u8],
    allowutf8: bool,
) -> Result<(), Chain> {
    let mut conn = match authenticator(config)? {
        // `DefaultEmailAuthenticator`: `transport.connect()`'s `MessagingException` in an `EmailException`.
        Auth::None => {
            connect(config).map_err(|c| email_exception("Non authenticated connect failed", c))?
        }
        Auth::Basic => {
            const FAILED: &str = "Password based SMTP connect failed";
            // `Service.connect` fills a missing user from the JVM's `user.name`; `SMTPTransport.protocolConnect`
            // gives up before connecting without a password.
            let user = config.get("user").map_or_else(os_user_name, str::to_owned);
            let password = config
                .get("password")
                .map(|p| crate::realm::keys::vault_secret_or_thrown(p, realm.name))
                .transpose()
                .map_err(|e| email_exception(FAILED, vec![runtime_exception(&e)]))?;
            let Some(password) = password else {
                return Err(email_exception(
                    FAILED,
                    vec![
                        "jakarta.mail.AuthenticationFailedException: failed to connect, no password specified?"
                            .into(),
                    ],
                ));
            };
            let mut conn = connect(config).map_err(|c| email_exception(FAILED, c))?;
            // Angus skips authentication when the server offers none of its mechanisms.
            if conn.offers_auth(&smtp::PASSWORD_MECHANISMS) {
                conn.auth(&smtp::PASSWORD_MECHANISMS, &user, &password)
                    .map_err(|e| email_exception(FAILED, session_failure(&e, Step::Auth, "", 0)))?;
            }
            conn
        }
        Auth::Token => token_connect(config, realm)?,
    };
    let utf8 = if allowutf8 && conn.supports("SMTPUTF8") {
        " SMTPUTF8"
    } else {
        ""
    };
    // The exact replies `SMTPTransport` accepts: `MAIL FROM` 250, `RCPT TO` 2xx, `DATA` 354, the message 250.
    let sent = (|| {
        let fail = |step| move |e: smtp::Error| session_failure(&e, step, "", 0);
        conn.command_expecting(&format!("MAIL FROM:<{envelope_from}>{utf8}"), |c| c == 250)
            .map_err(fail(Step::MailFrom))?;
        conn.command_expecting(&format!("RCPT TO:<{recipient}>"), |c| {
            (200..300).contains(&c)
        })
        .map_err(fail(Step::RcptTo))?;
        conn.command_expecting("DATA", |c| c == 354)
            .map_err(fail(Step::Data))?;
        // `message` ends the data with CRLF . CRLF itself.
        conn.message(data.strip_suffix(b"\r\n").unwrap_or(data))
            .map_err(fail(Step::Message))?;
        Ok::<(), Chain>(())
    })();
    let _ = conn.quit();
    sent
}

/// A `TokenAuthEmailAuthenticator` log record (`logger.warnf`).
fn log_token_warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.email.TokenAuthEmailAuthenticator",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// `TokenAuthEmailAuthenticator.connect`: a cached or fetched token, and on an authentication failure the realm's
/// cache entry dropped and one more connect with a fresh token (the retry's failure is warned, then thrown as
/// `Retry after AuthenticationFailed-Exception for SMTP failed.`).
fn token_connect(config: &SmtpConfig, realm: &RealmContext) -> Result<SmtpConnection, Chain> {
    let attempt = |token: &str| -> Result<Result<SmtpConnection, Chain>, Chain> {
        let mut conn = connect(config)?;
        // `transport.connect(null, token)` authenticates nobody: the oracle's send goes through.
        let Some(user) = config.get("user") else {
            return Ok(Ok(conn));
        };
        match conn.auth(&[Mechanism::Xoauth2], user, token) {
            Ok(_) => Ok(Ok(conn)),
            Err(e) => {
                let _ = conn.quit();
                Ok(Err(session_failure(&e, Step::Auth, "", 0)))
            }
        }
    };
    let token = gather_token(config, realm)?;
    match attempt(&token)
        .map_err(|c| email_exception(&format!("Connect failed for SMTP {}", realm.name), c))?
    {
        Ok(conn) => Ok(conn),
        Err(_) => {
            TOKENS.lock().unwrap().remove(realm.id);
            let token = gather_token(config, realm)?;
            let failure = match attempt(&token) {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(c)) | Err(c) => c,
            };
            log_token_warn(&format!(
                "Retry after AuthenticationFailed-Exception for SMTP in realm {} failed response was {}",
                realm.name,
                failure.first().map_or("", String::as_str)
            ));
            Err(email_exception(
                "Retry after AuthenticationFailed-Exception for SMTP failed.",
                failure,
            ))
        }
    }
}

struct TokenEntry {
    expires: Instant,
    url: String,
    scope: String,
    client_id: String,
    secret_hash: u64,
    token: String,
}

/// `TokenAuthEmailAuthenticator.tokenStore`, by realm id.
static TOKENS: std::sync::LazyLock<Mutex<HashMap<String, TokenEntry>>> =
    std::sync::LazyLock::new(Mutex::default);

fn secret_hash(secret: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    secret.hash(&mut h);
    h.finish()
}

const NPE: &str = "java.lang.NullPointerException";
const JACKSON_LOCATION: &str =
    "[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled)";
const JACKSON_VALUE: &str =
    "(JSON String, Number, Array, Object or token 'null', 'true' or 'false')";

/// `JsonNode.asText()`: a string as it is, a number or literal as Jackson prints it, a container empty.
fn json_as_text(value: &serde_json::Value, raw: Option<&str>) -> String {
    use serde_json::Value;
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(r) = raw.filter(|r| !r.contains(['.', 'e', 'E'])) {
                // A `BigIntegerNode`.
                r.to_owned()
            } else {
                java_double(n.as_f64().unwrap_or_default())
            }
        }
        Value::Array(_) | Value::Object(_) => String::new(),
    }
}

/// `Double.toString`: plain between 10^-3 and 10^7, else computerized scientific notation.
fn java_double(f: f64) -> String {
    let a = f.abs();
    if a == 0.0 || (1e-3..1e7).contains(&a) {
        let text = format!("{f:?}");
        return text;
    }
    let text = format!("{f:e}");
    let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
    let mantissa = if mantissa.contains('.') {
        mantissa.to_owned()
    } else {
        format!("{mantissa}.0")
    };
    format!("{mantissa}E{exponent}")
}

/// The text of the number token after `"key":` in a flat JSON text, for the integers `serde_json` would round.
fn raw_number<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let at = text.find(&format!("\"{key}\""))? + key.len() + 2;
    let rest = text[at..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | 'e' | 'E')))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Jackson's `line: L, column: C` of the byte offset `at` of `text` (1-based).
fn jackson_location(text: &str, at: usize) -> String {
    let before = &text[..at.min(text.len())];
    let line = 1 + before.matches('\n').count();
    let column = before
        .rfind('\n')
        .map_or(before.len(), |i| before.len() - i - 1)
        + 1;
    format!("line: {line}, column: {column}")
}

/// `JsonSerialization.readValue(stream, JsonNode.class)` as `SimpleHttp.asJson` reads an answer: `Ok(None)` for an
/// empty one (a `MissingNode`), the first value (what follows is not read), or Jackson's exception as its
/// `toString()` for the syntax errors the oracle was probed with; other errors carry `serde_json`'s
/// wording after the class.
fn read_tree(body: &[u8]) -> Result<Option<serde_json::Value>, String> {
    let text = String::from_utf8_lossy(body);
    let Some(start) = text.find(|c: char| !c.is_whitespace()) else {
        return Ok(None);
    };
    let first = serde_json::Deserializer::from_str(&text)
        .into_iter::<serde_json::Value>()
        .next();
    let error = match first {
        Some(Ok(v)) => return Ok(Some(v)),
        Some(Err(e)) => e,
        None => return Ok(None),
    };
    let parse = "com.fasterxml.jackson.core.JsonParseException";
    let c = text[start..].chars().next().unwrap_or(' ');
    if c.is_alphabetic() || c == '_' || c == '$' {
        let token: String = text[start..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
            .collect();
        return Err(format!(
            "{parse}: Unrecognized token '{token}': was expecting {JACKSON_VALUE}\n at {JACKSON_LOCATION}; {}]",
            jackson_location(&text, start + token.len())
        ));
    }
    if matches!(c, '[' | '{') && error.is_eof() {
        // The innermost container still open at the end.
        let mut open: Vec<(char, usize)> = Vec::new();
        let (mut quoted, mut escaped) = (false, false);
        for (i, ch) in text.char_indices() {
            if quoted {
                match (escaped, ch) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => quoted = false,
                    _ => {}
                }
                continue;
            }
            match ch {
                '"' => quoted = true,
                '[' | '{' => open.push((ch, i)),
                ']' | '}' => {
                    open.pop();
                }
                _ => {}
            }
        }
        let (bracket, at) = open.last().copied().unwrap_or((c, start));
        let kind = if bracket == '[' { "Array" } else { "Object" };
        return Err(format!(
            "com.fasterxml.jackson.core.io.JsonEOFException: Unexpected end-of-input: expected close marker for {kind} (start marker at {JACKSON_LOCATION}; {}])\n at {JACKSON_LOCATION}; {}]",
            jackson_location(&text, at),
            jackson_location(&text, text.len())
        ));
    }
    if !matches!(c, '[' | '{' | '"' | '-' | '0'..='9') {
        return Err(format!(
            "{parse}: Unexpected character ('{c}' (code {})): expected a valid value {JACKSON_VALUE}\n at {JACKSON_LOCATION}; {}]",
            c as u32,
            jackson_location(&text, start)
        ));
    }
    Err(format!(
        "{parse}: {error}\n at {JACKSON_LOCATION}; {}]",
        jackson_location(&text, start)
    ))
}

/// `fetchTokenViaHTTP`: `SimpleHttp.doPost(authTokenUrl)` with the four parameters, read as JSON. `URI.create(null)` is
/// a `NullPointerException`, an invalid URL an `IllegalArgumentException` over the `URISyntaxException`; the I/O and
/// JSON failures are `IOException`s, wrapped by the caller.
fn fetch_token(
    url: Option<&str>,
    form: &[(&str, &str)],
) -> Result<Result<(Option<serde_json::Value>, String), Chain>, Chain> {
    let Some(url) = url else {
        return Err(vec![format!(
            "{NPE}: Cannot invoke \"String.length()\" because \"this.input\" is null"
        )]);
    };
    if let Err(message) = crate::java::uri::parse(url) {
        return Err(vec![
            format!("java.lang.IllegalArgumentException: {message}"),
            format!("java.net.URISyntaxException: {message}"),
        ]);
    }
    let response = match crate::outgoing::post_form_simple_http(url, &[], form) {
        Ok(r) => r,
        Err(trace) => {
            return Ok(Err(trace
                .split("\nCaused by: ")
                .map(str::to_owned)
                .collect()));
        }
    };
    let text = String::from_utf8_lossy(&response.body).into_owned();
    Ok(read_tree(&response.body)
        .map(|tree| (tree, text))
        .map_err(|e| vec![e]))
}

/// `gatherValidToken`: the cached token while url, scope, client id and secret match and it has not expired
/// (`expiration_at.plusSeconds(30).isAfter(now)`), else a `client_credentials` POST to `authTokenUrl`; `expires_in`
/// seconds, or 60 without it. The failures are the oracle's: a missing secret is the JDK's helpful
/// `NullPointerException` of `authTokenClientSecret.hashCode()`, the `IOException`s are wrapped in
/// `Failed to gather valid token for SMTP`, `getAccessToken` and `getExpiresIn` warn, `Long.parseLong` fails as a
/// `NumberFormatException` before the missing token is reported.
fn gather_token(config: &SmtpConfig, realm: &RealmContext) -> Result<String, Chain> {
    let secret = config
        .get("authTokenClientSecret")
        .map(|s| crate::realm::keys::vault_secret_or_thrown(s, realm.name).map_err(|e| vec![runtime_exception(&e)]))
        .transpose()?
        .ok_or_else(|| {
            vec![format!(
                "{NPE}: Cannot invoke \"String.hashCode()\" because \"authTokenClientSecret\" is null"
            )]
        })?;
    let url = config.get("authTokenUrl");
    let scope = config.get("authTokenScope");
    let client_id = config.get("authTokenClientId");
    let hash = secret_hash(&secret);
    let mut map = TOKENS.lock().unwrap();
    if let (Some(entry), Some(url), Some(scope), Some(client_id)) =
        (map.get(realm.id), url, scope, client_id)
        && entry.url == url
        && entry.scope == scope
        && entry.client_id == client_id
        && entry.secret_hash == hash
        && entry.expires + Duration::from_secs(30) > Instant::now()
    {
        return Ok(entry.token.clone());
    }
    // `SimpleHttp.param(name, null)` sends the name alone: an empty value to the server.
    let form: [(&str, &str); 4] = [
        ("client_id", client_id.unwrap_or_default()),
        ("client_secret", &secret),
        ("scope", scope.unwrap_or_default()),
        ("grant_type", "client_credentials"),
    ];
    // `serde_json` rounds integers past 64 bits: `expires_in` keeps its raw token for the exception text.
    let (tree, body) = match fetch_token(url, &form)? {
        Ok(read) => read,
        Err(causes) => {
            return Err(email_exception(
                "Failed to gather valid token for SMTP",
                causes,
            ));
        }
    };
    let raw_expires = raw_number(&body, "expires_in");
    let member = |name: &str| tree.as_ref().and_then(|t| t.get(name));
    let response = tree.as_ref().map(ToString::to_string).unwrap_or_default();
    let token = match member("access_token") {
        Some(v) => Some(json_as_text(v, None)),
        None => {
            log_token_warn(&format!(
                "Got no access_token from response for SMTP auth in realm {}, response was {response}",
                realm.name
            ));
            None
        }
    };
    let expires_in = match member("expires_in") {
        Some(v) => {
            let text = json_as_text(v, raw_expires);
            text.parse::<i64>().map_err(|_| {
                vec![format!(
                    "java.lang.NumberFormatException: For input string: \"{text}\""
                )]
            })?
        }
        None => {
            let as_text = tree
                .as_ref()
                .map(|t| json_as_text(t, None))
                .unwrap_or_default();
            log_token_warn(&format!(
                "Got no expires_in from response for SMTP auth in realm {}, response was {as_text}",
                realm.name
            ));
            60
        }
    };
    let Some(token) = token else {
        return Err(email_exception(
            "No access token found in token-response for SMTP",
            Vec::new(),
        ));
    };
    let expires = if expires_in >= 0 {
        Instant::now() + Duration::from_secs(expires_in as u64)
    } else {
        Instant::now()
            .checked_sub(Duration::from_secs(expires_in.unsigned_abs()))
            .unwrap_or_else(Instant::now)
    };
    map.insert(
        realm.id.to_owned(),
        TokenEntry {
            expires,
            url: url.unwrap_or_default().to_owned(),
            scope: scope.unwrap_or_default().to_owned(),
            client_id: client_id.unwrap_or_default().to_owned(),
            secret_hash: hash,
            token: token.clone(),
        },
    );
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &[(&str, Option<&str>)]) -> SmtpConfig {
        SmtpConfig(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.map(str::to_owned)))
                .collect(),
        )
    }

    /// a socket that does not connect fails as Angus Mail's `MailConnectException`, its nested exception
    /// the JDK's (process scenario `admin_smtp_send_failure_cause_chain`).
    #[test]
    fn connect_failures_are_mail_connect_exceptions() {
        let refused = connect(&config(&[
            ("host", Some("127.0.0.1")),
            ("port", Some("1")),
            ("connectionTimeout", Some("2500")),
        ]))
        .err()
        .unwrap();
        assert_eq!(
            refused,
            vec![
                "org.eclipse.angus.mail.util.MailConnectException: Couldn't connect to host, port: 127.0.0.1, 1; timeout 2500;\n  nested exception is:\n\tjava.net.ConnectException: Connection refused".to_owned(),
                "java.net.ConnectException: Connection refused".to_owned(),
            ]
        );
        let unknown = connect(&config(&[
            ("host", Some("nosuch.invalid")),
            ("connectionTimeout", Some("x")),
        ]))
        .err()
        .unwrap();
        assert_eq!(
            unknown[0],
            "org.eclipse.angus.mail.util.MailConnectException: Couldn't connect to host, port: nosuch.invalid, 25; timeout -1;\n  nested exception is:\n\tjava.net.UnknownHostException: nosuch.invalid"
        );
        let wrapped = email_exception("Non authenticated connect failed", refused);
        assert_eq!(
            chain_text(&wrapped).lines().collect::<Vec<_>>(),
            [
                "org.keycloak.email.EmailException: Non authenticated connect failed",
                "Caused by: org.eclipse.angus.mail.util.MailConnectException: Couldn't connect to host, port: 127.0.0.1, 1; timeout 2500;",
                "  nested exception is:",
                "\tjava.net.ConnectException: Connection refused",
                "Caused by: java.net.ConnectException: Connection refused",
            ]
        );
    }

    #[test]
    fn validate_refuses_only_a_missing_from() {
        assert_eq!(validate(&config(&[])), Ok(()));
        assert!(
            matches!(validate(&config(&[("host", Some("x"))])), Err(Error::Email(m)) if m.starts_with("Invalid sender address 'null'."))
        );
        assert!(validate(&config(&[("from", None)])).is_err());
        assert_eq!(
            validate(&config(&[("from", Some("not-an-address"))])),
            Ok(())
        );
        assert_eq!(validate(&config(&[("from", Some(""))])), Ok(()));
    }

    #[test]
    fn idn_domains_are_punycoded_and_ascii_labels_kept() {
        assert_eq!(
            convert_idn_email("admin@bücher.example").as_deref(),
            Some("admin@xn--bcher-kva.example")
        );
        assert_eq!(
            convert_idn_email("auto@kéycloak.org").as_deref(),
            Some("auto@xn--kycloak-bya.org")
        );
        assert_eq!(
            convert_idn_email("a@Example.ORG").as_deref(),
            Some("a@Example.ORG")
        );
        assert_eq!(convert_email(Some("ädmin@example.org"), false), None);
        assert_eq!(
            convert_email(Some("ädmin@example.org"), true).as_deref(),
            Some("ädmin@example.org")
        );
    }

    /// IDNA 2003 nameprep, not UTS 46 non-transitional, on the deviation characters (oracle scenario
    /// `smtp_idna2003_mapping`).
    #[test]
    fn idn_deviation_characters_map_as_idna_2003() {
        for (given, sent) in [
            ("admin@Straße.example", "admin@strasse.example"),
            ("admin@mail.faß.example", "admin@mail.fass.example"),
            ("admin@λόγος.example", "admin@xn--oxapnq6b.example"),
            ("admin@ΛΌΓΟΣ.example", "admin@xn--oxapnq6b.example"),
            ("admin@a\u{200d}b.example", "admin@ab.example"),
            ("admin@a\u{200c}b.example", "admin@ab.example"),
        ] {
            assert_eq!(convert_idn_email(given).as_deref(), Some(sent), "{given}");
        }
    }

    /// the JSSE wording that depends on the client: an IP address and a DNS name are matched against
    /// different subject alternative names, and `Date.toString()` names the expiry.
    #[test]
    fn tls_failures_read_as_jsse_words_them() {
        use rustls::CertificateError as C;
        let name = tls_failure(
            &smtp::TlsFault::Certificate(C::NotValidForName),
            "127.0.0.1",
            25,
            true,
        );
        assert_eq!(
            name[0],
            "jakarta.mail.MessagingException: Could not connect to SMTP host: 127.0.0.1, port: 25;\n  nested exception is:\n\tjavax.net.ssl.SSLHandshakeException: (certificate_unknown) No subject alternative names matching IP address 127.0.0.1 found."
        );
        let dns = tls_failure(
            &smtp::TlsFault::Certificate(C::NotValidForName),
            "mail.example.org",
            25,
            false,
        );
        assert!(
            dns[0]
                .starts_with("jakarta.mail.MessagingException: Could not convert socket to TLS;\n")
        );
        assert_eq!(
            dns[2],
            "java.security.cert.CertificateException: No subject alternative DNS name matching mail.example.org found."
        );
        assert_eq!(java_date(1_577_923_200), "Thu Jan 02 00:00:00 GMT 2020");
        let expired = tls_failure(
            &smtp::TlsFault::Certificate(C::ExpiredContext {
                time: rustls::pki_types::UnixTime::since_unix_epoch(
                    std::time::Duration::from_secs(1_800_000_000),
                ),
                not_after: rustls::pki_types::UnixTime::since_unix_epoch(
                    std::time::Duration::from_secs(1_577_923_200),
                ),
            }),
            "h",
            25,
            true,
        );
        assert_eq!(
            expired.last().unwrap(),
            "java.security.cert.CertificateExpiredException: NotAfter: Thu Jan 02 00:00:00 GMT 2020"
        );
        let dropped = tls_failure(&smtp::TlsFault::Terminated, "h", 25, true);
        assert_eq!(dropped.len(), 3);
        assert_eq!(
            dropped[2],
            "java.io.EOFException: SSL peer shut down incorrectly"
        );
    }
    /// Jackson's reading of a token endpoint's answer (process scenario `admin_smtp_token_auth`).
    #[test]
    fn token_answers_are_read_as_jackson_reads_them() {
        assert_eq!(read_tree(b"  \n"), Ok(None));
        assert_eq!(
            read_tree(br#"{"access_token":"t"} trailing"#),
            Ok(Some(serde_json::json!({"access_token": "t"})))
        );
        let location =
            "[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled)";
        assert_eq!(
            read_tree(b"not json").unwrap_err(),
            format!(
                "com.fasterxml.jackson.core.JsonParseException: Unrecognized token 'not': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at {location}; line: 1, column: 4]"
            )
        );
        assert_eq!(
            read_tree(b"<html>").unwrap_err(),
            format!(
                "com.fasterxml.jackson.core.JsonParseException: Unexpected character ('<' (code 60)): expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at {location}; line: 1, column: 1]"
            )
        );
        assert_eq!(
            read_tree(b"[1,2").unwrap_err(),
            format!(
                "com.fasterxml.jackson.core.io.JsonEOFException: Unexpected end-of-input: expected close marker for Array (start marker at {location}; line: 1, column: 1])\n at {location}; line: 1, column: 5]"
            )
        );
    }

    /// `JsonNode.asText()` of the values `expires_in` may hold, and `Double.toString`.
    #[test]
    fn json_nodes_read_as_text() {
        use serde_json::json;
        assert_eq!(json_as_text(&json!("abc"), None), "abc");
        assert_eq!(json_as_text(&json!(12.5), None), "12.5");
        assert_eq!(json_as_text(&json!(60), None), "60");
        assert_eq!(json_as_text(&json!(null), None), "null");
        assert_eq!(json_as_text(&json!(true), None), "true");
        assert_eq!(json_as_text(&json!([1]), None), "");
        assert_eq!(
            json_as_text(&json!(1e20), Some("99999999999999999999")),
            "99999999999999999999"
        );
        assert_eq!(java_double(1e10), "1.0E10");
        assert_eq!(java_double(1.5e-5), "1.5E-5");
        assert_eq!(java_double(100.0), "100.0");
        assert_eq!(
            raw_number(r#"{"expires_in" : 99999999999999999999}"#, "expires_in"),
            Some("99999999999999999999")
        );
    }
}
