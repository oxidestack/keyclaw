//! The message bytes `DefaultEmailSenderProvider.buildMessage` makes Jakarta Mail 2.1.1 (`jakarta.mail-api`, with
//! Angus Mail 2.0.4's encoder streams, the jars of the 26.5.3 image) write: a `MimeMessage` whose content is a
//! `MimeMultipart("alternative")` of a `text/plain; charset=UTF-8` and/or a `text/html; charset=UTF-8` part.
//!
//! Strings are handled as Java does, in UTF-16 code units: header lengths, folding positions and the encoded-word
//! splits all count `char`s of a Java `String`. Citations name the Jakarta Mail class and method ported.

use std::sync::atomic::{AtomicU32, Ordering};

/// `MimeUtility.ALL_ASCII`, `MOSTLY_ASCII`, `MOSTLY_NONASCII`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Ascii {
    All,
    Mostly,
    MostlyNon,
}

/// `MimeUtility.nonascii`.
fn nonascii(c: u32) -> bool {
    c >= 0o177
        || (c < 0o40 && c != u32::from(b'\r') && c != u32::from(b'\n') && c != u32::from(b'\t'))
}

/// `MimeUtility.checkAscii(String)`: over UTF-16 code units.
fn check_ascii_units(s: &[u16]) -> Ascii {
    let non = s.iter().filter(|&&c| nonascii(u32::from(c))).count();
    let ascii = s.len() - non;
    if non == 0 {
        Ascii::All
    } else if ascii > non {
        Ascii::Mostly
    } else {
        Ascii::MostlyNon
    }
}

/// `MimeUtility.getEncoding(DataHandler)` for a `text/*` part (`AsciiOutputStream(false, false)` over the UTF-8
/// bytes): `7bit`, `quoted-printable` or `base64`. A line over 998 bytes degrades all-ASCII text to quoted-printable.
fn text_encoding(bytes: &[u8]) -> &'static str {
    let (mut ascii, mut non, mut line, mut long) = (0usize, 0usize, 0usize, false);
    for &b in bytes {
        if b == b'\r' || b == b'\n' {
            line = 0;
        } else {
            line += 1;
            if line > 998 {
                long = true;
            }
        }
        if nonascii(u32::from(b)) {
            non += 1;
        } else {
            ascii += 1;
        }
    }
    if non == 0 {
        if long { "quoted-printable" } else { "7bit" }
    } else if ascii > non {
        "quoted-printable"
    } else {
        "base64"
    }
}

const WORD_SPECIALS: &[u8] = b"=_?\"#$%&'(),.:;<>@[\\]^`{|}~";
const TEXT_SPECIALS: &[u8] = b"=_?";
const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// `MimeUtility.encodeWord(string, charset, null, encodingWord)`: the string as it is when all ASCII, else RFC 2047
/// encoded words (`Q` unless mostly non-ASCII, then `B`), split in halves until each fits 75 bytes, joined by a space
/// (`mail.mime.foldencodedwords` is off).
fn encode_word(s: &str, charset: &str, encoding_word: bool) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    let ascii = check_ascii_units(&units);
    if ascii == Ascii::All {
        return s.to_owned();
    }
    let b64 = ascii == Ascii::MostlyNon;
    let prefix = format!("=?{charset}?{}?", if b64 { "B" } else { "Q" });
    let mut out = String::new();
    do_encode(
        &units,
        b64,
        75 - 7 - charset.len(),
        &prefix,
        true,
        encoding_word,
        &mut out,
    );
    out
}

/// `MimeUtility.doEncode`.
fn do_encode(
    units: &[u16],
    b64: bool,
    avail: usize,
    prefix: &str,
    first: bool,
    word: bool,
    out: &mut String,
) {
    let bytes = String::from_utf16_lossy(units).into_bytes();
    let len = if b64 {
        bytes.len().div_ceil(3) * 4
    } else {
        q_encoded_length(&bytes, word)
    };
    let size = units.len();
    if len > avail && size > 1 {
        let mut split = size / 2;
        if (0xD800..0xDC00).contains(&units[split - 1]) {
            split -= 1;
        }
        if split > 0 {
            do_encode(&units[..split], b64, avail, prefix, first, word, out);
        }
        do_encode(&units[split..], b64, avail, prefix, false, word, out);
        return;
    }
    if !first {
        out.push(' ');
    }
    out.push_str(prefix);
    if b64 {
        use base64::Engine;
        out.push_str(&base64::engine::general_purpose::STANDARD.encode(&bytes));
    } else {
        let specials = if word { WORD_SPECIALS } else { TEXT_SPECIALS };
        // Angus `QEncoderStream.write`.
        for &c in &bytes {
            if c == b' ' {
                out.push('_');
            } else if c < 0o40 || c >= 0o177 || specials.contains(&c) {
                out.push('=');
                out.push(HEX[usize::from(c >> 4)] as char);
                out.push(HEX[usize::from(c & 0xf)] as char);
            } else {
                out.push(c as char);
            }
        }
    }
    out.push_str("?=");
}

/// `MimeUtility.qEncodedLength`.
fn q_encoded_length(bytes: &[u8], word: bool) -> usize {
    let specials = if word { WORD_SPECIALS } else { TEXT_SPECIALS };
    bytes
        .iter()
        .map(|&c| {
            if c < 0o40 || c >= 0o177 || specials.contains(&c) {
                3
            } else {
                1
            }
        })
        .sum()
}

/// `MimeUtility.encodeText(text, charset, null)`: `*text` encoded words.
pub fn encode_text(s: &str, charset: &str) -> String {
    encode_word(s, charset, false)
}

/// `MimeUtility.fold(used, s)` over UTF-16 code units (`mail.mime.foldtext` on).
fn fold_units(mut used: usize, s: &[u16]) -> Vec<u16> {
    let is = |c: u16, b: u8| c == u16::from(b);
    let mut end = s.len();
    while end > 0
        && [b' ', b'\t', b'\r', b'\n']
            .iter()
            .any(|&b| is(s[end - 1], b))
    {
        end -= 1;
    }
    let mut s: Vec<u16> = s[..end].to_vec();
    if used + s.len() <= 76 {
        return makesafe(&s);
    }
    let mut sb: Vec<u16> = Vec::with_capacity(s.len() + 4);
    let mut lastc: u16 = 0;
    while used + s.len() > 76 {
        let mut lastspace: Option<usize> = None;
        for (i, &c) in s.iter().enumerate() {
            if lastspace.is_some() && used + i > 76 {
                break;
            }
            if (is(c, b' ') || is(c, b'\t')) && !(is(lastc, b' ') || is(lastc, b'\t')) {
                lastspace = Some(i);
            }
            lastc = c;
        }
        let Some(at) = lastspace else {
            sb.extend_from_slice(&s);
            s.clear();
            break;
        };
        sb.extend_from_slice(&s[..at]);
        sb.extend_from_slice(&[u16::from(b'\r'), u16::from(b'\n')]);
        lastc = s[at];
        sb.push(lastc);
        s = s[at + 1..].to_vec();
        used = 1;
    }
    sb.extend_from_slice(&s);
    makesafe(&sb)
}

/// `MimeUtility.makesafe`: blank lines dropped, continuation lines made to start with white space.
fn makesafe(s: &[u16]) -> Vec<u16> {
    let (cr, lf) = (u16::from(b'\r'), u16::from(b'\n'));
    if !s.iter().any(|&c| c == cr || c == lf) {
        return s.to_vec();
    }
    // `BufferedReader.readLine`: lines end at CR, LF or CRLF.
    let mut lines: Vec<&[u16]> = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < s.len() {
        if s[i] == cr || s[i] == lf {
            lines.push(&s[start..i]);
            if s[i] == cr && s.get(i + 1) == Some(&lf) {
                i += 1;
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < s.len() {
        lines.push(&s[start..]);
    }
    let mut sb: Vec<u16> = Vec::with_capacity(s.len() + 1);
    for line in lines {
        // `String.trim`: code units <= U+0020 at both ends.
        if line.iter().all(|&c| c <= 0x20) {
            continue;
        }
        if !sb.is_empty() {
            sb.extend_from_slice(&[cr, lf]);
            if line[0] != u16::from(b' ') && line[0] != u16::from(b'\t') {
                sb.push(u16::from(b' '));
            }
        }
        sb.extend_from_slice(line);
    }
    sb
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn string(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

/// `MimeUtility.fold(used, s)`.
pub fn fold(used: usize, s: &str) -> String {
    string(&fold_units(used, &utf16(s)))
}

/// `InternetAddress.quotePhrase` (the `mail.mime.allowutf8` system property is unset on Keycloak's server).
fn quote_phrase(phrase: &str) -> String {
    const RFC822_PHRASE: &str = "()<>@,;:\\\"\0\0.[]";
    let mut need = false;
    for c in phrase.encode_utf16() {
        if c == u16::from(b'"') || c == u16::from(b'\\') {
            let mut sb = String::from("\"");
            for cc in phrase.chars() {
                if cc == '"' || cc == '\\' {
                    sb.push('\\');
                }
                sb.push(cc);
            }
            sb.push('"');
            return sb;
        }
        if (c < 0o40 && c != u16::from(b'\r') && c != u16::from(b'\n') && c != u16::from(b'\t'))
            || c >= 0o177
            || RFC822_PHRASE.encode_utf16().any(|s| s == c)
        {
            need = true;
        }
    }
    if need {
        format!("\"{phrase}\"")
    } else {
        phrase.to_owned()
    }
}

/// An `InternetAddress`: the address and the personal name, if any.
pub struct Address {
    pub address: String,
    pub personal: Option<String>,
}

impl Address {
    /// `isSimple`: no RFC 822 specials other than `.` and `@`.
    fn simple(&self) -> bool {
        !self.address.chars().any(|c| "()<>,;:\\\"[]".contains(c))
    }

    /// `InternetAddress.toString`: the personal name as `encodeWord(personal, "utf-8")` (the charset as Keycloak names
    /// it in `new InternetAddress(email, displayName, "utf-8")`).
    fn to_ascii_string(&self) -> String {
        match &self.personal {
            Some(p) => format!(
                "{} <{}>",
                quote_phrase(&encode_word(p, "utf-8", true)),
                self.address
            ),
            None if self.simple() => self.address.clone(),
            None => format!("<{}>", self.address),
        }
    }

    /// `InternetAddress.toUnicodeString`.
    fn to_unicode_string(&self) -> String {
        match &self.personal {
            Some(p) => format!("{} <{}>", quote_phrase(p), self.address),
            None if self.simple() => self.address.clone(),
            None => format!("<{}>", self.address),
        }
    }
}

/// `MimeMessage.setAddressHeader(name, [address])`: `InternetAddress.toString(addresses, used)`, or with
/// `mail.mime.allowutf8` `toUnicodeString(addresses, used)`, which folds the UTF-8 bytes as ISO-8859-1 characters.
fn address_header(name: &str, address: &Address, allowutf8: bool) -> String {
    let used = name.len() + 2;
    let (units, latin1) = if allowutf8 {
        let s = address.to_unicode_string();
        if s.encode_utf16().all(|c| !nonascii(u32::from(c))) {
            (utf16(&s), false)
        } else {
            (s.bytes().map(u16::from).collect::<Vec<u16>>(), true)
        }
    } else {
        (utf16(&address.to_ascii_string()), false)
    };
    let s = fold_units(0, &units);
    let cr = u16::from(b'\r');
    let first = s
        .windows(2)
        .position(|w| w[0] == cr && w[1] == u16::from(b'\n'))
        .unwrap_or(s.len());
    let mut sb: Vec<u16> = Vec::new();
    if used + first > 76 {
        sb.extend(utf16("\r\n\t"));
    }
    sb.extend_from_slice(&s);
    if latin1 {
        let bytes: Vec<u8> = sb.iter().map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        string(&sb)
    }
}

/// `ParameterList.toString(used)` for the one `boundary` parameter of `multipart/alternative`
/// (`ContentType.toString`: used = the type's length + `"Content-Type: "`), the value quoted as `MimeUtility.quote`
/// does for a value with MIME specials.
fn multipart_content_type(boundary: &str) -> String {
    let mut sb = String::from("multipart/alternative");
    let mut used = sb.len() + 14;
    let value = format!("\"{boundary}\"");
    sb.push_str("; ");
    used += 2;
    let name = "boundary";
    if used + name.len() + value.len() + 1 > 76 {
        sb.push_str("\r\n\t");
        used = 8;
    }
    sb.push_str(name);
    sb.push('=');
    used += name.len() + 1;
    if used + value.len() > 76 {
        sb.push_str(&fold(used, &value));
    } else {
        sb.push_str(&value);
    }
    sb
}

/// Angus `QPEncoderStream` (76 bytes per line) over `bytes`, closed.
fn quoted_printable(bytes: &[u8]) -> Vec<u8> {
    struct Qp {
        out: Vec<u8>,
        count: usize,
        got_space: bool,
        got_cr: bool,
    }
    const PER_LINE: usize = 75;
    impl Qp {
        fn output(&mut self, c: u8, encode: bool) {
            if encode {
                self.count += 3;
                if self.count > PER_LINE {
                    self.out.extend_from_slice(b"=\r\n");
                    self.count = 3;
                }
                self.out.extend_from_slice(&[
                    b'=',
                    HEX[usize::from(c >> 4)],
                    HEX[usize::from(c & 0xf)],
                ]);
            } else {
                self.count += 1;
                if self.count > PER_LINE {
                    self.out.extend_from_slice(b"=\r\n");
                    self.count = 1;
                }
                self.out.push(c);
            }
        }
        fn crlf(&mut self) {
            self.out.extend_from_slice(b"\r\n");
            self.count = 0;
        }
    }
    let mut q = Qp {
        out: Vec::with_capacity(bytes.len() * 3 / 2),
        count: 0,
        got_space: false,
        got_cr: false,
    };
    for &c in bytes {
        if q.got_space {
            q.output(b' ', c == b'\r' || c == b'\n');
            q.got_space = false;
        }
        if c == b'\r' {
            q.got_cr = true;
            q.crlf();
        } else {
            if c == b'\n' {
                if !q.got_cr {
                    q.crlf();
                }
            } else if c == b' ' {
                q.got_space = true;
            } else {
                q.output(c, c < 0o40 || c >= 0o177 || c == b'=');
            }
            q.got_cr = false;
        }
    }
    if q.got_space {
        q.output(b' ', true);
    }
    q.out
}

/// Angus `BASE64EncoderStream` (76 characters per line) as `MimeBodyPart.writeTo` leaves it: flushed, not closed, so
/// every full line ends with CRLF and a partial last line does not (`close()` would add that one).
fn base64_lines(bytes: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = Vec::with_capacity(encoded.len() + encoded.len() / 38 + 2);
    for line in encoded.as_bytes().chunks(76) {
        out.extend_from_slice(line);
        if line.len() == 76 {
            out.extend_from_slice(b"\r\n");
        }
    }
    out
}

/// `UniqueValue`'s JVM-wide counter, shared by boundaries and message ids.
static UNIQUE_ID: AtomicU32 = AtomicU32::new(0);

/// A `StringBuilder`'s identity hash code as `UniqueValue` takes it: a non-negative `int`.
fn identity_hash() -> u32 {
    rand::random::<u32>() & 0x7fff_ffff
}

/// `UniqueValue.getUniqueBoundaryValue`: `----=_Part_<counter>_<hash>.<millis>`.
fn boundary(millis: i64) -> String {
    format!(
        "----=_Part_{}_{}.{}",
        UNIQUE_ID.fetch_add(1, Ordering::Relaxed),
        identity_hash(),
        millis
    )
}

/// `UniqueValue.getUniqueMessageIDValue`: `<hash>.<counter>.<millis>` and the `@domain` of `mail.from`.
fn message_id(millis: i64, from: &str) -> String {
    let suffix = from.rfind('@').map_or(from, |at| &from[at..]);
    format!(
        "<{}.{}.{}{}>",
        identity_hash(),
        UNIQUE_ID.fetch_add(1, Ordering::Relaxed),
        millis,
        suffix
    )
}

/// `MailDateFormat` (`EEE, d MMM yyyy HH:mm:ss Z (z)`, `Locale.US`) in the server's zone, GMT as in the image.
fn mail_date(millis: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = millis.div_euclid(1000);
    let c = crate::crypto::civil(secs);
    let weekday = DAYS[secs.div_euclid(86_400).rem_euclid(7) as usize];
    format!(
        "{weekday}, {} {} {} {:02}:{:02}:{:02} +0000 (GMT)",
        c.day,
        MONTHS[c.month as usize - 1],
        c.year,
        c.hour,
        c.minute,
        c.second
    )
}

/// What `buildMessage` is given.
pub struct Message<'a> {
    pub from: Address,
    pub reply_to: Address,
    pub to: &'a str,
    pub subject: &'a str,
    pub text: Option<&'a str>,
    pub html: Option<&'a str>,
    /// `mail.mime.allowutf8` on the session.
    pub allowutf8: bool,
    /// `mail.from` (the converted `from`), for the Message-ID's domain.
    pub mail_from: &'a str,
}

/// `MimeMessage.writeTo` after `saveChanges` and `setSentDate`, as `SMTPTransport` sends it (`CRLFOutputStream`:
/// a lone CR or LF becomes CRLF). `None` for a multipart without parts, which `MimeMultipart.writeTo` refuses.
pub fn render(message: &Message, millis: i64) -> Option<Vec<u8>> {
    if message.text.is_none() && message.html.is_none() {
        return None;
    }
    // The multipart's boundary is drawn when it is created, before `saveChanges` draws the Message-ID.
    let boundary = boundary(millis);
    let mut out: Vec<u8> = Vec::new();
    let mut header = |name: &str, value: &str| {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    };
    // `InternetHeaders`' placeholder order: Date, From, Reply-To, To, Message-ID, Subject, then the rest as set.
    header("Date", &mail_date(millis));
    header(
        "From",
        &address_header("From", &message.from, message.allowutf8),
    );
    header(
        "Reply-To",
        &address_header("Reply-To", &message.reply_to, message.allowutf8),
    );
    header("To", message.to);
    header("Message-ID", &message_id(millis, message.mail_from));
    // Keycloak's `setSubject(encodeText(subject, "UTF-8", null))`; `setSubject` folds the (now ASCII) text.
    header("Subject", &fold(9, &encode_text(message.subject, "UTF-8")));
    header("MIME-Version", "1.0");
    header("Content-Type", &multipart_content_type(&boundary));
    out.extend_from_slice(b"\r\n");
    let parts = [
        (message.text, "text/plain; charset=UTF-8"),
        (message.html, "text/html; charset=UTF-8"),
    ];
    for (body, content_type) in parts {
        let Some(body) = body else { continue };
        let bytes = body.as_bytes();
        let encoding = text_encoding(bytes);
        out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        out.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
        out.extend_from_slice(format!("Content-Transfer-Encoding: {encoding}\r\n\r\n").as_bytes());
        match encoding {
            "7bit" => out.extend_from_slice(bytes),
            "quoted-printable" => out.extend_from_slice(&quoted_printable(bytes)),
            _ => out.extend_from_slice(&base64_lines(bytes)),
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    Some(crlf(&out))
}

/// Angus `CRLFOutputStream`: CR, LF and CRLF all become CRLF.
fn crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 16);
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                out.extend_from_slice(b"\r\n");
                if bytes.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
            }
            b'\n' => out.extend_from_slice(b"\r\n"),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Expected values below were sent by the 26.5.3 image (tests/scenarios/admin_smtp_test_connection.golden.json).

    #[test]
    fn display_names_encode_as_jakarta_mail_does() {
        let a = |p: &str| Address {
            address: "auto@keycloak.org".into(),
            personal: Some(p.into()),
        };
        assert_eq!(
            address_header("From", &a("Ключ Клоак"), false),
            "=?utf-8?B?0JrQu9GO0Ycg0JrQu9C+0LDQug==?= <auto@keycloak.org>"
        );
        assert_eq!(
            address_header("From", &a("Keycloak Tëst"), false),
            "=?utf-8?Q?Keycloak_T=C3=ABst?= <auto@keycloak.org>"
        );
        assert_eq!(
            address_header("From", &a("Keycloak Inc."), false),
            "\"Keycloak Inc.\" <auto@keycloak.org>"
        );
        assert_eq!(
            address_header("From", &a("Ops, \"Team\""), false),
            "\"Ops, \\\"Team\\\"\" <auto@keycloak.org>"
        );
        assert_eq!(
            address_header("From", &a("Ключ"), true),
            "\"Ключ\" <auto@keycloak.org>"
        );
        assert_eq!(
            address_header(
                "From",
                &a("Keycloak Server Administration Notifications for the Example Organisation"),
                false
            ),
            "\r\n\tKeycloak Server Administration Notifications for the Example Organisation\r\n <auto@keycloak.org>"
        );
        assert_eq!(
            address_header(
                "From",
                &a("Уведомления сервера Keycloak для очень длинного названия организации"),
                false
            ),
            "=?utf-8?B?0KPQstC10LTQvtC80LvQtdC90LjRjyDRgdC10YDQstC1?=\r\n =?utf-8?B?0YDQsCBLZXljbG9hayDQtNC70Y8g0L4=?=\r\n =?utf-8?B?0YfQtdC90Ywg0LTQu9C40L3QvdC+0LPQviDQvdCw0Lc=?=\r\n =?utf-8?B?0LLQsNC90LjRjyDQvtGA0LPQsNC90LjQt9Cw0YbQuNC4?=\r\n <auto@keycloak.org>"
        );
    }

    #[test]
    fn the_multipart_content_type_folds_before_the_boundary() {
        assert_eq!(
            multipart_content_type("----=_Part_0_1234567.1791283961000"),
            "multipart/alternative; \r\n\tboundary=\"----=_Part_0_1234567.1791283961000\""
        );
    }

    #[test]
    fn dates_follow_mail_date_format() {
        assert_eq!(
            mail_date(1_791_284_291_000),
            "Tue, 6 Oct 2026 10:58:11 +0000 (GMT)"
        );
    }

    #[test]
    fn bodies_pick_their_transfer_encoding() {
        assert_eq!(text_encoding(b"This is a test message"), "7bit");
        assert_eq!(
            text_encoding("Grüße aus Köln".as_bytes()),
            "quoted-printable"
        );
        assert_eq!(text_encoding("Привет".as_bytes()), "base64");
        assert_eq!(
            quoted_printable("a ü=\nb ".as_bytes()),
            b"a =C3=BC=3D\r\nb=20"
        );
    }

    /// `MimeBodyPart.writeTo` only flushes the encoder, so a partial last line gets no CRLF from it (the multipart's
    /// own CRLF follows); a full line always ends with one.
    #[test]
    fn base64_bodies_end_without_a_crlf_unless_the_last_line_is_full() {
        assert_eq!(base64_lines("Привет".as_bytes()), b"0J/RgNC40LLQtdGC");
        let full = [b'a'; 57];
        let line = "YWFh".repeat(19);
        assert_eq!(base64_lines(&full), format!("{line}\r\n").into_bytes());
        assert_eq!(
            base64_lines(&[b'a'; 60]),
            format!("{line}\r\nYWFh").into_bytes()
        );
    }
}
