//! The distinguished-name forms `X509ClientAuthenticator` compares: `X509Certificate.getSubjectDN().getName()`
//! (`sun.security.x509.X500Name.toString`, the regex comparison's input) and
//! `X500Principal.getName(RFC2253, CUSTOM_OIDS)` of the certificate's subject and of the configured DN read by
//! `new X500Principal(dn, CUSTOM_OIDS_REVERSED)` (the exact comparison), as JDK 21 renders them.
//!
//! A name is kept as its RDNs in display order (most specific first, the reverse of the DER `SEQUENCE`), each RDN's
//! attributes in the order they were read (the DER `SET`'s order for a certificate, the text's for a parsed name), as
//! the JDK keeps them; neither form sorts them.

use crate::crypto::der::{self, Reader};

/// An `AVA`: the attribute type (dotted OID) and its value as a DER tag and content.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Ava {
    oid: String,
    tag: u8,
    value: Vec<u8>,
}

/// RDNs in display order.
pub(crate) type Name = Vec<Vec<Ava>>;

const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const T61_STRING: u8 = 0x14;
const IA5_STRING: u8 = 0x16;
const GENERAL_STRING: u8 = 0x1b;
const UNIVERSAL_STRING: u8 = 0x1c;
const BMP_STRING: u8 = 0x1e;

const EMAIL_ADDRESS: &str = "1.2.840.113549.1.9.1";
const DOMAIN_COMPONENT: &str = "0.9.2342.19200300.100.1.25";

/// `X509ClientAuthenticator.CUSTOM_OIDS`: the keywords the RFC 2253 form uses for these OIDs.
const CUSTOM_OIDS: &[(&str, &str)] = &[
    ("2.5.4.5", "SERIALNUMBER"),
    ("2.5.4.15", "BUSINESSCATEGORY"),
    ("1.3.6.1.4.1.311.60.2.1.3", "JURISDICTIONCOUNTRYNAME"),
    (EMAIL_ADDRESS, "EMAILADDRESS"),
];

/// `AVAKeyword`'s table: keyword, OID, RFC 2253 compliant. When several keywords name one OID, the last one is the
/// one the JDK prints (`S`/`ST`, `DNQUALIFIER`/`DNQ`, `EMAIL`/`EMAILADDRESS`).
const KEYWORDS: &[(&str, &str, bool)] = &[
    ("CN", "2.5.4.3", true),
    ("C", "2.5.4.6", true),
    ("L", "2.5.4.7", true),
    ("S", "2.5.4.8", false),
    ("ST", "2.5.4.8", true),
    ("O", "2.5.4.10", true),
    ("OU", "2.5.4.11", true),
    ("T", "2.5.4.12", false),
    ("IP", "1.3.6.1.4.1.42.2.11.2.1", false),
    ("STREET", "2.5.4.9", true),
    ("DC", DOMAIN_COMPONENT, true),
    ("DNQUALIFIER", "2.5.4.46", false),
    ("DNQ", "2.5.4.46", false),
    ("SURNAME", "2.5.4.4", false),
    ("GIVENNAME", "2.5.4.42", false),
    ("INITIALS", "2.5.4.43", false),
    ("GENERATION", "2.5.4.44", false),
    ("EMAIL", EMAIL_ADDRESS, false),
    ("EMAILADDRESS", EMAIL_ADDRESS, false),
    ("UID", "0.9.2342.19200300.100.1.1", true),
    ("SERIALNUMBER", "2.5.4.5", false),
];

/// The certificate's subject (`X509Certificate.getSubjectX500Principal()`), or `None` when it does not parse.
pub(crate) fn subject(certificate: &[u8]) -> Option<Name> {
    name_field(certificate, false)
}

/// The certificate's issuer (`X509Certificate.getIssuerX500Principal()`), or `None` when it does not parse.
pub(crate) fn issuer(certificate: &[u8]) -> Option<Name> {
    name_field(certificate, true)
}

fn name_field(certificate: &[u8], issuer: bool) -> Option<Name> {
    let cert = Reader::new(certificate).sequence()?;
    let tbs = Reader::new(cert).sequence()?;
    let mut fields = Reader::new(tbs);
    // `[0] version` (absent in a v1 certificate), then the serial number.
    if fields.read()?.0 == 0xa0 {
        fields.read()?;
    }
    fields.read()?; // signature algorithm
    let (_, mut whole, _) = fields.read()?;
    if !issuer {
        fields.read()?; // validity
        whole = fields.read()?.1;
    }
    name(whole)
}

/// A DER `Name` (its whole encoding) as RDNs in display order, or `None` when it does not parse.
pub(crate) fn name(der: &[u8]) -> Option<Name> {
    let (tag, _, name) = Reader::new(der).read()?;
    if tag != 0x30 {
        return None;
    }
    let mut rdns = Vec::new();
    let mut sets = Reader::new(name);
    while let Some((tag, _, set)) = sets.read() {
        if tag != 0x31 {
            return None;
        }
        let mut avas = Vec::new();
        let mut atvs = Reader::new(set);
        while let Some((tag, _, atv)) = atvs.read() {
            if tag != 0x30 {
                return None;
            }
            let mut r = Reader::new(atv);
            let (oid_tag, _, oid) = r.read()?;
            let (tag, _, value) = r.read()?;
            if oid_tag != 0x06 {
                return None;
            }
            avas.push(Ava {
                oid: dotted(oid)?,
                tag,
                value: value.to_vec(),
            });
        }
        if avas.is_empty() {
            return None;
        }
        rdns.push(avas);
    }
    rdns.reverse();
    Some(rdns)
}

/// The first value of the attribute `oid` in display order, as BouncyCastle's `X500Name.getRDNs(oid)[0]` and
/// `IETFUtils.valueToString` give it (RFC 4514 escapes; a value that is not a string is `#` and its DER in hex).
pub(crate) fn first_value(name: &Name, oid: &str) -> Option<String> {
    let ava = name.iter().flatten().find(|a| a.oid == oid)?;
    let Some(text) = as_string(ava.tag, &ava.value) else {
        return Some(hex_value(ava));
    };
    let mut out = String::new();
    for (i, c) in text.chars().enumerate() {
        if matches!(c, ',' | '"' | '\\' | '+' | '=' | '<' | '>' | ';') || (i == 0 && c == '#') {
            out.push('\\');
        }
        out.push(c);
    }
    // Leading and trailing spaces are escaped.
    if out.starts_with(' ') {
        out.insert(0, '\\');
    }
    if out.ends_with(' ') && out.len() > 1 {
        let at = out.len() - 1;
        out.insert(at, '\\');
    }
    Some(out)
}

/// An OBJECT IDENTIFIER's content as dotted decimal.
fn dotted(body: &[u8]) -> Option<String> {
    let mut arcs: Vec<u128> = Vec::new();
    let mut n: u128 = 0;
    for (i, b) in body.iter().enumerate() {
        n = n.checked_mul(128)? | u128::from(b & 0x7f);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (n / 40).min(2);
                arcs.push(first);
                arcs.push(n - first * 40);
            } else {
                arcs.push(n);
            }
            n = 0;
        } else if i == body.len() - 1 {
            return None;
        }
    }
    if arcs.is_empty() {
        return None;
    }
    Some(
        arcs.iter()
            .map(u128::to_string)
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// `DerValue.isPrintableStringChar`.
fn printable(c: char) -> bool {
    c.is_ascii_alphanumeric() || " '()+,-./:=?".contains(c)
}

/// `DerValue.getAsString`, or `None` for a value that is not a string type.
fn as_string(tag: u8, value: &[u8]) -> Option<String> {
    let ascii = || {
        value
            .iter()
            .map(|&b| if b < 0x80 { char::from(b) } else { '\u{fffd}' })
            .collect()
    };
    match tag {
        UTF8_STRING => Some(String::from_utf8_lossy(value).into_owned()),
        PRINTABLE_STRING | IA5_STRING | GENERAL_STRING => Some(ascii()),
        T61_STRING => Some(value.iter().map(|&b| char::from(b)).collect()),
        BMP_STRING => {
            let units: Vec<u16> = value
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        UNIVERSAL_STRING => Some(
            value
                .chunks(4)
                .map(|c| {
                    let mut b = [0u8; 4];
                    b[..c.len()].copy_from_slice(c);
                    char::from_u32(u32::from_be_bytes(b)).unwrap_or('\u{fffd}')
                })
                .collect(),
        ),
        _ => None,
    }
}

/// `#` and the value's whole DER encoding in lower-case hex.
fn hex_value(ava: &Ava) -> String {
    let encoded = der::tlv(ava.tag, &ava.value);
    let mut out = String::from("#");
    for b in encoded {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// The keyword `AVAKeyword` prints for an OID (the last of its keywords), if any.
fn keyword(oid: &str, rfc2253: bool) -> Option<&'static str> {
    KEYWORDS
        .iter()
        .rev()
        .find(|(_, o, compliant)| *o == oid && (!rfc2253 || *compliant))
        .map(|(k, _, _)| *k)
}

/// `X500Name.toString()` (what `getSubjectDN().getName()` returns): RDNs joined by `", "`, an RDN's attributes by
/// `" + "`, each `AVA.toKeywordValueString` with the RFC 1779 quoting.
pub(crate) fn display(name: &Name) -> String {
    name.iter()
        .map(|rdn| rdn.iter().map(display_ava).collect::<Vec<_>>().join(" + "))
        .collect::<Vec<_>>()
        .join(", ")
}

fn display_ava(ava: &Ava) -> String {
    const SPECIALS: &str = ",=\n+<>#;\\\"";
    let mut out = match keyword(&ava.oid, false) {
        Some(k) => k.to_owned(),
        None => format!("OID.{}", ava.oid),
    };
    out.push('=');
    let Some(value) = as_string(ava.tag, &ava.value) else {
        out.push_str(&hex_value(ava));
        return out;
    };
    let chars: Vec<char> = value.chars().collect();
    let len = chars.len();
    let already_quoted = len > 1 && chars[0] == '"' && chars[len - 1] == '"';
    let mut quote = false;
    let mut previous_white = false;
    let mut body = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if already_quoted && (i == 0 || i == len - 1) {
            body.push(c);
            continue;
        }
        if printable(c) || SPECIALS.contains(c) {
            if !quote && ((i == 0 && (c == ' ' || c == '\n')) || SPECIALS.contains(c)) {
                quote = true;
            }
            if c != ' ' && c != '\n' {
                if c == '"' || c == '\\' {
                    body.push('\\');
                }
                previous_white = false;
            } else {
                if !quote && previous_white {
                    quote = true;
                }
                previous_white = true;
            }
            body.push(c);
        } else {
            previous_white = false;
            body.push(c);
        }
    }
    if body.ends_with([' ', '\n']) {
        quote = true;
    }
    if !already_quoted && quote {
        out.push('"');
        out.push_str(&body);
        out.push('"');
    } else {
        out.push_str(&body);
    }
    out
}

/// `org.bouncycastle.jce.X509Principal.getName()` (`X509Name.toString`): what `getSubjectDN().getName()` returns for a
/// certificate the lookup providers parse with BouncyCastle's certificate factory (a certificate from a request header;
/// the TLS chain is the JDK's, [`display`]). RDNs in the order they are encoded, joined by `,`, an RDN's attributes by
/// `+`, each as the BouncyCastle symbol (or the dotted OID) and the value with its specials backslash-escaped.
pub(crate) fn bc_display(name: &Name) -> String {
    name.iter()
        .rev()
        .map(|rdn| rdn.iter().map(bc_ava).collect::<Vec<_>>().join("+"))
        .collect::<Vec<_>>()
        .join(",")
}

/// `X509Name.DefaultSymbols`.
const BC_SYMBOLS: &[(&str, &str)] = &[
    ("2.5.4.6", "C"),
    ("2.5.4.10", "O"),
    ("2.5.4.12", "T"),
    ("2.5.4.11", "OU"),
    ("2.5.4.3", "CN"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.5", "SERIALNUMBER"),
    ("1.2.840.113549.1.9.1", "E"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("0.9.2342.19200300.100.1.1", "UID"),
    ("2.5.4.9", "STREET"),
    ("2.5.4.4", "SURNAME"),
    ("2.5.4.42", "GIVENNAME"),
    ("2.5.4.43", "INITIALS"),
    ("2.5.4.44", "GENERATION"),
    ("1.2.840.113549.1.9.8", "unstructuredAddress"),
    ("1.2.840.113549.1.9.2", "unstructuredName"),
    ("2.5.4.45", "UniqueIdentifier"),
    ("2.5.4.46", "DN"),
    ("2.5.4.65", "Pseudonym"),
    ("2.5.4.16", "PostalAddress"),
    ("1.3.36.8.3.14", "NameAtBirth"),
    ("1.3.6.1.5.5.7.9.4", "CountryOfCitizenship"),
    ("1.3.6.1.5.5.7.9.5", "CountryOfResidence"),
    ("1.3.6.1.5.5.7.9.3", "Gender"),
    ("1.3.6.1.5.5.7.9.2", "PlaceOfBirth"),
    ("1.3.6.1.5.5.7.9.1", "DateOfBirth"),
    ("2.5.4.17", "PostalCode"),
    ("2.5.4.15", "BusinessCategory"),
    ("2.5.4.20", "TelephoneNumber"),
    ("2.5.4.41", "Name"),
];

/// `X509Name.appendValue` of one attribute.
fn bc_ava(ava: &Ava) -> String {
    let mut out: Vec<char> = BC_SYMBOLS
        .iter()
        .find(|(o, _)| *o == ava.oid)
        .map_or(ava.oid.as_str(), |(_, k)| k)
        .chars()
        .collect();
    out.push('=');
    // A string value as its text (one that starts with `#` marked `\#`), anything else `#` and its DER in hex.
    let value = match as_string(ava.tag, &ava.value).filter(|_| ava.tag != UNIVERSAL_STRING) {
        Some(v) if v.starts_with('#') => format!("\\{v}"),
        Some(v) => v,
        None => hex_value(ava),
    };
    let start = out.len();
    out.extend(value.chars());
    let mut index = start;
    if value.starts_with("\\#") {
        index += 2;
    }
    while index < out.len() {
        if matches!(out[index], ',' | '"' | '\\' | '+' | '=' | '<' | '>' | ';') {
            out.insert(index, '\\');
            index += 1;
        }
        index += 1;
    }
    let mut start = start;
    while start < out.len() && out[start] == ' ' {
        out.insert(start, '\\');
        start += 2;
    }
    let mut end = out.len();
    while end > start && out[end - 1] == ' ' {
        out.insert(end - 1, '\\');
        end -= 1;
    }
    out.into_iter().collect()
}

/// `X500Principal.getName(CANONICAL)` (`X500Name.getRFC2253CanonicalName`): RDNs joined by `,`, a
/// multi-valued RDN's attributes sorted as `AVAComparator` sorts them and joined by `+`, each
/// `AVA.toRFC2253CanonicalString`. `X500Principal.equals` compares this form. The final `Normalizer` NFKD step is
/// not applied (no Unicode normalisation crate in the tree): it changes only non-ASCII compatibility characters.
pub(crate) fn canonical(name: &Name) -> String {
    let mut out = String::new();
    for (i, rdn) in name.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let mut avas: Vec<(&Ava, String)> = rdn.iter().map(|a| (a, canonical_ava(a))).collect();
        if avas.len() > 1 {
            avas.sort_by(|(a, ca), (b, cb)| {
                // `AVAComparator`: RFC 2253 keywords first, by canonical string; the others by OID arcs.
                let ka = keyword(&a.oid, true).is_some();
                let kb = keyword(&b.oid, true).is_some();
                match (ka, kb) {
                    (true, true) => ca.cmp(cb),
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    (false, false) => {
                        let arcs = |o: &str| -> Vec<u128> {
                            o.split('.').filter_map(|p| p.parse().ok()).collect()
                        };
                        arcs(&a.oid).cmp(&arcs(&b.oid))
                    }
                }
            });
        }
        for (j, (_, s)) in avas.iter().enumerate() {
            if j > 0 {
                out.push('+');
            }
            out.push_str(s);
        }
    }
    out
}

/// `AVA.toRFC2253CanonicalString`: the RFC 2253 keyword or dotted OID, a value that is a PrintableString or
/// UTF8String with its escapees escaped, whitespace runs collapsed and the ends trimmed, any other value as `#` and
/// its DER in hex; the whole lower-cased.
fn canonical_ava(ava: &Ava) -> String {
    const ESCAPEES: &str = ",+<>;\"\\";
    let key = keyword(&ava.oid, true).map_or_else(|| ava.oid.clone(), str::to_owned);
    let string = match ava.tag {
        PRINTABLE_STRING | UTF8_STRING => as_string(ava.tag, &ava.value),
        _ => None,
    };
    let value = match string {
        Some(v) if !key.starts_with(|c: char| c.is_ascii_digit()) => {
            let mut body = String::with_capacity(v.len());
            let mut previous_white = false;
            for (i, c) in v.chars().enumerate() {
                if printable(c) || ESCAPEES.contains(c) || (i == 0 && c == '#') {
                    if (i == 0 && c == '#') || ESCAPEES.contains(c) {
                        body.push('\\');
                    }
                    if !c.is_whitespace() {
                        previous_white = false;
                        body.push(c);
                    } else if !previous_white {
                        previous_white = true;
                        body.push(c);
                    }
                } else {
                    previous_white = false;
                    body.push(c);
                }
            }
            // `String.trim()`: every char up to U+0020 at either end.
            body.trim_matches(|c: char| c <= ' ').to_owned()
        }
        _ => hex_value(ava),
    };
    // `toUpperCase(Locale.US).toLowerCase(Locale.US)`.
    format!("{key}={value}").to_uppercase().to_lowercase()
}

/// `X500Principal.getName(RFC2253, CUSTOM_OIDS)`: RDNs joined by `,`, attributes by `+`, each
/// `AVA.toRFC2253String(CUSTOM_OIDS)`.
pub(super) fn rfc2253(name: &Name) -> String {
    name.iter()
        .map(|rdn| rdn.iter().map(rfc2253_ava).collect::<Vec<_>>().join("+"))
        .collect::<Vec<_>>()
        .join(",")
}

fn rfc2253_ava(ava: &Ava) -> String {
    const ESCAPEES: &str = ",=+<>#;\"\\";
    let custom = CUSTOM_OIDS
        .iter()
        .find(|(o, _)| *o == ava.oid)
        .map(|(_, k)| *k);
    let key = custom
        .or_else(|| keyword(&ava.oid, true))
        .map(str::to_owned)
        .unwrap_or_else(|| ava.oid.clone());
    let mut out = format!("{key}=");
    // A dotted type, or a value that is not one of the string types `isDerString(value, false)` accepts.
    let string = match ava.tag {
        PRINTABLE_STRING | T61_STRING | IA5_STRING | GENERAL_STRING | BMP_STRING | UTF8_STRING => {
            as_string(ava.tag, &ava.value)
        }
        _ => None,
    };
    let value = match string {
        Some(v) if !key.starts_with(|c: char| c.is_ascii_digit()) => v,
        _ => {
            out.push_str(&hex_value(ava));
            return out;
        }
    };
    let mut escaped: Vec<char> = Vec::new();
    for c in value.chars() {
        if ESCAPEES.contains(c) {
            escaped.push('\\');
            escaped.push(c);
        } else if c == '\0' {
            escaped.extend(['\\', '0', '0']);
        } else {
            escaped.push(c);
        }
    }
    // Leading and trailing spaces (and carriage returns) are escaped too.
    let blank = |c: &char| *c == ' ' || *c == '\r';
    let lead = escaped.iter().take_while(|c| blank(c)).count();
    let trail = escaped.len() - escaped.iter().rev().take_while(|c| blank(c)).count();
    for (i, c) in escaped.iter().enumerate() {
        if i < lead || i >= trail {
            out.push('\\');
        }
        out.push(*c);
    }
    out
}

/// `new X500Principal(dn, CUSTOM_OIDS_REVERSED)`: an RFC 1779 / RFC 2253 string read as `X500Name` reads it (`,` or
/// `;` between RDNs, `+` within one; keywords in any case, `OID.` or dotted types; quoted, escaped or `#`-hex values).
/// `None` where the JDK throws `IllegalArgumentException`.
pub(super) fn parse(dn: &str) -> Option<Name> {
    let chars: Vec<char> = dn.chars().collect();
    let mut p = Parser { chars, i: 0 };
    let mut rdns = Vec::new();
    if p.chars.iter().all(|c| c.is_whitespace()) {
        return Some(rdns);
    }
    let mut rdn = Vec::new();
    loop {
        let ava = p.ava()?;
        rdn.push(ava);
        p.skip_spaces();
        match p.next() {
            None => {
                rdns.push(rdn);
                return Some(rdns);
            }
            Some('+') => {}
            Some(',' | ';') => rdns.push(std::mem::take(&mut rdn)),
            Some(_) => return None,
        }
    }
}

struct Parser {
    chars: Vec<char>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.i).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }

    fn skip_spaces(&mut self) {
        while self
            .peek()
            .is_some_and(|c| c == ' ' || c == '\n' || c == '\r' || c == '\t')
        {
            self.i += 1;
        }
    }

    fn ava(&mut self) -> Option<Ava> {
        let mut key = String::new();
        loop {
            match self.next()? {
                '=' => break,
                ',' | ';' | '+' => return None,
                c => key.push(c),
            }
        }
        let oid = keyword_oid(key.trim())?;
        self.skip_spaces();
        let (tag, value) = match self.peek() {
            Some('#') => {
                self.i += 1;
                self.hex_value()?
            }
            Some('"') => {
                self.i += 1;
                let text = self.quoted()?;
                encode(&oid, text.trim())
            }
            _ => {
                let text = self.unquoted()?;
                encode(&oid, &text)
            }
        };
        Some(Ava { oid, tag, value })
    }

    /// `#` followed by the hex of one DER value.
    fn hex_value(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut digits = String::new();
        while let Some(c) = self.peek().filter(char::is_ascii_hexdigit) {
            digits.push(c);
            self.i += 1;
        }
        if digits.is_empty() || digits.len() % 2 != 0 {
            return None;
        }
        let bytes: Vec<u8> = (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).ok())
            .collect::<Option<_>>()?;
        let mut r = Reader::new(&bytes);
        let (tag, _, content) = r.read()?;
        Some((tag, content.to_vec()))
    }

    /// A backslash escape: a special character (or space) as itself, or hex pairs as UTF-8 bytes.
    fn escape(&mut self, out: &mut Vec<u8>) -> Option<()> {
        let c = self.next()?;
        if c.is_ascii_hexdigit() {
            let d = self.next().filter(char::is_ascii_hexdigit)?;
            out.push(u8::from_str_radix(&format!("{c}{d}"), 16).ok()?);
            return Some(());
        }
        if ",=\n+<>#;\\\" ".contains(c) {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            return Some(());
        }
        None
    }

    fn quoted(&mut self) -> Option<String> {
        let mut out = Vec::new();
        loop {
            match self.next()? {
                '"' => break,
                '\\' => self.escape(&mut out)?,
                c => {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
        }
        String::from_utf8(out).ok()
    }

    /// An unquoted value up to the next unescaped `,`, `;` or `+`; unescaped trailing spaces are dropped.
    fn unquoted(&mut self) -> Option<String> {
        let mut out = Vec::new();
        // The length up to the last character that is not an unescaped space.
        let mut keep = 0;
        while let Some(c) = self.peek() {
            match c {
                ',' | ';' | '+' => break,
                '"' | '<' | '>' => return None,
                '\\' => {
                    self.i += 1;
                    self.escape(&mut out)?;
                    keep = out.len();
                }
                c => {
                    self.i += 1;
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                    if c != ' ' {
                        keep = out.len();
                    }
                }
            }
        }
        out.truncate(keep);
        String::from_utf8(out).ok()
    }
}

/// `AVAKeyword.getOID(keyword, DEFAULT, CUSTOM_OIDS_REVERSED)`.
fn keyword_oid(keyword: &str) -> Option<String> {
    let upper = keyword.to_ascii_uppercase();
    if upper.is_empty() {
        return None;
    }
    if upper == "E" {
        return Some(EMAIL_ADDRESS.to_owned());
    }
    if let Some((oid, _)) = CUSTOM_OIDS.iter().find(|(_, k)| *k == upper) {
        return Some((*oid).to_owned());
    }
    let numeric = upper.strip_prefix("OID.").unwrap_or(&upper);
    if numeric.starts_with(|c: char| c.is_ascii_digit()) {
        let arcs: Vec<&str> = numeric.split('.').collect();
        let valid = arcs.len() >= 2
            && arcs
                .iter()
                .all(|a| !a.is_empty() && a.chars().all(|c| c.is_ascii_digit()));
        return valid.then(|| numeric.to_owned());
    }
    KEYWORDS
        .iter()
        .find(|(k, _, _)| *k == upper)
        .map(|(_, oid, _)| (*oid).to_owned())
}

/// The DER string type the JDK encodes a parsed value with: IA5String for an e-mail address or domain component,
/// PrintableString when every character allows it, UTF8String otherwise.
fn encode(oid: &str, text: &str) -> (u8, Vec<u8>) {
    let tag = if oid == EMAIL_ADDRESS || oid == DOMAIN_COMPONENT {
        IA5_STRING
    } else if text.chars().all(printable) {
        PRINTABLE_STRING
    } else {
        UTF8_STRING
    };
    (tag, text.as_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const X509_CLIENT_PEM: &str = include_str!("../../../tests/fixtures/https/x509-client.pem");

    fn certificate() -> Vec<u8> {
        use base64::Engine;
        let begin = X509_CLIENT_PEM.find("-----BEGIN CERTIFICATE-----").unwrap() + 27;
        let end = X509_CLIENT_PEM.find("-----END CERTIFICATE-----").unwrap();
        let b64: String = X509_CLIENT_PEM[begin..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap()
    }

    fn exact(dn: &str) -> Option<String> {
        parse(dn).map(|n| rfc2253(&n))
    }

    // Expected strings are JDK 21's (`X500Principal`, `X509Certificate`) for the same inputs.
    #[test]
    fn a_certificate_subject_renders_as_the_jdk_does() {
        let name = subject(&certificate()).unwrap();
        assert_eq!(
            display(&name),
            "CN=Client X, OU=Dev, O=\"Example, Inc.\", L=Brno, ST=JM, C=CZ, EMAILADDRESS=client@example.com, \
             SERIALNUMBER=12345, OID.2.5.4.15=Private Organization"
        );
        assert_eq!(
            rfc2253(&name),
            "CN=Client X,OU=Dev,O=Example\\, Inc.,L=Brno,ST=JM,C=CZ,EMAILADDRESS=client@example.com,\
             SERIALNUMBER=12345,BUSINESSCATEGORY=Private Organization"
        );
    }

    #[test]
    fn configured_names_parse_as_the_jdk_reads_them() {
        let cases: &[(&str, Option<&str>)] = &[
            (
                "CN=Client X, OU=Dev, O=\"Example, Inc.\", L=Brno, ST=JM, C=CZ, E=client@example.com, \
                 2.5.4.5=12345, OID.2.5.4.15=Private Organization",
                Some(
                    "CN=Client X,OU=Dev,O=Example\\, Inc.,L=Brno,ST=JM,C=CZ,EMAILADDRESS=client@example.com,\
                     SERIALNUMBER=12345,BUSINESSCATEGORY=Private Organization",
                ),
            ),
            ("cn=client x", Some("CN=client x")),
            ("CN=Client X;OU=Dev", Some("CN=Client X,OU=Dev")),
            (" CN = myclient ", Some("CN=myclient")),
            ("CN=a+OU=b", Some("CN=a+OU=b")),
            ("OU=a+CN=b", Some("OU=a+CN=b")),
            ("garbage", None),
            ("CN=#0c016d", Some("CN=m")),
            ("CN=a\\=b", Some("CN=a\\=b")),
            ("CN=a=b", Some("CN=a\\=b")),
            ("CN=a#b", Some("CN=a\\#b")),
            ("CN=#b", None),
            ("CN=a\"b", None),
            ("CN=a<b", None),
            ("CN=a\\c", None),
            ("CN=\\c3\\a9", Some("CN=é")),
            ("CN=\" a \"", Some("CN=a")),
            (
                "CN=a\\;b\\<c\\>d\\+e\\\"f\\\\g",
                Some("CN=a\\;b\\<c\\>d\\+e\\\"f\\\\g"),
            ),
            ("CN=\\ lead", Some("CN=\\ lead")),
            ("CN=trail\\ ", Some("CN=trail\\ ")),
            ("CN = a  b ", Some("CN=a  b")),
            ("1.2.3.4=foo", Some("1.2.3.4=#1303666f6f")),
            ("1.2.3.4=fo_o", Some("1.2.3.4=#0c04666f5f6f")),
            ("oid.2.5.4.3=x", Some("CN=x")),
            ("FOO=x", None),
            ("CN=x,", None),
            ("CN=x+", None),
            ("CN=a,,O=b", None),
            ("=x", None),
            ("businessCategory=x", Some("BUSINESSCATEGORY=x")),
            (
                "JURISDICTIONCOUNTRYNAME=CZ",
                Some("JURISDICTIONCOUNTRYNAME=CZ"),
            ),
            ("EMAIL=x@y", Some("EMAILADDRESS=x@y")),
            ("S=Brno", Some("ST=Brno")),
            ("DC=example,DC=com", Some("DC=example,DC=com")),
            (
                "T=Mr,DNQUALIFIER=q,SURNAME=s,GIVENNAME=g,INITIALS=i,GENERATION=III,IP=1.2.3.4,STREET=s",
                Some(
                    "2.5.4.12=#13024d72,2.5.4.46=#130171,2.5.4.4=#130173,2.5.4.42=#130167,2.5.4.43=#130169,\
                     2.5.4.44=#1303494949,1.3.6.1.4.1.42.2.11.2.1=#1307312e322e332e34,STREET=s",
                ),
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(exact(input).as_deref(), *expected, "{input}");
        }
    }

    #[test]
    fn the_display_form_quotes_as_rfc_1779() {
        let cases: &[(&str, &str)] = &[
            ("CN=a\\=b", "CN=\"a=b\""),
            ("CN=\\#ab", "CN=\"#ab\""),
            (
                "CN=a\\;b\\<c\\>d\\+e\\\"f\\\\g",
                "CN=\"a;b<c>d+e\\\"f\\\\g\"",
            ),
            ("CN=\\ lead", "CN=\" lead\""),
            ("CN=trail\\ ", "CN=\"trail \""),
            ("CN=a  b", "CN=\"a  b\""),
            ("CN=Žluť", "CN=Žluť"),
            ("1.2.3.4=foo", "OID.1.2.3.4=foo"),
            ("OU=a+CN=b", "OU=a + CN=b"),
            ("T=Mr,DNQUALIFIER=q,IP=1.2.3.4", "T=Mr, DNQ=q, IP=1.2.3.4"),
            (
                "JURISDICTIONCOUNTRYNAME=CZ",
                "OID.1.3.6.1.4.1.311.60.2.1.3=CZ",
            ),
            ("S=Brno", "ST=Brno"),
            ("CN=a/b", "CN=a/b"),
        ];
        for (input, expected) in cases {
            assert_eq!(display(&parse(input).unwrap()), *expected, "{input}");
        }
    }
}
