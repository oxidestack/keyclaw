//! `SAMLParser` over SAML 2.0 metadata as `EntityDescriptorDescriptionConverter.loadEntityDescriptors` runs it: the
//! metadata parsers of `saml-core` (`org.keycloak.saml.processing.core.parsers.saml.metadata`, `mdui`, `mdattr`),
//! ported after their design over a StAX-like event stream.
//!
//! The document is flattened into the events `AbstractParser.filterWhitespaces` lets through (start and end elements,
//! character data that is not whitespace only). [`element`] is `AbstractStaxParser.parse`: the expected start element
//! (exact `QName`), `instantiateElement`, then each child start element looked up in `SAMLMetadataQNames`
//! (`QNameEnumLookup`: exact, then by local name) and handed to the parser's `processSubElement`; a child that
//! `processSubElement` leaves unread is bypassed. Every failure is a `ParsingException` (`SAMLParser.parse` wraps
//! runtime exceptions too: `URI.create`, `Integer.parseInt`, `fromValue`), which the converter answers 400; the
//! runtime exceptions after parsing (a protocol message cast to an entity descriptor, a certificate node without a
//! value) are 500s that `KeycloakErrorHandler` logs.

use std::collections::HashMap;
use std::sync::OnceLock;

use roxmltree::{Document, Node, ParsingOptions};

use super::{
    IndexedEndpoint, RequestedAttribute, SpDescription, SpDescriptionError, SpKey, UiInfo,
    attribute, java_trim,
};
use crate::java::uri as java_uri;

mod assertion;
mod malformed;
mod protocol;
mod saml11;

/// `JBossSAMLURIConstants`.
const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const MDUI: &str = "urn:oasis:names:tc:SAML:metadata:ui";
const MDATTR: &str = "urn:oasis:names:tc:SAML:metadata:attribute";
const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML11: &str = "urn:oasis:names:tc:SAML:1.0:assertion";
const DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const X500: &str = "urn:oasis:names:tc:SAML:2.0:profiles:attribute:X500";
const XML: &str = "http://www.w3.org/XML/1998/namespace";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

type Res<T> = Result<T, SpDescriptionError>;

fn fail<T>(message: impl Into<String>) -> Res<T> {
    Err(SpDescriptionError::Parse(message.into()))
}

// ---------------------------------------------------------------------------------------------------------------
// SAMLMetadataQNames and QNameEnumLookup
// ---------------------------------------------------------------------------------------------------------------

/// The `SAMLMetadataQNames` constants the parsers switch on; `Attr` stands for every `ATTR_*` constant (a lookup can
/// answer one, no `processSubElement` handles it), `Unknown` for `UNKNOWN_ELEMENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Q {
    AdditionalMetadataLocation,
    AffiliateMember,
    AffiliationDescriptor,
    ArtifactResolutionService,
    AssertionConsumerService,
    AssertionIdRequestService,
    AttributeAuthorityDescriptor,
    AttributeConsumingService,
    AttributeProfile,
    AttributeService,
    AttributeValue,
    AuthnAuthorityDescriptor,
    AuthnQueryService,
    AuthzService,
    Company,
    ContactPerson,
    EmailAddress,
    EncryptionMethod,
    EntitiesDescriptor,
    EntityDescriptor,
    Extensions,
    GivenName,
    IdpSsoDescriptor,
    KeyDescriptor,
    ManageNameIdService,
    NameIdFormat,
    NameIdMappingService,
    OrganizationDisplayName,
    OrganizationName,
    Organization,
    OrganizationUrl,
    OrganizationUrlAlt,
    PdpDescriptor,
    RequestedAttribute,
    RoleDescriptor,
    ServiceDescription,
    ServiceName,
    SingleLogoutService,
    SingleSignOnService,
    SpSsoDescriptor,
    SurName,
    TelephoneNumber,
    Description,
    DisplayName,
    InformationUrl,
    Keywords,
    Logo,
    PrivacyStatementUrl,
    UiInfo,
    Attr,
    Signature,
    KeyInfo,
    KeySize,
    OaepParams,
    Attribute,
    Assertion,
    EntityAttributes,
    Unknown,
}

/// `SAMLMetadataQNames.values()` in declaration order: (constant, namespace, local name); `""` is no namespace.
const QNAMES: &[(Q, &str, &str)] = &[
    (
        Q::AdditionalMetadataLocation,
        MD,
        "AdditionalMetadataLocation",
    ),
    (Q::AffiliateMember, MD, "AffiliateMember"),
    (Q::AffiliationDescriptor, MD, "AffiliationDescriptor"),
    (
        Q::ArtifactResolutionService,
        MD,
        "ArtifactResolutionService",
    ),
    (Q::AssertionConsumerService, MD, "AssertionConsumerService"),
    (
        Q::AssertionIdRequestService,
        MD,
        "AssertionIDRequestService",
    ),
    (
        Q::AttributeAuthorityDescriptor,
        MD,
        "AttributeAuthorityDescriptor",
    ),
    (
        Q::AttributeConsumingService,
        MD,
        "AttributeConsumingService",
    ),
    (Q::AttributeProfile, MD, "AttributeProfile"),
    (Q::AttributeService, MD, "AttributeService"),
    (Q::AttributeValue, MD, "AttributeValue"),
    (Q::AuthnAuthorityDescriptor, MD, "AuthnAuthorityDescriptor"),
    (Q::AuthnQueryService, MD, "AuthnQueryService"),
    (Q::AuthzService, MD, "AuthzService"),
    (Q::Company, MD, "Company"),
    (Q::ContactPerson, MD, "ContactPerson"),
    (Q::EmailAddress, MD, "EmailAddress"),
    (Q::EncryptionMethod, MD, "EncryptionMethod"),
    (Q::EntitiesDescriptor, MD, "EntitiesDescriptor"),
    (Q::EntityDescriptor, MD, "EntityDescriptor"),
    (Q::Extensions, MD, "Extensions"),
    (Q::GivenName, MD, "GivenName"),
    (Q::IdpSsoDescriptor, MD, "IDPSSODescriptor"),
    (Q::KeyDescriptor, MD, "KeyDescriptor"),
    (Q::ManageNameIdService, MD, "ManageNameIDService"),
    (Q::NameIdFormat, MD, "NameIDFormat"),
    (Q::NameIdMappingService, MD, "NameIDMappingService"),
    (Q::OrganizationDisplayName, MD, "OrganizationDisplayName"),
    (Q::OrganizationName, MD, "OrganizationName"),
    (Q::Organization, MD, "Organization"),
    (Q::OrganizationUrl, MD, "OrganizationURL"),
    (Q::OrganizationUrlAlt, MD, "OrganizationUrl"),
    (Q::PdpDescriptor, MD, "PDPDescriptor"),
    (Q::RequestedAttribute, MD, "RequestedAttribute"),
    (Q::RoleDescriptor, MD, "RoleDescriptor"),
    (Q::ServiceDescription, MD, "ServiceDescription"),
    (Q::ServiceName, MD, "ServiceName"),
    (Q::SingleLogoutService, MD, "SingleLogoutService"),
    (Q::SingleSignOnService, MD, "SingleSignOnService"),
    (Q::SpSsoDescriptor, MD, "SPSSODescriptor"),
    (Q::SurName, MD, "SurName"),
    (Q::TelephoneNumber, MD, "TelephoneNumber"),
    (Q::Description, MDUI, "Description"),
    (Q::DisplayName, MDUI, "DisplayName"),
    (Q::InformationUrl, MDUI, "InformationURL"),
    (Q::Keywords, MDUI, "Keywords"),
    (Q::Logo, MDUI, "Logo"),
    (Q::PrivacyStatementUrl, MDUI, "PrivacyStatementURL"),
    (Q::UiInfo, MDUI, "UIInfo"),
    (Q::Attr, "", "entityID"),
    (Q::Attr, "", "ID"),
    (Q::Attr, "", "validUntil"),
    (Q::Attr, "", "cacheDuration"),
    (Q::Attr, "", "protocolSupportEnumeration"),
    (Q::Attr, "", "use"),
    (Q::Attr, "", "Algorithm"),
    (Q::Attr, XML, "lang"),
    (Q::Attr, "", "contactType"),
    (Q::Attr, "", "AuthnRequestsSigned"),
    (Q::Attr, "", "WantAssertionsSigned"),
    (Q::Attr, "", "WantAuthnRequestsSigned"),
    (Q::Attr, "", "Binding"),
    (Q::Attr, "", "Location"),
    (Q::Attr, "", "isDefault"),
    (Q::Attr, "", "index"),
    (Q::Attr, "", "ResponseLocation"),
    (Q::Attr, "", "FriendlyName"),
    (Q::Attr, "", "isRequired"),
    (Q::Attr, "", "Name"),
    (Q::Attr, "", "NameFormat"),
    (Q::Attr, "", "width"),
    (Q::Attr, "", "height"),
    (Q::Signature, DSIG, "Signature"),
    (Q::KeyInfo, DSIG, "KeyInfo"),
    (Q::KeySize, XMLENC, "KeySize"),
    (Q::OaepParams, XMLENC, "OAEPparams"),
    (Q::Attr, X500, "Encoding"),
    (Q::Attribute, SAML, "Attribute"),
    (Q::Assertion, SAML, "Assertion"),
    (Q::EntityAttributes, MDATTR, "EntityAttributes"),
    (Q::Unknown, MD, ""),
];

/// A `*QNames` enum the parsers switch on: its constants as (constant, namespace, local name) in declaration order,
/// `""` being no namespace, and its `UNKNOWN_ELEMENT`.
trait Token: Copy + PartialEq + 'static {
    const UNKNOWN: Self;
    fn table() -> &'static [(Self, &'static str, &'static str)];
    /// The `QNameEnumLookup` map, built once.
    fn cache() -> &'static OnceLock<Vec<(QName<'static>, Option<Self>)>>;

    /// `QNameEnumLookup.from`: the exact name, else the local name alone (a local name two namespaced constants share
    /// maps to nothing); nothing is `UNKNOWN_ELEMENT`.
    fn lookup(ns: &str, local: &str) -> Self {
        let map = Self::cache().get_or_init(|| {
            let mut map: HashMap<QName<'static>, Option<Self>> = HashMap::new();
            for &(q, ns, local) in Self::table() {
                map.insert((ns, local), Some(q));
                if !ns.is_empty() {
                    let relaxed = map.contains_key(&("", local));
                    map.insert(("", local), if relaxed { None } else { Some(q) });
                }
            }
            map.into_iter().collect()
        });
        let get = |ns: &str| {
            map.iter()
                .find(|((n, l), _)| *n == ns && *l == local)
                .and_then(|(_, q)| *q)
        };
        get(ns).or_else(|| get("")).unwrap_or(Self::UNKNOWN)
    }
}

impl Token for Q {
    const UNKNOWN: Self = Q::Unknown;

    fn table() -> &'static [(Self, &'static str, &'static str)] {
        QNAMES
    }

    fn cache() -> &'static OnceLock<Vec<(QName<'static>, Option<Self>)>> {
        static CACHE: OnceLock<Vec<(QName<'static>, Option<Q>)>> = OnceLock::new();
        &CACHE
    }
}

#[cfg(test)]
fn lookup(ns: &str, local: &str) -> Q {
    Q::lookup(ns, local)
}

// ---------------------------------------------------------------------------------------------------------------
// The event stream
// ---------------------------------------------------------------------------------------------------------------

type QName<'a> = (&'a str, &'a str);

fn qname<'a>(n: &Node<'a, '_>) -> QName<'a> {
    (n.tag_name().namespace().unwrap_or(""), n.tag_name().name())
}

#[derive(Clone, Copy)]
enum Ev<'a, 'i> {
    Start(Node<'a, 'i>),
    End(Node<'a, 'i>),
    Text(&'a str),
}

/// `AbstractParser.filterWhitespaces`: `\s*` character data is dropped (comments and processing instructions too).
fn java_whitespace_only(s: &str) -> bool {
    s.chars()
        .all(|c| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'))
}

fn flatten<'a, 'i>(n: Node<'a, 'i>, out: &mut Vec<Ev<'a, 'i>>) {
    out.push(Ev::Start(n));
    for c in n.children() {
        if c.is_element() {
            flatten(c, out);
        } else if let Some(t) = c.text().filter(|t| c.is_text() && !java_whitespace_only(t)) {
            out.push(Ev::Text(t));
        }
    }
    out.push(Ev::End(n));
}

struct Reader<'a, 'i> {
    events: Vec<Ev<'a, 'i>>,
    pos: usize,
    /// The events end at a fault of the document (not at its end) that the reader throws on when it gets there.
    faulty: bool,
    /// The reader got to that fault: the parse is a `ParsingException` from there on, whatever else it answers.
    thrown: std::cell::Cell<bool>,
}

impl<'a, 'i> Reader<'a, 'i> {
    fn peek(&self) -> Option<Ev<'a, 'i>> {
        let e = self.events.get(self.pos).copied();
        if e.is_none() && self.faulty {
            self.thrown.set(true);
        }
        e
    }

    fn advance(&mut self) -> Option<Ev<'a, 'i>> {
        let e = self.peek();
        if e.is_some() {
            self.pos += 1;
        }
        e
    }

    /// `StaxParserUtil.getNextStartElement`.
    fn next_start(&mut self) -> Res<Node<'a, 'i>> {
        while let Some(e) = self.advance() {
            if let Ev::Start(n) = e {
                return Ok(n);
            }
        }
        fail("no start element")
    }

    /// `StaxParserUtil.peekNextTag`.
    fn peek_next_tag(&mut self) -> Option<Ev<'a, 'i>> {
        while let Some(Ev::Text(_)) = self.peek() {
            self.pos += 1;
        }
        self.peek()
    }

    /// `StaxParserUtil.getElementText` after the start element was read: the text up to the end element, trimmed; a
    /// child element fails.
    fn element_text(&mut self) -> Res<String> {
        let mut text = String::new();
        loop {
            match self.advance() {
                Some(Ev::Text(t)) => text.push_str(t),
                Some(Ev::End(_)) => return Ok(java_trim(&text).to_owned()),
                Some(Ev::Start(_)) => {
                    return fail(
                        "elementGetText() function expects text only elment but START_ELEMENT was encountered.",
                    );
                }
                None => return fail("end of document in element text"),
            }
        }
    }

    /// `StaxParserUtil.advance` then `getElementText`: the text of the element at the reader.
    fn text_of_next(&mut self) -> Res<String> {
        self.advance();
        self.element_text()
    }

    /// `StaxParserUtil.getDOMElement` (`PicketLinkStaxToDOMTransformer`): the element at the reader, read whole; an
    /// element whose first content is text is read with `getElementText`, so a child element after that text fails.
    fn dom_element(&mut self) -> Res<Node<'a, 'i>> {
        let start = match self.advance() {
            Some(Ev::Start(n)) => n,
            _ => return fail("Writer should start with an element"),
        };
        if let Some(Ev::Text(_)) = self.peek() {
            self.element_text()?;
            return Ok(start);
        }
        let mut depth = 1;
        while depth > 0 {
            match self.advance() {
                Some(Ev::Start(_)) => {
                    if let Some(Ev::Text(_)) = self.peek() {
                        self.element_text()?;
                    } else {
                        depth += 1;
                    }
                }
                Some(Ev::End(_)) => depth -= 1,
                Some(Ev::Text(_)) => {}
                None => return fail("end of document in element"),
            }
        }
        Ok(start)
    }

    /// `StaxParserUtil.peekNextStartElement`: every event before the next start element is consumed.
    fn peek_next_start(&mut self) -> Option<Node<'a, 'i>> {
        loop {
            match self.peek()? {
                Ev::Start(n) => return Some(n),
                _ => self.pos += 1,
            }
        }
    }

    /// `StaxParserUtil.bypassElementBlock`: the element at the reader, read whole.
    fn whole_element(&mut self) -> Res<Node<'a, 'i>> {
        let start = self.next_start()?;
        let mut depth = 1;
        while depth > 0 {
            match self.advance() {
                Some(Ev::Start(_)) => depth += 1,
                Some(Ev::End(_)) => depth -= 1,
                Some(Ev::Text(_)) => {}
                None => return fail("end of document in element"),
            }
        }
        Ok(start)
    }
}

/// `AbstractStaxParser.parse` over a `*QNames` lookup.
fn element_in<'a, 'i, T, E: Token>(
    r: &mut Reader<'a, 'i>,
    expected: QName<'static>,
    instantiate: impl FnOnce(Node<'a, 'i>) -> Res<T>,
    mut sub: impl FnMut(&mut Reader<'a, 'i>, &mut T, E, Node<'a, 'i>) -> Res<()>,
) -> Res<T> {
    let start = r.next_start()?;
    let actual = qname(&start);
    if actual != expected {
        return fail(format!(
            "Expected {{{}}}{}, found {{{}}}{}",
            expected.0, expected.1, actual.0, actual.1
        ));
    }
    let mut target = instantiate(start)?;
    let mut current: Option<QName> = None;
    loop {
        match r.peek_next_tag() {
            None if r.thrown.get() => return fail("the document is not well-formed"),
            None => break,
            Some(Ev::End(n)) => {
                let q = qname(&n);
                if Some(q) == current {
                    r.pos += 1;
                    current = None;
                    continue;
                }
                if q == actual {
                    r.pos += 1;
                    break;
                }
                return fail(format!("Parser: Unknown end element: {}", q.1));
            }
            Some(Ev::Start(n)) => {
                let q = qname(&n);
                current = Some(q);
                let token = E::lookup(q.0, q.1);
                let at = r.pos;
                sub(r, &mut target, token, n)?;
                if r.pos == at {
                    r.whole_element()?;
                }
                if q == actual || token == E::UNKNOWN {
                    current = None;
                }
            }
            Some(Ev::Text(_)) => unreachable!("peek_next_tag skips text"),
        }
    }
    Ok(target)
}

/// `AbstractStaxParser.parse` of a metadata parser (`SAMLMetadataQNames`).
fn element<'a, 'i, T>(
    r: &mut Reader<'a, 'i>,
    expected: QName<'static>,
    instantiate: impl FnOnce(Node<'a, 'i>) -> Res<T>,
    sub: impl FnMut(&mut Reader<'a, 'i>, &mut T, Q, Node<'a, 'i>) -> Res<()>,
) -> Res<T> {
    element_in(r, expected, instantiate, sub)
}

fn unknown_tag<T>(n: &Node) -> Res<T> {
    fail(format!("Parser: Unknown tag: {}", n.tag_name().name()))
}

// ---------------------------------------------------------------------------------------------------------------
// Attribute values
// ---------------------------------------------------------------------------------------------------------------

/// `StaxParserUtil.getRequiredAttributeValue` (trimmed).
fn required<'a>(n: &Node<'a, '_>, name: &str) -> Res<&'a str> {
    match attribute(n, name) {
        Some(v) => Ok(v),
        None => fail(format!("Parser: Required attribute missing: {name}")),
    }
}

fn xml_lang<'a>(n: &Node<'a, '_>) -> Option<&'a str> {
    n.attribute((XML, "lang")).map(java_trim)
}

fn required_lang<'a>(n: &Node<'a, '_>) -> Res<&'a str> {
    xml_lang(n).map_or_else(|| fail("Parser: Required attribute missing: lang"), Ok)
}

/// `StaxParserUtil.getBooleanAttributeValue`: `Boolean.valueOf(v) || "1".equals(v)`.
fn boolean(n: &Node, name: &str) -> Option<bool> {
    attribute(n, name).map(|v| v.eq_ignore_ascii_case("true") || v == "1")
}

/// `URI.create` / `new URI`.
fn uri(s: &str) -> Res<String> {
    match java_uri::parse(s) {
        Ok(_) => Ok(s.to_owned()),
        Err(e) => fail(e),
    }
}

/// `Integer.parseInt` / `Integer.valueOf`.
fn int(s: &str) -> Res<i32> {
    java_uri::parse_int(s).map_or_else(|| fail(format!("For input string: \"{s}\"")), Ok)
}

/// `Long.parseLong` (`Character.digit` digits, as `java_uri::parse_int`).
fn java_parse_long(s: &str) -> Option<i64> {
    let units: Vec<u16> = s.encode_utf16().collect();
    let (&first, _) = units.split_first()?;
    let (negative, digits) = match first {
        c if c == u16::from(b'-') => (true, &units[1..]),
        c if c == u16::from(b'+') => (false, &units[1..]),
        c if c < u16::from(b'0') => return None,
        _ => (false, &units[..]),
    };
    if digits.is_empty() {
        return None;
    }
    let mut value: i128 = 0;
    for &u in digits {
        value = value * 10 + i128::from(java_uri::java_digit(u)?);
        if value > i128::from(i64::MAX) + 1 {
            return None;
        }
    }
    let value = if negative { -value } else { value };
    i64::try_from(value).ok()
}

/// `XMLTimeUtil.parseAsDuration`: an ISO 8601 period when it starts with `P` (`DatatypeFactory.newDuration(String)`),
/// otherwise `Long.parseLong` milliseconds.
fn duration(v: &str) -> bool {
    if v.starts_with('P') {
        xml_duration(v)
    } else {
        java_parse_long(v).is_some()
    }
}

/// `DurationImpl(String)` (the JDK's `javax.xml.datatype` implementation) for a value starting with `P`.
fn xml_duration(s: &str) -> bool {
    let c: Vec<char> = s.chars().collect();
    let digit_or_period = |ch: char| ch.is_ascii_digit() || ch == '.';
    let mut idx = 1;
    // `parsePiece`: digits and periods, then the designator; running out of input fails.
    let piece = |idx: &mut usize| -> Option<String> {
        let start = *idx;
        while *idx < c.len() && digit_or_period(c[*idx]) {
            *idx += 1;
        }
        if *idx == c.len() {
            return None;
        }
        *idx += 1;
        Some(c[start..*idx].iter().collect())
    };
    let mut date = Vec::new();
    while idx < c.len() && c[idx].is_ascii_digit() && date.len() < 3 {
        let Some(p) = piece(&mut idx) else {
            return false;
        };
        date.push(p);
    }
    let mut time_required = false;
    if idx < c.len() {
        if c[idx] != 'T' {
            return false;
        }
        idx += 1;
        time_required = true;
    }
    let mut time = Vec::new();
    while idx < c.len() && digit_or_period(c[idx]) && time.len() < 3 {
        let Some(p) = piece(&mut idx) else {
            return false;
        };
        time.push(p);
    }
    if (time_required && time.is_empty()) || idx != c.len() || (date.is_empty() && time.is_empty())
    {
        return false;
    }
    // `organizeParts`: designators in order, each at most once.
    let organize = |parts: &[String], tokens: &str| -> Option<Vec<(char, String)>> {
        let t: Vec<char> = tokens.chars().collect();
        let mut limit = t.len();
        let mut out = Vec::new();
        for p in parts.iter().rev() {
            let designator = p.chars().last()?;
            let at = t[..limit].iter().rposition(|&x| x == designator)?;
            limit = at;
            out.push((designator, p[..p.len() - 1].to_owned()));
        }
        Some(out)
    };
    let integer = |n: &str| !n.is_empty() && n.chars().all(|ch| ch.is_ascii_digit());
    let decimal = |n: &str| {
        n.chars().filter(|&ch| ch == '.').count() <= 1 && n.chars().any(|ch| ch.is_ascii_digit())
    };
    let (Some(date), Some(time)) = (organize(&date, "YMD"), organize(&time, "HMS")) else {
        return false;
    };
    date.iter().all(|(_, n)| integer(n))
        && time
            .iter()
            .all(|(d, n)| if *d == 'S' { decimal(n) } else { integer(n) })
}

/// `XMLTimeUtil.parse`: `DatatypeFactory.newXMLGregorianCalendar(String)` (`XMLGregorianCalendarImpl`'s lexical
/// parser): any of the `xs:dateTime`, `time`, `date`, `gYearMonth`, `gYear`, `gMonthDay`, `gMonth` and `gDay` forms,
/// fields in range, the day within its month.
fn xml_time(v: &str) -> bool {
    let c: Vec<char> = v.chars().collect();
    let len = c.len();
    let format = if v.contains('T') {
        "%Y-%M-%DT%h:%m:%s%z"
    } else if len >= 3 && c[2] == ':' {
        "%h:%m:%s%z"
    } else if v.starts_with("--") {
        if len >= 3 && c[2] == '-' {
            "---%D%z"
        } else if matches!(len, 4 | 5 | 10) {
            "--%M%z"
        } else {
            "--%M-%D%z"
        }
    } else {
        let end = if v.contains(':') {
            len.saturating_sub(6)
        } else {
            len
        };
        match (1..end).filter(|&i| c[i] == '-').count() {
            0 => "%Y%z",
            1 => "%Y-%M%z",
            _ => "%Y-%M-%D%z",
        }
    };
    let mut i = 0;
    let peek = |i: usize| c.get(i).copied();
    // `parseInt(min, max)`: two digits here.
    let two = |i: &mut usize| -> Option<i32> {
        let start = *i;
        let mut n = 0;
        while *i < len && *i - start < 2 && c[*i].is_ascii_digit() {
            n = n * 10 + c[*i].to_digit(10)? as i32;
            *i += 1;
        }
        (*i - start == 2).then_some(n)
    };
    // The year as its value modulo 400 (enough for the leap-year rule), `None` when unset.
    let mut year: Option<u32> = None;
    let (mut month, mut day, mut hour, mut minute, mut second) = (None, None, None, None, None);
    let f: Vec<char> = format.chars().collect();
    let mut fi = 0;
    while fi < f.len() {
        let fch = f[fi];
        fi += 1;
        if fch != '%' {
            if peek(i) != Some(fch) {
                return false;
            }
            i += 1;
            continue;
        }
        let field = f[fi];
        fi += 1;
        match field {
            'Y' => {
                if peek(i) == Some('-') {
                    i += 1;
                }
                let start = i;
                let mut m = 0u32;
                let mut zero = true;
                while i < len && c[i].is_ascii_digit() {
                    let d = c[i].to_digit(10).unwrap_or(0);
                    zero &= d == 0;
                    m = (m * 10 + d) % 400;
                    i += 1;
                }
                if i - start < 4 || zero {
                    return false;
                }
                year = Some(m);
            }
            'M' => match two(&mut i).filter(|m| (1..=12).contains(m)) {
                Some(m) => month = Some(m),
                None => return false,
            },
            'D' => match two(&mut i).filter(|d| (1..=31).contains(d)) {
                Some(d) => day = Some(d),
                None => return false,
            },
            'h' => match two(&mut i).filter(|h| (0..=24).contains(h)) {
                Some(h) => hour = Some(h),
                None => return false,
            },
            'm' => match two(&mut i).filter(|m| (0..=59).contains(m)) {
                Some(m) => minute = Some(m),
                None => return false,
            },
            's' => {
                match two(&mut i).filter(|s| (0..=60).contains(s)) {
                    Some(s) => second = Some(s),
                    None => return false,
                }
                if peek(i) == Some('.') {
                    i += 1;
                    let start = i;
                    while i < len && c[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i == start {
                        return false;
                    }
                }
            }
            'z' => match peek(i) {
                Some('Z') => i += 1,
                Some('+' | '-') => {
                    i += 1;
                    let Some(h) = two(&mut i) else {
                        return false;
                    };
                    if peek(i) != Some(':') {
                        return false;
                    }
                    i += 1;
                    let Some(m) = two(&mut i) else {
                        return false;
                    };
                    // `setTimezone`: within ±14:00.
                    if h * 60 + m > 14 * 60 {
                        return false;
                    }
                }
                _ => {}
            },
            _ => return false,
        }
    }
    if i != len {
        return false;
    }
    if hour == Some(24) && (minute.unwrap_or(0) != 0 || second.unwrap_or(0) != 0) {
        return false;
    }
    if let (Some(m), Some(d)) = (month, day) {
        let max = match m {
            2 => match year {
                None => 29,
                Some(y) if y % 400 == 0 || (y % 100 != 0 && y % 4 == 0) => 29,
                Some(_) => 28,
            },
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        if d > max {
            return false;
        }
    }
    true
}

/// `getXmlTimeAttributeValue` and `getXmlDurationAttributeValue` of `validUntil` and `cacheDuration`.
fn valid_until_and_cache_duration(n: &Node) -> Res<()> {
    if let Some(v) = attribute(n, "validUntil")
        && !xml_time(v)
    {
        return fail(format!("invalid validUntil {v}"));
    }
    if let Some(v) = attribute(n, "cacheDuration")
        && !duration(v)
    {
        return fail(format!("Failed to create cache duration: {v}"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// The metadata parsers
// ---------------------------------------------------------------------------------------------------------------

/// The parts of an `SPSSODescriptor` the converter reads; certificates are taken from the key infos only for the SP
/// it chooses.
struct Sp<'a, 'i> {
    want_assertions_signed: bool,
    single_logout: Vec<(String, String)>,
    assertion_consumers: Vec<IndexedEndpoint>,
    artifact_resolution: Vec<IndexedEndpoint>,
    name_id_formats: Vec<String>,
    /// `setExtensions`: the last one; its first `UIInfo`.
    ui_info: Option<UiInfo>,
    requested_attributes: Vec<RequestedAttribute>,
    /// `KeyDescriptor`s: `use` and the last `KeyInfo`.
    keys: Vec<(Option<&'static str>, Option<Node<'a, 'i>>)>,
}

/// `SAMLEndpointTypeParser`: binding and location.
fn endpoint(r: &mut Reader, expected: &'static str) -> Res<(String, String)> {
    element(
        r,
        (MD, expected),
        |n| {
            let binding = uri(required(&n, "Binding")?)?;
            let location = uri(required(&n, "Location")?)?;
            if let Some(v) = attribute(&n, "ResponseLocation") {
                uri(v)?;
            }
            Ok((binding, location))
        },
        |_, _, _, n| unknown_tag(&n),
    )
}

/// `SAMLIndexedEndpointTypeParser`.
fn indexed_endpoint(r: &mut Reader, expected: &'static str) -> Res<IndexedEndpoint> {
    element(
        r,
        (MD, expected),
        |n| {
            let binding = uri(required(&n, "Binding")?)?;
            let location = uri(required(&n, "Location")?)?;
            let is_default = boolean(&n, "isDefault");
            let index = attribute(&n, "index").map(int).transpose()?.unwrap_or(0);
            if let Some(v) = attribute(&n, "ResponseLocation") {
                uri(v)?;
            }
            Ok(IndexedEndpoint {
                binding,
                location,
                index,
                is_default,
            })
        },
        |_, _, _, n| unknown_tag(&n),
    )
}

/// `SAMLExtensionsParser`: the first `UIInfo`, if any.
fn extensions(r: &mut Reader) -> Res<Option<UiInfo>> {
    element(
        r,
        (MD, "Extensions"),
        |_| Ok(None),
        |r, ui: &mut Option<UiInfo>, token, _| {
            match token {
                Q::UiInfo => {
                    let info = ui_info(r)?;
                    ui.get_or_insert(info);
                }
                Q::EntityAttributes => entity_attributes(r)?,
                _ => {
                    r.dom_element()?;
                }
            }
            Ok(())
        },
    )
}

/// `SAMLUIInfoParser`: the logos and privacy statement URLs.
fn ui_info(r: &mut Reader) -> Res<UiInfo> {
    let info = UiInfo {
        logos: Vec::new(),
        privacy_statements: Vec::new(),
    };
    element(
        r,
        (MDUI, "UIInfo"),
        |_| Ok(info),
        |r, info, token, n| {
            match token {
                Q::DisplayName | Q::Description => {
                    required_lang(&n)?;
                    r.text_of_next()?;
                }
                // Not read: bypassed.
                Q::Keywords => {
                    required_lang(&n)?;
                }
                Q::InformationUrl => {
                    required_lang(&n)?;
                    uri(&r.text_of_next()?)?;
                }
                Q::PrivacyStatementUrl => {
                    let lang = required_lang(&n)?.to_owned();
                    let url = uri(&r.text_of_next()?)?;
                    info.privacy_statements.push((Some(lang), url));
                }
                Q::Logo => {
                    int(required(&n, "height")?)?;
                    int(required(&n, "width")?)?;
                    // `replaceAll("\\s+", "")`, then `new URI`.
                    let text: String = r
                        .text_of_next()?
                        .chars()
                        .filter(|&c| !matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'))
                        .collect();
                    info.logos.push(uri(&text)?);
                }
                _ => return unknown_tag(&n),
            }
            Ok(())
        },
    )
}

/// `SAMLEntityAttributesParser`.
fn entity_attributes(r: &mut Reader) -> Res<()> {
    element(
        r,
        (MDATTR, "EntityAttributes"),
        |_| Ok(()),
        |r, _, token, n| match token {
            Q::Attribute => attribute_element(r),
            Q::Assertion => assertion::assertion(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLAttributeParser` (metadata): an `saml:Attribute` with its values.
fn attribute_element(r: &mut Reader) -> Res<()> {
    element(
        r,
        (SAML, "Attribute"),
        |n| required(&n, "Name").map(|_| ()),
        |r, _, token, n| match token {
            Q::AttributeValue => attribute_value(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLAttributeValueParser.parse`.
fn attribute_value(r: &mut Reader) -> Res<()> {
    let start = r.next_start()?;
    if qname(&start) != (SAML, "AttributeValue") {
        return fail("Expected saml:AttributeValue");
    }
    if let Some(nil) = start.attribute((XSI, "nil")).map(java_trim) {
        if nil.eq_ignore_ascii_case("true") || nil == "1" {
            if !r.element_text()?.is_empty() {
                return fail("nil attribute is not in SAML20 format");
            }
            return Ok(());
        }
        return fail("Parser: Required attribute missing: xsi:nil");
    }
    let Some(kind) = start.attribute((XSI, "type")).map(java_trim) else {
        return match r.peek() {
            Some(Ev::Text(_)) => r.element_text().map(|_| ()),
            Some(Ev::Start(n)) if qname(&n) == (SAML, "NameID") => name_id(r),
            Some(Ev::End(_)) => Ok(()),
            _ => as_string(r),
        };
    };
    if kind.contains(":string") || kind.contains(":base64Binary") || kind.contains(":boolean") {
        r.element_text().map(|_| ())
    } else if kind.contains(":anyType") {
        as_string(r)
    } else if kind.contains(":date") {
        let text = r.element_text()?;
        if xml_time(&text) {
            Ok(())
        } else {
            fail(format!("invalid date {text}"))
        }
    } else {
        as_string(r)
    }
}

/// `SAMLAttributeValueParser.parseAsString`: child elements read up to the value's end element (left for the
/// caller), or the element text.
fn as_string(r: &mut Reader) -> Res<()> {
    if !matches!(r.peek(), Some(Ev::Start(_))) {
        return r.element_text().map(|_| ());
    }
    let mut level = 0;
    while let Some(e) = r.peek() {
        if level == 0 && matches!(e, Ev::End(_)) {
            break;
        }
        r.pos += 1;
        match e {
            Ev::Start(_) => level += 1,
            Ev::End(_) => level -= 1,
            Ev::Text(_) => {}
        }
    }
    Ok(())
}

/// `SAMLParserUtil.parseNameIDType`.
fn name_id(r: &mut Reader) -> Res<()> {
    let n = r.next_start()?;
    if let Some(format) = attribute(&n, "Format") {
        uri(format)?;
    }
    r.element_text().map(|_| ())
}

/// `SAMLOrganizationParser`.
fn organization(r: &mut Reader) -> Res<()> {
    element(
        r,
        (MD, "Organization"),
        |_| Ok(()),
        |r, _, token, n| {
            match token {
                Q::OrganizationName | Q::OrganizationDisplayName => {
                    r.text_of_next()?;
                }
                Q::OrganizationUrl | Q::OrganizationUrlAlt => {
                    uri(&r.text_of_next()?)?;
                }
                Q::Extensions => {
                    extensions(r)?;
                }
                _ => return unknown_tag(&n),
            }
            Ok(())
        },
    )
}

/// `SAMLContactPersonParser`.
fn contact_person(r: &mut Reader) -> Res<()> {
    element(
        r,
        (MD, "ContactPerson"),
        |n| {
            // `ContactTypeType.fromValue`.
            let kind = required(&n, "contactType")?;
            if ["technical", "support", "administrative", "billing", "other"].contains(&kind) {
                Ok(())
            } else {
                fail(kind)
            }
        },
        |r, _, token, n| {
            match token {
                Q::Company | Q::GivenName | Q::SurName | Q::EmailAddress | Q::TelephoneNumber => {
                    r.text_of_next()?;
                }
                Q::Extensions => {
                    extensions(r)?;
                }
                _ => return unknown_tag(&n),
            }
            Ok(())
        },
    )
}

/// `SAMLEncryptionMethodParser`.
fn encryption_method(r: &mut Reader) -> Res<()> {
    element(
        r,
        (MD, "EncryptionMethod"),
        |n| required(&n, "Algorithm").map(|_| ()),
        |r, _, token, _| {
            match token {
                Q::KeySize => {
                    let text = r.text_of_next()?;
                    if java_parse_long(&text).is_none() {
                        return fail(format!("For input string: \"{text}\""));
                    }
                }
                Q::OaepParams => {
                    r.text_of_next()?;
                }
                _ => {
                    r.dom_element()?;
                }
            }
            Ok(())
        },
    )
}

/// `SAMLKeyDescriptorParser`: `use` (`KeyTypes.fromValue` when not empty) and the last `KeyInfo`.
fn key_descriptor<'a, 'i>(
    r: &mut Reader<'a, 'i>,
) -> Res<(Option<&'static str>, Option<Node<'a, 'i>>)> {
    element(
        r,
        (MD, "KeyDescriptor"),
        |n| {
            let usage = match attribute(&n, "use") {
                None | Some("") => None,
                Some("signing") => Some("signing"),
                Some("encryption") => Some("encryption"),
                Some(other) => return fail(other),
            };
            Ok((usage, None))
        },
        |r, key, token, n| {
            match token {
                Q::KeyInfo => key.1 = Some(r.dom_element()?),
                Q::EncryptionMethod => encryption_method(r)?,
                _ => return unknown_tag(&n),
            }
            Ok(())
        },
    )
}

/// `SAMLRoleDecriptorTypeParser.processSubElement`; key descriptors are handed to `keys`.
fn role_child<'a, 'i>(
    r: &mut Reader<'a, 'i>,
    token: Q,
    n: Node<'a, 'i>,
    keys: Option<&mut Vec<(Option<&'static str>, Option<Node<'a, 'i>>)>>,
    ui: Option<&mut Option<UiInfo>>,
) -> Res<()> {
    match token {
        Q::KeyDescriptor => {
            let key = key_descriptor(r)?;
            if let Some(keys) = keys {
                keys.push(key);
            }
        }
        Q::Signature => {
            r.dom_element()?;
        }
        Q::Extensions => {
            let info = extensions(r)?;
            if let Some(ui) = ui {
                *ui = info;
            }
        }
        Q::Organization => organization(r)?,
        Q::ContactPerson => contact_person(r)?,
        _ => return unknown_tag(&n),
    }
    Ok(())
}

/// `SAMLRoleDecriptorTypeParser.parseOptionalArguments` and the required `protocolSupportEnumeration`.
fn role_attributes(n: &Node) -> Res<()> {
    required(n, "protocolSupportEnumeration")?;
    valid_until_and_cache_duration(n)
}

/// `SAMLSPSSODescriptorParser`.
fn sp_descriptor<'a, 'i>(r: &mut Reader<'a, 'i>) -> Res<Sp<'a, 'i>> {
    element(
        r,
        (MD, "SPSSODescriptor"),
        |n| {
            role_attributes(&n)?;
            Ok(Sp {
                want_assertions_signed: boolean(&n, "WantAssertionsSigned").unwrap_or(false),
                single_logout: Vec::new(),
                assertion_consumers: Vec::new(),
                artifact_resolution: Vec::new(),
                name_id_formats: Vec::new(),
                ui_info: None,
                requested_attributes: Vec::new(),
                keys: Vec::new(),
            })
        },
        |r, sp, token, n| {
            match token {
                Q::AssertionConsumerService => sp
                    .assertion_consumers
                    .push(indexed_endpoint(r, "AssertionConsumerService")?),
                Q::AttributeConsumingService => {
                    let attributes = attribute_consuming_service(r)?;
                    sp.requested_attributes.extend(attributes);
                }
                // `SAMLSSODescriptorTypeParser`.
                Q::ArtifactResolutionService => sp
                    .artifact_resolution
                    .push(indexed_endpoint(r, "ArtifactResolutionService")?),
                Q::SingleLogoutService => {
                    sp.single_logout.push(endpoint(r, "SingleLogoutService")?)
                }
                Q::ManageNameIdService => {
                    sp.single_logout.push(endpoint(r, "ManageNameIDService")?)
                }
                Q::NameIdFormat => sp.name_id_formats.push(r.text_of_next()?),
                _ => role_child(r, token, n, Some(&mut sp.keys), Some(&mut sp.ui_info))?,
            }
            Ok(())
        },
    )
}

/// `SAMLSSODescriptorTypeParser.processSubElement` for a descriptor whose contents the converter does not read.
fn sso_child<'a, 'i>(r: &mut Reader<'a, 'i>, token: Q, n: Node<'a, 'i>) -> Res<()> {
    match token {
        Q::ArtifactResolutionService => {
            indexed_endpoint(r, "ArtifactResolutionService")?;
        }
        Q::SingleLogoutService => {
            endpoint(r, "SingleLogoutService")?;
        }
        Q::ManageNameIdService => {
            endpoint(r, "ManageNameIDService")?;
        }
        Q::NameIdFormat => {
            r.text_of_next()?;
        }
        _ => role_child(r, token, n, None, None)?,
    }
    Ok(())
}

/// `SAMLIDPSSODescriptorParser`.
fn idp_descriptor(r: &mut Reader) -> Res<()> {
    element(
        r,
        (MD, "IDPSSODescriptor"),
        |n| role_attributes(&n),
        |r, _, token, n| {
            match token {
                Q::SingleSignOnService => {
                    endpoint(r, "SingleSignOnService")?;
                }
                Q::NameIdMappingService => {
                    endpoint(r, "NameIDMappingService")?;
                }
                Q::AssertionIdRequestService => {
                    endpoint(r, "AssertionIDRequestService")?;
                }
                Q::AttributeProfile => {
                    r.text_of_next()?;
                }
                Q::Attribute => attribute_element(r)?,
                _ => sso_child(r, token, n)?,
            }
            Ok(())
        },
    )
}

/// `SAMLAttributeAuthorityDescriptorParser`, `SAMLAuthnAuthorityDescriptorParser` and `SAMLPDPDescriptorParser`.
fn authority_descriptor(r: &mut Reader, kind: Q) -> Res<()> {
    let (name, service, service_name) = match kind {
        Q::AttributeAuthorityDescriptor => (
            "AttributeAuthorityDescriptor",
            Q::AttributeService,
            "AttributeService",
        ),
        Q::AuthnAuthorityDescriptor => (
            "AuthnAuthorityDescriptor",
            Q::AuthnQueryService,
            "AuthnQueryService",
        ),
        _ => ("PDPDescriptor", Q::AuthzService, "AuthzService"),
    };
    let attribute_authority = kind == Q::AttributeAuthorityDescriptor;
    element(
        r,
        (MD, name),
        |n| role_attributes(&n),
        |r, _, token, n| {
            match token {
                t if t == service => {
                    endpoint(r, service_name)?;
                }
                Q::AssertionIdRequestService => {
                    endpoint(r, "AssertionIDRequestService")?;
                }
                Q::NameIdFormat => {
                    r.text_of_next()?;
                }
                Q::AttributeProfile if attribute_authority => {
                    r.text_of_next()?;
                }
                Q::Attribute if attribute_authority => attribute_element(r)?,
                _ => role_child(r, token, n, None, None)?,
            }
            Ok(())
        },
    )
}

/// `SAMLAttributeConsumingServiceParser`: its requested attributes.
fn attribute_consuming_service(r: &mut Reader) -> Res<Vec<RequestedAttribute>> {
    element(
        r,
        (MD, "AttributeConsumingService"),
        |n| {
            int(required(&n, "index")?)?;
            Ok(Vec::new())
        },
        |r, out, token, n| {
            match token {
                Q::ServiceName | Q::ServiceDescription => {
                    r.text_of_next()?;
                }
                Q::RequestedAttribute => out.push(requested_attribute(r)?),
                _ => return unknown_tag(&n),
            }
            Ok(())
        },
    )
}

/// `SAMLRequestedAttributeParser`.
fn requested_attribute(r: &mut Reader) -> Res<RequestedAttribute> {
    element(
        r,
        (MD, "RequestedAttribute"),
        |n| {
            Ok(RequestedAttribute {
                name: required(&n, "Name")?.to_owned(),
                friendly_name: attribute(&n, "FriendlyName").map(str::to_owned),
                name_format: attribute(&n, "NameFormat").map(str::to_owned),
            })
        },
        |r, _, token, n| match token {
            Q::AttributeValue => attribute_value(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLEntityDescriptorParser`: the entity ID and its SP descriptors.
fn entity_descriptor<'a, 'i>(r: &mut Reader<'a, 'i>) -> Res<(String, Vec<Sp<'a, 'i>>)> {
    element(
        r,
        (MD, "EntityDescriptor"),
        |n| {
            let entity_id = required(&n, "entityID")?.to_owned();
            valid_until_and_cache_duration(&n)?;
            Ok((entity_id, Vec::new()))
        },
        |r, (_, sps), token, n| {
            match token {
                Q::Signature => {
                    r.dom_element()?;
                }
                Q::Extensions => {
                    extensions(r)?;
                }
                Q::IdpSsoDescriptor => idp_descriptor(r)?,
                Q::SpSsoDescriptor => sps.push(sp_descriptor(r)?),
                Q::AttributeAuthorityDescriptor
                | Q::AuthnAuthorityDescriptor
                | Q::PdpDescriptor => {
                    authority_descriptor(r, token)?;
                }
                Q::RoleDescriptor | Q::AffiliationDescriptor | Q::AdditionalMetadataLocation => {
                    r.whole_element()?;
                }
                Q::Organization => organization(r)?,
                Q::ContactPerson => contact_person(r)?,
                _ => return unknown_tag(&n),
            }
            Ok(())
        },
    )
}

/// An item of an `EntitiesDescriptor`: an entity descriptor, or a nested entities descriptor.
enum Entry<'a, 'i> {
    Entity(String, Vec<Sp<'a, 'i>>),
    Entities,
}

/// `SAMLEntitiesDescriptorParser`.
fn entities_descriptor<'a, 'i>(r: &mut Reader<'a, 'i>) -> Res<Vec<Entry<'a, 'i>>> {
    element(
        r,
        (MD, "EntitiesDescriptor"),
        |n| {
            valid_until_and_cache_duration(&n)?;
            Ok(Vec::new())
        },
        |r, entries, token, n| {
            match token {
                Q::Signature => {
                    r.dom_element()?;
                }
                Q::Extensions => {
                    extensions(r)?;
                }
                Q::EntityDescriptor => {
                    let (id, sps) = entity_descriptor(r)?;
                    entries.push(Entry::Entity(id, sps));
                }
                Q::EntitiesDescriptor => {
                    entities_descriptor(r)?;
                    entries.push(Entry::Entities);
                }
                _ => return unknown_tag(&n),
            }
            Ok(())
        },
    )
}

// ---------------------------------------------------------------------------------------------------------------
// The converter
// ---------------------------------------------------------------------------------------------------------------

/// The class `SAMLParser` reads a non-metadata root element into (`SAMLParser.PARSERS`).
fn message_class(q: QName) -> Option<&'static str> {
    Some(match q {
        (SAML11, "Assertion" | "EncryptedAssertion") => {
            "org.keycloak.dom.saml.v1.assertion.SAML11AssertionType"
        }
        (SAML11, "Response") => "org.keycloak.dom.saml.v1.protocol.SAML11ResponseType",
        (SAML11, "Request") => "org.keycloak.dom.saml.v1.protocol.SAML11RequestType",
        (SAMLP, "AuthnRequest") => "org.keycloak.dom.saml.v2.protocol.AuthnRequestType",
        (SAMLP, "Response") => "org.keycloak.dom.saml.v2.protocol.ResponseType",
        (SAMLP, "LogoutRequest") => "org.keycloak.dom.saml.v2.protocol.LogoutRequestType",
        (SAMLP, "LogoutResponse") => "org.keycloak.dom.saml.v2.protocol.StatusResponseType",
        (SAMLP, "ArtifactResolve") => "org.keycloak.dom.saml.v2.protocol.ArtifactResolveType",
        (SAMLP, "ArtifactResponse") => "org.keycloak.dom.saml.v2.protocol.ArtifactResponseType",
        (SAMLP, "AttributeQuery") => "org.keycloak.dom.saml.v2.protocol.AttributeQueryType",
        (SAML, "Assertion") => "org.keycloak.dom.saml.v2.assertion.AssertionType",
        (SAML, "EncryptedAssertion") => "org.keycloak.dom.saml.v2.assertion.EncryptedAssertionType",
        (SAML, "AuthnStatement") => "org.keycloak.dom.saml.v2.assertion.AuthnStatementType",
        _ => return None,
    })
}

/// The `SAMLParser.PARSERS` parser of a non-metadata root element.
fn message(r: &mut Reader, q: QName) -> Res<()> {
    match q {
        (SAML11, "Assertion" | "EncryptedAssertion") => saml11::assertion(r),
        (SAML11, "Response") => saml11::response(r),
        (SAML11, "Request") => saml11::request(r),
        (SAMLP, "AuthnRequest") => protocol::authn_request(r),
        (SAMLP, "Response") => protocol::response(r),
        (SAMLP, "LogoutRequest") => protocol::logout_request(r),
        (SAMLP, "LogoutResponse") => protocol::logout_response(r),
        (SAMLP, "ArtifactResolve") => protocol::artifact_resolve(r),
        (SAMLP, "ArtifactResponse") => protocol::artifact_response(r),
        (SAMLP, "AttributeQuery") => protocol::attribute_query(r),
        (SAML, "Assertion") => assertion::assertion(r),
        (SAML, "EncryptedAssertion") => assertion::encrypted_assertion(r),
        (SAML, "AuthnStatement") => assertion::authn_statement(r),
        _ => Ok(()),
    }
}

/// The `ClassCastException` of `(EntityDescriptorType) entities.getEntityDescriptor().get(0)`, as
/// `KeycloakErrorHandler` logs it (the class loader's identity hash is the JVM's own).
fn class_cast(class: &str) -> SpDescriptionError {
    const ENTITY: &str = "org.keycloak.dom.saml.v2.metadata.EntityDescriptorType";
    SpDescriptionError::Server(format!(
        "java.lang.ClassCastException: class {class} cannot be cast to class {ENTITY} ({class} and {ENTITY} are in \
         unnamed module of loader io.quarkus.bootstrap.runner.RunnerClassLoader @1698c449)"
    ))
}

/// A DOM node name (the qualified name as written).
fn node_name<'a>(n: &Node, input: &'a str) -> &'a str {
    input
        .get(n.range())
        .and_then(|s| s.strip_prefix('<'))
        .and_then(|s| {
            s.split(|c: char| c.is_whitespace() || c == '/' || c == '>')
                .next()
        })
        .unwrap_or("")
}

/// `SAMLMetadataUtil.getCertificate`: the first `X509Data` under the key info (by the name `X509Data`, then by
/// namespace, then by the name `ds:X509Data`), its first child named like `X509Certificate`, that child's first node
/// as the base64 text. A child without one, or whose first node is an element, is a `NullPointerException`.
fn certificate(key_info: Node, input: &str) -> Res<Option<Vec<u8>>> {
    let elements: Vec<Node> = key_info
        .descendants()
        .skip(1)
        .filter(Node::is_element)
        .collect();
    let data = elements
        .iter()
        .find(|n| node_name(n, input) == "X509Data")
        .or_else(|| elements.iter().find(|n| qname(n) == (DSIG, "X509Data")))
        .or_else(|| {
            elements
                .iter()
                .find(|n| node_name(n, input) == "ds:X509Data")
        });
    let Some(data) = data else {
        return Ok(None);
    };
    let Some(cert) = data
        .children()
        .find(|c| c.is_element() && node_name(c, input).contains("X509Certificate"))
    else {
        return Ok(None);
    };
    // The DOM `getDOMElement` builds holds no whitespace-only text, comments or processing instructions.
    let first = cert.children().find(|c| {
        c.is_element()
            || c.text()
                .is_some_and(|t| c.is_text() && !java_whitespace_only(t))
    });
    let text = match first {
        None => {
            return Err(SpDescriptionError::Server(
                "java.lang.NullPointerException: Cannot invoke \"org.w3c.dom.Node.getNodeValue()\" because \
                 \"certNode\" is null"
                    .into(),
            ));
        }
        Some(n) if n.is_element() => {
            return Err(SpDescriptionError::Server(
                "java.lang.NullPointerException: Cannot invoke \"String.replaceAll(String, String)\" because \
                 \"certNodeValue\" is null"
                    .into(),
            ));
        }
        Some(n) => n.text().unwrap_or(""),
    };
    let text: String = text
        .chars()
        .filter(|&c| !matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'))
        .collect();
    crate::crypto::b64_decode(&text)
        .filter(|der| crate::crypto::der::certificate_validity(der).is_some())
        .map_or_else(|| fail("Could not parse certificate"), |der| Ok(Some(der)))
}

/// `EntityDescriptorDescriptionConverter.loadEntityDescriptors` up to the client representation.
pub(super) fn parse(descriptor: &str) -> Res<SpDescription> {
    let mut input = std::borrow::Cow::Borrowed(descriptor);
    loop {
        let text: &str = &input;
        match Document::parse_with_options(text, options()) {
            Ok(doc) => return parse_document(text, &doc, 0, false),
            // The refusals of this parser, not faults of the document.
            Err(e @ (roxmltree::Error::DtdDetected | roxmltree::Error::NodesLimitReached)) => {
                return Err(SpDescriptionError::Parse(e.to_string()));
            }
            Err(e) => {
                let fault = match e {
                    // The input ended inside a construct or the root element: `roxmltree` gives no position.
                    roxmltree::Error::UnclosedRootNode
                    | roxmltree::Error::UnexpectedEndOfStream => text.len(),
                    _ => byte_offset(text, e.pos()),
                };
                // An end tag of the open element's parent closes both.
                if let roxmltree::Error::UnexpectedCloseTag(_, actual, _) = &e {
                    if let Some(next) = malformed::close_both(text, fault, actual) {
                        input = std::borrow::Cow::Owned(next);
                        continue;
                    }
                }
                // The reader scans what comes before the fault, then fails there.
                let parse_error = || SpDescriptionError::Parse(e.to_string());
                let cut = malformed::cut(text, fault).ok_or_else(parse_error)?;
                let doc = Document::parse_with_options(&cut.text, options())
                    .map_err(|_| parse_error())?;
                return parse_document(&cut.text, &doc, cut.open, true);
            }
        }
    }
}

fn options<'a>() -> ParsingOptions<'a> {
    ParsingOptions {
        allow_dtd: false,
        ..ParsingOptions::default()
    }
}

/// The byte offset of a `roxmltree` position (a row of `\n`-ended lines, a column in characters).
fn byte_offset(src: &str, pos: roxmltree::TextPos) -> usize {
    let mut start = 0;
    for _ in 1..pos.row {
        match src[start..].find('\n') {
            Some(k) => start += k + 1,
            None => return src.len(),
        }
    }
    let line = &src[start..];
    let col = (pos.col as usize).saturating_sub(1);
    start + line.char_indices().nth(col).map_or(line.len(), |(k, _)| k)
}

/// `faulty`: `doc` is the well-formed prefix of a document that is not, with `open` end elements added to close it.
/// The reader fails when it gets to the fault, except at the very first event under the root element, where the
/// document just ends (probed on 26.5.3: a fault in the first child's start tag, in the first text, or the end of the
/// input there; the parsers' loops stop and the parse answers with what it has).
fn parse_document(input: &str, doc: &Document, open: usize, faulty: bool) -> Res<SpDescription> {
    let root = doc.root_element();
    let mut events = Vec::new();
    flatten(root, &mut events);
    events.truncate(events.len() - open);
    let faulty = faulty && !(open == 1 && events.len() == 1);
    let mut r = Reader {
        events,
        pos: 0,
        faulty,
        thrown: std::cell::Cell::new(false),
    };
    let result = describe(&mut r, root, input);
    if r.thrown.get() {
        return Err(SpDescriptionError::Parse(
            "the document is not well-formed".into(),
        ));
    }
    result
}

fn describe(r: &mut Reader, root: Node, descriptor: &str) -> Res<SpDescription> {
    let q = qname(&root);
    let mut entries = if q == (MD, "EntityDescriptor") {
        let (id, sps) = entity_descriptor(r)?;
        vec![Entry::Entity(id, sps)]
    } else if q == (MD, "EntitiesDescriptor") {
        entities_descriptor(r)?
    } else if let Some(class) = message_class(q) {
        // `SAMLParser.PARSERS`: the message is parsed, then cast to an entity descriptor.
        message(r, q)?;
        return Err(class_cast(class));
    } else {
        return fail(format!("Unknown start element {{{}}}{}", q.0, q.1));
    };
    if entries.len() != 1 {
        return Err(SpDescriptionError::Refused(
            "Expected one entity descriptor",
        ));
    }
    let (entity_id, sps) = match entries.pop() {
        Some(Entry::Entity(id, sps)) => (id, sps),
        _ => {
            return Err(class_cast(
                "org.keycloak.dom.saml.v2.metadata.EntitiesDescriptorType",
            ));
        }
    };
    let Some(sp) = sps.into_iter().next() else {
        return Err(SpDescriptionError::Refused(
            "No SPSSODescriptorType defined in the entity descriptor file",
        ));
    };
    let mut keys = Vec::new();
    for (usage, key_info) in sp.keys {
        let certificate = match key_info {
            Some(k) => certificate(k, descriptor)?,
            None => None,
        };
        keys.push(SpKey { usage, certificate });
    }
    Ok(SpDescription {
        entity_id,
        want_assertions_signed: sp.want_assertions_signed,
        single_logout: sp.single_logout,
        assertion_consumers: sp.assertion_consumers,
        artifact_resolution: sp.artifact_resolution,
        name_id_formats: sp.name_id_formats,
        ui_info: sp.ui_info,
        requested_attributes: sp.requested_attributes,
        keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_as_the_jdk_reads_them() {
        for ok in [
            "P1D",
            "PT1H30M",
            "3600",
            "-5",
            "+5",
            "PT1.5S",
            "P1Y2M3DT4H5M6.7S",
            "P0D",
            "P99999999999999999999Y",
            "PT.5S",
            "PT5.S",
            "P1M",
            "PT1M",
            "P1DT1H.5S",
            "9223372036854775807",
            "-9223372036854775808",
            "\u{661}",
        ] {
            assert!(duration(ok), "{ok}");
        }
        for bad in [
            "-P1D",
            "P",
            "PT",
            "P1.5D",
            "abc",
            "PT1H1D",
            "99999999999999999999",
            "p1d",
            "P1DT",
            "P-1D",
            "1e3",
            "",
            "P1Y1Y",
            "P1D1Y",
            "P1.D",
            "PT1..5S",
            "PT1.5H",
            "P.5D",
            "P1",
            "PT1H1M1S1H",
            "P1Y2M3D4H",
            "PT.S",
            "9223372036854775808",
            "+",
            "-",
            "0x10",
        ] {
            assert!(!duration(bad), "{bad}");
        }
    }

    #[test]
    fn date_times_as_the_jdk_reads_them() {
        for ok in [
            "2030-01-01T00:00:00Z",
            "2030",
            "2030-01-01",
            "2030-01",
            "--01",
            "---01",
            "--01-02",
            "10:00:00",
            "2030-01-01T24:00:00Z",
            "2030-01-01T00:00:00.123456789Z",
            "-0001-01-01T00:00:00Z",
            "12030-01-01T00:00:00Z",
            "2028-02-29T00:00:00Z",
            "2030-01-01T00:00:00+14:00",
            "2030-01-01T24:00:00.5Z",
            "--01Z",
            "--02-29",
            "24:00:00",
            "2030-01-01T10:00:60",
            "-2030",
            "20301",
            "2030Z",
            "2030+01:00",
            "2030-01-01T00:00:00-00:00",
            "02030-01-01",
            "1000000-01-01",
            "0004-02-29",
            "-0004-02-29",
        ] {
            assert!(xml_time(ok), "{ok}");
        }
        for bad in [
            "abc",
            "2030-13-01T00:00:00Z",
            "2030-02-30T00:00:00Z",
            "2030-01-01T00:00:00+15:00",
            "0000-01-01",
            "2030-04-31T00:00:00Z",
            "2030-02-29T00:00:00Z",
            "2030-1-01",
            "2030-001-01",
            "+2030",
            "2030-01-01T00:00Z",
            "2030-01-01T00:00:00.Z",
            "2030-01-01T00:00:00+14:01",
            "2030-01-01T24:00:01Z",
            "--01-",
            "--02-30",
            "---32",
            "10:00",
            "2030-01-01T10:60:00",
            "2030-01-01T10:00:61",
            "-203",
            "203",
            "2030-01-01T00:00:00+1:00",
            "2030-01-01T00:00:00+0100",
            "2030-01-01T00:00:00z",
            "T",
            "2030-01-01T",
            "-0000-01-01",
            "2030-01-01t00:00:00",
            "2030-01-01T00:00:00 Z",
            "2030-02-29",
            "-0001-02-29",
            "2030-00-01",
            "2030-01-00",
            "2030-01-01T-1:00:00",
            "\u{661}\u{669}\u{669}\u{669}",
        ] {
            assert!(!xml_time(bad), "{bad}");
        }
    }

    #[test]
    fn lookup_falls_back_to_the_local_name() {
        assert_eq!(lookup(MD, "SPSSODescriptor"), Q::SpSsoDescriptor);
        assert_eq!(lookup("urn:x", "Organization"), Q::Organization);
        assert_eq!(lookup("", "KeyInfo"), Q::KeyInfo);
        assert_eq!(lookup(MD, "Name"), Q::Attr);
        assert_eq!(lookup(MD, "Foo"), Q::Unknown);
    }
}
