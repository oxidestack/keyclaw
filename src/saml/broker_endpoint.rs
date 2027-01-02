//! The SAML identity provider's response endpoint (`SAMLEndpoint`): `GET|POST
//! /realms/{realm}/broker/{alias}/endpoint` of a `providerId: saml` provider takes the provider's `SAMLResponse` (redirect
//! binding: deflated in the query; POST binding: the form), checks it as Keycloak 26.5.3 does (`basicChecks`, the
//! document, `Destination`, the binding's signature, then `handleLoginResponse`: the `RelayState`'s authentication
//! session, the status, the assertion, the issuers, `InResponseTo` against the `SAML_REQUEST_ID_BROKER` client note,
//! the signature requirements, the principal, the conditions) and hands the brokered identity to
//! `IdentityBrokerService.authenticated` ([`crate::oidc::broker`]). A `LogoutResponse` finishes the browser logout
//! that sent the provider its `LogoutRequest` (`handleLogoutResponse`). `GET.../endpoint/descriptor` is the
//! SP descriptor.
//!
//! Signatures are verified with `getIDPKeyLocator`'s keys ([`idp_locator`]): the redirect binding's
//! `SigAlg`/`Signature` over the query, the POST document's `ds:Signature`s ([`super::signature::verify_document`]) and
//! the assertion's ([`super::signature::assertion_signature_valid`]). As in Keycloak 26.8.4, the assertion that is read is
//! the response's first one, its own signature is the one that counts, and a signed message stands in for it only where
//! the message itself is signed.

use std::io::Read;

use roxmltree::{Document, Node};
use serde_json::{Value, json};

use super::Params;
use super::request::node_text;
use super::signature::Covers;
use super::xml::{ASSERTION_NS, DSIG_NS, PROTOCOL_NS};
use crate::http1::{Request, Response};
use crate::oidc::broker::{self as idb, SamlSession};
use crate::oidc::event::EventBuilder;
use crate::realm::Realm;
use crate::realm::idps::IdentityProvider;

const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const NAMEID_FORMAT_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
/// `JBossSAMLURIConstants.SUBJECT_CONFIRMATION_BEARER`.
const CONFIRMATION_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// The `reason` of a refused condition in Keycloak 26.8.4's event.
const CONDITIONS_NOT_VALID: &str =
    "Assertion conditions are not valid (expired, not yet valid, or audience mismatch)";
/// `Constants.AUTHENTICATION_EXPIRED_MESSAGE`.
const AUTHENTICATION_EXPIRED: &str = "authentication_expired";
/// `X500SAMLProfileConstants.EMAIL`.
const X500_EMAIL_URI: &str = "urn:oid:1.2.840.113549.1.9.1";
const X500_EMAIL_FRIENDLY: &str = "email";
/// `SAMLEndpoint.SAML_FEDERATED_SUBJECT_NAMEID` / `SAML_FEDERATED_SESSION_INDEX` (user session notes).
pub const SAML_FEDERATED_SUBJECT_NAMEID: &str = "SAML_FEDERATED_SUBJECT_NAMEID";
pub const SAML_FEDERATED_SESSION_INDEX: &str = "SAML_FEDERATED_SESSION_INDEX";

// ---------------------------------------------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------------------------------------------

/// A `NameIDType`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NameId {
    pub value: String,
    pub format: Option<String>,
    pub name_qualifier: Option<String>,
    pub sp_name_qualifier: Option<String>,
    pub sp_provided_id: Option<String>,
}

impl NameId {
    /// `NameIDType.serializeAsString` (`StringSerialization.serialize`): each field `N` when null, else `V` and the
    /// value with `;` doubled, joined by `;`.
    pub fn serialize(&self) -> String {
        let field = |v: Option<&str>| match v {
            None => "N".to_owned(),
            Some(s) => format!("V{}", s.replace(';', ";;")),
        };
        [
            field(self.name_qualifier.as_deref()),
            field(self.sp_name_qualifier.as_deref()),
            field(Some(&self.value)),
            field(self.format.as_deref()),
            field(self.sp_provided_id.as_deref()),
        ]
        .join(";")
    }

    /// `NameIDType.deserializeFromString` (`StringSerialization.Deserializer`): fields `N` (null) or `V<value>`,
    /// separated by a single `;` (a doubled `;;` is an escaped `;`), in the order [`Self::serialize`] writes them.
    pub fn deserialize(s: &str) -> NameId {
        let mut fields: Vec<Option<String>> = Vec::new();
        let mut chars = s.chars().peekable();
        while let Some(kind) = chars.next() {
            let mut value = String::new();
            while let Some(c) = chars.next() {
                if c == ';' {
                    if chars.peek() == Some(&';') {
                        chars.next();
                        value.push(';');
                        continue;
                    }
                    break;
                }
                value.push(c);
            }
            fields.push((kind == 'V').then_some(value));
        }
        let mut field = |i: usize| fields.get_mut(i).and_then(Option::take);
        NameId {
            name_qualifier: field(0),
            sp_name_qualifier: field(1),
            value: field(2).unwrap_or_default(),
            format: field(3),
            sp_provided_id: field(4),
        }
    }
}

/// An `AttributeType` of an `AttributeStatement`.
#[derive(Clone, Debug, Default)]
pub struct Attribute {
    pub name: Option<String>,
    pub friendly_name: Option<String>,
    pub values: Vec<String>,
}

/// A `ConditionAbstractType`.
#[derive(Clone, Debug, PartialEq)]
pub enum Condition {
    /// An `AudienceRestriction` and its audiences.
    Audience(Vec<String>),
    OneTimeUse,
    ProxyRestriction,
    /// One `ConditionsValidator` does not know (`INDETERMINATE`).
    Unknown,
}

/// `ConditionsType`.
#[derive(Clone, Debug, Default)]
pub struct Conditions {
    pub not_before: Option<String>,
    pub not_on_or_after: Option<String>,
    /// In document order.
    pub list: Vec<Condition>,
}

/// What `SubjectConfirmationDataValidator` reads of a `SubjectConfirmationDataType`.
#[derive(Clone, Debug, Default)]
pub struct Confirmation {
    pub not_before: Option<String>,
    pub not_on_or_after: Option<String>,
    pub recipient: Option<String>,
    pub in_response_to: Option<String>,
}

/// What `SAMLEndpoint` reads of an `AssertionType`.
#[derive(Clone, Debug, Default)]
pub struct Assertion {
    /// Where the element stands in [`SamlResponse::xml`]: what its signature is looked up by.
    pub at: std::ops::Range<usize>,
    pub id: Option<String>,
    pub issue_instant: Option<String>,
    pub issuer: Option<String>,
    pub name_id: Option<NameId>,
    pub has_subject: bool,
    /// The `SubjectConfirmationData` of each bearer `SubjectConfirmation` that has one.
    pub confirmations: Vec<Confirmation>,
    pub conditions: Option<Conditions>,
    pub authn_statement: bool,
    pub session_index: Option<String>,
    pub attributes: Vec<Attribute>,
    /// The subject holds an `EncryptedID` (`AssertionUtil.isIdEncrypted`).
    pub encrypted_id: bool,
}

/// What `SAMLEndpoint` reads of a `StatusResponseType`.
#[derive(Clone, Debug, Default)]
pub struct SamlResponse {
    /// A `samlp:Response` (`ResponseType`), not another status response.
    pub is_login_response: bool,
    pub destination: Option<String>,
    pub in_response_to: Option<String>,
    pub issuer: Option<String>,
    pub status_code: Option<String>,
    pub status_message: Option<String>,
    /// Plain and encrypted assertions, in order (`getAssertions`).
    pub assertion_count: usize,
    pub assertion_encrypted: bool,
    pub assertion: Option<Assertion>,
    /// A `ds:Signature` anywhere in the document (`PostBinding.containsUnencryptedSignature`).
    pub has_signature: bool,
    /// The decoded document, for its signatures.
    pub xml: String,
}

fn child<'a, 'i>(n: Node<'a, 'i>, ns: &str, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| {
        c.is_element() && c.tag_name().namespace() == Some(ns) && c.tag_name().name() == name
    })
}

fn children<'a, 'i: 'a>(
    n: Node<'a, 'i>,
    ns: &'a str,
    name: &'a str,
) -> impl Iterator<Item = Node<'a, 'i>> + 'a {
    n.children().filter(move |c| {
        c.is_element() && c.tag_name().namespace() == Some(ns) && c.tag_name().name() == name
    })
}

/// `SAMLAttributeValueParser.parse` of an `AttributeValue`: text (no `xsi:type`, or a string, base64Binary, date or
/// boolean one) is its text; element content of an untyped value, an `anyType` or any other type is kept as its inner XML
/// (`parseAsString`).
fn attribute_value(n: Node) -> String {
    const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
    let ty = n.attribute((XSI, "type"));
    let as_text = match ty {
        None => n.first_child().is_none_or(|c| !c.is_element()),
        Some(t) => {
            !t.contains(":anyType")
                && (t.contains(":string")
                    || t.contains(":base64Binary")
                    || t.contains(":date")
                    || t.contains(":boolean"))
        }
    };
    if as_text || !n.children().any(|c| c.is_element()) {
        return node_text(n);
    }
    let mut out = String::new();
    let mut defined: Vec<Vec<String>> = Vec::new();
    for c in n.children() {
        write_inner(c, &mut defined, &mut out);
    }
    out
}

/// One event of `parseAsString`'s writer: an element is written with its own declarations and attributes, then the
/// namespaces of its prefixes (and its attributes') that no enclosing element of the value added; only those the
/// parser added are remembered, so a prefix a descendant uses is declared again on every element that uses it.
fn write_inner(n: Node, defined: &mut Vec<Vec<String>>, out: &mut String) {
    use std::fmt::Write as _;
    if n.is_text() {
        for ch in n.text().unwrap_or_default().chars() {
            match ch {
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '&' => out.push_str("&amp;"),
                c => out.push(c),
            }
        }
        return;
    }
    if n.is_comment() {
        let _ = write!(out, "<!--{}-->", n.text().unwrap_or_default());
        return;
    }
    if !n.is_element() {
        return;
    }
    let tag = n.tag_name();
    let prefix_of = |uri: Option<&str>| -> Option<String> {
        uri.and_then(|u| n.lookup_prefix(u))
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
    };
    let qname = |p: &Option<String>, local: &str| match p {
        Some(p) => format!("{p}:{local}"),
        None => local.to_owned(),
    };
    let parent_ns: Vec<(Option<&str>, &str)> = n
        .parent_element()
        .map(|p| p.namespaces().map(|x| (x.name(), x.uri())).collect())
        .unwrap_or_default();
    let own: Vec<(Option<&str>, &str)> = n
        .namespaces()
        .map(|x| (x.name(), x.uri()))
        .filter(|x| !parent_ns.contains(x))
        .collect();
    let element_prefix = prefix_of(tag.namespace());
    let _ = write!(out, "<{}", qname(&element_prefix, tag.name()));
    for (name, uri) in &own {
        let _ = match name {
            Some(p) => write!(out, " xmlns:{p}=\"{}\"", escape_attr(uri)),
            None => write!(out, " xmlns=\"{}\"", escape_attr(uri)),
        };
    }
    let mut necessary: Vec<(String, String)> = Vec::new();
    if let Some(p) = &element_prefix {
        necessary.push((p.clone(), tag.namespace().unwrap_or_default().to_owned()));
    }
    for a in n.attributes() {
        let ap = prefix_of(a.namespace());
        let _ = write!(
            out,
            " {}=\"{}\"",
            qname(&ap, a.name()),
            escape_attr(a.value())
        );
        if let Some(p) = ap
            && !necessary.iter().any(|(k, _)| *k == p)
        {
            necessary.push((p, a.namespace().unwrap_or_default().to_owned()));
        }
    }
    necessary.retain(|(p, _)| {
        !defined.iter().flatten().any(|d| d == p)
            && !own.iter().any(|(name, _)| *name == Some(p.as_str()))
    });
    for (p, uri) in &necessary {
        let _ = write!(out, " xmlns:{p}=\"{}\"", escape_attr(uri));
    }
    out.push('>');
    defined.push(necessary.into_iter().map(|(p, _)| p).collect());
    for c in n.children() {
        write_inner(c, defined, out);
    }
    defined.pop();
    let _ = write!(out, "</{}>", qname(&element_prefix, tag.name()));
}

fn escape_attr(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

fn attr(n: Node, name: &str) -> Option<String> {
    n.attribute(name).map(str::to_owned)
}

/// `SAMLRequestParser.parseResponseRedirectBinding` / `PostBindingUtil.base64Decode` and `parseResponseDocument`:
/// `None` where the holder is null (not base64, not deflated, not a document, a DTD, not a status response).
pub fn decode(post: bool, value: &str) -> Option<SamlResponse> {
    let bytes = super::request::mime_base64(value).ok()?;
    let xml = if post {
        bytes
    } else {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(bytes.as_slice())
            .read_to_end(&mut out)
            .ok()?;
        out
    };
    parse(&String::from_utf8(xml).ok()?)
}

/// The document as `SAMLParser` reads a status response.
pub fn parse(text: &str) -> Option<SamlResponse> {
    let doc = Document::parse(text).ok()?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(PROTOCOL_NS)
        || !root.tag_name().name().ends_with("Response")
    {
        return None;
    }
    let status = child(root, PROTOCOL_NS, "Status");
    let mut out = SamlResponse {
        is_login_response: root.tag_name().name() == "Response",
        destination: attr(root, "Destination"),
        in_response_to: attr(root, "InResponseTo"),
        issuer: child(root, ASSERTION_NS, "Issuer").map(node_text),
        status_code: status
            .and_then(|s| child(s, PROTOCOL_NS, "StatusCode"))
            .and_then(|c| attr(c, "Value")),
        status_message: status
            .and_then(|s| child(s, PROTOCOL_NS, "StatusMessage"))
            .map(node_text),
        has_signature: root.descendants().any(|n| {
            n.is_element()
                && n.tag_name().namespace() == Some(DSIG_NS)
                && n.tag_name().name() == "Signature"
        }),
        ..SamlResponse::default()
    };
    for n in root
        .children()
        .filter(|c| c.is_element() && c.tag_name().namespace() == Some(ASSERTION_NS))
    {
        match n.tag_name().name() {
            "Assertion" => {
                if out.assertion_count == 0 {
                    out.assertion = Some(assertion(n));
                }
                out.assertion_count += 1;
            }
            "EncryptedAssertion" => {
                if out.assertion_count == 0 {
                    out.assertion_encrypted = true;
                }
                out.assertion_count += 1;
            }
            _ => {}
        }
    }
    out.xml = text.to_owned();
    Some(out)
}

fn assertion(n: Node) -> Assertion {
    let subject = child(n, ASSERTION_NS, "Subject");
    let name_id = subject
        .and_then(|s| child(s, ASSERTION_NS, "NameID"))
        .map(|e| NameId {
            value: node_text(e),
            format: attr(e, "Format"),
            name_qualifier: attr(e, "NameQualifier"),
            sp_name_qualifier: attr(e, "SPNameQualifier"),
            sp_provided_id: attr(e, "SPProvidedID"),
        });
    let confirmations = subject
        .into_iter()
        .flat_map(|s| children(s, ASSERTION_NS, "SubjectConfirmation"))
        .filter(|c| c.attribute("Method") == Some(CONFIRMATION_BEARER))
        .filter_map(|c| child(c, ASSERTION_NS, "SubjectConfirmationData"))
        .map(|d| Confirmation {
            not_before: attr(d, "NotBefore"),
            not_on_or_after: attr(d, "NotOnOrAfter"),
            recipient: attr(d, "Recipient"),
            in_response_to: attr(d, "InResponseTo"),
        })
        .collect();
    let conditions = child(n, ASSERTION_NS, "Conditions").map(|c| Conditions {
        not_before: attr(c, "NotBefore"),
        not_on_or_after: attr(c, "NotOnOrAfter"),
        list: c
            .children()
            .filter(Node::is_element)
            .map(
                |cond| match (cond.tag_name().namespace(), cond.tag_name().name()) {
                    (Some(ASSERTION_NS), "AudienceRestriction") => Condition::Audience(
                        children(cond, ASSERTION_NS, "Audience")
                            .map(node_text)
                            .collect(),
                    ),
                    (Some(ASSERTION_NS), "OneTimeUse") => Condition::OneTimeUse,
                    (Some(ASSERTION_NS), "ProxyRestriction") => Condition::ProxyRestriction,
                    _ => Condition::Unknown,
                },
            )
            .collect(),
    });
    let authn = child(n, ASSERTION_NS, "AuthnStatement");
    let attributes = children(n, ASSERTION_NS, "AttributeStatement")
        .flat_map(|s| children(s, ASSERTION_NS, "Attribute").collect::<Vec<_>>())
        .map(|a| Attribute {
            name: attr(a, "Name"),
            friendly_name: attr(a, "FriendlyName"),
            values: children(a, ASSERTION_NS, "AttributeValue")
                .map(attribute_value)
                .collect(),
        })
        .collect();
    Assertion {
        at: n.range(),
        id: attr(n, "ID"),
        issue_instant: attr(n, "IssueInstant"),
        issuer: child(n, ASSERTION_NS, "Issuer").map(node_text),
        has_subject: subject.is_some(),
        name_id,
        confirmations,
        conditions,
        authn_statement: authn.is_some(),
        session_index: authn.and_then(|a| attr(a, "SessionIndex")),
        attributes,
        encrypted_id: subject
            .and_then(|s| child(s, ASSERTION_NS, "EncryptedID"))
            .is_some(),
    }
}

/// An `xs:dateTime` as milliseconds since the epoch (`XMLTimeUtil.parse`), `None` when it does not parse. The text is the
/// sender's and is read before any signature is checked; only ASCII text goes on to be cut by position.
pub fn instant_millis(v: &str) -> Option<i64> {
    let v = v.trim();
    let b = v.as_bytes();
    if !v.is_ascii()
        || b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| v.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, s) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    let mut rest = &v[19..];
    let mut millis = 0;
    if let Some(fraction) = rest.strip_prefix('.') {
        let n = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        let digits = format!("{:0<3}", &fraction[..n.min(3)]);
        millis = digits.parse::<i64>().ok()?;
        rest = &fraction[n..];
    }
    let offset = match rest {
        "" | "Z" => 0,
        z if z.len() == 6 && (z.starts_with('+') || z.starts_with('-')) && &z[3..4] == ":" => {
            let sign = if z.starts_with('-') { -1 } else { 1 };
            sign * (z[1..3].parse::<i64>().ok()? * 3600 + z[4..6].parse::<i64>().ok()? * 60)
        }
        _ => return None,
    };
    // Howard Hinnant's `days_from_civil`.
    let y = if mo <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + h * 3600 + mi * 60 + s - offset) * 1000 + millis)
}

/// `DestinationValidator.validate(expected, actual)`: equal URIs, or equal once the scheme's default port is added
/// to or dropped from the expected one. An absent actual destination is valid.
pub fn destination_valid(expected: &str, actual: Option<&str>) -> bool {
    let Some(actual) = actual else {
        return true;
    };
    if expected == actual {
        return true;
    }
    let Some((scheme, rest)) = expected.split_once("://") else {
        return false;
    };
    let default = match scheme {
        "http" => "80",
        "https" => "443",
        _ => return false,
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let updated = match authority.rsplit_once(':') {
        Some((host, port)) if port == default => format!("{scheme}://{host}{path}"),
        Some(_) => return false,
        None => format!("{scheme}://{authority}:{default}{path}"),
    };
    updated == actual
}

/// `ConditionsValidator.validateExpiration`: now is in the window widened by the clock skew, and the window is not
/// empty. An absent bound is open; one that is not an instant is not valid.
fn window_valid(
    not_before: Option<&str>,
    not_on_or_after: Option<&str>,
    now: i64,
    skew_millis: i64,
) -> bool {
    let not_before = not_before.map(instant_millis);
    let not_on_or_after = not_on_or_after.map(instant_millis);
    if not_before == Some(None) || not_on_or_after == Some(None) {
        return false;
    }
    let (not_before, not_on_or_after) = (not_before.flatten(), not_on_or_after.flatten());
    if let (Some(nb), Some(na)) = (not_before, not_on_or_after)
        && nb >= na
    {
        return false;
    }
    not_before.is_none_or(|nb| now >= nb - skew_millis)
        && not_on_or_after.is_none_or(|na| now < na + skew_millis)
}

/// `validateSubjectConfirmationData` of Keycloak 26.8.4 (`SubjectConfirmationDataValidator`, SAML 2.0 profiles 4.1.4.3):
/// one of the bearer confirmations is valid now, names `endpoint` where it names a recipient, and the `expected` request
/// where it names one. An assertion without such a confirmation is not valid.
fn subject_confirmed(
    assertion: &Assertion,
    expected: Option<&str>,
    endpoint: &str,
    now: i64,
    skew_millis: i64,
) -> bool {
    assertion.confirmations.iter().any(|c| {
        window_valid(
            c.not_before.as_deref(),
            c.not_on_or_after.as_deref(),
            now,
            skew_millis,
        ) && c
            .recipient
            .as_deref()
            .is_none_or(|r| destination_valid(r, Some(endpoint)))
            && match (expected, c.in_response_to.as_deref()) {
                (Some(expected), Some(answered)) => answered == expected,
                _ => true,
            }
    })
}

/// `ConditionsValidator.isValid`: the validity window widened by the clock skew, then each condition (an audience
/// restriction must name one of the allowed audiences; an unknown condition is not valid). As in Keycloak 26.8.4 a
/// `ProxyRestriction` is not valid where `reject_proxy_restriction`, nor beside another one, and a `OneTimeUse` is valid
/// alone and where `use_once` has not seen the assertion ([`super::one_time_use::register`]). `Ok(Err)` holds the
/// event's `reason`, for the conditions 26.5.3 does not check; the first condition that is not valid ends the check.
async fn check_conditions(
    conditions: Option<&Conditions>,
    now: i64,
    skew_millis: i64,
    allowed: &[String],
    reject_proxy_restriction: bool,
    use_once: impl Future<Output = Result<Result<(), String>, String>>,
) -> Result<Result<(), Option<String>>, String> {
    let not_valid = || Ok(Err(Some(CONDITIONS_NOT_VALID.to_owned())));
    let Some(c) = conditions else {
        return Ok(Ok(()));
    };
    if !window_valid(
        c.not_before.as_deref(),
        c.not_on_or_after.as_deref(),
        now,
        skew_millis,
    ) {
        return Ok(Err(None));
    }
    let mut proxy_restrictions = 0;
    let mut use_once = Some(use_once);
    for condition in &c.list {
        match condition {
            Condition::Audience(audiences) => {
                if !audiences
                    .iter()
                    .any(|aud| allowed.iter().any(|a| destination_valid(aud, Some(a))))
                {
                    return Ok(Err(None));
                }
            }
            Condition::OneTimeUse => {
                let Some(use_once) = use_once.take() else {
                    return not_valid();
                };
                if let Err(reason) = use_once.await? {
                    return Ok(Err(Some(reason)));
                }
            }
            Condition::ProxyRestriction => {
                proxy_restrictions += 1;
                if proxy_restrictions > 1 || reject_proxy_restriction {
                    return not_valid();
                }
            }
            Condition::Unknown => return Ok(Err(None)),
        }
    }
    Ok(Ok(()))
}

// ---------------------------------------------------------------------------------------------------------------
// The endpoint
// ---------------------------------------------------------------------------------------------------------------

/// `ErrorPage.error(session, null, status, message)`: the realm's error page, no cache header (the endpoint's resource
/// methods are not `@NoCache`).
fn error_page(request: &Request, realm: &Realm, status: u16, message: &str) -> Response {
    let mut page = crate::theme::resources::error_page(realm, request, status, message);
    page.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("Cache-Control"));
    page
}

/// `PostBinding` / `RedirectBinding`.
struct Binding<'a> {
    realm_id: &'a str,
    post: bool,
    params: &'a Params,
    request: &'a Request,
    /// The message came out of an `ArtifactResponse` (`ArtifactBinding`), whose signatures were checked with it.
    artifact: bool,
    /// `ArtifactBinding.unencryptedSignaturesVerified`: the `ArtifactResponse`'s signatures were verified, and what
    /// they cover.
    verified: Option<Covers>,
}

impl Binding<'_> {
    /// `containsUnencryptedSignature`: a `ds:Signature` in the POST document; `SigAlg` and `Signature` in the
    /// redirect query.
    fn contains_unencrypted_signature(&self, doc: &SamlResponse) -> bool {
        if self.verified.is_some() {
            return true;
        }
        if self.post {
            doc.has_signature
        } else {
            let q = super::query(self.request);
            q.first("SigAlg").is_some() && q.first("Signature").is_some()
        }
    }

    /// `verifySignature(SAML_RESPONSE_KEY, holder)`: what the verified signatures cover (`isMessageFullySigned` is
    /// [`Covers::Message`]; a response left to the signature of its assertion is [`Covers::Assertions`]), `Ok(Err)` for a
    /// `VerificationException`, `Err` for the `RuntimeException` of a key locator that cannot be built or (POST
    /// binding) a key load that failed.
    fn verify_signature(
        &self,
        doc: &SamlResponse,
        idp: &IdentityProvider,
    ) -> Result<Result<Covers, String>, String> {
        if self.artifact {
            // `ArtifactBinding.verifySignature`: the second pass keeps what the first one verified.
            return Ok(Ok(self.verified.unwrap_or(Covers::Assertions)));
        }
        if self.post {
            // `PostBinding.verifySignature`: an unsigned login response with assertions is checked on its assertion.
            if !doc.has_signature && doc.is_login_response && doc.assertion_count > 0 {
                return Ok(Ok(Covers::Assertions));
            }
            // `SamlProtocolUtils.verifyDocumentSignature(document, getIDPKeyLocator())`.
            let locator = idp_locator(self.realm_id, idp)?;
            match super::signature::verify_document(&doc.xml, &locator) {
                Ok(covers) => Ok(Ok(covers)),
                Err(super::signature::Failure::Invalid(message)) => Ok(Err(message)),
                Err(super::signature::Failure::Load(cause)) => {
                    Err(format!("java.lang.RuntimeException: {cause}"))
                }
            }
        } else {
            // `SamlProtocolUtils.verifyRedirectSignature(holder, getIDPKeyLocator(), uri, SAMLResponse, ..)`: every
            // failure inside, a key load's too, is the `VerificationException`.
            let locator = idp_locator(self.realm_id, idp)?;
            Ok(super::signature::verify_redirect(
                super::encoded_query(self.request),
                &super::signature::Redirect {
                    param: "SAMLResponse",
                    message: self.params.first("SAMLResponse").unwrap_or_default(),
                    relay_state: self.params.first("RelayState"),
                    xml: Some(&doc.xml),
                },
                &locator,
            )
            .map(|()| Covers::Message)
            .map_err(|failure| match failure {
                super::signature::Failure::Invalid(message)
                | super::signature::Failure::Load(message) => message,
            }))
        }
    }
}

/// `getIDPKeyLocator`: the keys of the provider's metadata descriptor (`SamlMetadataKeyLocator` over
/// `SamlMetadataPublicKeyLoader(forIdP)`, model key `<realm id>::idp::<internalId>`) or of its `signingCertificate` list
/// ([`super::signature::certificates_locator`]).
fn idp_locator(
    realm_id: &str,
    idp: &IdentityProvider,
) -> Result<super::signature::Locator, String> {
    if let Some(url) = idp
        .config("metadataDescriptorUrl")
        .filter(|u| !u.trim().is_empty())
        && idp_config_true(idp, "useMetadataDescriptorUrl")
    {
        return Ok(super::signature::Locator::Metadata {
            model: super::metadata_keys::idp_model_key(realm_id, &idp.internal_id),
            url: url.to_owned(),
            for_idp: true,
        });
    }
    super::signature::certificates_locator(
        idp.config("signingCertificate"),
        crate::clock::current_time_millis(),
    )
    .map_err(|e| format!("java.lang.RuntimeException: {e}"))
}

fn idp_config_true(idp: &IdentityProvider, key: &str) -> bool {
    idp.config(key)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `redirectBinding` / `postBinding` (`@Consumes` form) and `Binding.execute` for `GET|POST broker/{alias}/endpoint`
/// of a SAML provider; `None` for a POST that is not a form.
pub async fn endpoint(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    post: bool,
    client_name: Option<&str>,
) -> Result<Option<Response>, String> {
    let params = if post {
        if !super::form_content_type(request) {
            return Ok(None);
        }
        if let Some(refused) = crate::oidc::form_refused(request, realm) {
            return Ok(Some(refused));
        }
        Params(crate::oidc::form(request))
    } else {
        super::query(request)
    };
    // `SAMLEndpoint`'s own builder, and `IdentityBrokerService`'s (`IDENTITY_PROVIDER_LOGIN`), the callback's.
    let mut ev = EventBuilder::new(realm, request);
    let mut event = EventBuilder::new(realm, request);
    event.event("IDENTITY_PROVIDER_LOGIN");
    // `samlIdpInitiatedSSO`'s `noBackButtonCacheControlHeader`, set before its error pages too.
    let mut no_back_button = false;
    let answer = crate::stack::debug_boxed(|| {
        execute(
            request,
            realm,
            idp,
            &params,
            post,
            client_name,
            &mut no_back_button,
            &mut ev,
            &mut event,
        )
    })
    .await;
    crate::stack::debug_boxed(|| ev.flush()).await;
    crate::stack::debug_boxed(|| event.flush()).await;
    answer.map(|r| {
        let mut r = if post {
            form_security_headers(r, realm)
        } else {
            r
        };
        if no_back_button {
            r.headers.insert(
                0,
                (
                    "Cache-Control",
                    crate::oidc::browser::NO_BACK_BUTTON.to_owned(),
                ),
            );
        }
        Some(r)
    })
}

/// `DefaultSecurityHeadersProvider.isHtml` for the POST binding's form request: an answer without a media type (the
/// `302`s of `IdentityBrokerService.authenticated`, built with the generic set) gets the HTML set, CSP and
/// `X-Frame-Options` included. The JAX-RS headers come out sorted by name (case-insensitively) after the cookies, with
/// the length last, as on the oracle.
fn form_security_headers(r: Response, realm: &Realm) -> Response {
    let has =
        |r: &Response, name: &str| r.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
    if has(&r, "Content-Type") || has(&r, "Content-Security-Policy") {
        return r;
    }
    const GENERIC: [&str; 5] = [
        "Referrer-Policy",
        "Strict-Transport-Security",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "X-Robots-Tag",
    ];
    let mut r = r;
    let all = std::mem::take(&mut r.headers);
    let (mut cookies, mut rest, mut length) = (Vec::new(), Vec::new(), Vec::new());
    for (k, v) in all {
        if GENERIC.iter().any(|g| g.eq_ignore_ascii_case(&k)) {
            continue;
        }
        if k.eq_ignore_ascii_case("Set-Cookie") {
            cookies.push((k, v));
        } else if k.eq_ignore_ascii_case("content-length") {
            length.push((k, v));
        } else {
            rest.push((k, v));
        }
    }
    let mut r = crate::realm::http::html_security_headers(r, Some(realm));
    rest.append(&mut r.headers);
    rest.sort_by_key(|(k, _)| k.to_ascii_lowercase());
    cookies.append(&mut rest);
    cookies.append(&mut length);
    r.headers = cookies;
    r
}

async fn execute(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    params: &Params,
    post: bool,
    client_name: Option<&str>,
    no_back_button: &mut bool,
    ev: &mut EventBuilder,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let saml_request = params.first("SAMLRequest");
    let saml_response = params.first("SAMLResponse");
    let saml_art = params.first("SAMLart");
    // `basicChecks` (the SSL check passes for the connections `sslRequired` lets through everywhere else).
    if !realm.column_bool("enabled") {
        ev.event("LOGIN_ERROR");
        ev.error("realm_disabled");
        return Ok(error_page(request, realm, 400, "realmNotEnabledMessage"));
    }
    if saml_request.is_none() && saml_response.is_none() && saml_art.is_none() {
        ev.event("LOGIN");
        ev.error("invalid_request");
        return Ok(error_page(request, realm, 400, "invalidRequestMessage"));
    }
    // `RedirectBinding.basicChecks` of Keycloak 26.8.4.
    if !post
        && super::signature::repeated_redirect_parameter(
            super::encoded_query(request).map(|(k, _)| k),
        )
        .is_some()
    {
        ev.event("IDENTITY_PROVIDER_RESPONSE");
        ev.error("invalid_request");
        return Ok(error_page(request, realm, 400, "invalidRequestMessage"));
    }
    if let Some(message) = saml_request {
        return crate::stack::debug_boxed(|| {
            handle_saml_request(request, realm, idp, params, post, message, ev)
        })
        .await;
    }
    let artifact_params;
    let (params, post, artifact, verified) = match saml_art {
        Some(art) => {
            match crate::stack::debug_boxed(|| {
                handle_saml_art(request, realm, idp, params, art, ev)
            })
            .await?
            {
                Ok((embedded, verified)) => {
                    // `execute(null, embeddedResponseAsBase64, null, relayState, clientId)`: the POST binding.
                    let mut list = vec![("SAMLResponse".to_owned(), embedded)];
                    if let Some(relay) = params.first("RelayState") {
                        list.push(("RelayState".to_owned(), relay.to_owned()));
                    }
                    artifact_params = Params(list);
                    (&artifact_params, true, true, verified)
                }
                Err(answer) => return Ok(answer),
            }
        }
        None => (params, post, false, None),
    };
    let saml_response = params.first("SAMLResponse");
    let saml_response = saml_response.unwrap_or_default();
    let binding = Binding {
        realm_id: &realm.id,
        post,
        params,
        request,
        artifact,
        verified,
    };
    // `handleSamlResponse`.
    let Some(doc) = decode(post, saml_response) else {
        ev.event("IDENTITY_PROVIDER_RESPONSE");
        ev.detail("reason", Some("invalid_saml_document"));
        ev.error("invalid_saml_response");
        return Ok(error_page(
            request,
            realm,
            400,
            "identityProviderInvalidResponseMessage",
        ));
    };
    let alias = idp.alias.clone().unwrap_or_default();
    // `getExpectedDestination(alias, clientId)`.
    let expected = match client_name {
        Some(c) => format!("{}/clients/{c}", idb::endpoint_url(request, realm, &alias)),
        None => idb::endpoint_url(request, realm, &alias),
    };
    if doc.destination.is_none() && binding.contains_unencrypted_signature(&doc) {
        ev.event("IDENTITY_PROVIDER_RESPONSE");
        ev.detail("reason", Some("missing_required_destination"));
        ev.error("invalid_saml_response");
        return Ok(error_page(request, realm, 400, "invalidRequestMessage"));
    }
    if !destination_valid(&expected, doc.destination.as_deref()) {
        ev.event("IDENTITY_PROVIDER_RESPONSE");
        ev.detail("reason", Some("invalid_destination"));
        ev.error("invalid_saml_response");
        return Ok(error_page(request, realm, 400, "invalidRequestMessage"));
    }
    // Without `validateSignature` nothing asks what is signed. With it, only a login response may leave the message itself
    // unsigned: its assertion is then checked by its own signature.
    let covered = if idp_config_true(idp, "validateSignature") {
        binding.verify_signature(&doc, idp)?.and_then(|covers| {
            if doc.is_login_response || covers == Covers::Message {
                Ok(covers)
            } else {
                Err("the message itself is not signed".to_owned())
            }
        })
    } else {
        Ok(Covers::Assertions)
    };
    if let Err(message) = &covered {
        // `logger.error("validation failed", e)`: the record's first line carries the exception.
        log_error(&format!(
            "validation failed: org.keycloak.common.VerificationException: {message}"
        ));
        ev.event("IDENTITY_PROVIDER_RESPONSE");
        ev.error("invalid_signature");
        return Ok(error_page(
            request,
            realm,
            400,
            "identityProviderInvalidSignatureMessage",
        ));
    }
    if !doc.is_login_response {
        return crate::stack::debug_boxed(|| {
            logout_response(request, realm, params.first("RelayState"), ev)
        })
        .await;
    }
    let _ = binding.params;
    crate::stack::debug_boxed(|| {
        login_response(
            request,
            realm,
            idp,
            &doc,
            &binding,
            params.first("RelayState"),
            client_name,
            no_back_button,
            ev,
            event,
            &expected,
            covered == Ok(Covers::Message),
        )
    })
    .await
}

/// `handleSamlArt`: the `ArtifactResolve` to the provider's resolution service and the login response embedded in its
/// `ArtifactResponse`, base64 encoded for the POST binding. `Ok(Err(page))` is an answer upstream returns; `Err` is what
/// it throws uncaught (`resolveArtifact`'s `RuntimeException`).
async fn handle_saml_art(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    params: &Params,
    art: &str,
    ev: &mut EventBuilder,
) -> Result<Result<(String, Option<Covers>), Response>, String> {
    let refuse = |ev: &mut EventBuilder, reason: &str, error: &str, message: &str| {
        ev.event("IDENTITY_PROVIDER_RESPONSE");
        if !reason.is_empty() {
            ev.detail("reason", Some(reason));
        }
        ev.error(error);
        Err(error_page(request, realm, 400, message))
    };
    let url = idp
        .config("artifactResolutionServiceUrl")
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .ok_or("java.lang.RuntimeException: Artifact Resolution Service URL is not configured for the Identity Provider.")?;
    let resolve = super::broker::artifact_resolve(request, realm, idp, url, art)?;
    let envelope = super::soap::request_text(&resolve);
    let unable = |cause: &str| {
        format!("java.lang.RuntimeException: Unable to resolve a SAML artifact to: {url}: {cause}")
    };
    let (_, body) = crate::stack::debug_boxed(|| super::artifact_sp::post_soap(url, &envelope))
        .await
        .map_err(|e| unable(&e))?;
    let Some((response_xml, message)) =
        super::artifact_sp::parts_of(&String::from_utf8_lossy(&body)).map_err(|e| unable(&e))?
    else {
        return Ok(refuse(
            ev,
            "invalid_saml_artifact_response",
            "invalid_request",
            "invalidRequestMessage",
        ));
    };
    let Some((true, embedded)) = message else {
        return Ok(refuse(
            ev,
            "invalid_saml_artifact_response",
            "invalid_request",
            "invalidRequestMessage",
        ));
    };
    let Some(parsed) = parse(&response_xml) else {
        return Ok(refuse(
            ev,
            "invalid_saml_artifact_response",
            "invalid_request",
            "invalidRequestMessage",
        ));
    };
    // `verifySignature` of the `ArtifactResponse`: an unsigned one whose response has assertions is checked on them.
    let embedded_doc = parse(&embedded);
    let mut verified = None;
    if idp_config_true(idp, "validateSignature") {
        let assertions = embedded_doc.as_ref().is_some_and(|d| d.assertion_count > 0);
        if parsed.has_signature || !assertions {
            let binding = Binding {
                realm_id: &realm.id,
                post: true,
                params,
                request,
                artifact: false,
                verified: None,
            };
            let mut signed = parsed;
            signed.is_login_response = false;
            let Ok(covers) = binding.verify_signature(&signed, idp)? else {
                log_error("artifact binding failed: the ArtifactResponse signature is invalid");
                return Ok(refuse(
                    ev,
                    "",
                    "invalid_signature",
                    "identityProviderInvalidSignatureMessage",
                ));
            };
            verified = Some(covers);
        }
    }
    Ok(Ok((crate::crypto::b64(embedded.as_bytes()), verified)))
}

/// What `logoutRequest` reads of a `LogoutRequestType`.
struct LogoutRequest {
    id: String,
    /// `getNameID()`'s value.
    name_id: Option<String>,
    /// A `BaseID` or an `EncryptedID` instead of the `NameID`.
    other_id: bool,
    session_indexes: Vec<String>,
}

/// `handleSamlRequest` (`PostBinding` and `RedirectBinding`): the provider's `LogoutRequest` at the endpoint. Its
/// destination and signature are checked, the user sessions of the `NameID` (or the `SessionIndex`es) logged out
/// without asking the provider again, and the `LogoutResponse` answered over the provider's logout binding.
async fn handle_saml_request(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    params: &Params,
    post: bool,
    message: &str,
    ev: &mut EventBuilder,
) -> Result<Response, String> {
    let alias = idp.alias.clone().unwrap_or_default();
    let bytes = super::request::mime_base64(message)?;
    let xml = if post {
        String::from_utf8(bytes).map_err(|e| e.to_string())?
    } else {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(bytes.as_slice())
            .read_to_end(&mut out)
            .map_err(|e| e.to_string())?;
        String::from_utf8(out).map_err(|e| e.to_string())?
    };
    let doc = Document::parse(&xml).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(PROTOCOL_NS)
        || !root.tag_name().name().ends_with("Request")
    {
        return Err("java.lang.ClassCastException: the message is not a request".into());
    }
    let destination = attr(root, "Destination");
    let has_signature = if post {
        doc.descendants().any(|n| {
            n.is_element()
                && n.tag_name().namespace() == Some(DSIG_NS)
                && n.tag_name().name() == "Signature"
        })
    } else {
        let q = super::query(request);
        q.first("SigAlg").is_some() && q.first("Signature").is_some()
    };
    let invalid_request = |ev: &mut EventBuilder, reason: Option<&str>, error: &str| {
        ev.event("IDENTITY_PROVIDER_RESPONSE");
        if reason.is_some() {
            ev.detail("reason", reason);
        }
        ev.error(error);
        Ok(error_page(request, realm, 400, "invalidRequestMessage"))
    };
    if destination.is_none() && has_signature {
        return invalid_request(ev, Some("missing_required_destination"), "invalid_request");
    }
    if !destination_valid(
        &idb::endpoint_url(request, realm, &alias),
        destination.as_deref(),
    ) {
        return invalid_request(ev, Some("invalid_destination"), "invalid_saml_response");
    }
    if idp_config_true(idp, "validateSignature") {
        let locator = idp_locator(&realm.id, idp)?;
        let valid = if post {
            match super::signature::verify_document(&xml, &locator) {
                Ok(_) => true,
                Err(super::signature::Failure::Invalid(_)) => false,
                Err(super::signature::Failure::Load(cause)) => {
                    return Err(format!("java.lang.RuntimeException: {cause}"));
                }
            }
        } else {
            super::signature::verify_redirect(
                super::encoded_query(request),
                &super::signature::Redirect {
                    param: "SAMLRequest",
                    message,
                    relay_state: params.first("RelayState"),
                    xml: Some(&xml),
                },
                &locator,
            )
            .is_ok()
        };
        if !valid {
            log_error("validation failed");
            ev.event("IDENTITY_PROVIDER_RESPONSE");
            ev.error("invalid_signature");
            return Ok(error_page(request, realm, 400, "invalidRequesterMessage"));
        }
    }
    if root.tag_name().name() != "LogoutRequest" {
        ev.event("LOGIN");
        ev.error("invalid_token");
        return Ok(error_page(request, realm, 400, "invalidRequestMessage"));
    }
    ev.event("LOGOUT");
    let name_id = child(root, ASSERTION_NS, "NameID");
    let logout = LogoutRequest {
        id: attr(root, "ID").unwrap_or_default(),
        name_id: name_id.map(node_text),
        other_id: child(root, ASSERTION_NS, "BaseID").is_some()
            || child(root, ASSERTION_NS, "EncryptedID").is_some(),
        session_indexes: children(root, PROTOCOL_NS, "SessionIndex")
            .map(node_text)
            .collect(),
    };
    crate::stack::debug_boxed(|| logout_request(request, realm, idp, params, post, &logout, ev))
        .await
}

/// `logoutRequest`.
async fn logout_request(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    params: &Params,
    post: bool,
    logout: &LogoutRequest,
    ev: &mut EventBuilder,
) -> Result<Response, String> {
    use crate::oidc::logout::{browser, incoming};
    let alias = idp.alias.clone().unwrap_or_default();
    if logout.name_id.is_none() && !logout.other_id {
        log_error(
            "SAML IdP Logout request must contain at least one of BaseID, NameID and EncryptedID",
        );
        ev.error("invalid_logout_request");
        return Ok(error_page(
            request,
            realm,
            400,
            "identityProviderLogoutFailure",
        ));
    }
    let mut sessions = Vec::new();
    if logout.session_indexes.is_empty() {
        let Some(name_id) = &logout.name_id else {
            log_error(
                "SAML IdP Logout request contains BaseID or EncryptedID without Session Index",
            );
            ev.error("invalid_logout_request");
            return Ok(error_page(
                request,
                realm,
                501,
                "identityProviderLogoutFailure",
            ));
        };
        let broker_user_id = format!("{alias}.{name_id}");
        sessions = crate::stack::debug_boxed(|| {
            incoming::sessions_of_broker_user(realm, &alias, &broker_user_id, false)
        })
        .await?;
    } else {
        for index in &logout.session_indexes {
            if let Some(s) =
                incoming::online_by_broker_session_id(realm, &format!("{alias}.{index}")).await?
            {
                sessions.push(s);
            }
        }
    }
    for s in sessions.iter().filter(|s| !s.logging_out) {
        // `backchannelLogout(..., logoutBroker = false)`; a failure is the WARN line and the next session.
        if let Err(e) = crate::stack::debug_boxed(|| {
            browser::backchannel_logout_session_local(request, realm, s)
        })
        .await
        {
            log_warn(&format!(
                "failed to do backchannel logout for userSession: {e}"
            ));
        }
    }
    let destination = idp
        .config("singleLogoutServiceUrl")
        .filter(|u| !u.is_empty())
        .ok_or("java.lang.NullPointerException: no single logout service URL")?;
    let issuer = super::broker::entity_id(request, realm, idp);
    let post_binding = super::broker::post_binding_logout(idp);
    let signing = idp_config_true(idp, "wantAuthnRequestsSigned").then(|| {
        let transformer = idp
            .config("xmlSigKeyInfoKeyNameTransformer")
            .unwrap_or("NONE")
            .to_owned();
        super::idp_logout::Signing {
            algorithm: idp
                .config("signatureAlgorithm")
                .unwrap_or("RSA_SHA256")
                .to_owned(),
            key_name: super::idp_logout::KeyName::Transformer(transformer.clone()),
            extension: (!post_binding && idp_config_true(idp, "addExtensionsElementWithKeyInfo"))
                .then_some(super::idp_logout::KeyName::Transformer(transformer)),
        }
    });
    let document = super::idp_logout::logout_response(&logout.id, Some(destination), &issuer);
    let tab = crate::oidc::auth_session::AuthSession {
        tab_id: String::new(),
        client_uuid: String::new(),
        client_id: String::new(),
        redirect_uri: String::new(),
        action: String::new(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: String::new(),
    };
    crate::stack::debug_boxed(|| {
        super::idp_logout::answer_document(
            request,
            realm,
            None,
            &tab,
            document,
            destination,
            params.first("RelayState"),
            post_binding,
            signing.as_ref(),
            crate::oidc::browser::Headers::default(),
            None,
            None,
        )
    })
    .await
}

/// `handleLogoutResponse`: the `RelayState` names the user session the browser logout sent to the
/// provider ([`super::broker_logout`]); one in `LOGGING_OUT` is finished by `AuthenticationManager.finishBrowserLogout`.
/// The response's status is not read.
async fn logout_response(
    request: &Request,
    realm: &Realm,
    relay_state: Option<&str>,
    ev: &mut EventBuilder,
) -> Result<Response, String> {
    let refuse = |ev: &mut EventBuilder, log: &str, message: &str| -> Result<Response, String> {
        log_error(log);
        ev.event("LOGOUT");
        ev.error("user_session_not_found");
        Ok(error_page(request, realm, 400, message))
    };
    let Some(relay_state) = relay_state else {
        return refuse(
            ev,
            "no valid user session",
            "identityProviderUnexpectedErrorMessage",
        );
    };
    let Some(us) =
        crate::stack::debug_boxed(|| crate::oidc::session::load(relay_state, false, "")).await?
    else {
        return refuse(
            ev,
            "no valid user session",
            "identityProviderUnexpectedErrorMessage",
        );
    };
    if !us.logging_out {
        return refuse(
            ev,
            "usersession in different state",
            "sessionNotActiveMessage",
        );
    }
    let mut r = crate::stack::debug_boxed(|| {
        crate::oidc::logout::browser::finish_saml_brokered_logout(request, realm, &us)
    })
    .await?;
    // The pages and redirects carry `LogoutEndpoint`'s `@NoCache`; this resource method has none. A SAML client's
    // `LogoutResponse` redirect keeps its binding's `no-cache, no-store` (oracle).
    r.headers
        .retain(|(k, v)| !(k.eq_ignore_ascii_case("Cache-Control") && v == "no-cache"));
    Ok(r)
}

/// A refusal of a login response: the `IDENTITY_PROVIDER_RESPONSE` event's error and `reason`, and the page's message.
struct Refusal {
    error: &'static str,
    message: &'static str,
    reason: Option<String>,
}

impl Refusal {
    const INVALID_RESPONSE: Refusal = Refusal {
        error: "invalid_saml_response",
        message: "identityProviderInvalidResponseMessage",
        reason: None,
    };
    const INVALID_REQUESTER: Refusal = Refusal {
        error: "invalid_saml_response",
        message: "invalidRequesterMessage",
        reason: None,
    };
}

/// Why [`checked_assertion`] has no assertion to answer.
enum Refused {
    Page(Refusal),
    /// An exception nothing in `handleLoginResponse` catches.
    Uncaught(String),
}

impl From<String> for Refused {
    fn from(cause: String) -> Refused {
        Refused::Uncaught(cause)
    }
}

/// The checks of `handleLoginResponse` from the decryption of the assertion to its conditions: the assertion the login
/// goes on with, and its principal.
///
/// `decrypting` is set before anything is decrypted. From there on the caller answers every refusal alike, so the answer
/// does not tell whether the content could be decrypted or which check refused it; the log and the event do.
#[allow(clippy::too_many_arguments)]
async fn checked_assertion(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    doc: &SamlResponse,
    tab: &crate::oidc::auth_session::AuthSession,
    endpoint: &str,
    message_signed: bool,
    decrypting: &mut bool,
) -> Result<(Assertion, String), Refused> {
    let undecryptable = |what: &str, element: &str, failure: super::decrypt::Failure| match failure
    {
        super::decrypt::Failure::Processing(_) => {
            log_warn(&format!(
                "Not possible to decrypt SAML {what}. Please check realm keys of usage ENC in the realm '{}' and make sure there is a key able to decrypt the {element} encrypted by identity provider '{}'",
                realm.name,
                idp.alias.as_deref().unwrap_or_default()
            ));
            Refused::Page(Refusal::INVALID_RESPONSE)
        }
        super::decrypt::Failure::Other(cause) => Refused::Uncaught(cause),
    };
    let decrypted;
    let doc = if doc.assertion_encrypted {
        *decrypting = true;
        decrypted = decrypt_assertion(realm, idp, doc)
            .map_err(|e| undecryptable("assertion", "assertion", e))?;
        &decrypted
    } else {
        doc
    };
    let idp_entity_id = idp.config("idpEntityId");
    if let Some(expected) = idp_entity_id
        && doc.issuer.as_deref() != Some(expected)
    {
        log_error(&format!(
            "Response Issuer validation failed: expected {expected}, actual {}",
            doc.issuer.as_deref().unwrap_or("null")
        ));
        return Err(Refused::Page(Refusal::INVALID_REQUESTER));
    }
    let assertion = doc.assertion.clone().unwrap_or_default();
    let now = crate::clock::current_time_millis();
    let skew_millis = 1000 * idp.allowed_clock_skew();
    let expected_id = tab
        .note(super::broker::SAML_REQUEST_ID_BROKER)
        .filter(|id| !id.is_empty());
    if !in_response_to_valid(doc, expected_id) {
        return Err(Refused::Page(Refusal::INVALID_REQUESTER));
    }
    let recipient = doc.destination.as_deref().unwrap_or(endpoint);
    if !subject_confirmed(&assertion, expected_id, recipient, now, skew_millis) {
        log_error(
            "Response Validation Error: the assertion has no valid bearer SubjectConfirmation",
        );
        return Err(Refused::Page(Refusal::INVALID_REQUESTER));
    }
    let validate = idp_config_true(idp, "validateSignature");
    let wanted = idp_config_true(idp, "wantAssertionsSigned");
    let signed =
        (validate || wanted) && super::signature::assertion_signed(&doc.xml, &assertion.at);
    let required_missing = wanted && !signed;
    let not_valid = signed
        && validate
        && !super::signature::assertion_signature_valid(
            &doc.xml,
            &assertion.at,
            &idp_locator(&realm.id, idp)?,
        );
    let none_when_required = !signed && validate && !message_signed;
    if required_missing || not_valid || none_when_required {
        log_error("validation failed");
        return Err(Refused::Page(Refusal {
            error: "invalid_signature",
            message: "identityProviderInvalidSignatureMessage",
            reason: None,
        }));
    }
    let id_decrypted;
    let (doc, assertion) = if assertion.encrypted_id {
        *decrypting = true;
        id_decrypted = decrypt_id(realm, idp, doc, &assertion)
            .map_err(|e| undecryptable("encryptedId", "encryptedId", e))?;
        let a = id_decrypted.assertion.clone().unwrap_or_default();
        (&id_decrypted, a)
    } else {
        (doc, assertion)
    };
    if let Some(expected) = idp_entity_id
        && assertion.issuer.as_deref() != Some(expected)
    {
        log_error(&format!(
            "Assertion Issuer validation failed: expected {expected}, actual {}",
            assertion.issuer.as_deref().unwrap_or("null")
        ));
        return Err(Refused::Page(Refusal::INVALID_REQUESTER));
    }
    if !assertion.has_subject {
        return Err(Refused::Uncaught(
            "java.lang.NullPointerException: the assertion has no subject".into(),
        ));
    }
    let Some(principal) = principal(idp, &assertion) else {
        log_error(&format!(
            "no principal in assertion; expected: {}",
            expected_principal_type(idp)
        ));
        return Err(Refused::Page(Refusal::INVALID_REQUESTER));
    };
    // `ConditionsValidator` with the realm's entity id and the response's destination as audiences.
    let mut allowed = vec![super::broker::entity_id(request, realm, idp)];
    if let Some(d) = &doc.destination {
        allowed.push(d.clone());
    }
    // `isProxyRestrictionValidationEnabled`: on unless it is switched off by this very value.
    let reject_proxy_restriction = !idp
        .config("proxyRestrictionValidation")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("false"));
    if let Err(reason) = check_conditions(
        assertion.conditions.as_ref(),
        now,
        skew_millis,
        &allowed,
        reject_proxy_restriction,
        super::one_time_use::register(realm, idp, &assertion, now),
    )
    .await?
    {
        log_error(if reason.is_some() {
            "Assertion conditions are not valid."
        } else {
            "Assertion expired."
        });
        return Err(Refused::Page(Refusal {
            error: "invalid_saml_response",
            message: "expiredCodeMessage",
            reason,
        }));
    }
    Ok((assertion, principal))
}

/// `handleLoginResponse`.
#[allow(clippy::too_many_arguments)]
async fn login_response(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    doc: &SamlResponse,
    binding: &Binding<'_>,
    relay_state: Option<&str>,
    client_name: Option<&str>,
    no_back_button: &mut bool,
    ev: &mut EventBuilder,
    event: &mut EventBuilder,
    endpoint: &str,
    message_signed: bool,
) -> Result<Response, String> {
    // The cookies of an IdP-initiated login's new root session, for the answer.
    let mut cookies = crate::oidc::cookies::Cookies::new(request, realm);
    let mut new_session = false;
    let (root, tab, client) = if let Some(name) = client_name.filter(|c| !c.trim().is_empty()) {
        // `samlIdpInitiatedSSO(clientId)`, which throws its error pages: the first client with that
        // `saml_idp_initiated_sso_url_name`, whatever its protocol or state.
        ev.event("LOGIN");
        *no_back_button = true;
        let Some(client) = realm
            .clients
            .iter()
            .find(|c| c.attribute("saml_idp_initiated_sso_url_name") == Some(name))
            .cloned()
        else {
            ev.error("client_not_found");
            return Ok(error_page(request, realm, 400, "clientNotFoundMessage"));
        };
        let Some((mut root, tab)) = crate::stack::debug_boxed(|| {
            super::idp_initiated_login_session(request, realm, &client, None, &mut cookies)
        })
        .await?
        else {
            ev.error("invalid_redirect_uri");
            return Ok(error_page(request, realm, 400, "invalidRedirectUriMessage"));
        };
        // `createAuthenticationSession` adds the tab to the root session (the browser flow's `first_form` does it
        // for `protocol/saml/clients/{name}`).
        root.tabs.push(tab.clone());
        new_session = true;
        (root, tab, client)
    } else if let Some(relay_state) = relay_state.filter(|r| !r.trim().is_empty()) {
        match crate::stack::debug_boxed(|| {
            idb::saml_auth_session(request, realm, relay_state, event)
        })
        .await?
        {
            SamlSession::Found(root, tab, client) => (root, tab, client),
            SamlSession::Answer(r) => return Ok(r),
        }
    } else {
        log_error("SAML RelayState parameter was null when it should be returned by the IDP");
        ev.event("LOGIN");
        ev.error("invalid_saml_response");
        return Ok(error_page(
            request,
            realm,
            400,
            "identityProviderUnexpectedErrorMessage",
        ));
    };
    let alias = idp.alias.clone().unwrap_or_default();
    if doc.status_code.as_deref() != Some(STATUS_SUCCESS) {
        let message = doc
            .status_message
            .clone()
            .unwrap_or_else(|| "identityProviderUnexpectedErrorMessage".to_owned());
        if message == AUTHENTICATION_EXPIRED {
            return crate::stack::debug_boxed(|| {
                idb::saml_retry_login(request, realm, idp, root, tab, event)
            })
            .await;
        }
        return crate::stack::debug_boxed(|| {
            idb::saml_error(request, realm, idp, &client, root, tab, &message, event)
        })
        .await;
    }
    if doc.assertion_count == 0 {
        return crate::stack::debug_boxed(|| {
            idb::saml_error(
                request,
                realm,
                idp,
                &client,
                root,
                tab,
                "identityProviderUnexpectedErrorMessage",
                event,
            )
        })
        .await;
    }
    let tab_error = |message: &'static str| {
        let (request, realm, client, root, tab) = (request, realm, &client, &root, &tab);
        async move {
            crate::stack::debug_boxed(|| {
                crate::oidc::browser::tab_error_page(
                    request,
                    realm,
                    client,
                    &root.id,
                    tab,
                    crate::oidc::browser::Headers::default(),
                    false,
                    400,
                    message,
                    &[],
                )
            })
            .await
        }
    };
    if idp_config_true(idp, "wantAssertionsEncrypted") && !doc.assertion_encrypted {
        log_error("The assertion is not encrypted, which is required.");
        ev.event("IDENTITY_PROVIDER_RESPONSE");
        ev.error("invalid_saml_response");
        return Ok(crate::stack::debug_boxed(|| tab_error("invalidRequesterMessage")).await);
    }
    let mut decrypting = false;
    let checked = crate::stack::debug_boxed(|| {
        checked_assertion(
            request,
            realm,
            idp,
            doc,
            &tab,
            endpoint,
            message_signed,
            &mut decrypting,
        )
    })
    .await;
    let (assertion, principal) = match checked {
        Ok(checked) => checked,
        Err(refused) => {
            let refusal = match refused {
                Refused::Page(refusal) => refusal,
                Refused::Uncaught(cause) if decrypting => {
                    log_warn(&format!(
                        "Could not process the decrypted SAML assertion: {cause}"
                    ));
                    Refusal::INVALID_RESPONSE
                }
                Refused::Uncaught(cause) => return Err(cause),
            };
            ev.event("IDENTITY_PROVIDER_RESPONSE");
            ev.detail("reason", refusal.reason.as_deref());
            ev.error(refusal.error);
            let message = if decrypting {
                Refusal::INVALID_RESPONSE.message
            } else {
                refusal.message
            };
            return Ok(crate::stack::debug_boxed(|| tab_error(message)).await);
        }
    };
    let mut email = assertion
        .name_id
        .as_ref()
        .filter(|n| n.format.as_deref() == Some(NAMEID_FORMAT_EMAIL))
        .map(|n| n.value.clone());
    if let Some(e) = assertion
        .attributes
        .iter()
        .filter(|a| {
            a.name.as_deref() == Some(X500_EMAIL_URI)
                || a.friendly_name.as_deref() == Some(X500_EMAIL_FRIENDLY)
        })
        .flat_map(|a| a.values.first())
        .next()
    {
        email = Some(e.clone());
    }
    let session_index = assertion
        .session_index
        .clone()
        .filter(|_| assertion.authn_statement);
    let identity = idb::Identity {
        id: principal.clone(),
        username: principal.clone(),
        email,
        broker_user_id: format!("{alias}.{principal}"),
        broker_session_id: session_index.as_ref().map(|s| format!("{alias}.{s}")),
        saml: Some(json!({
            SAML_FEDERATED_SUBJECT_NAMEID: assertion.name_id.as_ref().map(NameId::serialize),
            SAML_FEDERATED_SESSION_INDEX: session_index,
            // `SAMLEndpoint.SAML_ASSERTION` of the context data: what the attribute mappers read of the assertion.
            crate::oidc::broker_mappers::SAML_ASSERTION_ATTRIBUTES: assertion.attributes.iter().map(|a| json!({
                "name": a.name,
                "friendlyName": a.friendly_name,
                "values": a.values,
            })).collect::<Vec<_>>(),
        })),
        // `identity.setToken(samlResponse)`: the `SAMLResponse` parameter as the provider sent it.
        token: (idp.store_token == Some(true))
            .then(|| binding.params.first("SAMLResponse").map(str::to_owned))
            .flatten(),
        ..idb::Identity::default()
    };
    let mut identity = identity;
    preprocess_mappers(realm, &alias, &assertion, &mut identity)?;
    if let Some(e) = crate::oidc::broker_mappers::saml_xpath_failure(realm, &alias, &identity) {
        // The `RuntimeException` of `XPathAttributeMapper.applyXPath` ends the login in the JAX-RS 500 answer, which
        // already carries the new root session's cookies (the caller adds the no-store header of the broker's answers).
        crate::oidc::log_uncaught(&e);
        let body = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;
        let mut r = Response::new(500);
        if new_session {
            for c in cookies.into_headers() {
                r = r.header("Set-Cookie", c);
            }
        }
        let r = r
            .header("content-length", body.len().to_string())
            .header("Content-Type", "application/json");
        return Ok(crate::realm::http::security_headers(r, Some(realm), true).body(body));
    }
    crate::stack::debug_boxed(|| {
        idb::saml_authenticated(
            request,
            realm,
            idp,
            &client,
            root,
            tab,
            identity,
            new_session.then_some(cookies),
            event,
        )
    })
    .await
}

/// `IdentityBrokerService.authenticated`'s `preprocessFederatedIdentity` of the provider's mappers. Ported: the
/// SAML `UsernameTemplateMapper` (`saml-username-idp-mapper`: `${ALIAS}`, `${UUID}`, `${NAMEID}`, `${ATTRIBUTE.<name>}`
/// with the `uppercase`, `lowercase` and `localpart` transformers, into the `LOCAL`, `BROKER_ID` or `BROKER_USERNAME`
/// target); any other mapper has no preprocessing here. Its `updateBrokeredUser` (the `LOCAL` target on an existing
/// user) and the other mappers' import and update steps are not ported.
fn preprocess_mappers(
    realm: &Realm,
    alias: &str,
    assertion: &Assertion,
    identity: &mut idb::Identity,
) -> Result<(), String> {
    for mapper in realm
        .idp_mappers
        .iter()
        .filter(|m| m.idp_alias.as_deref() == Some(alias))
        .filter(|m| m.mapper.as_deref() == Some("saml-username-idp-mapper"))
    {
        let config = |k: &str| {
            mapper
                .config
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
        };
        // `UsernameTemplateMapper.setUserNameFromTemplate`: `SUBSTITUTION` is `\$\{([^}]+?)(?:\s*\|\s*(\S+)\s*)?\}`.
        let template = config("template").ok_or("java.lang.NullPointerException: no template")?;
        let value = expand_template(template, alias, assertion)?;
        match config("target") {
            Some("BROKER_ID") => identity.id = value,
            Some("BROKER_USERNAME") => identity.username = value,
            _ => identity.model_username = Some(value),
        }
    }
    Ok(())
}

/// The template's `${...}` substitutions, in order, by `UsernameTemplateMapper`'s regex and transformers.
fn expand_template(template: &str, alias: &str, assertion: &Assertion) -> Result<String, String> {
    let re = regex::Regex::new(r"\$\{([^}]+?)(?:\s*\|\s*(\S+)\s*)?\}").expect("regex");
    let mut out = String::new();
    let mut last = 0;
    for m in re.captures_iter(template) {
        let whole = m.get(0).expect("group 0");
        out.push_str(&template[last..whole.start()]);
        last = whole.end();
        let variable = &m[1];
        let transform = |v: String| match m.get(2).map(|t| t.as_str()) {
            Some("uppercase") => v.to_uppercase(),
            Some("lowercase") => v.to_lowercase(),
            Some("localpart") => match v.rfind('@') {
                Some(i) => v[..i].to_owned(),
                None => v,
            },
            _ => v,
        };
        let value = if variable == "ALIAS" {
            transform(alias.to_owned())
        } else if variable == "UUID" {
            transform(crate::crypto::uuid_v4())
        } else if variable == "NAMEID" {
            let name_id = assertion
                .name_id
                .as_ref()
                .ok_or("java.lang.NullPointerException: the assertion has no NameID")?;
            transform(name_id.value.clone())
        } else if let Some(name) = variable.strip_prefix("ATTRIBUTE.") {
            let mut value = String::new();
            if let Some(a) = assertion.attributes.iter().find(|a| {
                a.name.as_deref() == Some(name) || a.friendly_name.as_deref() == Some(name)
            }) && let Some(first) = a.values.first()
            {
                value = first.clone();
            }
            transform(value)
        } else {
            variable.to_owned()
        };
        out.push_str(&value);
    }
    out.push_str(&template[last..]);
    Ok(out)
}

/// `validateInResponseToAttribute`.
fn in_response_to_valid(doc: &SamlResponse, expected: Option<&str>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    match doc.in_response_to.as_deref() {
        None => {
            log_error(
                "Response Validation Error: InResponseTo attribute was expected but not present in received response",
            );
            false
        }
        Some("") => {
            log_error(
                "Response Validation Error: InResponseTo attribute was expected but it is empty in received response",
            );
            false
        }
        Some(v) if v != expected => {
            log_error(
                "Response Validation Error: received InResponseTo attribute does not match the expected request ID",
            );
            false
        }
        Some(_) => true,
    }
}

/// `getPrincipal` by `principalType` (`SUBJECT` by default).
fn principal(idp: &IdentityProvider, assertion: &Assertion) -> Option<String> {
    let first = |pred: &dyn Fn(&Attribute) -> bool| {
        assertion
            .attributes
            .iter()
            .filter(|a| pred(a))
            .flat_map(|a| a.values.first())
            .next()
            .cloned()
    };
    let wanted = idp.config("principalAttribute");
    match idp.config("principalType").unwrap_or("SUBJECT") {
        "ATTRIBUTE" => first(&|a| a.name.as_deref() == wanted),
        "FRIENDLY_ATTRIBUTE" => first(&|a| a.friendly_name.as_deref() == wanted),
        _ => assertion.name_id.as_ref().map(|n| n.value.clone()),
    }
}

/// `expectedPrincipalType`.
fn expected_principal_type(idp: &IdentityProvider) -> String {
    match idp.config("principalType").unwrap_or("SUBJECT") {
        t @ ("ATTRIBUTE" | "FRIENDLY_ATTRIBUTE") => {
            format!(
                "{t}({})",
                idp.config("principalAttribute").unwrap_or("null")
            )
        }
        t => t.to_owned(),
    }
}

/// `SAMLEndpoint`'s decryption of the response's first assertion, an `EncryptedAssertion`: the document with the
/// assertion in its place, which is the one that is read from it.
fn decrypt_assertion(
    realm: &Realm,
    idp: &IdentityProvider,
    doc: &SamlResponse,
) -> Result<SamlResponse, super::decrypt::Failure> {
    use super::decrypt::{Failure, decrypt, replace};
    let parsed =
        roxmltree::Document::parse(&doc.xml).map_err(|e| Failure::Processing(e.to_string()))?;
    let enc = parsed
        .root_element()
        .children()
        .find(|c| {
            c.is_element()
                && c.tag_name().namespace() == Some(ASSERTION_NS)
                && c.tag_name().name() == "EncryptedAssertion"
        })
        .ok_or_else(|| Failure::Processing("No encrypted assertion found.".into()))?;
    let plain = decrypt(realm, idp.config("encryptionAlgorithm"), enc)?;
    let xml = replace(&doc.xml, enc.range(), &plain, "Assertion")?;
    parse(&xml).ok_or_else(|| Failure::Processing("SAML Parsing has failed".into()))
}

/// `AssertionUtil.decryptId`: the document with the `EncryptedID` of the subject of `assertion` replaced by the `NameID`
/// it held.
fn decrypt_id(
    realm: &Realm,
    idp: &IdentityProvider,
    doc: &SamlResponse,
    assertion: &Assertion,
) -> Result<SamlResponse, super::decrypt::Failure> {
    use super::decrypt::{Failure, decrypt, replace};
    let parsed =
        roxmltree::Document::parse(&doc.xml).map_err(|e| Failure::Processing(e.to_string()))?;
    let enc = parsed
        .root_element()
        .children()
        .find(|n| n.is_element() && n.range() == assertion.at)
        .and_then(|a| child(a, ASSERTION_NS, "Subject"))
        .and_then(|s| child(s, ASSERTION_NS, "EncryptedID"))
        .ok_or_else(|| Failure::Processing("No EncryptedID found.".into()))?;
    let plain = decrypt(realm, idp.config("encryptionAlgorithm"), enc)?;
    let xml = replace(&doc.xml, enc.range(), &plain, "NameID")?;
    parse(&xml).ok_or_else(|| Failure::Processing("SAML Parsing has failed".into()))
}

fn log_warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.broker.saml.SAMLEndpoint",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// An `ERROR` record of `SAMLEndpoint`'s logger.
fn log_error(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.broker.saml.SAMLEndpoint",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// The user session notes `SAMLIdentityProvider.authenticationFinished` adds (the subject's NameID, serialized, and
/// the `AuthnStatement`'s session index), from the brokered context's SAML data.
pub fn finished_notes(saml: &Value) -> Vec<(&'static str, String)> {
    [SAML_FEDERATED_SUBJECT_NAMEID, SAML_FEDERATED_SESSION_INDEX]
        .into_iter()
        .filter_map(|k| {
            saml.get(k)
                .and_then(Value::as_str)
                .map(|v| (k, v.to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_id_serializes_as_string_serialization_does() {
        let n = NameId {
            value: "a;b".into(),
            format: Some(NAMEID_FORMAT_EMAIL.into()),
            ..NameId::default()
        };
        assert_eq!(n.serialize(), format!("N;N;Va;;b;V{NAMEID_FORMAT_EMAIL};N"));
    }

    #[test]
    fn destinations_match_with_and_without_the_default_port() {
        assert!(destination_valid("http://h/x", None));
        assert!(destination_valid(
            "http://h:8080/x",
            Some("http://h:8080/x")
        ));
        assert!(destination_valid("http://h/x", Some("http://h:80/x")));
        assert!(destination_valid("https://h:443/x", Some("https://h/x")));
        assert!(!destination_valid("http://h:8080/x", Some("http://h/x")));
        assert!(!destination_valid("http://h/x", Some("http://evil/x")));
    }

    #[test]
    fn name_ids_deserialize_as_string_serialization_reads_them() {
        // `NameIDType.serializeAsString` of upstream's own `StringSerializationTest`-style values: nulls, an escaped
        // separator, a URI format.
        let id = NameId {
            value: "a;b".into(),
            format: Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".into()),
            name_qualifier: None,
            sp_name_qualifier: Some("sp".into()),
            sp_provided_id: None,
        };
        let s = id.serialize();
        assert_eq!(
            s,
            "N;Vsp;Va;;b;Vurn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress;N"
        );
        assert_eq!(NameId::deserialize(&s), id);
        assert_eq!(NameId::deserialize("N;N;V;N;N").value, "");
    }

    #[test]
    fn instants_parse_as_xs_date_times() {
        assert_eq!(instant_millis("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(instant_millis("1970-01-01T00:00:01.5Z"), Some(1500));
        assert_eq!(instant_millis("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(
            instant_millis("2026-01-01T00:00:00Z"),
            Some(1_767_225_600_000)
        );
        assert_eq!(instant_millis("yesterday"), None);
    }

    #[test]
    fn every_text_is_an_instant_an_address_or_neither() {
        use crate::crypto::damaged;
        for valid in [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.123+01:00",
            "2026-01-01T00:00:00-01:00",
        ] {
            for text in damaged::variants(valid) {
                let read = instant_millis(&text);
                assert!(text.trim().is_ascii() || read.is_none(), "{text:?}");
            }
        }
        let here = "https://sso.example:443/realms/r?q=1#f";
        for text in damaged::variants(here) {
            destination_valid(&text, Some(here));
            destination_valid(here, Some(&text));
        }
        let id = NameId {
            value: "ann;V".into(),
            format: Some("f".into()),
            ..NameId::default()
        };
        for text in damaged::variants(&id.serialize()) {
            NameId::deserialize(&text);
        }
    }

    /// The cases of Keycloak 26.8.4's `SubjectConfirmationDataValidatorTest`.
    #[test]
    fn subject_confirmation_data_is_judged_by_its_window_recipient_and_request() {
        const NOW: i64 = 1_767_225_600_000; // 2026-01-01T00:00:00Z
        let valid = |c: &Confirmation, expected: Option<&str>, endpoint: &str, skew: i64| {
            let assertion = Assertion {
                confirmations: vec![c.clone()],
                ..Assertion::default()
            };
            subject_confirmed(&assertion, expected, endpoint, NOW, skew)
        };
        let window = |from: Option<&str>, until: Option<&str>| Confirmation {
            not_before: from.map(str::to_owned),
            not_on_or_after: until.map(str::to_owned),
            ..Confirmation::default()
        };
        let (before, after) = (Some("2025-12-31T23:59:59Z"), Some("2026-01-01T00:00:01Z"));
        assert!(valid(&window(None, None), None, "", 0));
        assert!(valid(&window(after, None), None, "", 2000));
        assert!(!valid(&window(after, None), None, "", 0));
        assert!(valid(&window(None, before), None, "", 2000));
        assert!(!valid(&window(None, before), None, "", 0));
        assert!(!valid(
            &window(None, Some("2026-01-01T00:00:00Z")),
            None,
            "",
            0
        ));
        assert!(valid(&window(before, after), None, "", 0));
        assert!(!valid(&window(after, before), None, "", 0));
        assert!(!valid(&window(after, before), None, "", 5000));
        assert!(!valid(&window(None, Some("soon")), None, "", 0));

        let answer = Confirmation {
            in_response_to: Some("id-123".into()),
            ..Confirmation::default()
        };
        assert!(valid(&answer, Some("id-123"), "", 0));
        assert!(!valid(&answer, Some("id-567"), "", 0));
        assert!(valid(&answer, None, "", 0));
        assert!(valid(&window(None, after), Some("id-123"), "", 0));

        let here = Confirmation {
            recipient: Some("https://keycloak.org".into()),
            ..Confirmation::default()
        };
        assert!(valid(&here, None, "https://keycloak.org", 0));
        assert!(valid(&here, None, "https://keycloak.org:443", 0));
        assert!(!valid(&here, None, "https://keycloak.com", 0));

        // one valid confirmation is enough; none is not
        let mut assertion = Assertion::default();
        assert!(!subject_confirmed(&assertion, None, "", NOW, 0));
        assertion.confirmations = vec![window(None, before), window(None, after)];
        assert!(subject_confirmed(&assertion, None, "", NOW, 0));
    }

    #[tokio::test]
    async fn a_login_response_is_read() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r" InResponseTo="req" Destination="http://sp/acs"><saml:Issuer>idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="a"><saml:Issuer>idp</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">u@x</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="req"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2020-01-01T00:00:00Z"><saml:AudienceRestriction><saml:Audience>sp</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement SessionIndex="s1"/><saml:AttributeStatement><saml:Attribute Name="urn:oid:1.2.840.113549.1.9.1"><saml:AttributeValue>m@x</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#;
        let r = parse(xml).unwrap();
        assert!(r.is_login_response && !r.has_signature);
        assert_eq!(r.status_code.as_deref(), Some(STATUS_SUCCESS));
        let a = r.assertion.clone().unwrap();
        assert_eq!(a.name_id.as_ref().unwrap().value, "u@x");
        assert_eq!(a.session_index.as_deref(), Some("s1"));
        assert_eq!(a.attributes[0].values, vec!["m@x".to_owned()]);
        assert!(in_response_to_valid(&r, Some("req")));
        assert!(!in_response_to_valid(&r, Some("other")));
        assert!(subject_confirmed(&a, Some("req"), "http://sp/acs", 0, 0));
        assert!(!subject_confirmed(&a, Some("other"), "http://sp/acs", 0, 0));
        let check = async |audience: &str| {
            check_conditions(
                a.conditions.as_ref(),
                1_800_000_000_000,
                0,
                &[audience.to_owned()],
                true,
                std::future::ready(Ok(Ok(()))),
            )
            .await
            .unwrap()
        };
        assert_eq!(check("sp").await, Ok(()));
        assert_eq!(check("other").await, Err(None));
        assert!(parse("<x/>").is_none());
    }

    /// The proxy restriction and one time use cases of Keycloak 26.8.4's `ConditionsValidatorTest`.
    #[tokio::test]
    async fn a_restriction_or_a_single_use_is_valid_only_alone() {
        let check = async |list: &[Condition], reject: bool| {
            let conditions = Conditions {
                list: list.to_vec(),
                ..Conditions::default()
            };
            check_conditions(
                Some(&conditions),
                0,
                0,
                &["sp".to_owned()],
                reject,
                std::future::ready(Ok(Ok(()))),
            )
            .await
            .unwrap()
        };
        let proxy = Condition::ProxyRestriction;
        let audience = Condition::Audience(vec!["sp".into()]);
        let once = Condition::OneTimeUse;
        let refused = Err(Some(CONDITIONS_NOT_VALID.to_owned()));
        assert_eq!(check(&[], true).await, Ok(()));
        assert_eq!(check(std::slice::from_ref(&proxy), true).await, refused);
        assert_eq!(
            check(&[audience.clone(), proxy.clone()], true).await,
            refused
        );
        assert_eq!(check(&[audience, proxy.clone()], false).await, Ok(()));
        assert_eq!(check(&[proxy.clone(), proxy], false).await, refused);
        assert_eq!(check(&[Condition::Unknown], false).await, Err(None));
        assert_eq!(check(std::slice::from_ref(&once), true).await, Ok(()));
        assert_eq!(check(&[once.clone(), once], true).await, refused);
    }
}
