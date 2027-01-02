//! The SP's message as `SamlService.BindingProtocol.extractRequestDocument` reads it: the `SAMLRequest` parameter
//! decoded (`SAMLRequestParser.parseRequestRedirectBinding` / `parseRequestPostBinding`: Java's MIME base64 decoder,
//! then for the redirect binding a raw deflate inflate) and the `AuthnRequest` taken from the document
//! (`SAMLAuthNRequestParser`, the fields `SamlService.loginRequest` reads).

use std::io::Read;

use roxmltree::{Document, Node};

const SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";

/// The two bindings a request can arrive by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    Redirect,
    Post,
}

/// What decoding a `SAMLRequest` yields.
#[derive(Debug, PartialEq)]
pub enum Decoded {
    /// `SAMLRequestParser` answered `null` (a `ParsingException`, a zip error): the `invalid_token` error page.
    Unparsable,
    /// Java's MIME decoder threw an `IllegalArgumentException`, which nothing in `SamlService` catches: 500.
    Exception(String),
    /// An `AuthnRequest`.
    Authn(Box<AuthnRequest>),
    /// A `LogoutRequest` (`SamlService.logoutRequest`, [`super::idp_logout`]).
    Logout(Box<LogoutRequest>),
    /// A document `SAMLParser` read as something else (a `Response`, an `ArtifactResolve`, ...).
    Other(String),
}

/// `AuthnRequestType`, the parts `SamlService` reads.
#[derive(Debug, Default, PartialEq)]
pub struct AuthnRequest {
    pub id: String,
    pub destination: Option<String>,
    pub issuer: Option<String>,
    pub acs_url: Option<String>,
    pub protocol_binding: Option<String>,
    pub force_authn: Option<bool>,
    pub is_passive: Option<bool>,
    pub name_id_policy_format: Option<String>,
    /// The `NameID` of `Subject` (`SubjectType.STSubType.getBaseID()` when it is a `NameIDType`).
    pub subject_name_id: Option<String>,
    /// Whether the document holds a `ds:Signature` element anywhere (`containsUnencryptedSignature`, POST binding).
    pub has_signature: bool,
}

/// `LogoutRequestType`, the parts `SamlService.logoutRequest` reads.
#[derive(Debug, Default, PartialEq)]
pub struct LogoutRequest {
    pub id: String,
    pub destination: Option<String>,
    pub issuer: Option<String>,
    pub session_indexes: Vec<String>,
    /// Whether the document holds a `ds:Signature` element anywhere (`containsUnencryptedSignature`, POST binding).
    pub has_signature: bool,
}

/// `Base64.getMimeDecoder().decode`: characters outside the alphabet are skipped, padding may be absent, and a
/// last unit of one character or misplaced padding is an `IllegalArgumentException`.
pub fn mime_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut data: Vec<u8> = Vec::with_capacity(input.len());
    let mut pads = 0usize;
    for b in input.bytes() {
        match b {
            b'=' => pads += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' => {
                if pads > 0 {
                    return Err("Input byte array has incorrect ending byte at ".to_owned()
                        + &data.len().to_string());
                }
                data.push(b);
            }
            _ => {}
        }
    }
    let rem = data.len() % 4;
    if rem == 1 {
        return Err("Last unit does not have enough valid bits".into());
    }
    if pads > 0 {
        let expected = match rem {
            0 => 0,
            2 => 2,
            _ => 1,
        };
        // `=` after a complete unit, or the wrong count for the last one.
        if pads != expected {
            return Err("Input byte array has wrong 4-byte ending unit".into());
        }
    }
    use base64::Engine;
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    let engine = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    engine.decode(&data).map_err(|e| e.to_string())
}

/// `SAMLRequestParser.parseRequestRedirectBinding` / `parseRequestPostBinding` and the document's type.
pub fn decode(binding: Binding, saml_request: &str) -> Decoded {
    let bytes = match mime_base64(saml_request) {
        Ok(b) => b,
        Err(e) => return Decoded::Exception(e),
    };
    let xml = match binding {
        Binding::Post => bytes,
        Binding::Redirect => {
            let mut out = Vec::new();
            if flate2::read::DeflateDecoder::new(bytes.as_slice())
                .read_to_end(&mut out)
                .is_err()
            {
                return Decoded::Unparsable;
            }
            out
        }
    };
    let Ok(text) = String::from_utf8(xml) else {
        return Decoded::Unparsable;
    };
    parse(&text)
}

/// The redirect binding's `SAMLRequest` inflated, as text.
pub fn redirect_xml(saml_request: &str) -> Option<String> {
    let bytes = mime_base64(saml_request).ok()?;
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(bytes.as_slice())
        .read_to_end(&mut out)
        .ok()?;
    String::from_utf8(out).ok()
}

/// The document's root element, as `SAMLParser.parse` dispatches it.
pub fn parse(text: &str) -> Decoded {
    let Ok(doc) = Document::parse(text) else {
        return Decoded::Unparsable;
    };
    let root = doc.root_element();
    let name = root.tag_name();
    match (name.namespace(), name.name()) {
        (Some(SAMLP), "AuthnRequest") => match authn_request(root) {
            Some(request) => Decoded::Authn(Box::new(request)),
            None => Decoded::Unparsable,
        },
        (Some(SAMLP), "LogoutRequest") => match logout_request(root) {
            Some(request) => Decoded::Logout(Box::new(request)),
            None => Decoded::Unparsable,
        },
        (_, other) => Decoded::Other(other.to_owned()),
    }
}

fn boolean(node: Node, name: &str) -> Result<Option<bool>, ()> {
    match node.attribute(name) {
        None => Ok(None),
        Some(v) => match v.trim() {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            _ => Err(()),
        },
    }
}

/// `SAMLAuthNRequestParser.instantiateElement` and `processSubElement` for what `SamlService` reads; `None` for the
/// documents the parser refuses (version, missing `ID` or `IssueInstant`, an element it does not know).
fn authn_request(root: Node) -> Option<AuthnRequest> {
    if root.attribute("Version") != Some("2.0") {
        return None;
    }
    let id = root.attribute("ID")?.to_owned();
    let instant = root.attribute("IssueInstant")?;
    if !is_date_time(instant.trim()) {
        return None;
    }
    let mut request = AuthnRequest {
        id,
        destination: root.attribute("Destination").map(str::to_owned),
        acs_url: root
            .attribute("AssertionConsumerServiceURL")
            .map(str::to_owned),
        protocol_binding: root.attribute("ProtocolBinding").map(str::to_owned),
        force_authn: boolean(root, "ForceAuthn").ok()?,
        is_passive: boolean(root, "IsPassive").ok()?,
        has_signature: doc_has_signature(root),
        ..AuthnRequest::default()
    };
    for child in root.children().filter(Node::is_element) {
        let name = child.tag_name();
        match (name.namespace(), name.name()) {
            (Some(SAML), "Issuer") => {
                request.issuer = Some(node_text(child));
            }
            (Some(SAMLP), "NameIDPolicy") => {
                request.name_id_policy_format = child.attribute("Format").map(str::to_owned);
            }
            (Some(SAML), "Subject") => {
                for id in child.children().filter(Node::is_element) {
                    let n = id.tag_name();
                    if n.namespace() == Some(SAML) && n.name() == "NameID" {
                        request.subject_name_id = Some(node_text(id));
                    }
                }
            }
            (Some("http://www.w3.org/2000/09/xmldsig#"), "Signature")
            | (Some(SAMLP), "Extensions" | "RequestedAuthnContext" | "Scoping")
            | (Some(SAML), "Conditions") => {}
            _ => return None,
        }
    }
    Some(request)
}

/// `SAMLSloRequestParser` for what `SamlService` reads; `None` for the documents it refuses (version, missing `ID` or
/// `IssueInstant`).
fn logout_request(root: Node) -> Option<LogoutRequest> {
    if root.attribute("Version") != Some("2.0") {
        return None;
    }
    let id = root.attribute("ID")?.to_owned();
    if !is_date_time(root.attribute("IssueInstant")?.trim()) {
        return None;
    }
    let mut request = LogoutRequest {
        id,
        destination: root.attribute("Destination").map(str::to_owned),
        has_signature: doc_has_signature(root),
        ..LogoutRequest::default()
    };
    for child in root.children().filter(Node::is_element) {
        let name = child.tag_name();
        match (name.namespace(), name.name()) {
            (Some(SAML), "Issuer") => {
                request.issuer = Some(node_text(child));
            }
            (Some(SAMLP), "SessionIndex") => {
                request.session_indexes.push(node_text(child));
            }
            _ => {}
        }
    }
    Some(request)
}

/// `StaxParserUtil.getElementText`: the whole text of an element, whatever comments stand in it.
pub fn node_text(n: Node) -> String {
    n.descendants()
        .filter(|d| d.is_text())
        .filter_map(|d| d.text())
        .collect::<String>()
        .trim()
        .to_owned()
}

fn doc_has_signature(root: Node) -> bool {
    root.descendants().any(|n| {
        n.is_element()
            && n.tag_name().namespace() == Some("http://www.w3.org/2000/09/xmldsig#")
            && n.tag_name().name() == "Signature"
    })
}

/// `XMLTimeUtil.parse` (`xs:dateTime`): `YYYY-MM-DDThh:mm:ss[.s+](Z|±hh:mm)?`.
fn is_date_time(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() < 19 {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if !(digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19))
    {
        return false;
    }
    let mut rest = &v[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let n = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return false;
        }
        rest = &fraction[n..];
    }
    match rest {
        "" | "Z" => true,
        z => {
            let zb = z.as_bytes();
            zb.len() == 6
                && (zb[0] == b'+' || zb[0] == b'-')
                && zb[1..3].iter().all(u8::is_ascii_digit)
                && zb[3] == b':'
                && zb[4..6].iter().all(u8::is_ascii_digit)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_text_is_an_instant_or_base64_or_neither() {
        use crate::crypto::damaged;
        for valid in ["2026-01-01T00:00:00.123+01:00", "2026-01-01T00:00:00Z"] {
            for text in damaged::variants(valid) {
                assert!(text.is_ascii() || !is_date_time(&text), "{text:?}");
            }
        }
        for text in damaged::variants("PHNhbWxwOlJlc3BvbnNlLz4=") {
            let _ = mime_base64(&text);
            decode(Binding::Post, &text);
            decode(Binding::Redirect, &text);
        }
    }

    #[test]
    fn mime_decoder_skips_foreign_characters_and_allows_missing_padding() {
        assert_eq!(mime_base64("aGVs\nbG8").unwrap(), b"hello");
        assert_eq!(mime_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(mime_base64("not-base64!!").unwrap_err().is_empty(), false);
        assert!(mime_base64("AA=").is_err());
        assert!(mime_base64("A").is_err());
    }

    #[test]
    fn a_value_is_the_whole_text_of_its_element() {
        let logout = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a" Version="2.0" IssueInstant="2026-11-09T10:00:00Z"><saml:Issuer> sp<!-- c -->.example</saml:Issuer><samlp:SessionIndex>a<!-- c -->b</samlp:SessionIndex></samlp:LogoutRequest>"#;
        let Decoded::Logout(r) = parse(logout) else {
            panic!("not a LogoutRequest")
        };
        assert_eq!(r.issuer.as_deref(), Some("sp.example"));
        assert_eq!(r.session_indexes, ["ab"]);
    }

    #[test]
    fn an_authn_request_is_read() {
        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a" Version="2.0" IssueInstant="2026-11-09T10:00:00Z" IsPassive="true" AssertionConsumerServiceURL="http://sp/acs"><saml:Issuer>sp</saml:Issuer><samlp:NameIDPolicy Format="f"/></samlp:AuthnRequest>"#;
        let Decoded::Authn(r) = parse(xml) else {
            panic!("not an AuthnRequest")
        };
        assert_eq!(r.issuer.as_deref(), Some("sp"));
        assert_eq!(r.is_passive, Some(true));
        assert_eq!(r.name_id_policy_format.as_deref(), Some("f"));
        assert_eq!(r.acs_url.as_deref(), Some("http://sp/acs"));
    }
}
