//! The SAML 1.1 parsers of `saml-core` (`SAML11AssertionParser`, `SAML11RequestParser`, `SAML11ResponseParser`,
//! `SAML11SubjectParser` and `SAML11ParserUtil`), ported after their design over the event stream of [`super`].
//!
//! Unlike the SAML 2.0 parsers these walk the stream by hand and match elements by local name only, some
//! case-insensitively. A few of their loops never advance on some inputs (text directly inside a
//! `SubjectConfirmation` or a query, an unknown child of a `KeyInfo`, any `AuthorityBinding`), so the oracle's
//! request thread never returns; those inputs are a parse failure here.

use roxmltree::Node;

use super::{Ev, Reader, Res, SAML11, SpDescriptionError, attribute, fail, uri, xml_time};

/// The element's local name (`StaxParserUtil.getElementName`).
fn local<'a>(n: &Node<'a, '_>) -> &'a str {
    n.tag_name().name()
}

/// `StaxParserUtil.validate(element, tag)` of a start or end element that may be missing (`null`).
fn validate<'a, 'i>(n: Option<Node<'a, 'i>>, tag: &str) -> Res<Node<'a, 'i>> {
    match n {
        Some(n) if local(&n) == tag => Ok(n),
        Some(n) => fail(format!("Expected {tag}, found {}", local(&n))),
        None => fail("String to trim is null"),
    }
}

/// `XMLTimeUtil.parse` of an attribute that may be missing (`newXMLGregorianCalendar(null)` throws).
fn time(v: Option<&str>) -> Res<()> {
    match v {
        Some(v) if xml_time(v) => Ok(()),
        _ => fail(format!("invalid date {v:?}")),
    }
}

/// An attribute `logger.parserRequiredAttribute` requires.
fn required<'a>(n: &Node<'a, '_>, name: &str) -> Res<&'a str> {
    attribute(n, name).map_or_else(
        || fail(format!("Parser: Required attribute missing: {name}")),
        Ok,
    )
}

/// A loop of upstream's that would read the same event forever: the oracle's request never returns (it burns CPU and
/// memory until the JVM OOMs). keyclaw parks the request instead, so this is its own error rather than
/// a parse failure.
fn stuck<T>() -> Res<T> {
    Err(SpDescriptionError::Stalled)
}

impl<'a, 'i> Reader<'a, 'i> {
    /// `StaxParserUtil.getNextStartElement`, `null` at the end of the document.
    fn next_start_opt(&mut self) -> Option<Node<'a, 'i>> {
        while let Some(e) = self.advance() {
            if let Ev::Start(n) = e {
                return Some(n);
            }
        }
        None
    }

    /// `StaxParserUtil.getNextEndElement`, `null` at the end of the document.
    fn next_end(&mut self) -> Option<Node<'a, 'i>> {
        while let Some(e) = self.advance() {
            if let Ev::End(n) = e {
                return Some(n);
            }
        }
        None
    }

    /// `getNextStartElement` then `getElementText`.
    fn text_of_next_start(&mut self) -> Res<String> {
        if self.next_start_opt().is_none() {
            return fail("no start element");
        }
        self.element_text()
    }
}

/// `SAML11AssertionParser.parse`.
pub(super) fn assertion(r: &mut Reader) -> Res<()> {
    r.peek_next_start();
    let start = validate(r.next_start_opt(), "Assertion")?;
    // `parseBaseAttributes`.
    required(&start, "AssertionID")?;
    for version in ["MajorVersion", "MinorVersion"] {
        if attribute(&start, version) != Some("1") {
            return fail(format!("{version} is not 1"));
        }
    }
    time(attribute(&start, "IssueInstant"))?;
    loop {
        let peeked = match r.peek() {
            Some(Ev::End(n)) => {
                r.advance();
                if local(&n) == "Assertion" {
                    return Ok(());
                }
                return fail(format!("Parser: Unknown end element: {}", local(&n)));
            }
            Some(Ev::Start(n)) => n,
            _ => match r.peek_next_start() {
                Some(n) => n,
                None => return Ok(()),
            },
        };
        let tag = local(&peeked);
        if tag == "Signature" {
            r.dom_element()?;
        } else if tag.eq_ignore_ascii_case("Issuer") {
            r.text_of_next_start()?;
        } else if tag.eq_ignore_ascii_case("Subject") {
            subject(r)?;
        } else if tag.eq_ignore_ascii_case("Conditions") {
            conditions(r)?;
        } else if tag == "AuthenticationStatement" {
            authentication_statement(r)?;
        } else if tag.eq_ignore_ascii_case("AttributeStatement") {
            attribute_statement(r)?;
        } else if tag.eq_ignore_ascii_case("AuthorizationDecisionStatement") {
            authorization_decision_statement(r)?;
        } else {
            return fail(format!("Parser: Unknown tag: {tag}"));
        }
    }
}

/// `SAML11SubjectParser.parse`.
fn subject(r: &mut Reader) -> Res<()> {
    r.advance();
    loop {
        if let Some(Ev::End(n)) = r.peek() {
            if local(&n) == "Subject" {
                r.next_end();
                return Ok(());
            }
            return fail(format!("Parser: Unknown end element: {}", local(&n)));
        }
        let Some(peeked) = r.peek_next_start() else {
            return Ok(());
        };
        let tag = local(&peeked);
        if tag.eq_ignore_ascii_case("NameIdentifier") {
            let n = r.next_start_opt();
            r.element_text()?;
            if let Some(format) = n.as_ref().and_then(|n| attribute(n, "Format")) {
                uri(format)?;
            }
        } else if tag.eq_ignore_ascii_case("SubjectConfirmation") {
            subject_confirmation(r)?;
        } else {
            return fail(format!("Parser: Unknown tag: {tag}"));
        }
    }
}

/// `SAML11ParserUtil.parseSAML11SubjectConfirmation`.
fn subject_confirmation(r: &mut Reader) -> Res<()> {
    r.next_start_opt();
    loop {
        match r.peek() {
            Some(Ev::End(_)) => {
                validate(r.next_end(), "SubjectConfirmation")?;
                return Ok(());
            }
            Some(Ev::Start(n)) => match local(&n) {
                "ConfirmationMethod" => {
                    uri(&r.text_of_next_start()?)?;
                }
                "SubjectConfirmationData" => {
                    r.next_start_opt();
                    subject_confirmation_data(r)?;
                }
                "KeyInfo" => {
                    r.dom_element()?;
                }
                other => return fail(format!("Parser: Unknown tag: {other}")),
            },
            _ => return stuck(),
        }
    }
}

/// `SAML11ParserUtil.parseSubjectConfirmationData`.
fn subject_confirmation_data(r: &mut Reader) -> Res<()> {
    let start = validate(r.next_start_opt(), "SubjectConfirmationData")?;
    for name in ["NotBefore", "NotOnOrAfter"] {
        if let Some(v) = attribute(&start, name) {
            time(Some(v))?;
        }
    }
    if !matches!(r.peek(), Some(Ev::End(_))) {
        let Some(next) = r.peek_next_start() else {
            return fail("no start element");
        };
        match local(&next) {
            "KeyInfo" => key_info(r)?,
            "EncryptedKey" => {
                r.dom_element()?;
            }
            other => return fail(format!("Parser: Unknown tag: {other}")),
        }
    }
    // `(EndElement) getNextEvent`.
    match r.advance() {
        Some(Ev::End(_)) => Ok(()),
        _ => fail("not an end element"),
    }
}

/// `SAML11ParserUtil.parseKeyInfo`.
fn key_info(r: &mut Reader) -> Res<()> {
    validate(r.next_start_opt(), "KeyInfo")?;
    loop {
        let n = match r.peek() {
            Some(Ev::End(n)) => {
                if local(&n) == "KeyInfo" {
                    r.next_end();
                    return Ok(());
                }
                return fail(format!("Parser: Unknown end element: {}", local(&n)));
            }
            Some(Ev::Start(n)) => n,
            // `(StartElement) xmlEvent`: a `ClassCastException`.
            _ => return fail("not a start element"),
        };
        match local(&n) {
            "EncryptedKey" => {
                r.dom_element()?;
            }
            "X509Data" => {
                r.next_start_opt();
                validate(r.next_start_opt(), "X509Certificate")?;
                r.element_text()?;
                validate(r.next_end(), "X509Data")?;
            }
            "KeyValue" => {
                r.next_start_opt();
                let Some(value) = r.peek_next_start() else {
                    return fail("no start element");
                };
                match local(&value) {
                    "RSAKeyValue" => rsa_key_value(r)?,
                    "DSAKeyValue" => {
                        r.dom_element()?;
                    }
                    other => return fail(format!("Parser: Unknown tag: {other}")),
                }
                validate(r.next_end(), "KeyValue")?;
            }
            _ => return stuck(),
        }
    }
}

/// `SAML11ParserUtil.parseRSAKeyValue`.
fn rsa_key_value(r: &mut Reader) -> Res<()> {
    validate(r.next_start_opt(), "RSAKeyValue")?;
    loop {
        let n = match r.peek() {
            Some(Ev::End(n)) => {
                if local(&n) == "RSAKeyValue" {
                    r.next_end();
                    return Ok(());
                }
                return fail(format!("Parser: Unknown end element: {}", local(&n)));
            }
            Some(Ev::Start(n)) => n,
            _ => return fail("not a start element"),
        };
        match local(&n) {
            "Modulus" | "Exponent" => {
                r.text_of_next_start()?;
            }
            other => return fail(format!("Parser: Unknown tag: {other}")),
        }
    }
}

/// `SAML11ParserUtil.parseSAML11Conditions`.
fn conditions(r: &mut Reader) -> Res<()> {
    let start = validate(r.next_start_opt(), "Conditions")?;
    for name in ["NotBefore", "NotOnOrAfter"] {
        if let Some(v) = attribute(&start, name)
            .or_else(|| start.attribute((SAML11, name)).map(super::java_trim))
        {
            time(Some(v))?;
        }
    }
    loop {
        if let Some(Ev::End(_)) = r.peek()
            && r.next_end().is_some_and(|n| local(&n) == "Conditions")
        {
            return Ok(());
        }
        let Some(n) = r.peek_next_start() else {
            return Ok(());
        };
        match local(&n) {
            "AudienceRestrictionCondition" => {
                r.next_start_opt();
                let Some(audience) = r.next_start_opt() else {
                    return fail("no start element");
                };
                if local(&audience) == "Audience" {
                    uri(&r.element_text()?)?;
                }
                validate(r.next_end(), "AudienceRestrictionCondition")?;
            }
            other => return fail(format!("Parser: Unknown tag: {other}")),
        }
    }
}

/// `SAML11ParserUtil.parseAuthenticationStatement`.
fn authentication_statement(r: &mut Reader) -> Res<()> {
    let start = validate(r.next_start_opt(), "AuthenticationStatement")?;
    let method = required(&start, "AuthenticationMethod")?;
    let instant = required(&start, "AuthenticationInstant")?;
    uri(method)?;
    time(Some(instant))?;
    loop {
        let n = match r.peek() {
            Some(Ev::End(n)) => {
                r.advance();
                if local(&n) == "AuthenticationStatement" {
                    return Ok(());
                }
                return fail(format!("Parser: Unknown end element: {}", local(&n)));
            }
            Some(Ev::Start(n)) => n,
            _ => match r.peek_next_start() {
                Some(n) => n,
                None => return Ok(()),
            },
        };
        let tag = local(&n);
        if tag.eq_ignore_ascii_case("Subject") {
            subject(r)?;
        } else if tag == "SubjectLocality" {
            r.next_start_opt();
            validate(r.next_end(), "SubjectLocality")?;
        } else if tag == "AuthorityBinding" {
            // Validated, then never consumed: the oracle's loop reads it forever.
            return stuck();
        } else {
            return fail("Parser: Unknown tag: ");
        }
    }
}

/// `SAML11ParserUtil.parseSAML11AttributeStatement`.
fn attribute_statement(r: &mut Reader) -> Res<()> {
    validate(r.next_start_opt(), "AttributeStatement")?;
    loop {
        if let Some(Ev::End(_)) = r.peek() {
            validate(r.next_end(), "AttributeStatement")?;
            return Ok(());
        }
        let Some(n) = r.peek_next_start() else {
            return fail("no start element");
        };
        match local(&n) {
            "Attribute" => saml11_attribute(r)?,
            "Subject" => subject(r)?,
            other => return fail(format!("Parser: Unknown tag: {other}")),
        }
    }
}

/// `SAML11ParserUtil.parseSAML11Attribute` and `parseAttributeType`.
fn saml11_attribute(r: &mut Reader) -> Res<()> {
    let start = validate(r.next_start_opt(), "Attribute")?;
    required(&start, "AttributeName")?;
    uri(required(&start, "AttributeNamespace")?)?;
    attribute_value(r)?;
    loop {
        if let Some(Ev::End(_)) = r.peek()
            && r.next_end().is_some_and(|n| local(&n) == "Attribute")
        {
            return Ok(());
        }
        let Some(n) = r.peek_next_start() else {
            return Ok(());
        };
        match local(&n) {
            "Attribute" => return Ok(()),
            "AttributeValue" => attribute_value(r)?,
            other => return fail(format!("Parser: Unknown tag: {other}")),
        }
    }
}

/// `SAML11ParserUtil.parseAttributeValue`: no `xsi:type`, or a `:string` one.
fn attribute_value(r: &mut Reader) -> Res<()> {
    let start = validate(r.next_start_opt(), "AttributeValue")?;
    match start.attribute((super::XSI, "type")).map(super::java_trim) {
        Some(kind) if !kind.contains(":string") => fail(format!("Unknown xsi:type {kind}")),
        _ => r.element_text().map(|_| ()),
    }
}

/// `SAML11ParserUtil.parseSAML11AuthorizationDecisionStatement`.
fn authorization_decision_statement(r: &mut Reader) -> Res<()> {
    let start = validate(r.next_start_opt(), "AuthorizationDecisionStatement")?;
    let decision = required(&start, "Decision")?;
    uri(required(&start, "Resource")?)?;
    // `SAML11DecisionType.valueOf`.
    if !["Permit", "Deny", "Indeterminate"].contains(&decision) {
        return fail(format!("No enum constant {decision}"));
    }
    loop {
        if let Some(Ev::End(_)) = r.peek()
            && r.next_end()
                .is_some_and(|n| local(&n) == "AuthorizationDecisionStatement")
        {
            return Ok(());
        }
        let Some(n) = r.peek_next_start() else {
            return Ok(());
        };
        match local(&n) {
            "Action" => {
                r.text_of_next_start()?;
            }
            "Subject" => subject(r)?,
            other => return fail(format!("Parser: Unknown tag: {other}")),
        }
    }
}

/// `SAML11RequestParser.parse`.
pub(super) fn request(r: &mut Reader) -> Res<()> {
    let start = validate(r.next_start_opt(), "Request")?;
    required(&start, "RequestID")?;
    time(Some(required(&start, "IssueInstant")?))?;
    while let Some(n) = r.peek_next_start() {
        match local(&n) {
            "AttributeQuery" => {
                r.next_start_opt();
                query(r, "AttributeQuery", &[])?;
            }
            "AuthenticationQuery" => {
                r.next_start_opt();
                query(r, "AuthenticationQuery", &[])?;
            }
            "AuthorizationDecisionQuery" => {
                r.next_start_opt();
                query(r, "AuthorizationDecisionQuery", &["Resource", "Action"])?;
            }
            "AssertionArtifact" | "AssertionIDReference" => {
                r.text_of_next_start()?;
            }
            "Signature" => {
                r.dom_element()?;
            }
            other => return fail(format!("Parser: Unknown start element: {other}")),
        }
    }
    Ok(())
}

/// `SAML11ParserUtil.parseSAML11AttributeQuery`, `parseSAML11AuthenticationQuery` and
/// `parseSAML11AuthorizationDecisionQueryType` (with its `Resource` URI and `Action` text).
fn query(r: &mut Reader, tag: &str, extra: &[&str]) -> Res<()> {
    loop {
        match r.peek() {
            Some(Ev::End(_)) => {
                let end = r.next_end();
                if end.is_some_and(|n| local(&n) == tag) {
                    return Ok(());
                }
                return fail("Parser: Unknown end element");
            }
            Some(Ev::Start(n)) => match local(&n) {
                "Subject" => subject(r)?,
                "Resource" if extra.contains(&"Resource") => {
                    uri(&r.text_of_next_start()?)?;
                }
                "Action" if extra.contains(&"Action") => {
                    r.text_of_next_start()?;
                }
                other => return fail(format!("Parser: Unknown tag: {other}")),
            },
            _ => return stuck(),
        }
    }
}

/// `SAML11ResponseParser.parse`.
pub(super) fn response(r: &mut Reader) -> Res<()> {
    let start = validate(r.next_start_opt(), "Response")?;
    required(&start, "ResponseID")?;
    time(Some(required(&start, "IssueInstant")?))?;
    while let Some(n) = r.peek_next_start() {
        match local(&n) {
            "Signature" => {
                r.dom_element()?;
            }
            "Assertion" => assertion(r)?,
            "Status" => status(r)?,
            other => return fail(format!("Parser: Unknown start element: {other}")),
        }
    }
    Ok(())
}

/// `SAML11ResponseParser.parseStatus`.
fn status(r: &mut Reader) -> Res<()> {
    validate(r.next_start_opt(), "Status")?;
    while let Some(n) = r.peek_next_start() {
        let mut tag = local(&n);
        if tag == "StatusCode" {
            let Some(code) = r.next_start_opt() else {
                break;
            };
            let has_value = attribute(&code, "Value").is_some();
            let Some(next) = r.peek_next_start() else {
                return fail("no start element");
            };
            tag = local(&next);
            if tag == "StatusCode" {
                r.next_start_opt();
                // `statusCode.setStatusCode(...)` on the outer code, `null` without a `Value`.
                if !has_value {
                    return fail("statusCode is null");
                }
                validate(r.next_end(), "StatusCode")?;
                continue;
            }
        }
        if tag == "StatusMessage" {
            if r.next_start_opt().is_none() {
                break;
            }
            r.element_text()?;
        }
        if tag == "StatusDetail" {
            if r.next_start_opt().is_none() {
                break;
            }
            r.dom_element()?;
        }
        match r.peek() {
            Some(Ev::End(_)) => {
                let end = r.next_end();
                if end.is_some_and(|n| local(&n) == "Status") {
                    break;
                }
                return fail("Parser: Unknown end element");
            }
            _ => break,
        }
    }
    Ok(())
}
