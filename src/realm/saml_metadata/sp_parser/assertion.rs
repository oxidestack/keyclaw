//! The SAML 2.0 assertion parsers of `saml-core` (`org.keycloak.saml.processing.core.parsers.saml.assertion`) and the
//! XML signature key info parsers they reach (`...parsers.saml.xmldsig`), ported after their design over the event
//! stream of [`super`]. Like the metadata parsers they validate what upstream's parsers validate; the parsed model
//! is not kept (nothing reads it yet).

use std::sync::OnceLock;

use roxmltree::Node;

use super::{
    DSIG, QName, Reader, Res, SAML, Token, X500, attribute, attribute_value, element_in, fail, int,
    name_id, qname, required, unknown_tag, uri, xml_time,
};

/// `SAMLAssertionQNames`; `Attr` stands for every `ATTR_*` constant, `Unknown` for `UNKNOWN_ELEMENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum A {
    Action,
    Advice,
    Assertion,
    AssertionIdRef,
    AssertionUriRef,
    Attribute,
    AttributeStatement,
    AttributeValue,
    Audience,
    AudienceRestriction,
    AuthenticatingAuthority,
    AuthnContext,
    AuthnContextClassRef,
    AuthnContextDecl,
    AuthnContextDeclRef,
    AuthnStatement,
    AuthzDecisionStatement,
    BaseId,
    Condition,
    Conditions,
    EncryptedAssertion,
    EncryptedAttribute,
    EncryptedId,
    Evidence,
    Issuer,
    NameId,
    OneTimeUse,
    ProxyRestriction,
    Statement,
    SubjectConfirmationData,
    SubjectConfirmation,
    SubjectLocality,
    Subject,
    Attr,
    KeyInfo,
    Signature,
    Unknown,
}

/// `SAMLAssertionQNames.values()` in declaration order.
const ASSERTION_QNAMES: &[(A, &str, &str)] = &[
    (A::Action, SAML, "Action"),
    (A::Advice, SAML, "Advice"),
    (A::Assertion, SAML, "Assertion"),
    (A::AssertionIdRef, SAML, "AssertionIDRef"),
    (A::AssertionUriRef, SAML, "AssertionURIRef"),
    (A::Attribute, SAML, "Attribute"),
    (A::AttributeStatement, SAML, "AttributeStatement"),
    (A::AttributeValue, SAML, "AttributeValue"),
    (A::Audience, SAML, "Audience"),
    (A::AudienceRestriction, SAML, "AudienceRestriction"),
    (A::AuthenticatingAuthority, SAML, "AuthenticatingAuthority"),
    (A::AuthnContext, SAML, "AuthnContext"),
    (A::AuthnContextClassRef, SAML, "AuthnContextClassRef"),
    (A::AuthnContextDecl, SAML, "AuthnContextDecl"),
    (A::AuthnContextDeclRef, SAML, "AuthnContextDeclRef"),
    (A::AuthnStatement, SAML, "AuthnStatement"),
    (A::AuthzDecisionStatement, SAML, "AuthzDecisionStatement"),
    (A::BaseId, SAML, "BaseID"),
    (A::Condition, SAML, "Condition"),
    (A::Conditions, SAML, "Conditions"),
    (A::EncryptedAssertion, SAML, "EncryptedAssertion"),
    (A::EncryptedAttribute, SAML, "EncryptedAttribute"),
    (A::EncryptedId, SAML, "EncryptedID"),
    (A::Evidence, SAML, "Evidence"),
    (A::Issuer, SAML, "Issuer"),
    (A::NameId, SAML, "NameID"),
    (A::OneTimeUse, SAML, "OneTimeUse"),
    (A::ProxyRestriction, SAML, "ProxyRestriction"),
    (A::Statement, SAML, "Statement"),
    (A::SubjectConfirmationData, SAML, "SubjectConfirmationData"),
    (A::SubjectConfirmation, SAML, "SubjectConfirmation"),
    (A::SubjectLocality, SAML, "SubjectLocality"),
    (A::Subject, SAML, "Subject"),
    (A::Attr, "", "Address"),
    (A::Attr, "", "AuthnInstant"),
    (A::Attr, "", "Count"),
    (A::Attr, "", "DNSName"),
    (A::Attr, "", "Format"),
    (A::Attr, "", "FriendlyName"),
    (A::Attr, "", "ID"),
    (A::Attr, "", "InResponseTo"),
    (A::Attr, "", "IssueInstant"),
    (A::Attr, "", "Method"),
    (A::Attr, "", "Name"),
    (A::Attr, "", "NameFormat"),
    (A::Attr, "", "NameQualifier"),
    (A::Attr, "", "NotBefore"),
    (A::Attr, "", "NotOnOrAfter"),
    (A::Attr, "", "Recipient"),
    (A::Attr, "", "SessionIndex"),
    (A::Attr, "", "SessionNotOnOrAfter"),
    (A::Attr, "", "SPProvidedID"),
    (A::Attr, "", "SPNameQualifier"),
    (A::Attr, "", "Version"),
    (A::KeyInfo, DSIG, "KeyInfo"),
    (A::Signature, DSIG, "Signature"),
    (A::Attr, X500, "Encoding"),
    (A::Unknown, SAML, ""),
];

impl Token for A {
    const UNKNOWN: Self = A::Unknown;

    fn table() -> &'static [(Self, &'static str, &'static str)] {
        ASSERTION_QNAMES
    }

    fn cache() -> &'static OnceLock<Vec<(QName<'static>, Option<Self>)>> {
        static CACHE: OnceLock<Vec<(QName<'static>, Option<A>)>> = OnceLock::new();
        &CACHE
    }
}

/// `XmlDSigQNames`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum D {
    CanonicalizationMethod,
    DigestMethod,
    DigestValue,
    DsaKeyValue,
    Exponent,
    G,
    HmacOutputLength,
    J,
    KeyInfo,
    KeyName,
    KeyValue,
    Manifest,
    MgmtData,
    Modulus,
    Object,
    PgenCounter,
    PgpData,
    PgpKeyId,
    PgpKeyPacket,
    P,
    Q,
    Reference,
    RetrievalMethod,
    RsaKeyValue,
    Seed,
    SignatureMethod,
    SignatureProperties,
    SignatureProperty,
    Signature,
    SignatureValue,
    SignedInfo,
    SpkiData,
    SpkisExp,
    Transforms,
    Transform,
    XPath,
    X509Certificate,
    X509Crl,
    X509Data,
    X509IssuerName,
    X509IssuerSerial,
    X509SerialNumber,
    X509Ski,
    X509SubjectName,
    Y,
    Unknown,
}

/// `XmlDSigQNames.values()` in declaration order.
const XMLDSIG_QNAMES: &[(D, &str, &str)] = &[
    (D::CanonicalizationMethod, DSIG, "CanonicalizationMethod"),
    (D::DigestMethod, DSIG, "DigestMethod"),
    (D::DigestValue, DSIG, "DigestValue"),
    (D::DsaKeyValue, DSIG, "DSAKeyValue"),
    (D::Exponent, DSIG, "Exponent"),
    (D::G, DSIG, "G"),
    (D::HmacOutputLength, DSIG, "HMACOutputLength"),
    (D::J, DSIG, "J"),
    (D::KeyInfo, DSIG, "KeyInfo"),
    (D::KeyName, DSIG, "KeyName"),
    (D::KeyValue, DSIG, "KeyValue"),
    (D::Manifest, DSIG, "Manifest"),
    (D::MgmtData, DSIG, "MgmtData"),
    (D::Modulus, DSIG, "Modulus"),
    (D::Object, DSIG, "Object"),
    (D::PgenCounter, DSIG, "PgenCounter"),
    (D::PgpData, DSIG, "PGPData"),
    (D::PgpKeyId, DSIG, "PGPKeyID"),
    (D::PgpKeyPacket, DSIG, "PGPKeyPacket"),
    (D::P, DSIG, "P"),
    (D::Q, DSIG, "Q"),
    (D::Reference, DSIG, "Reference"),
    (D::RetrievalMethod, DSIG, "RetrievalMethod"),
    (D::RsaKeyValue, DSIG, "RSAKeyValue"),
    (D::Seed, DSIG, "Seed"),
    (D::SignatureMethod, DSIG, "SignatureMethod"),
    (D::SignatureProperties, DSIG, "SignatureProperties"),
    (D::SignatureProperty, DSIG, "SignatureProperty"),
    (D::Signature, DSIG, "Signature"),
    (D::SignatureValue, DSIG, "SignatureValue"),
    (D::SignedInfo, DSIG, "SignedInfo"),
    (D::SpkiData, DSIG, "SPKIData"),
    (D::SpkisExp, DSIG, "SPKISexp"),
    (D::Transforms, DSIG, "Transforms"),
    (D::Transform, DSIG, "Transform"),
    (D::XPath, DSIG, "XPath"),
    (D::X509Certificate, DSIG, "X509Certificate"),
    (D::X509Crl, DSIG, "X509CRL"),
    (D::X509Data, DSIG, "X509Data"),
    (D::X509IssuerName, DSIG, "X509IssuerName"),
    (D::X509IssuerSerial, DSIG, "X509IssuerSerial"),
    (D::X509SerialNumber, DSIG, "X509SerialNumber"),
    (D::X509Ski, DSIG, "X509SKI"),
    (D::X509SubjectName, DSIG, "X509SubjectName"),
    (D::Y, DSIG, "Y"),
    (D::Unknown, DSIG, ""),
];

impl Token for D {
    const UNKNOWN: Self = D::Unknown;

    fn table() -> &'static [(Self, &'static str, &'static str)] {
        XMLDSIG_QNAMES
    }

    fn cache() -> &'static OnceLock<Vec<(QName<'static>, Option<Self>)>> {
        static CACHE: OnceLock<Vec<(QName<'static>, Option<D>)>> = OnceLock::new();
        &CACHE
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Shared attribute readers
// ---------------------------------------------------------------------------------------------------------------

/// `XMLTimeUtil.parse` (`DatatypeFactory.newXMLGregorianCalendar`).
pub(super) fn time(v: &str) -> Res<()> {
    if xml_time(v) {
        Ok(())
    } else {
        fail(format!("invalid date {v}"))
    }
}

/// `StaxParserUtil.getXmlTimeAttributeValue`.
pub(super) fn optional_time(n: &Node, name: &str) -> Res<()> {
    attribute(n, name).map_or(Ok(()), time)
}

/// `StaxParserUtil.getUriAttributeValue`.
pub(super) fn optional_uri(n: &Node, name: &str) -> Res<()> {
    attribute(n, name).map_or(Ok(()), |v| uri(v).map(|_| ()))
}

/// `StaxParserUtil.getIntegerAttributeValue`.
pub(super) fn optional_int(n: &Node, name: &str) -> Res<()> {
    attribute(n, name).map_or(Ok(()), |v| int(v).map(|_| ()))
}

/// `SAMLParserUtil.validateAttributeValue(element, ATTR_VERSION, "2.0")`.
pub(super) fn version_2_0(n: &Node) -> Res<()> {
    match required(n, "Version")? {
        "2.0" => Ok(()),
        other => fail(format!("Version required to be \"2.0\", found \"{other}\"")),
    }
}

/// The `ID` and `IssueInstant` every SAML 2.0 message and assertion requires, after its `Version`.
pub(super) fn id_and_issue_instant(n: &Node) -> Res<()> {
    version_2_0(n)?;
    required(n, "ID")?;
    time(required(n, "IssueInstant")?)
}

// ---------------------------------------------------------------------------------------------------------------
// The assertion parsers
// ---------------------------------------------------------------------------------------------------------------

/// `SAMLAssertionParser`.
pub(super) fn assertion(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "Assertion"),
        |n| id_and_issue_instant(&n),
        |r, _, token: A, n| match token {
            A::Issuer => name_id(r),
            A::Signature => r.dom_element().map(|_| ()),
            A::Subject => subject(r),
            A::Conditions => conditions(r),
            A::Advice | A::AuthzDecisionStatement => r.whole_element().map(|_| ()),
            // `getXSITypeValue`, then `RuntimeException(UNKNOWN_XSI + type)` whatever the type is.
            A::Statement => {
                r.next_start()?;
                fail("Unknown xsi:type")
            }
            A::AuthnStatement => authn_statement(r),
            A::AttributeStatement => attribute_statement(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLEncryptedAssertionParser`: the element read whole, whatever its name.
pub(super) fn encrypted_assertion(r: &mut Reader) -> Res<()> {
    r.dom_element().map(|_| ())
}

/// `SAMLSubjectParser`.
pub(super) fn subject(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "Subject"),
        |_| Ok(()),
        |r, _, token: A, n| match token {
            A::NameId => name_id(r),
            A::EncryptedId => r.dom_element().map(|_| ()),
            A::SubjectConfirmation => subject_confirmation(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLSubjectConfirmationParser`.
fn subject_confirmation(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "SubjectConfirmation"),
        |_| Ok(()),
        |r, _, token: A, n| match token {
            A::NameId => name_id(r),
            A::EncryptedId => r.dom_element().map(|_| ()),
            A::SubjectConfirmationData => subject_confirmation_data(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLSubjectConfirmationDataParser`.
fn subject_confirmation_data(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "SubjectConfirmationData"),
        |n| {
            optional_time(&n, "NotBefore")?;
            optional_time(&n, "NotOnOrAfter")
        },
        |r, _, token: A, n| match token {
            A::KeyInfo => key_info(r),
            // `WSTrustConstants.XMLEnc.ENCRYPTED_KEY`, by local name.
            _ if n.tag_name().name().trim() == "EncryptedKey" => r.dom_element().map(|_| ()),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLConditionsParser`.
pub(super) fn conditions(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "Conditions"),
        |n| {
            optional_time(&n, "NotBefore")?;
            optional_time(&n, "NotOnOrAfter")
        },
        |r, _, token: A, n| match token {
            A::AudienceRestriction => audiences(r, "AudienceRestriction", |_| Ok(())),
            // Not read: bypassed.
            A::OneTimeUse => Ok(()),
            A::ProxyRestriction => audiences(r, "ProxyRestriction", |n| optional_int(n, "Count")),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLAudienceRestrictionParser` and `SAMLProxyRestrictionParser`: `Audience` URIs.
fn audiences(
    r: &mut Reader,
    expected: &'static str,
    attributes: impl FnOnce(&Node) -> Res<()>,
) -> Res<()> {
    element_in(
        r,
        (SAML, expected),
        |n| attributes(&n),
        |r, _, token: A, n| match token {
            A::Audience => uri(&r.text_of_next()?).map(|_| ()),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLAuthnStatementParser`.
pub(super) fn authn_statement(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "AuthnStatement"),
        |n| {
            time(required(&n, "AuthnInstant")?)?;
            optional_time(&n, "SessionNotOnOrAfter")
        },
        |r, _, token: A, n| match token {
            // Only the start element is consumed.
            A::SubjectLocality => {
                r.advance();
                Ok(())
            }
            A::AuthnContext => authn_context(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLAuthnContextParser`.
fn authn_context(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "AuthnContext"),
        |_| Ok(()),
        |r, _, token: A, n| match token {
            A::AuthnContextDecl => r.dom_element().map(|_| ()),
            A::AuthnContextDeclRef | A::AuthnContextClassRef | A::AuthenticatingAuthority => {
                uri(&r.text_of_next()?).map(|_| ())
            }
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLAttributeStatementParser`.
fn attribute_statement(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "AttributeStatement"),
        |_| Ok(()),
        |r, _, token: A, n| match token {
            A::Attribute => assertion_attribute(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLAttributeParser` (assertion).
pub(super) fn assertion_attribute(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAML, "Attribute"),
        |n| required(&n, "Name").map(|_| ()),
        |r, _, token: A, n| match token {
            A::AttributeValue => attribute_value(r),
            _ => unknown_tag(&n),
        },
    )
}

// ---------------------------------------------------------------------------------------------------------------
// The XML signature parsers
// ---------------------------------------------------------------------------------------------------------------

/// `KeyInfoParser`: unknown children are bypassed.
fn key_info(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (DSIG, "KeyInfo"),
        |_| Ok(()),
        |r, _, token: D, _| match token {
            D::X509Data => texts(r, "X509Data", &[D::X509Certificate]),
            D::KeyValue => {
                r.advance();
                // `peekNextStartElement` past the key value's own end when it is empty; none is a
                // `NullPointerException`.
                let Some(start) = r.peek_next_start() else {
                    return fail("no start element after KeyValue");
                };
                let (ns, local) = qname(&start);
                match D::lookup(ns, local) {
                    D::RsaKeyValue => texts(r, "RSAKeyValue", &[D::Modulus, D::Exponent]),
                    D::DsaKeyValue => texts(
                        r,
                        "DSAKeyValue",
                        &[D::P, D::Q, D::G, D::Y, D::J, D::Seed, D::PgenCounter],
                    ),
                    _ => unknown_tag(&start),
                }
            }
            _ => r.whole_element().map(|_| ()),
        },
    )
}

/// `X509DataParser`, `RsaKeyValueParser`, `DsaKeyValueParser`: text children of the given kinds only.
fn texts(r: &mut Reader, expected: &'static str, children: &[D]) -> Res<()> {
    element_in(
        r,
        (DSIG, expected),
        |_| Ok(()),
        |r, _, token: D, n| {
            if children.contains(&token) {
                r.text_of_next().map(|_| ())
            } else {
                unknown_tag(&n)
            }
        },
    )
}
