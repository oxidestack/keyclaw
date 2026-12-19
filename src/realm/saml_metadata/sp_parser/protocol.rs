//! The SAML 2.0 protocol parsers of `saml-core` (`org.keycloak.saml.processing.core.parsers.saml.protocol`), ported
//! after their design over the event stream of [`super`]. They validate what upstream's parsers validate; the parsed
//! messages are not kept.

use std::sync::OnceLock;

use roxmltree::Node;

use super::assertion::{
    assertion, assertion_attribute, conditions, encrypted_assertion, id_and_issue_instant,
    optional_int, optional_time, optional_uri, subject,
};
use super::{
    DSIG, QName, Reader, Res, SAML, SAMLP, Token, element_in, fail, name_id, qname, unknown_tag,
};

/// `SAMLProtocolQNames`; `Attr` stands for every `ATTR_*` constant, `Unknown` for `UNKNOWN_ELEMENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum P {
    Artifact,
    ArtifactResolve,
    ArtifactResponse,
    AssertionIdRequest,
    AttributeQuery,
    AuthnQuery,
    AuthnRequest,
    AuthzDecisionQuery,
    Extensions,
    GetComplete,
    IdpEntry,
    IdpList,
    LogoutRequest,
    LogoutResponse,
    ManageNameIdRequest,
    ManageNameIdResponse,
    NameIdMappingRequest,
    NameIdMappingResponse,
    NameIdPolicy,
    NewEncryptedId,
    NewId,
    RequestedAuthnContext,
    RequesterId,
    Response,
    Scoping,
    SessionIndex,
    StatusCode,
    StatusDetail,
    StatusMessage,
    Status,
    SubjectQuery,
    Terminate,
    Attr,
    Attribute,
    Assertion,
    AuthnContextClassRef,
    AuthnContextDeclRef,
    BaseId,
    Conditions,
    EncryptedAssertion,
    Issuer,
    NameId,
    Signature,
    EncryptedId,
    Subject,
    Unknown,
}

/// `SAMLProtocolQNames.values()` in declaration order.
const PROTOCOL_QNAMES: &[(P, &str, &str)] = &[
    (P::Artifact, SAMLP, "Artifact"),
    (P::ArtifactResolve, SAMLP, "ArtifactResolve"),
    (P::ArtifactResponse, SAMLP, "ArtifactResponse"),
    (P::AssertionIdRequest, SAMLP, "AssertionIDRequest"),
    (P::AttributeQuery, SAMLP, "AttributeQuery"),
    (P::AuthnQuery, SAMLP, "AuthnQuery"),
    (P::AuthnRequest, SAMLP, "AuthnRequest"),
    (P::AuthzDecisionQuery, SAMLP, "AuthzDecisionQuery"),
    (P::Extensions, SAMLP, "Extensions"),
    (P::GetComplete, SAMLP, "GetComplete"),
    (P::IdpEntry, SAMLP, "IDPEntry"),
    (P::IdpList, SAMLP, "IDPList"),
    (P::LogoutRequest, SAMLP, "LogoutRequest"),
    (P::LogoutResponse, SAMLP, "LogoutResponse"),
    (P::ManageNameIdRequest, SAMLP, "ManageNameIDRequest"),
    (P::ManageNameIdResponse, SAMLP, "ManageNameIDResponse"),
    (P::NameIdMappingRequest, SAMLP, "NameIDMappingRequest"),
    (P::NameIdMappingResponse, SAMLP, "NameIDMappingResponse"),
    (P::NameIdPolicy, SAMLP, "NameIDPolicy"),
    (P::NewEncryptedId, SAMLP, "NewEncryptedID"),
    (P::NewId, SAMLP, "NewID"),
    (P::RequestedAuthnContext, SAMLP, "RequestedAuthnContext"),
    (P::RequesterId, SAMLP, "RequesterID"),
    (P::Response, SAMLP, "Response"),
    (P::Scoping, SAMLP, "Scoping"),
    (P::SessionIndex, SAMLP, "SessionIndex"),
    (P::StatusCode, SAMLP, "StatusCode"),
    (P::StatusDetail, SAMLP, "StatusDetail"),
    (P::StatusMessage, SAMLP, "StatusMessage"),
    (P::Status, SAMLP, "Status"),
    (P::SubjectQuery, SAMLP, "SubjectQuery"),
    (P::Terminate, SAMLP, "Terminate"),
    (P::Attr, "", "AllowCreate"),
    (P::Attr, "", "AssertionConsumerServiceURL"),
    (P::Attr, "", "AssertionConsumerServiceIndex"),
    (P::Attr, "", "AttributeConsumingServiceIndex"),
    (P::Attr, "", "Comparison"),
    (P::Attr, "", "Consent"),
    (P::Attr, "", "Destination"),
    (P::Attr, "", "ForceAuthn"),
    (P::Attr, "", "Format"),
    (P::Attr, "", "ID"),
    (P::Attr, "", "InResponseTo"),
    (P::Attr, "", "IsPassive"),
    (P::Attr, "", "IssueInstant"),
    (P::Attr, "", "NotBefore"),
    (P::Attr, "", "NotOnOrAfter"),
    (P::Attr, "", "ProtocolBinding"),
    (P::Attr, "", "ProviderName"),
    (P::Attr, "", "Reason"),
    (P::Attr, "", "Value"),
    (P::Attr, "", "Version"),
    (P::Attribute, SAML, "Attribute"),
    (P::Assertion, SAML, "Assertion"),
    (P::AuthnContextClassRef, SAML, "AuthnContextClassRef"),
    (P::AuthnContextDeclRef, SAML, "AuthnContextDeclRef"),
    (P::BaseId, SAML, "BaseID"),
    (P::Conditions, SAML, "Conditions"),
    (P::EncryptedAssertion, SAML, "EncryptedAssertion"),
    (P::Issuer, SAML, "Issuer"),
    (P::NameId, SAML, "NameID"),
    (P::Signature, DSIG, "Signature"),
    (P::EncryptedId, SAML, "EncryptedID"),
    (P::Subject, SAML, "Subject"),
    (P::Unknown, SAMLP, ""),
];

impl Token for P {
    const UNKNOWN: Self = P::Unknown;

    fn table() -> &'static [(Self, &'static str, &'static str)] {
        PROTOCOL_QNAMES
    }

    fn cache() -> &'static OnceLock<Vec<(QName<'static>, Option<Self>)>> {
        static CACHE: OnceLock<Vec<(QName<'static>, Option<P>)>> = OnceLock::new();
        &CACHE
    }
}

/// `AnyDomParser`: every child is unknown and read as a DOM element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AnyDom {
    Any,
}

impl Token for AnyDom {
    const UNKNOWN: Self = AnyDom::Any;

    fn table() -> &'static [(Self, &'static str, &'static str)] {
        &[]
    }

    fn cache() -> &'static OnceLock<Vec<(QName<'static>, Option<Self>)>> {
        static CACHE: OnceLock<Vec<(QName<'static>, Option<AnyDom>)>> = OnceLock::new();
        &CACHE
    }
}

/// `SAMLRequestAbstractParser`'s request: `Version`, `ID`, `IssueInstant`, then `parseBaseAttributes`.
fn request_attributes(n: &Node) -> Res<()> {
    id_and_issue_instant(n)?;
    optional_uri(n, "Destination")
}

/// `SAMLRequestAbstractParser.parseCommonElements`; `None` for any other child.
fn request_common(r: &mut Reader, token: P) -> Option<Res<()>> {
    Some(match token {
        P::Issuer => name_id(r),
        P::Signature => r.dom_element().map(|_| ()),
        P::Extensions => extensions(r),
        _ => return None,
    })
}

/// `SAMLStatusResponseTypeParser`'s response: `Version`, `ID`, `IssueInstant` (`Destination` is not a URI here).
fn status_response_attributes(n: &Node) -> Res<()> {
    id_and_issue_instant(n)
}

/// `SAMLExtensionsParser` (protocol): every child read as a DOM element.
fn extensions(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "Extensions"),
        |_| Ok(()),
        |r, _, _: P, _| r.dom_element().map(|_| ()),
    )
}

/// `SAMLAuthNRequestParser`.
pub(super) fn authn_request(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "AuthnRequest"),
        |n| {
            request_attributes(&n)?;
            optional_uri(&n, "AssertionConsumerServiceURL")?;
            optional_int(&n, "AssertionConsumerServiceIndex")?;
            optional_int(&n, "AttributeConsumingServiceIndex")?;
            optional_uri(&n, "ProtocolBinding")
        },
        |r, _, token: P, n| {
            if let Some(result) = request_common(r, token) {
                return result;
            }
            match token {
                // Only the start element is consumed.
                P::NameIdPolicy => {
                    r.advance();
                    optional_uri(&n, "Format")
                }
                P::Subject => subject(r),
                P::Conditions => conditions(r),
                P::RequestedAuthnContext => requested_authn_context(r),
                // `bypassElementBlock(reader, SCOPING)`: the end element must be `samlp:Scoping` exactly.
                P::Scoping => {
                    let start = r.whole_element()?;
                    if qname(&start) == (SAMLP, "Scoping") {
                        Ok(())
                    } else {
                        fail("Expected end tag: Scoping")
                    }
                }
                _ => unknown_tag(&n),
            }
        },
    )
}

/// `SAMLRequestedAuthnContextParser`.
fn requested_authn_context(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "RequestedAuthnContext"),
        // `AuthnContextComparisonType.fromValue` of the untrimmed value.
        |n| match n.attribute("Comparison") {
            None | Some("exact" | "minimum" | "maximum" | "better") => Ok(()),
            Some(other) => fail(other.to_owned()),
        },
        |r, _, token: P, n| match token {
            P::AuthnContextClassRef | P::AuthnContextDeclRef => r.text_of_next().map(|_| ()),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLResponseParser`.
pub(super) fn response(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "Response"),
        |n| status_response_attributes(&n),
        |r, _, token: P, n| match token {
            P::Issuer => name_id(r),
            P::Signature => r.dom_element().map(|_| ()),
            P::Assertion => assertion(r),
            P::Extensions => extensions(r),
            P::Status => status(r),
            P::EncryptedAssertion => encrypted_assertion(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLStatusParser`.
fn status(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "Status"),
        |_| Ok(()),
        |r, _, token: P, n| match token {
            P::StatusCode => status_code(r),
            P::StatusMessage => r.text_of_next().map(|_| ()),
            P::StatusDetail => element_in(
                r,
                (SAMLP, "StatusDetail"),
                |_| Ok(()),
                |r, _, _: AnyDom, _| r.dom_element().map(|_| ()),
            ),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLStatusCodeParser`.
fn status_code(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "StatusCode"),
        |n| optional_uri(&n, "Value"),
        |r, _, token: P, n| match token {
            P::StatusCode => status_code(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLSloRequestParser`.
pub(super) fn logout_request(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "LogoutRequest"),
        |n| {
            request_attributes(&n)?;
            optional_time(&n, "NotOnOrAfter")
        },
        |r, _, token: P, n| {
            if let Some(result) = request_common(r, token) {
                return result;
            }
            match token {
                P::NameId => name_id(r),
                P::EncryptedId => r.dom_element().map(|_| ()),
                P::SessionIndex => r.text_of_next().map(|_| ()),
                _ => unknown_tag(&n),
            }
        },
    )
}

/// `SAMLSloResponseParser`.
pub(super) fn logout_response(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "LogoutResponse"),
        |n| status_response_attributes(&n),
        |r, _, token: P, n| match token {
            P::Issuer => name_id(r),
            P::Signature => r.dom_element().map(|_| ()),
            P::Extensions => extensions(r),
            P::Status => status(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLArtifactResolveParser`.
pub(super) fn artifact_resolve(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "ArtifactResolve"),
        |n| request_attributes(&n),
        |r, _, token: P, n| {
            if let Some(result) = request_common(r, token) {
                return result;
            }
            match token {
                P::Artifact => r.text_of_next().map(|_| ()),
                _ => unknown_tag(&n),
            }
        },
    )
}

/// `SAMLArtifactResponseParser`.
pub(super) fn artifact_response(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "ArtifactResponse"),
        |n| status_response_attributes(&n),
        |r, _, token: P, n| match token {
            P::Issuer => name_id(r),
            P::Signature => r.dom_element().map(|_| ()),
            P::Extensions => extensions(r),
            P::AuthnRequest => authn_request(r),
            P::Response => response(r),
            P::Status => status(r),
            P::LogoutRequest => logout_request(r),
            P::LogoutResponse => logout_response(r),
            _ => unknown_tag(&n),
        },
    )
}

/// `SAMLAttributeQueryParser`.
pub(super) fn attribute_query(r: &mut Reader) -> Res<()> {
    element_in(
        r,
        (SAMLP, "AttributeQuery"),
        |n| request_attributes(&n),
        |r, _, token: P, n| {
            if let Some(result) = request_common(r, token) {
                return result;
            }
            match token {
                P::Subject => subject(r),
                P::Attribute => assertion_attribute(r),
                _ => unknown_tag(&n),
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_lookup_falls_back_to_the_local_name() {
        assert_eq!(P::lookup(SAMLP, "AuthnRequest"), P::AuthnRequest);
        assert_eq!(P::lookup("", "Issuer"), P::Issuer);
        assert_eq!(P::lookup("urn:x", "Signature"), P::Signature);
        assert_eq!(P::lookup(SAMLP, "Format"), P::Attr);
        assert_eq!(P::lookup(SAMLP, "Foo"), P::Unknown);
    }
}
