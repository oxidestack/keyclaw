//! The login `Response` of the SAML IdP (`SAML2LoginResponseBuilder.buildModel`, `SAML2Response.createResponseType`)
//! and its delivery (`JaxrsSAML2BindingBuilder`): the POST binding's form page, the redirect binding's deflated query.

use super::xml::{self, ASSERTION_NS, El, el};

/// `JBossSAMLURIConstants` values the response uses.
pub const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
pub const CM_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
pub const AC_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";
pub const ATTRIBUTE_FORMAT_BASIC: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
pub const ATTRIBUTE_FORMAT_URI: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";
pub const ATTRIBUTE_FORMAT_UNSPECIFIED: &str =
    "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified";
const KEY_EXT_NS: &str = "urn:keycloak:ext:key:1.0";
/// `SAML2Response.CLOCK_SKEW`.
const CLOCK_SKEW_MS: i64 = 2000;

/// An `AttributeType` of the attribute statement (`AttributeStatementHelper.createAttributeType`).
#[derive(Clone, Debug, PartialEq)]
pub struct Attribute {
    pub name: String,
    pub friendly_name: Option<String>,
    pub name_format: &'static str,
    pub values: Vec<String>,
    /// A `null` value (`addAttributeValue(null)`, a hardcoded attribute without a value): one `AttributeValue` with
    /// `xsi:nil="true"` and no text, after `values`.
    pub null_value: bool,
}

/// What `SamlProtocol.authenticated` gives `SAML2LoginResponseBuilder`.
#[derive(Clone, Debug)]
pub struct LoginResponse {
    /// `KeycloakKeySamlExtensionGenerator(keyName)`: the `Extensions` element after the `Issuer` (redirect binding, signing client with
    /// `saml.server.signature.keyinfo.ext`); the key name is its `MessageSigningKeyId`.
    pub key_extension: Option<Option<String>>,
    /// `IDGenerator.create("ID_")` of the response and of the assertion.
    pub id: String,
    pub assertion_id: String,
    pub issuer: String,
    pub destination: String,
    /// `InResponseTo`: the `AuthnRequest`'s ID (none for an IdP-initiated login).
    pub request_id: Option<String>,
    /// The audience (`requestIssuer`): the client's `clientId`.
    pub audience: String,
    pub name_id_format: String,
    pub name_id: String,
    /// The instants (epoch milliseconds) the builder reads the clock at: the assertion's `IssueInstant` (which the
    /// conditions count from), the response's and the `AuthnInstant`; one clock reading in keyclaw.
    pub now: i64,
    pub response_instant: i64,
    pub authn_instant: i64,
    /// Seconds: `assertionExpiration`, `subjectExpiration`, `sessionExpiration`.
    pub assertion_lifespan: i64,
    pub subject_lifespan: i64,
    pub session_lifespan: i64,
    pub session_index: String,
    pub authn_statement: bool,
    pub one_time_use: bool,
    pub attributes: Vec<Attribute>,
    /// The audiences the audience mappers add after `audience` (`AudienceRestrictionType.addAudience`).
    pub extra_audiences: Vec<String>,
}

impl LoginResponse {
    /// The assertion element (`SAMLAssertionWriter` writes the assertion namespace as the default one).
    pub fn assertion(&self) -> El {
        let instant = super::instant(self.now);
        let not_before = self.now - CLOCK_SKEW_MS;
        let mut data = el("saml", "SubjectConfirmationData");
        if let Some(request_id) = &self.request_id {
            data = data.attr("InResponseTo", request_id.clone());
        }
        let subject_not_on_or_after = if self.subject_lifespan > 0 {
            not_before + self.subject_lifespan * 1000
        } else {
            self.now
        };
        data = data
            .attr("NotOnOrAfter", super::instant(subject_not_on_or_after))
            .attr("Recipient", self.destination.clone());
        let subject = el("saml", "Subject")
            .child(
                el("saml", "NameID")
                    .attr("Format", self.name_id_format.clone())
                    .text(self.name_id.clone()),
            )
            .child(
                el("saml", "SubjectConfirmation")
                    .attr("Method", CM_BEARER)
                    .child(data),
            );
        // `AssertionUtil.createTimedConditions(assertion, ASSERTION_VALIDITY, CLOCK_SKEW)`, then the builder's lifespan.
        let not_on_or_after = if self.assertion_lifespan > 0 {
            not_before + self.assertion_lifespan * 1000
        } else {
            self.now + 5 * 60 * 1000 + CLOCK_SKEW_MS
        };
        let mut restriction = el("saml", "AudienceRestriction")
            .child(el("saml", "Audience").text(self.audience.clone()));
        for a in &self.extra_audiences {
            restriction = restriction.child(el("saml", "Audience").text(a.clone()));
        }
        let mut conditions = el("saml", "Conditions")
            .attr("NotBefore", super::instant(not_before))
            .attr("NotOnOrAfter", super::instant(not_on_or_after))
            .child(restriction);
        if self.one_time_use {
            conditions = conditions.child(el("saml", "OneTimeUse"));
        }
        let mut assertion = el("saml", "Assertion")
            .declare("", ASSERTION_NS)
            .attr("ID", self.assertion_id.clone())
            .attr("IssueInstant", instant.clone())
            .attr("Version", "2.0")
            .child(el("saml", "Issuer").text(self.issuer.clone()))
            .child(subject)
            .child(conditions);
        if self.authn_statement {
            let mut statement = el("saml", "AuthnStatement")
                .attr("AuthnInstant", super::instant(self.authn_instant))
                .attr("SessionIndex", self.session_index.clone());
            if self.session_lifespan > 0 {
                statement = statement.attr(
                    "SessionNotOnOrAfter",
                    super::instant(self.authn_instant + self.session_lifespan * 1000),
                );
            }
            assertion = assertion.child(
                statement.child(
                    el("saml", "AuthnContext")
                        .child(el("saml", "AuthnContextClassRef").text(AC_UNSPECIFIED)),
                ),
            );
        }
        // SAML 2.7.3: an attribute statement has one or more attributes.
        if !self.attributes.is_empty() {
            let mut statement = el("saml", "AttributeStatement");
            for a in &self.attributes {
                let mut attribute = el("saml", "Attribute");
                if let Some(friendly) = &a.friendly_name {
                    attribute = attribute.attr("FriendlyName", friendly.clone());
                }
                attribute = attribute
                    .attr("Name", a.name.clone())
                    .attr("NameFormat", a.name_format);
                for v in &a.values {
                    attribute = attribute.child(
                        el("saml", "AttributeValue")
                            .declare("xs", xml::XS_NS)
                            .declare("xsi", xml::XSI_NS)
                            .prefixed_attr("xsi", "type", "xs:string")
                            .text(v.clone()),
                    );
                }
                if a.null_value {
                    attribute = attribute.child(
                        el("saml", "AttributeValue")
                            .declare("xs", xml::XS_NS)
                            .declare("xsi", xml::XSI_NS)
                            .prefixed_attr("xsi", "nil", "true")
                            .prefixed_attr("xsi", "type", "xs:string"),
                    );
                }
                statement = statement.child(attribute);
            }
            assertion = assertion.child(statement);
        }
        assertion
    }

    /// The response around `assertion`.
    pub fn response(&self, assertion: El) -> El {
        let mut root = el("samlp", "Response")
            .declare("samlp", xml::PROTOCOL_NS)
            .declare("saml", ASSERTION_NS)
            .attr("Destination", self.destination.clone());
        root = root.attr("ID", self.id.clone());
        if let Some(request_id) = &self.request_id {
            root = root.attr("InResponseTo", request_id.clone());
        }
        root = root
            .attr("IssueInstant", super::instant(self.response_instant))
            .attr("Version", "2.0")
            .child(el("saml", "Issuer").text(self.issuer.clone()));
        if let Some(key_name) = &self.key_extension {
            let mut info = El {
                ns: KEY_EXT_NS,
                ..el("kckey", "KeyInfo")
            }
            .declare("kckey", KEY_EXT_NS);
            if let Some(k) = key_name {
                info = info.attr("MessageSigningKeyId", k.clone());
            }
            root = root.child(el("samlp", "Extensions").child(info));
        }
        root.child(
            el("samlp", "Status").child(el("samlp", "StatusCode").attr("Value", STATUS_SUCCESS)),
        )
        .child(assertion)
    }

    /// The document as the POST binding builder makes it: its assertion signed (`signAssertions`), encrypted
    /// (`encryptDocument`) and then the document signed (`signDocument`), as the client asks. `Err`
    /// when the key cannot sign or encryption fails.
    pub fn document(
        &self,
        signer: Option<&xml::Signer>,
        sign_assertion: bool,
        sign_document: bool,
        encryption: Option<&super::encrypt::Encryption>,
    ) -> Result<String, String> {
        self.document_el(signer, sign_assertion, sign_document, encryption)
            .map(|root| xml::to_string(&root))
    }

    /// [`Self::document`] before it is written: the SOAP binding's message writer takes the tree.
    pub fn document_el(
        &self,
        signer: Option<&xml::Signer>,
        sign_assertion: bool,
        sign_document: bool,
        encryption: Option<&super::encrypt::Encryption>,
    ) -> Result<xml::El, String> {
        let mut assertion = self.assertion();
        if sign_assertion && let Some(signer) = signer {
            xml::sign(&mut assertion, signer).ok_or("the realm's key cannot sign the assertion")?;
        }
        let mut root = self.response(assertion);
        if let Some(encryption) = encryption {
            encryption.encrypt_document(&mut root)?;
        }
        if sign_document && let Some(signer) = signer {
            xml::sign(&mut root, signer).ok_or("the realm's key cannot sign the SAML response")?;
        }
        Ok(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An oracle (26.5.3) login response: sp1, unspecified NameID, no AuthnStatement, the default role list mapper.
    const ORACLE_UNSIGNED: &str = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Destination="http://sp.example/acs-redirect" ID="ID_b984b0e6-1cd9-4a22-8c8e-3d98c30cbd13" InResponseTo="ID_req1" IssueInstant="2026-11-10T01:01:12.442Z" Version="2.0"><saml:Issuer>http://localhost:28978/realms/s2</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="ID_7bd1eadc-a99a-4136-b637-2822c22e7ca0" IssueInstant="2026-11-10T01:01:12.442Z" Version="2.0"><saml:Issuer>http://localhost:28978/realms/s2</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">basic-user</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="ID_req1" NotOnOrAfter="2026-11-10T01:06:10.442Z" Recipient="http://sp.example/acs-redirect"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2026-11-10T01:01:10.442Z" NotOnOrAfter="2026-11-10T01:02:10.442Z"><saml:AudienceRestriction><saml:Audience>sp1</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="Role" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic"><saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="xs:string">r-user</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#;

    /// The oracle's document-signed response (sp2: email NameID, AuthnStatement, attribute, property and role mappers).
    const ORACLE_SIGNED_DOCUMENT: &str = include_str!("oracle/response-signed-document.xml");
    /// The oracle's assertion-signed response (sp3).
    const ORACLE_SIGNED_ASSERTION: &str = include_str!("oracle/response-signed-assertion.xml");

    fn role(v: &str) -> Attribute {
        Attribute {
            name: "Role".into(),
            friendly_name: None,
            name_format: ATTRIBUTE_FORMAT_BASIC,
            values: vec![v.into()],
            null_value: false,
        }
    }

    fn base() -> LoginResponse {
        LoginResponse {
            key_extension: None,
            id: "ID_b984b0e6-1cd9-4a22-8c8e-3d98c30cbd13".into(),
            assertion_id: "ID_7bd1eadc-a99a-4136-b637-2822c22e7ca0".into(),
            issuer: "http://localhost:28978/realms/s2".into(),
            destination: "http://sp.example/acs-redirect".into(),
            request_id: Some("ID_req1".into()),
            audience: "sp1".into(),
            name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified".into(),
            name_id: "basic-user".into(),
            // 2026-11-10T01:01:12.442Z
            now: 1_794_272_472_442,
            response_instant: 1_794_272_472_442,
            authn_instant: 1_794_272_472_442,
            assertion_lifespan: 60,
            subject_lifespan: 300,
            session_lifespan: 36000,
            session_index: String::new(),
            authn_statement: false,
            one_time_use: false,
            attributes: vec![role("r-user")],
            extra_audiences: Vec::new(),
        }
    }

    /// the document signature over an `EncryptedAssertion` (the `xenc`, `xenc11` and `ds` namespaces of
    /// the element tree) validates with the independent canonicalization of `signature::verify_document`.
    #[test]
    fn document_signed_over_the_encrypted_assertion_validates() {
        let private = rsa::PrivateKey::new(&mut rand_0_10::rngs::SysRng, 2048).unwrap();
        let public = rsa::PublicKey::from(&private);
        let digest = |data: &[u8]| crate::crypto::sha256(data);
        let sign = |data: &[u8]| {
            private
                .sign(
                    rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                    &crate::crypto::sha256(data),
                )
                .ok()
        };
        let signer = xml::Signer {
            method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            digest_method: "http://www.w3.org/2001/04/xmlenc#sha256",
            digest: &digest,
            sign: &sign,
            key_name: Some("k".into()),
            certificate: vec![1, 2, 3],
        };
        let encryption = super::super::encrypt::Encryption::with_defaults(public.clone());
        let doc = base()
            .document(Some(&signer), true, true, Some(&encryption))
            .unwrap();
        assert!(
            doc.contains("<saml:EncryptedAssertion><xenc:EncryptedData"),
            "{doc}"
        );
        assert!(!doc.contains("<saml:Assertion"), "{doc}");
        let key = super::super::signature::Locator::Hardcoded(
            super::super::signature::PublicKey::Rsa(public),
        );
        super::super::signature::verify_document(&doc, &key).unwrap();
        let tampered = doc.replacen("aes256-gcm", "aes128-gcm", 1);
        assert!(super::super::signature::verify_document(&tampered, &key).is_err());
    }

    #[test]
    fn unsigned_response_is_the_oracles() {
        assert_eq!(
            base().document(None, false, false, None).unwrap(),
            ORACLE_UNSIGNED
        );
    }

    /// The oracle's signature, verified with its certificate over the `SignedInfo` this module canonicalizes, and the
    /// rest of the document byte for byte.
    fn check_signed(oracle: &str, response: LoginResponse, assertion: bool, document: bool) {
        let doc = roxmltree::Document::parse(oracle).unwrap();
        let text = |name: &str| {
            doc.descendants()
                .find(|n| n.tag_name().name() == name)
                .and_then(|n| n.text())
                .unwrap()
                .to_owned()
        };
        let certificate = crate::crypto::b64_decode(&text("X509Certificate")).unwrap();
        let oracle_value = crate::crypto::b64_decode(&text("SignatureValue")).unwrap();
        let signed_info = std::cell::RefCell::new(Vec::new());
        let sign = |data: &[u8]| {
            *signed_info.borrow_mut() = data.to_vec();
            Some(oracle_value.clone())
        };
        let digest = |data: &[u8]| crate::crypto::sha256(data);
        let signer = xml::Signer {
            method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            digest_method: "http://www.w3.org/2001/04/xmlenc#sha256",
            digest: &digest,
            sign: &sign,
            key_name: Some(text("KeyName")),
            certificate: certificate.clone(),
        };
        assert_eq!(
            response
                .document(Some(&signer), assertion, document, None)
                .unwrap(),
            oracle
        );
        use rsa::pkcs8::DecodePublicKey;
        let spki = crate::crypto::der::certificate_spki(&certificate).unwrap();
        let public = rsa::PublicKey::from_public_key_der(&spki).unwrap();
        let hashed = crate::crypto::sha256(&signed_info.borrow());
        assert!(
            public
                .verify(
                    rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                    &hashed,
                    &oracle_value
                )
                .is_ok()
        );
    }

    #[test]
    fn document_signature_is_the_oracles() {
        let response = LoginResponse {
            id: "ID_ccb02c38-85d2-4b3a-9564-e15ff83c170b".into(),
            assertion_id: "ID_1e4bfb60-cedc-45b7-90f5-79b60fb12d15".into(),
            destination: "http://sp.example/acs-post".into(),
            audience: "sp2".into(),
            name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".into(),
            name_id: "basic@localhost".into(),
            // 2026-11-10T01:01:12.573Z
            now: 1_794_272_472_573,
            response_instant: 1_794_272_472_573,
            authn_instant: 1_794_272_472_573,
            session_index: "DY5a5ewkfFa1myYMWwQvCIUc::8f100459-912c-4564-ab87-df7578c727ae".into(),
            authn_statement: true,
            attributes: vec![
                Attribute {
                    name: "department".into(),
                    friendly_name: Some("Dept".into()),
                    name_format: ATTRIBUTE_FORMAT_BASIC,
                    values: vec!["eng".into()],
                    null_value: false,
                },
                Attribute {
                    name: "mail".into(),
                    friendly_name: None,
                    name_format: ATTRIBUTE_FORMAT_URI,
                    values: vec!["basic@localhost".into()],
                    null_value: false,
                },
                role("r-user"),
            ],
            ..base()
        };
        check_signed(ORACLE_SIGNED_DOCUMENT, response, false, true);
    }

    #[test]
    fn assertion_signature_is_the_oracles() {
        let response = LoginResponse {
            id: "ID_13fa1f49-ccab-45c1-bfb3-31667180d10f".into(),
            assertion_id: "ID_fef69741-8c77-4586-aaea-6faaa835398f".into(),
            audience: "sp3".into(),
            // 2026-11-10T01:01:12.747Z, then .748 for the response and the AuthnStatement.
            now: 1_794_272_472_747,
            response_instant: 1_794_272_472_748,
            authn_instant: 1_794_272_472_748,
            session_index: "qh3ZCasxiwSl-wzJTcb1_zRv::a729e681-f7ab-4b3c-932e-ec2934fd6ce5".into(),
            authn_statement: true,
            ..base()
        };
        check_signed(ORACLE_SIGNED_ASSERTION, response, true, false);
    }
}
