//! The SAML identity provider's login (`SAMLIdentityProvider.performLogin`, `providerId: saml`): the `AuthnRequest` the
//! browser is sent to the provider's `singleSignOnServiceUrl` with, over the redirect binding (a `302`, the request
//! deflated in the query, signed in `SigAlg`/`Signature`) or the POST binding (the `saml-post-form` page, the
//! signature inside the document). `RelayState` is the broker state (`IdentityBrokerState`), the request's `ID` is the
//! client note `SAML_REQUEST_ID_BROKER` that the response endpoint checks `InResponseTo` against.
//!
//! Not ported: `SamlAuthenticationPreprocessor` extensions (none in the distribution). The response endpoint is
//! [`super::broker_endpoint`].

use super::FORCEAUTHN_NOTE;
use super::logout::redirect_uri;
use super::xml::{self, ASSERTION_NS, El, PROTOCOL_NS, el};
use crate::http1::{Request, Response};
use crate::oidc::auth_session::AuthSession;
use crate::oidc::browser::Headers;
use crate::realm::Realm;
use crate::realm::idps::IdentityProvider;
use crate::realm::saml_metadata::SignatureAlgorithm;

/// `SamlProtocol.SAML_REQUEST_ID_BROKER`, a client note.
pub const SAML_REQUEST_ID_BROKER: &str = "SAML_REQUEST_ID_BROKER";
/// `KeycloakKeySamlExtensionGenerator`'s namespace.
const KEY_EXT_NS: &str = "urn:keycloak:ext:key:1.0";
const NAMEID_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const BINDING_ARTIFACT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";

fn config_true(idp: &IdentityProvider, key: &str) -> bool {
    idp.config(key)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `SAMLIdentityProviderConfig.isPostBindingLogout`: unset follows `postBindingResponse`.
pub(super) fn post_binding_logout(idp: &IdentityProvider) -> bool {
    match idp.config("postBindingLogout") {
        None => config_true(idp, "postBindingResponse"),
        Some(v) => v.eq_ignore_ascii_case("true"),
    }
}

/// `getAuthnContextClassRefUris` / `...DeclRefUris`: a JSON array of strings, else none (with the WARN).
fn refs(idp: &IdentityProvider, key: &str, label: &str) -> Vec<String> {
    let Some(text) = idp.config(key).filter(|t| !t.is_empty()) else {
        return Vec::new();
    };
    match serde_json::from_str::<Vec<String>>(text) {
        Ok(list) => list,
        Err(_) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.broker.saml.SAMLIdentityProvider",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 1,
                message: &format!("Could not json-deserialize {label} config entry: {text}"),
            });
            Vec::new()
        }
    }
}

/// `SAMLIdentityProvider.getEntityId`.
pub(super) fn entity_id(request: &Request, realm: &Realm, idp: &IdentityProvider) -> String {
    match idp.config("entityId").filter(|e| !e.is_empty()) {
        Some(e) => e.to_owned(),
        None => crate::oidc::verify::realm_url(request, realm),
    }
}

/// `getXmlSigKeyInfoKeyNameTransformer().getKeyName(kid, certificate)`, `NONE` by default.
pub(super) fn key_name(idp: &IdentityProvider, k: &crate::realm::Key) -> Option<String> {
    match (idp.config("xmlSigKeyInfoKeyNameTransformer"), &k.material) {
        (Some("KEY_ID"), _) => Some(k.kid.clone()),
        (
            Some("CERT_SUBJECT"),
            crate::realm::Material::Rsa {
                certificate: Some(c),
                ..
            },
        ) => crate::realm::saml_metadata::subject_dn(&c.der),
        _ => None,
    }
}

/// The `AuthnRequest` element of `SAML2AuthnRequestBuilder` and `SAMLRequestWriter`.
struct AuthnRequest<'a> {
    id: &'a str,
    issue_instant: i64,
    destination: &'a str,
    issuer: &'a str,
    acs_url: &'a str,
    protocol_binding: &'a str,
    force_authn: bool,
    name_id_format: &'a str,
    allow_create: bool,
    attribute_consuming_service_index: Option<u32>,
    comparison: Option<&'a str>,
    class_refs: &'a [String],
    decl_refs: &'a [String],
    subject: Option<&'a str>,
    /// `addExtensionsElementWithKeyInfo`: the `Extensions` element, its `KeyInfo` naming the key when there is a name.
    extension: Option<Option<&'a str>>,
}

impl AuthnRequest<'_> {
    fn element(&self) -> El {
        let assertion = |name: &'static str| El {
            ns: ASSERTION_NS,
            ..el("", name)
        };
        let mut root = El {
            ns: PROTOCOL_NS,
            ..el("samlp", "AuthnRequest")
        }
        .declare("", ASSERTION_NS)
        .declare("saml", ASSERTION_NS)
        .declare("samlp", PROTOCOL_NS)
        .attr("AssertionConsumerServiceURL", self.acs_url)
        .attr("Destination", self.destination)
        .attr("ForceAuthn", self.force_authn.to_string())
        .attr("ID", self.id)
        .attr("IssueInstant", super::instant(self.issue_instant))
        .attr("ProtocolBinding", self.protocol_binding)
        .attr("Version", "2.0");
        if let Some(i) = self.attribute_consuming_service_index {
            root = root.attr("AttributeConsumingServiceIndex", i.to_string());
        }
        root = root.child(assertion("Issuer").text(self.issuer));
        if let Some(key_name) = self.extension {
            let mut info = El {
                ns: KEY_EXT_NS,
                ..el("kckey", "KeyInfo")
            }
            .declare("kckey", KEY_EXT_NS);
            if let Some(name) = key_name {
                info = info.attr("MessageSigningKeyId", name);
            }
            root = root.child(el("samlp", "Extensions").child(info));
        }
        if let Some(subject) = self.subject {
            root = root.child(
                assertion("Subject").child(
                    assertion("NameID")
                        .attr("Format", self.name_id_format)
                        .text(subject),
                ),
            );
        }
        let mut policy = el("samlp", "NameIDPolicy").attr("Format", self.name_id_format);
        if self.allow_create {
            policy = policy.attr("AllowCreate", "true");
        }
        root = root.child(policy);
        if !self.class_refs.is_empty() || !self.decl_refs.is_empty() {
            let mut context = el("samlp", "RequestedAuthnContext");
            if let Some(c) = self.comparison {
                context = context.attr("Comparison", c);
            }
            for r in self.class_refs.iter().filter(|r| !r.is_empty()) {
                context = context.child(assertion("AuthnContextClassRef").text(r.clone()));
            }
            for r in self.decl_refs.iter().filter(|r| !r.is_empty()) {
                context = context.child(assertion("AuthnContextDeclRef").text(r.clone()));
            }
            root = root.child(context);
        }
        root
    }
}

/// `SAMLIdentityProvider.resolveArtifact`'s `ArtifactResolve` (`buildArtifactResolveRequest`): issued by the broker's
/// entity id to the resolution service's URL, signed as a whole document when the provider wants signed requests
/// (`buildArtifactResolveBinding`).
pub(super) fn artifact_resolve(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    destination: &str,
    artifact: &str,
) -> Result<El, String> {
    let mut root = el("samlp", "ArtifactResolve")
        .declare("samlp", PROTOCOL_NS)
        .declare("saml", ASSERTION_NS)
        .attr("Destination", destination)
        .attr("ID", format!("ID_{}", crate::crypto::uuid_v4()))
        .attr(
            "IssueInstant",
            super::instant(crate::clock::current_time_millis()),
        )
        .attr("Version", "2.0")
        .child(el("saml", "Issuer").text(entity_id(request, realm, idp)))
        .child(el("samlp", "Artifact").text(artifact));
    if config_true(idp, "wantAuthnRequestsSigned") {
        let algorithm = idp
            .config("signatureAlgorithm")
            .and_then(SignatureAlgorithm::from_name)
            .unwrap_or(SignatureAlgorithm::RsaSha256);
        let key = realm
            .active_key("SIG", "RS256")
            .ok_or("the realm has no active RS256 key")?;
        let (rsa, certificate) = match &key.material {
            crate::realm::Material::Rsa {
                key,
                certificate: Some(certificate),
            } => (key, certificate),
            _ => return Err("the realm's RS256 key has no certificate".into()),
        };
        let digest = |data: &[u8]| algorithm.digest(data);
        let sign = |data: &[u8]| algorithm.sign_rsa(rsa, data);
        let signer = xml::Signer {
            method: algorithm.xml_signature_method(),
            digest_method: algorithm.xml_digest_method(),
            digest: &digest,
            sign: &sign,
            key_name: key_name(idp, key),
            certificate: certificate.der.clone(),
        };
        xml::sign(&mut root, &signer).ok_or("the realm's key cannot sign the request")?;
    }
    Ok(root)
}

/// `performLogin`: the answer sending the browser to the provider. `state` is `request.getState().getEncoded()`; the
/// request's id is stored on `tab`. `Err` is the `IdentityBrokerException` ("Could not create authentication request.").
pub async fn perform_login(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    tab: &mut AuthSession,
    state: &str,
    root_id: &str,
    mut headers: Headers,
) -> Result<Response, String> {
    let destination = idp
        .config("singleSignOnServiceUrl")
        .ok_or("no singleSignOnServiceUrl")?
        .to_owned();
    let name_id_format = idp
        .config("nameIDPolicyFormat")
        .unwrap_or(NAMEID_PERSISTENT)
        .to_owned();
    let protocol_binding = if config_true(idp, "artifactBindingResponse") {
        BINDING_ARTIFACT
    } else if config_true(idp, "postBindingResponse") {
        BINDING_POST
    } else {
        BINDING_REDIRECT
    };
    let acs_url = format!(
        "{}/broker/{}/endpoint",
        crate::oidc::verify::realm_url(request, realm),
        crate::theme::login_forms::encode_query(idp.alias.as_deref().unwrap_or_default())
    );
    let class_refs = refs(idp, "authnContextClassRefs", "AuthContextClassRefs");
    let decl_refs = refs(idp, "authnContextDeclRefs", "AuthContextDeclRefs");
    let comparison = idp.config("authnContextComparisonType").unwrap_or("exact");
    let index = idp
        .config("attributeConsumingServiceIndex")
        .and_then(|v| v.parse::<i32>().ok())
        .and_then(|v| u32::try_from(v).ok());
    let hint = config_true(idp, "loginHint")
        .then(|| tab.note("login_hint").map(|h| h.trim().to_owned()))
        .flatten()
        .filter(|h| !h.is_empty());
    let allow_create = idp
        .config("allowCreate")
        .is_none_or(|v| v.eq_ignore_ascii_case("true"));
    // `protocol.requireReauthentication(null, authSession)`: the SAML protocol reads the `ForceAuthn` auth note of
    // the request, the OIDC one the `prompt=login` note.
    let reauth = if tab.protocol() == "saml" {
        crate::oidc::login_actions::required_actions::state(root_id, &tab.tab_id)
            .note(FORCEAUTHN_NOTE)
            == Some("true")
    } else {
        tab.note("prompt")
            .is_some_and(|p| p.split(' ').any(|w| w == "login"))
    };
    let force_authn = config_true(idp, "forceAuthn") || reauth;
    let post = config_true(idp, "postBindingAuthnRequest");
    let sign = config_true(idp, "wantAuthnRequestsSigned");
    let algorithm = idp
        .config("signatureAlgorithm")
        .and_then(SignatureAlgorithm::from_name)
        .unwrap_or(SignatureAlgorithm::RsaSha256);
    let key = if sign {
        Some(
            realm
                .active_key("SIG", "RS256")
                .ok_or("the realm has no active RS256 key")?,
        )
    } else {
        None
    };
    let key_name = key.and_then(|k| key_name(idp, k));
    let id = format!("ID_{}", crate::crypto::uuid_v4());
    let issuer = entity_id(request, realm, idp);
    let extension = (sign && !post && config_true(idp, "addExtensionsElementWithKeyInfo"))
        .then_some(key_name.as_deref());
    let mut element = AuthnRequest {
        id: &id,
        issue_instant: crate::clock::current_time_millis(),
        destination: &destination,
        issuer: &issuer,
        acs_url: &acs_url,
        protocol_binding,
        force_authn,
        name_id_format: &name_id_format,
        allow_create,
        attribute_consuming_service_index: index,
        comparison: Some(comparison),
        class_refs: &class_refs,
        decl_refs: &decl_refs,
        subject: hint.as_deref(),
        extension,
    }
    .element();
    tab.set_note(SAML_REQUEST_ID_BROKER, &id);
    if post {
        if let Some(k) = key {
            let (rsa, certificate) = match &k.material {
                crate::realm::Material::Rsa {
                    key,
                    certificate: Some(certificate),
                } => (key, certificate),
                _ => return Err("the realm's RS256 key has no certificate".into()),
            };
            let digest = |data: &[u8]| algorithm.digest(data);
            let sign = |data: &[u8]| algorithm.sign_rsa(rsa, data);
            let signer = xml::Signer {
                method: algorithm.xml_signature_method(),
                digest_method: algorithm.xml_digest_method(),
                digest: &digest,
                sign: &sign,
                key_name: key_name.clone(),
                certificate: certificate.der.clone(),
            };
            xml::sign(&mut element, &signer).ok_or("the realm's key cannot sign the request")?;
        }
        let document = xml::to_string(&element);
        return super::login::post_form(
            request,
            realm,
            realm.any_client_by_id(&tab.client_uuid),
            tab,
            &destination,
            &document,
            Some(state),
            Headers::default(),
            false,
            true,
            Some(root_id),
            None,
        )
        .await
        .map(|mut page| {
            // `@NoCache`: `Cache-Control: no-cache` follows the length.
            page.headers
                .insert(1, ("Cache-Control", "no-cache".to_owned()));
            page
        });
    }
    let document = xml::to_string(&element);
    let signer = match key {
        Some(k) => match &k.material {
            crate::realm::Material::Rsa { key, .. } => Some((&algorithm, &**key)),
            _ => return Err("the realm's RS256 key is not an RSA key".into()),
        },
        None => None,
    };
    let location = redirect_uri(&destination, &document, Some(state), signer)?;
    let mut sorted =
        crate::realm::http::security_headers(Response::new(302), Some(realm), false).headers;
    sorted.push(("Location", location));
    sorted.push(("Pragma", "no-cache".to_owned()));
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(302);
    for (k, v) in headers.0 {
        r = r.header(k, v);
    }
    for (k, v) in sorted {
        r = r.header(k, v);
    }
    Ok(r.header("content-length", "0"))
}

/// `SAMLIdentityProvider.export`: the broker's SP descriptor, for the admin export and the broker endpoint's
/// descriptor.
pub(crate) fn export(
    base: &crate::hostname::Base,
    target: &Realm,
    idp: &IdentityProvider,
) -> Result<String, String> {
    use crate::realm::KeyStatus;
    use crate::realm::saml_metadata::{
        DescriptorKey, HTTP_ARTIFACT_BINDING, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING, Signer,
        SpDescriptor,
    };
    let flag = |key: &str| {
        idp.config(key)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    };
    let realm_path = crate::realm::http::path_segment(&target.name);
    let alias = idp
        .alias
        .as_deref()
        .ok_or("an identity provider without alias")?;
    let endpoint = base.join(&format!(
        "/realms/{realm_path}/broker/{}/endpoint",
        crate::realm::http::path_segment(alias)
    ));
    let acs = if flag("postBindingAuthnRequest") {
        [
            HTTP_POST_BINDING,
            HTTP_REDIRECT_BINDING,
            HTTP_ARTIFACT_BINDING,
        ]
    } else {
        [
            HTTP_REDIRECT_BINDING,
            HTTP_POST_BINDING,
            HTTP_ARTIFACT_BINDING,
        ]
    };
    let slo = if post_binding_logout(idp) {
        [HTTP_POST_BINDING, HTTP_REDIRECT_BINDING]
    } else {
        [HTTP_REDIRECT_BINDING, HTTP_POST_BINDING]
    };
    // `SamlService.compareKeys`: active before passive, then by provider priority, highest first (a stable sort).
    let mut keys: Vec<&crate::realm::Key> = target
        .keys
        .iter()
        .filter(|k| k.status() != KeyStatus::Disabled)
        .collect();
    keys.sort_by(|a, b| {
        let passive = |k: &crate::realm::Key| k.status() == KeyStatus::Passive;
        passive(a)
            .cmp(&passive(b))
            .then(b.priority.cmp(&a.priority))
    });
    let signing_keys = keys
        .iter()
        .filter(|k| k.key_use == "SIG" && k.algorithm == "RS256")
        .filter_map(|k| {
            Some(DescriptorKey {
                kid: k.kid.clone(),
                certificate: k.certificate()?.der.clone(),
                methods: &[],
            })
        })
        .collect();
    let encryption_algorithm = idp.config("encryptionAlgorithm");
    let encryption_keys = keys
        .iter()
        .filter(|k| k.status() == KeyStatus::Active && k.key_use == "ENC")
        .filter(|k| encryption_algorithm.is_none_or(|a| a == k.algorithm))
        .filter_map(|k| {
            // `SAMLEncryptionAlgorithms.forKeycloakIdentifier`.
            let methods: &'static [&'static str] = match k.algorithm.as_str() {
                "RSA-OAEP" => &[
                    "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
                    "http://www.w3.org/2009/xmlenc11#rsa-oaep",
                ],
                "RSA1_5" => &["http://www.w3.org/2001/04/xmlenc#rsa-1_5"],
                _ => return None,
            };
            Some(DescriptorKey {
                kid: k.kid.clone(),
                certificate: k.certificate()?.der.clone(),
                methods,
            })
        })
        .collect();
    let attribute_consuming = attribute_consuming_service(target, idp, alias)?;
    let descriptor = SpDescriptor {
        entity_id: idp
            .config("entityId")
            .filter(|e| !e.is_empty())
            .map_or_else(
                || base.join(&format!("/realms/{realm_path}")),
                str::to_owned,
            ),
        id: format!("ID_{}", crate::crypto::uuid_v4()),
        cache_seconds: idp
            .config("descriptorCacheSeconds")
            .filter(|v| !v.is_empty())
            .map(|v| v.parse::<i64>())
            .transpose()
            .map_err(|e| e.to_string())?,
        authn_requests_signed: flag("wantAuthnRequestsSigned"),
        want_assertions_signed: flag("wantAssertionsSigned"),
        want_assertions_encrypted: flag("wantAssertionsEncrypted"),
        signing_keys,
        encryption_keys,
        single_logout: slo.iter().map(|b| (*b, endpoint.clone())).collect(),
        name_id_format: idp.config("nameIDPolicyFormat").map(str::to_owned),
        assertion_consumers: acs.iter().map(|b| (*b, endpoint.clone())).collect(),
        attribute_consuming,
    };
    if !flag("signSpMetadata") {
        return Ok(descriptor.write());
    }
    let key = target
        .active_key("SIG", "RS256")
        .ok_or("no active RS256 key")?;
    let crate::realm::Material::Rsa {
        key: rsa,
        certificate: Some(certificate),
    } = &key.material
    else {
        return Err("the active RS256 key has no certificate".into());
    };
    // `getSignatureAlgorithm()`: the configured `SignatureAlgorithm` name, RSA_SHA256 by default.
    let (method, digest_method, jws): (&str, &str, &str) = match idp.config("signatureAlgorithm") {
        None | Some("RSA_SHA256") => (
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "http://www.w3.org/2001/04/xmlenc#sha256",
            "RS256",
        ),
        Some("RSA_SHA512") => (
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            "http://www.w3.org/2001/04/xmlenc#sha512",
            "RS512",
        ),
        Some(other) => {
            return Err(format!(
                "keyclaw does not sign SAML metadata with {other} yet"
            ));
        }
    };
    let digest = |data: &[u8]| -> Vec<u8> {
        use sha2::Digest;
        if jws == "RS512" {
            sha2::Sha512::digest(data).to_vec()
        } else {
            sha2::Sha256::digest(data).to_vec()
        }
    };
    let sign = |data: &[u8]| rsa.sign_jws(jws, data);
    // `XmlKeyInfoKeyNameTransformer`, `NONE` by default.
    let key_name = match idp.config("xmlSigKeyInfoKeyNameTransformer") {
        Some("KEY_ID") => Some(key.kid.clone()),
        Some("CERT_SUBJECT") => crate::realm::saml_metadata::subject_dn(&certificate.der),
        _ => None,
    };
    let signer = Signer {
        method,
        digest_method,
        digest: &digest,
        sign: &sign,
        key_name,
        certificate: certificate.der.clone(),
    };
    descriptor
        .write_signed(&signer)
        .ok_or_else(|| "the metadata could not be signed".into())
}

/// The `AttributeConsumingService` of `SAMLIdentityProvider.export`: added when at least one mapper of the provider
/// is a `SamlMetadataDescriptorUpdater` (the SAML user attribute, XPath attribute and attribute-to-role importers),
/// each of which then adds its `RequestedAttribute` (`updateMetadata`), in mapper id order.
fn attribute_consuming_service(
    target: &Realm,
    idp: &IdentityProvider,
    alias: &str,
) -> Result<Option<crate::realm::saml_metadata::AttributeConsumingService>, String> {
    use crate::realm::saml_metadata::{AttributeConsumingService, RequestedAttributeEntry};
    const BASIC: &str = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";
    let mappers: Vec<_> = target
        .idp_mappers
        .iter()
        .filter(|m| m.idp_alias.as_deref() == Some(alias))
        .filter(|m| {
            matches!(
                m.mapper.as_deref(),
                Some(
                    "saml-user-attribute-idp-mapper"
                        | "saml-xpath-attribute-idp-mapper"
                        | "saml-role-idp-mapper"
                )
            )
        })
        .collect();
    if mappers.is_empty() {
        return Ok(None);
    }
    let index = idp
        .config("attributeConsumingServiceIndex")
        .filter(|v| !v.is_empty())
        .map(|v| v.parse::<i32>().map_err(|e| e.to_string()))
        .transpose()?
        .unwrap_or(1);
    let name = idp.config("attributeConsumingServiceName").map_or_else(
        || {
            target
                .display_name()
                .unwrap_or(target.name.as_str())
                .to_owned()
        },
        str::to_owned,
    );
    let mut attributes: Vec<RequestedAttributeEntry> = Vec::new();
    for m in mappers {
        let get = |k: &str| {
            m.config
                .iter()
                .find(|(key, _)| key == k)
                .map(|(_, v)| v.as_str())
        };
        let kind = m.mapper.as_deref().unwrap_or_default();
        let attribute_name = get("attribute.name");
        let friendly = get("attribute.friendly.name");
        let name_format = if kind == "saml-user-attribute-idp-mapper" {
            match get("attribute.name.format") {
                None => BASIC,
                Some("ATTRIBUTE_FORMAT_BASIC") => BASIC,
                Some("ATTRIBUTE_FORMAT_URI") => "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
                Some("ATTRIBUTE_FORMAT_UNSPECIFIED") => {
                    "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
                }
                Some(other) => {
                    return Err(format!(
                        "No enum constant org.keycloak.saml.common.constants.JBossSAMLURIConstants.{other}"
                    ));
                }
            }
        } else {
            BASIC
        };
        let entry = RequestedAttributeEntry {
            name: attribute_name.map(str::to_owned),
            friendly_name: friendly.filter(|f| !f.is_empty()).map(str::to_owned),
            name_format: name_format.to_owned(),
        };
        // The user attribute and role importers skip an attribute already requested; the XPath importer does not.
        if kind != "saml-xpath-attribute-idp-mapper" {
            let present = attributes.iter().any(|t| {
                attribute_name
                    .is_none_or(|n| t.name.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(n)))
                    && friendly.is_none_or(|f| {
                        t.friendly_name
                            .as_deref()
                            .is_some_and(|x| x.eq_ignore_ascii_case(f))
                    })
            });
            if present {
                continue;
            }
        }
        attributes.push(entry);
    }
    Ok(Some(AttributeConsumingService {
        index,
        name,
        lang: target.default_locale().unwrap_or("en").to_owned(),
        attributes,
    }))
}
