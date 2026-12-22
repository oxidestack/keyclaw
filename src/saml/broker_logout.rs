//! The SAML identity provider's part in the browser logout of a session it brokered:
//! `SAMLIdentityProvider.keycloakInitiatedBrowserLogout` and `backchannelLogout`
//! (`services/src/main/java/org/keycloak/broker/saml/SAMLIdentityProvider.java:281-358`).
//!
//! No `singleLogoutServiceUrl` finishes the logout; `backchannelSupported` POSTs the `LogoutRequest` to it server to
//! server (`SimpleHttp`, the form `SAMLRequest` and `RelayState`) and finishes; otherwise the browser is sent the
//! `LogoutRequest` over the redirect binding (a `302`, signed in `SigAlg`/`Signature`) or the POST binding
//! (`postBindingLogout`: the `saml-post-form` page, signed inside the document), `RelayState` the user session id.
//! The request names the federated subject and session index the login left in the user session's notes
//! (`SAML_FEDERATED_SUBJECT_NAMEID`, `SAML_FEDERATED_SESSION_INDEX`); it is signed when `wantAuthnRequestsSigned`.
//! The provider's `LogoutResponse` comes back at `broker/{alias}/endpoint`
//! ([`super::broker_endpoint`], `SAMLEndpoint.handleLogoutResponse`).
//!
//! Not ported: `SamlAuthenticationPreprocessor`s (none in the distribution).

use super::broker_endpoint::{NameId, SAML_FEDERATED_SESSION_INDEX, SAML_FEDERATED_SUBJECT_NAMEID};
use super::logout::redirect_uri;
use super::xml::{self, ASSERTION_NS, El, PROTOCOL_NS, el};
use crate::http1::{Request, Response};
use crate::oidc::auth_session::AuthSession;
use crate::oidc::session::StoredSession;
use crate::realm::Realm;
use crate::realm::idps::IdentityProvider;
use crate::realm::saml_metadata::SignatureAlgorithm;

const CATEGORY: &str = "org.keycloak.broker.saml.SAMLIdentityProvider";

fn config_true(idp: &IdentityProvider, key: &str) -> bool {
    idp.config(key)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `getConfig().getSingleLogoutServiceUrl()`, unless blank.
fn slo_url(idp: &IdentityProvider) -> Option<&str> {
    idp.config("singleLogoutServiceUrl")
        .filter(|u| !u.trim().is_empty())
}

/// What the broker step of the browser logout does for a SAML provider.
pub enum Logout {
    /// No answer (`null`): the logout goes on to `finishBrowserLogout`.
    Finish,
    /// The browser goes to the provider with the `LogoutRequest`.
    Browser(Pending),
}

/// The answer sending the browser to the provider, built once the logout session is saved (the POST page is the
/// logout session's).
pub enum Pending {
    /// The redirect binding's `302` to this location.
    Redirect(String),
    /// The POST binding's page: the destination, the (signed) document and the `RelayState`.
    Post {
        destination: String,
        document: String,
        relay_state: String,
    },
}

impl Pending {
    /// `RedirectBindingBuilder.request` / `PostBindingBuilder.request` as the logout endpoint answers them.
    pub async fn answer(
        self,
        request: &Request,
        realm: &Realm,
        logout_tab: &AuthSession,
    ) -> Result<Response, String> {
        match self {
            Pending::Redirect(location) => {
                let mut sorted =
                    crate::realm::http::security_headers(Response::new(302), Some(realm), false)
                        .headers;
                sorted.push(("Cache-Control", "no-cache".to_owned()));
                sorted.push(("Location", location));
                sorted.push(("Pragma", "no-cache".to_owned()));
                sorted.sort_by(|a, b| a.0.cmp(b.0));
                let mut r = Response::new(302);
                for (k, v) in sorted {
                    r = r.header(k, v);
                }
                Ok(r.header("content-length", "0"))
            }
            Pending::Post {
                destination,
                document,
                relay_state,
            } => {
                let mut page = super::login::post_form(
                    request,
                    realm,
                    realm.any_client_by_id(&logout_tab.client_uuid),
                    logout_tab,
                    &destination,
                    &document,
                    Some(&relay_state),
                    crate::oidc::browser::Headers::default(),
                    false,
                    true,
                    None,
                    None,
                )
                .await?;
                page.headers
                    .insert(1, ("Cache-Control", "no-cache".to_owned()));
                Ok(page)
            }
        }
    }
}

/// `buildLogoutRequest` (`SAML2LogoutRequestBuilder.createLogoutRequest`, `SAMLRequestWriter`): the broker's entity id
/// as issuer, the federated name ID and session index. The builder's `assertionExpiration` (`NotOnOrAfter`) is not
/// written for a `LogoutRequest` (oracle).
fn logout_request(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    session: &StoredSession,
    destination: &str,
) -> El {
    let assertion = |name: &'static str| El {
        ns: ASSERTION_NS,
        ..el("", name)
    };
    let now = crate::clock::current_time_millis();
    let mut root = El {
        ns: PROTOCOL_NS,
        ..el("samlp", "LogoutRequest")
    }
    .declare("", ASSERTION_NS)
    .declare("saml", ASSERTION_NS)
    .declare("samlp", PROTOCOL_NS)
    .attr("Destination", destination)
    .attr("ID", format!("ID_{}", crate::crypto::uuid_v4()))
    .attr("IssueInstant", super::instant(now))
    .attr("Version", "2.0");
    root = root.child(assertion("Issuer").text(super::broker::entity_id(request, realm, idp)));
    if let Some(serialized) = note(session, SAML_FEDERATED_SUBJECT_NAMEID) {
        let id = NameId::deserialize(serialized);
        let mut name = assertion("NameID");
        for (attr, value) in [
            ("Format", &id.format),
            ("NameQualifier", &id.name_qualifier),
            ("SPNameQualifier", &id.sp_name_qualifier),
            ("SPProvidedID", &id.sp_provided_id),
        ] {
            if let Some(v) = value {
                name = name.attr(attr, v.clone());
            }
        }
        if !id.value.is_empty() {
            name = name.text(id.value);
        }
        root = root.child(name);
    }
    if let Some(index) = note(session, SAML_FEDERATED_SESSION_INDEX) {
        root = root.child(el("samlp", "SessionIndex").text(index));
    }
    root
}

/// The signing half of `buildLogoutBinding` (`wantAuthnRequestsSigned`): the algorithm and the realm's active RSA key.
struct Signing<'a> {
    algorithm: SignatureAlgorithm,
    key: &'a crate::realm::Key,
}

fn signing<'a>(realm: &'a Realm, idp: &IdentityProvider) -> Result<Option<Signing<'a>>, String> {
    if !config_true(idp, "wantAuthnRequestsSigned") {
        return Ok(None);
    }
    let key = realm
        .active_key("SIG", "RS256")
        .ok_or("the realm has no active RS256 key")?;
    let algorithm = idp
        .config("signatureAlgorithm")
        .and_then(SignatureAlgorithm::from_name)
        .unwrap_or(SignatureAlgorithm::RsaSha256);
    Ok(Some(Signing { algorithm, key }))
}

/// `binding.postBinding(document)`: the document signed inside (`signDocument`), as a string.
fn post_document(
    idp: &IdentityProvider,
    mut element: El,
    signing: Option<&Signing<'_>>,
) -> Result<String, String> {
    if let Some(s) = signing {
        let (rsa, certificate) = match &s.key.material {
            crate::realm::Material::Rsa {
                key,
                certificate: Some(certificate),
            } => (key, certificate),
            _ => return Err("the realm's RS256 key has no certificate".into()),
        };
        let digest = |data: &[u8]| s.algorithm.digest(data);
        let sign = |data: &[u8]| s.algorithm.sign_rsa(rsa, data);
        let signer = xml::Signer {
            method: s.algorithm.xml_signature_method(),
            digest_method: s.algorithm.xml_digest_method(),
            digest: &digest,
            sign: &sign,
            key_name: super::broker::key_name(idp, s.key),
            certificate: certificate.der.clone(),
        };
        xml::sign(&mut element, &signer).ok_or("the realm's key cannot sign the logout request")?;
    }
    Ok(xml::to_string(&element))
}

fn warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: CATEGORY,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// `SAMLIdentityProvider.backchannelLogout`: with an SLO URL and `backchannelSupported`, the `LogoutRequest` POSTed as
/// the POST binding's base64 `SAMLRequest` with the user session id as `RelayState`; a status outside 200..399 or a
/// failure is the WARN line and nothing else.
pub fn backchannel_logout(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    session: &StoredSession,
) {
    let Some(url) = slo_url(idp) else {
        return;
    };
    if !config_true(idp, "backchannelSupported") {
        return;
    }
    send_backchannel(request, realm, idp, session, url);
}

fn send_backchannel(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    session: &StoredSession,
    url: &str,
) {
    use base64::Engine;
    let element = logout_request(request, realm, idp, session, url);
    let document = match signing(realm, idp).and_then(|s| post_document(idp, element, s.as_ref())) {
        Ok(d) => d,
        Err(e) => {
            warn(&format!(
                "Failed saml backchannel broker logout to: {url}: {e}"
            ));
            return;
        }
    };
    let encoded = base64::engine::general_purpose::STANDARD.encode(document);
    let form = [
        ("SAMLRequest", encoded.as_str()),
        ("RelayState", session.id.as_str()),
    ];
    match crate::outgoing::blocking(|| crate::outgoing::post_form_simple_http(url, &[], &form)) {
        Ok(answer) if (200..400).contains(&answer.status) => {}
        Ok(_) => warn(&format!("Failed saml backchannel broker logout to: {url}")),
        Err(e) => warn(&format!(
            "Failed saml backchannel broker logout to: {url}: {e}"
        )),
    }
}

/// `SAMLIdentityProvider.keycloakInitiatedBrowserLogout`.
pub fn browser_logout(
    request: &Request,
    realm: &Realm,
    idp: &IdentityProvider,
    session: &StoredSession,
) -> Result<Logout, String> {
    let Some(url) = slo_url(idp) else {
        return Ok(Logout::Finish);
    };
    if config_true(idp, "backchannelSupported") {
        send_backchannel(request, realm, idp, session, url);
        return Ok(Logout::Finish);
    }
    let element = logout_request(request, realm, idp, session, url);
    let signing = signing(realm, idp)?;
    if super::broker::post_binding_logout(idp) {
        return Ok(Logout::Browser(Pending::Post {
            destination: url.to_owned(),
            document: post_document(idp, element, signing.as_ref())?,
            relay_state: session.id.clone(),
        }));
    }
    let document = xml::to_string(&element);
    let signer = match &signing {
        Some(s) => match &s.key.material {
            crate::realm::Material::Rsa { key, .. } => Some((&s.algorithm, &**key)),
            _ => return Err("the realm's RS256 key is not an RSA key".into()),
        },
        None => None,
    };
    let location = redirect_uri(url, &document, Some(&session.id), signer)?;
    Ok(Logout::Browser(Pending::Redirect(location)))
}

fn note<'a>(session: &'a StoredSession, name: &str) -> Option<&'a str> {
    session.notes.get(name).and_then(serde_json::Value::as_str)
}
