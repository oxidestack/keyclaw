//! An SP's `LogoutRequest` at the SAML endpoint (`SamlService.BindingProtocol.logoutRequest`,
//! `services/src/main/java/org/keycloak/protocol/saml/SamlService.java:556-670`).
//!
//! With the browser's identity cookie (the SP-initiated browser logout): the SAML logout notes go on the
//! user session ([`LogoutNotes`]: the logout binding and its URL, `forcePostBinding` with a POST URL picking POST, the
//! realm's signature algorithm when the client wants signed responses, the `RelayState`, the request's `ID`), the
//! requesting client is left out of the logout, and `AuthenticationManager.browserLogout` logs the session out
//! ([`crate::oidc::logout::browser::saml_browser_logout`]); its end, `SamlProtocol.finishBrowserLogout`
//! ([`finish_browser_logout`]), answers the `LogoutResponse` over the noted binding, or `failedLogout` without a URL.
//!
//! Without it, each `SessionIndex` (`<user session id>::<client uuid>`, `SamlSessionUtils.getClientSession`) names a
//! user session, which gets the `LOGOUT` event and `AuthenticationManager.backchannelLogout`; the answer is the
//! `LogoutResponse` (`SAML2LogoutResponseBuilder`) to the client's logout URL of the request's binding, with the
//! request's `RelayState`. A client with `saml.server.signature` gets it signed with the realm's RSA key: the redirect
//! binding's query signature (with the key-info `Extensions` when `saml.server.signature.keyinfo.ext`), the POST
//! binding's enveloped signature.
//!
//! The client's signature on the request is checked before ([`super::signature`]).
//!
//! Not ported (no answer, the 404 as before): the SOAP binding, the browser logout of a session brokered
//! by an identity provider.

use super::request::LogoutRequest;
use super::xml::{self, ASSERTION_NS, El, PROTOCOL_NS, el};
use crate::http1::{Request, Response};
use crate::oidc::auth_session::AuthSession;
use crate::oidc::cookies::Cookies;
use crate::oidc::event::{EventBuilder, details};
use crate::oidc::identity;
use crate::oidc::session::{self, StoredSession};
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::realm::saml_metadata::SignatureAlgorithm;
use serde_json::Value;

/// `KeycloakKeySamlExtensionGenerator`'s namespace.
const KEY_EXT_NS: &str = "urn:keycloak:ext:key:1.0";

const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";

fn attribute_true(client: &Client, name: &str) -> bool {
    client
        .attribute(name)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `logoutRequest`. `Ok(None)` for what is not ported (module doc).
pub async fn logout_request(
    request: &Request,
    realm: &Realm,
    client: &Client,
    logout: &LogoutRequest,
    relay_state: Option<&str>,
    post: bool,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    // The SOAP binding (`SamlEcpProfileService`'s `PostBindingProtocol`): no destination is required, and the SOAP
    // client carries no browser session.
    let soap = super::soap::active();
    let signed = if post {
        logout.has_signature
    } else {
        super::query(request).first("SigAlg").is_some()
    };
    // `isDestinationRequired() && destination == null && containsUnencryptedSignature`.
    if !soap && logout.destination.is_none() && signed {
        event.detail(details::REASON, Some("missing_required_destination"));
        event.error("invalid_request");
        return Ok(Some(super::error_page(
            request,
            realm,
            Some(client),
            post,
            "invalidRequestMessage",
        )));
    }
    // `triggerSamlEvent(new SamlLogoutRequestContext(..))`.
    if let Some(refused) = super::policy(request, realm, client, None, post, event)? {
        return Ok(Some(refused));
    }
    // `validateDestination`: an absent destination is refused for a client that signs its requests.
    if !soap && logout.destination.is_none() && attribute_true(client, "saml.client.signature") {
        event.detail(details::REASON, Some("missing_destination_required"));
        event.error("invalid_saml_logout_request");
        return Ok(Some(super::error_page(
            request,
            realm,
            Some(client),
            post,
            "invalidRequestMessage",
        )));
    }
    if let Some(destination) = logout.destination.as_deref()
        && !super::destination_valid(request, realm, Some(destination))
    {
        event.detail(details::REASON, Some("invalid_destination"));
        // Over SOAP the oracle records `invalid_logout_request` (recorded: `saml_soap_binding`).
        event.error(if soap {
            "invalid_logout_request"
        } else {
            "invalid_saml_logout_request"
        });
        return Ok(Some(super::error_page(
            request,
            realm,
            None,
            post,
            "invalidRequestMessage",
        )));
    }
    // `authenticateIdentityCookie(session, realm, false)`: the SP-initiated browser logout. Without a
    // `KEYCLOAK_IDENTITY` cookie it finds nothing and touches no cookie, so the cookie context is built only for a
    // request that carries one: building it parses the `User-Agent` (`SecureContextResolver`), whose first parse in a
    // process compiles uap-java's regexes. An identity provider's backchannel `LogoutRequest` to its own server
    // (`SAMLIdentityProvider.backchannelLogout`, `Apache-HttpClient` agent, no cookies) paid that inside the caller's
    // 5 s socket timeout and lost the logout on a loaded host.
    let mut cookies = (!soap
        && identity::request_cookie(request, identity::IDENTITY).is_some_and(|v| !v.is_empty()))
    .then(|| Cookies::new(request, realm));
    let auth = match cookies.as_mut() {
        Some(c) => identity::authenticate_inactive(request, realm, c).await?,
        None => None,
    };
    if let (Some(mut auth), Some(cookies)) = (auth, cookies) {
        // `getLogoutServiceUrl(..., backChannelLogout = false)` reads the artifact URL first for a client that forces
        // the artifact binding.
        let use_artifact = super::logout::use_artifact_for_logout(client);
        let post_uri = if use_artifact {
            super::logout::artifact_logout_url(request, realm, client)
        } else {
            super::logout::post_logout_url(request, realm, client)
        };
        let logout_post = post
            || (attribute_true(client, "saml.force.post.binding")
                && post_uri.as_deref().is_some_and(|u| !u.trim().is_empty()));
        let binding_uri = if use_artifact || logout_post {
            post_uri
        } else {
            super::logout::redirect_logout_url(request, realm, client)
        };
        // The requesting client's session: the artifact binding's state goes on the user session, as the client
        // session no longer exists when the `LogoutResponse` is sent.
        let requester = session::client_sessions(&auth.session.id, auth.session.offline)
            .await?
            .into_iter()
            .find(|cs| cs.client_id == client.id);
        let artifact = requester.as_ref().is_some_and(|cs| {
            super::logout::binding_type(client, cs.note(super::SAML_BINDING))
                == super::logout::LogoutBinding::Artifact
        });
        let notes = LogoutNotes {
            binding_uri,
            signature_algorithm: attribute_true(client, "saml.server.signature")
                .then(|| signature_algorithm(client)),
            relay_state: relay_state.map(str::to_owned),
            request_id: logout.id.clone(),
            post: logout_post,
            add_extension: !logout_post
                && attribute_true(client, "saml.server.signature.keyinfo.ext"),
            key_name_transformer: client
                .attribute("saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer")
                .unwrap_or("KEY_ID")
                .to_owned(),
            canonicalization: client
                .attribute("saml_signature_canonicalization_method")
                .map(str::to_owned),
            artifact_initiator: artifact.then(|| client.id.clone()),
        };
        put_logout_notes(&mut auth.session.notes, &notes);
        session::change_user_data(&auth.session.id, auth.session.offline, |data| {
            let Some(stored) = data["notes"].as_object_mut() else {
                return false;
            };
            put_logout_notes(stored, &notes);
            true
        })
        .await?;
        // `clientSession.setAction`: the requester is not asked to log out again.
        if requester.is_some() {
            session::change_client_data(
                &auth.session.id,
                auth.session.offline,
                &client.id,
                |data| {
                    data["action"] = if artifact {
                        "LOGGING_OUT"
                    } else {
                        "LOGGED_OUT"
                    }
                    .into();
                    true
                },
            )
            .await?;
        }
        let answer = crate::oidc::logout::browser::saml_browser_logout(
            request,
            realm,
            cookies,
            &auth.session,
            client,
        )
        .await?;
        return Ok(answer.map(|mut r| {
            // The answer carries this resource method's cache headers, not the logout endpoint's `@NoCache`: the
            // redirect binding's `noBackButtonCacheControlHeader` first, the POST binding's `no-cache` after the length.
            r.headers
                .retain(|(k, v)| !(k.eq_ignore_ascii_case("Cache-Control") && v == "no-cache"));
            if post {
                if let Some(i) = r
                    .headers
                    .iter()
                    .position(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .filter(|&i| i + 1 < r.headers.len())
                {
                    // `@NoCache` puts its value in place of the answer's own (the artifact page's
                    // `no-cache, no-store`, which follows the length).
                    if r.headers[i + 1].0.eq_ignore_ascii_case("Cache-Control") {
                        r.headers[i + 1].1 = "no-cache".to_owned();
                    } else {
                        r.headers
                            .insert(i + 1, ("Cache-Control", "no-cache".to_owned()));
                    }
                }
            } else {
                r.headers
                    .insert(0, ("Cache-Control", super::NO_BACK_BUTTON.to_owned()));
            }
            r
        }));
    }
    for index in &logout.session_indexes {
        // `SamlSessionUtils.getClientSession`: `<user session id>::<client uuid>`, the user session if it has a
        // session of that client.
        let mut parts = index.split("::");
        let (Some(session_id), Some(client_uuid), None) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Some(us) = session::load(session_id, false, client_uuid).await? else {
            continue;
        };
        if us.client.is_none() {
            continue;
        }
        let user = crate::users::by_id(&us.user_id).await?;
        let auth_method = auth_method(&us.id).await?;
        event
            .event("LOGOUT")
            .detail("auth_method", auth_method.as_deref())
            .client(Some(&client.client_id))
            .user(Some(&us.user_id))
            .session(Some(&us.id))
            .detail("username", user.as_ref().map(|u| u.username.as_str()))
            .detail(
                "response_mode",
                Some(if soap {
                    "soap"
                } else if post {
                    super::POST_BINDING
                } else {
                    super::REDIRECT_BINDING
                }),
            );
        // `authManager.backchannelLogout(..., logoutBroker = true)`.
        crate::oidc::logout::browser::backchannel_logout_session(request, realm, &us).await?;
        event.success();
    }
    if soap {
        return soap_answer(request, realm, client, logout).await.map(Some);
    }
    // The default answer: the `LogoutResponse` over the request's binding.
    let destination = if post {
        super::logout::post_logout_url(request, realm, client)
    } else {
        super::logout::redirect_logout_url(request, realm, client)
    };
    let signing = attribute_true(client, "saml.server.signature").then(|| Signing {
        algorithm: signature_algorithm(client),
        // `KeycloakKeySamlExtensionGenerator(keys.getKid())`; the POST binding's `KeyName` is the client's transformer's.
        key_name: KeyName::Transformer(
            client
                .attribute("saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer")
                .unwrap_or("KEY_ID")
                .to_owned(),
        ),
        extension: (!post && attribute_true(client, "saml.server.signature.keyinfo.ext"))
            .then_some(KeyName::Kid),
    });
    let Some(destination) = destination else {
        // `binding...response(null)`: `URI.create(null)` throws.
        return Err("java.lang.NullPointerException: no logout service URL".into());
    };
    let issuer = crate::oidc::verify::realm_url(request, realm);
    // No authentication session: the POST page names only the client.
    let tab = AuthSession {
        tab_id: String::new(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: String::new(),
        action: String::new(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: String::new(),
    };
    if post {
        let mut page = answer(
            request,
            realm,
            Some(client),
            &tab,
            &logout.id,
            &destination,
            &issuer,
            relay_state,
            true,
            signing.as_ref(),
            crate::oidc::browser::Headers::default(),
        )
        .await?;
        // The POST binding resource method's `@NoCache`: `Cache-Control: no-cache` follows the length.
        page.headers
            .insert(1, ("Cache-Control", "no-cache".to_owned()));
        return Ok(Some(page));
    }
    // The redirect binding's resource method sets `noBackButtonCacheControlHeader` first.
    let mut headers = crate::oidc::browser::Headers::default();
    headers.push("Cache-Control", super::NO_BACK_BUTTON);
    answer(
        request,
        realm,
        Some(client),
        &tab,
        &logout.id,
        &destination,
        &issuer,
        relay_state,
        false,
        signing.as_ref(),
        headers,
    )
    .await
    .map(Some)
}

/// The default answer to a SOAP `LogoutRequest` (`binding.soapBinding(builder.buildDocument()).response()`): the
/// `LogoutResponse` in a SOAP message, `Destination` the client's SOAP logout URL (as set, not resolved; none when
/// unset), signed inside the document with the realm's key when the client requires it, the key-info `Extensions`
/// element included when the client asks for it (the binding is not the POST one).
async fn soap_answer(
    request: &Request,
    realm: &Realm,
    client: &Client,
    logout: &LogoutRequest,
) -> Result<Response, String> {
    let destination = client
        .attribute("saml_single_logout_service_url_soap")
        .filter(|u| !u.trim().is_empty());
    let issuer = crate::oidc::verify::realm_url(request, realm);
    let mut document = logout_response(&logout.id, destination, &issuer);
    if attribute_true(client, "saml.server.signature") {
        let signing = Signing {
            algorithm: signature_algorithm(client),
            key_name: KeyName::Transformer(
                client
                    .attribute("saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer")
                    .unwrap_or("KEY_ID")
                    .to_owned(),
            ),
            extension: attribute_true(client, "saml.server.signature.keyinfo.ext")
                .then_some(KeyName::Kid),
        };
        document = sign_enveloped(realm, document, &signing)?;
    }
    Ok(super::soap::message(realm, 200, &[], "", &document))
}

/// The key-info `Extensions` element (when `signing` has one) and the enveloped signature of the realm's active RS256
/// key: `JaxrsSAML2BindingBuilder`'s `signDocument` as the POST and SOAP bindings apply it.
pub(super) fn sign_enveloped(
    realm: &Realm,
    mut document: El,
    signing: &Signing,
) -> Result<El, String> {
    let key = realm
        .active_key("SIG", "RS256")
        .ok_or("the realm has no active RS256 key")?;
    if let Some(extension) = &signing.extension {
        document = with_key_extension(document, extension.of(key).as_deref());
    }
    let algorithm =
        SignatureAlgorithm::from_name(&signing.algorithm).unwrap_or(SignatureAlgorithm::RsaSha256);
    let (rsa, certificate) = match &key.material {
        crate::realm::Material::Rsa { key, certificate } => (&**key, certificate.as_ref()),
        _ => return Err("the realm's RS256 key is not an RSA key".into()),
    };
    let certificate = certificate.ok_or("the realm's RS256 key has no certificate")?;
    let digest = |data: &[u8]| algorithm.digest(data);
    let sign = |data: &[u8]| algorithm.sign_rsa(rsa, data);
    let signer = xml::Signer {
        method: algorithm.xml_signature_method(),
        digest_method: algorithm.xml_digest_method(),
        digest: &digest,
        sign: &sign,
        key_name: signing.key_name.of(key),
        certificate: certificate.der.clone(),
    };
    xml::sign(&mut document, &signer).ok_or("the realm's key cannot sign the logout response")?;
    Ok(document)
}

/// `SamlClient.getSignatureAlgorithm`: `saml.signature.algorithm`, `RSA_SHA256` when unset or unknown.
fn signature_algorithm(client: &Client) -> String {
    client
        .attribute("saml.signature.algorithm")
        .filter(|n| SignatureAlgorithm::from_name(n).is_some())
        .unwrap_or("RSA_SHA256")
        .to_owned()
}

/// `AuthenticationManager.KEYCLOAK_LOGOUT_PROTOCOL`.
pub const LOGOUT_PROTOCOL: &str = "KEYCLOAK_LOGOUT_PROTOCOL";
/// `SamlProtocol.SAML_LOGOUT_*` and `SAML_SERVER_SIGNATURE_KEYINFO_KEY_NAME_TRANSFORMER`.
const BINDING_URI: &str = "SAML_LOGOUT_BINDING_URI";
const SIGNATURE_ALGORITHM: &str = "saml.logout.signature.algorithm";
const RELAY_STATE: &str = "SAML_LOGOUT_RELAY_STATE";
const REQUEST_ID: &str = "SAML_LOGOUT_REQUEST_ID";
const BINDING: &str = "saml.logout.binding";
const ADD_EXTENSION: &str = "saml.logout.addExtensionsElementWithKeyInfo";
const KEY_NAME_TRANSFORMER: &str = "SAML_SERVER_SIGNATURE_KEYINFO_KEY_NAME_TRANSFORMER";
const CANONICALIZATION: &str = "SAML_LOGOUT_CANONICALIZATION";
const INITIATOR: &str = "SAML_LOGOUT_INITIATOR_CLIENT_ID";

/// The notes `logoutRequest` sets on the identity cookie's user session for `SamlProtocol.finishBrowserLogout`, which
/// is also what `AuthenticationManager.finishBrowserLogout` reads as `KEYCLOAK_LOGOUT_PROTOCOL = saml`. They are the
/// user session's own notes, in its row, so a restart or another node reads them.
#[derive(Clone, Debug)]
pub struct LogoutNotes {
    /// `SAML_LOGOUT_BINDING_URI`: `getLogoutServiceUrl` of the logout binding; `None` when the client has none.
    pub binding_uri: Option<String>,
    /// `SAML_LOGOUT_SIGNATURE_ALGORITHM`, set when the client requires the realm's signature.
    pub signature_algorithm: Option<String>,
    /// `SAML_LOGOUT_RELAY_STATE`.
    pub relay_state: Option<String>,
    /// `SAML_LOGOUT_REQUEST_ID`.
    pub request_id: String,
    /// `SAML_LOGOUT_BINDING` is the POST binding (`isLogoutPostBindingForInitiator`).
    pub post: bool,
    /// `SAML_LOGOUT_ADD_EXTENSIONS_ELEMENT_WITH_KEY_INFO`.
    pub add_extension: bool,
    /// `SAML_SERVER_SIGNATURE_KEYINFO_KEY_NAME_TRANSFORMER`.
    pub key_name_transformer: String,
    /// `SAML_LOGOUT_CANONICALIZATION`, when the client names one (stored only: keyclaw signs with the exclusive
    /// canonicalization).
    pub canonicalization: Option<String>,
    /// `SAML_HTTP_ARTIFACT_BINDING` and `SAML_LOGOUT_INITIATOR_CLIENT_ID`: the requesting client's session logs out
    /// over the artifact binding, so the `LogoutResponse` is sent as an artifact (`buildLogoutArtifactResponse`).
    pub artifact_initiator: Option<String>,
}

/// `userSession.setNote(..)` of `logoutRequest`: a `null` value removes the binding URI's note and leaves the others
/// that are only set when present as they were.
fn put_logout_notes(us: &mut serde_json::Map<String, Value>, notes: &LogoutNotes) {
    let mut put = |name: &str, value: &str| {
        us.insert(name.to_owned(), Value::from(value));
    };
    if let Some(uri) = &notes.binding_uri {
        put(BINDING_URI, uri);
    }
    if let Some(algorithm) = &notes.signature_algorithm {
        put(SIGNATURE_ALGORITHM, algorithm);
    }
    if let Some(relay_state) = &notes.relay_state {
        put(RELAY_STATE, relay_state);
    }
    put(REQUEST_ID, &notes.request_id);
    put(
        BINDING,
        if notes.post {
            super::POST_BINDING
        } else {
            super::REDIRECT_BINDING
        },
    );
    put(
        ADD_EXTENSION,
        if notes.add_extension { "true" } else { "false" },
    );
    put(KEY_NAME_TRANSFORMER, &notes.key_name_transformer);
    if let Some(method) = &notes.canonicalization {
        put(CANONICALIZATION, method);
    }
    put(LOGOUT_PROTOCOL, "saml");
    if let Some(initiator) = &notes.artifact_initiator {
        put(super::artifact::ARTIFACT_NOTE, "true");
        put(INITIATOR, initiator);
    }
    if notes.binding_uri.is_none() {
        us.remove(BINDING_URI);
    }
}

/// The SAML logout notes of a user session: `Some` when its browser logout is the SAML protocol's.
pub fn logout_notes(us: &StoredSession) -> Option<LogoutNotes> {
    let note = |name: &str| us.notes.get(name).and_then(Value::as_str);
    (note(LOGOUT_PROTOCOL) == Some("saml")).then(|| LogoutNotes {
        binding_uri: note(BINDING_URI).map(str::to_owned),
        signature_algorithm: note(SIGNATURE_ALGORITHM).map(str::to_owned),
        relay_state: note(RELAY_STATE).map(str::to_owned),
        request_id: note(REQUEST_ID).unwrap_or_default().to_owned(),
        post: note(BINDING) == Some(super::POST_BINDING),
        add_extension: note(ADD_EXTENSION) == Some("true"),
        key_name_transformer: note(KEY_NAME_TRANSFORMER).unwrap_or("KEY_ID").to_owned(),
        canonicalization: note(CANONICALIZATION).map(str::to_owned),
        artifact_initiator: (note(super::artifact::ARTIFACT_NOTE) == Some("true"))
            .then(|| note(INITIATOR).map(str::to_owned))
            .flatten(),
    })
}

/// The key name of a signature: the realm key's id, or what `XmlKeyInfoKeyNameTransformer` of that name makes of it.
pub(super) enum KeyName {
    Kid,
    Transformer(String),
}

impl KeyName {
    pub(super) fn of(&self, key: &crate::realm::Key) -> Option<String> {
        match self {
            KeyName::Kid => Some(key.kid.clone()),
            KeyName::Transformer(t) => match (t.as_str(), &key.material) {
                ("NONE", _) => None,
                (
                    "CERT_SUBJECT",
                    crate::realm::Material::Rsa {
                        certificate: Some(c),
                        ..
                    },
                ) => crate::realm::saml_metadata::subject_dn(&c.der),
                ("CERT_SUBJECT", _) => None,
                _ => Some(key.kid.clone()),
            },
        }
    }
}

/// `JaxrsSAML2BindingBuilder.signatureAlgorithm(..).signWith(keyName, ..).signDocument()` and the key-info
/// `Extensions` (`KeycloakKeySamlExtensionGenerator`).
pub(super) struct Signing {
    pub algorithm: String,
    pub key_name: KeyName,
    pub extension: Option<KeyName>,
}

impl Signing {
    /// `SamlProtocol.samlErrorMessage`'s signing: the client's algorithm and key name transformer, no key-info
    /// extension; `None` unless the client requires the realm's signature.
    pub(super) fn of_error_response(client: &Client) -> Option<Signing> {
        attribute_true(client, "saml.server.signature").then(|| Signing {
            algorithm: signature_algorithm(client),
            key_name: KeyName::Transformer(
                client
                    .attribute("saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer")
                    .unwrap_or("KEY_ID")
                    .to_owned(),
            ),
            extension: None,
        })
    }
}

/// The `LogoutResponse` over a binding (`binding.postBinding(doc).response(uri)` / `redirectBinding(doc).response(uri)`),
/// signed with the realm's active RSA key when `signing` says so: inside the document for the POST binding, over the
/// query for the redirect binding.
#[allow(clippy::too_many_arguments)]
async fn answer(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    tab: &AuthSession,
    in_response_to: &str,
    destination: &str,
    issuer: &str,
    relay_state: Option<&str>,
    post: bool,
    signing: Option<&Signing>,
    headers: crate::oidc::browser::Headers,
) -> Result<Response, String> {
    let document = logout_response(in_response_to, Some(destination), issuer);
    answer_document(
        request,
        realm,
        client,
        tab,
        document,
        destination,
        relay_state,
        post,
        signing,
        headers,
        None,
        None,
    )
    .await
}

/// [`answer`] for any protocol message `document` (the `Response` of `sendError` too).
#[allow(clippy::too_many_arguments)]
pub(super) async fn answer_document(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    tab: &AuthSession,
    mut document: El,
    destination: &str,
    relay_state: Option<&str>,
    post: bool,
    signing: Option<&Signing>,
    headers: crate::oidc::browser::Headers,
    root_id: Option<&str>,
    message: Option<&str>,
) -> Result<Response, String> {
    let key = match signing {
        // `session.keys().getActiveRsaKey(realm)`.
        Some(_) => Some(
            realm
                .active_key("SIG", "RS256")
                .ok_or("the realm has no active RS256 key")?,
        ),
        None => None,
    };
    if let (Some(s), Some(k)) = (signing, key)
        && let Some(extension) = &s.extension
    {
        document = with_key_extension(document, extension.of(k).as_deref());
    }
    let algorithm = signing.map(|s| {
        SignatureAlgorithm::from_name(&s.algorithm).unwrap_or(SignatureAlgorithm::RsaSha256)
    });
    let (rsa, certificate) = match key.map(|k| &k.material) {
        Some(crate::realm::Material::Rsa { key, certificate }) => {
            (Some(&**key), certificate.as_ref())
        }
        Some(_) => return Err("the realm's RS256 key is not an RSA key".into()),
        None => (None, None),
    };
    if post {
        if let (Some(s), Some(k), Some(algorithm), Some(rsa)) = (signing, key, algorithm, rsa) {
            let certificate = certificate.ok_or("the realm's RS256 key has no certificate")?;
            let digest = |data: &[u8]| algorithm.digest(data);
            let sign = |data: &[u8]| algorithm.sign_rsa(rsa, data);
            let signer = xml::Signer {
                method: algorithm.xml_signature_method(),
                digest_method: algorithm.xml_digest_method(),
                digest: &digest,
                sign: &sign,
                key_name: s.key_name.of(k),
                certificate: certificate.der.clone(),
            };
            xml::sign(&mut document, &signer)
                .ok_or("the realm's key cannot sign the logout response")?;
        }
        return super::login::post_form(
            request,
            realm,
            client,
            tab,
            destination,
            &xml::to_string(&document),
            relay_state,
            headers,
            false,
            false,
            root_id,
            message,
        )
        .await;
    }
    let document = xml::to_string(&document);
    match (algorithm, rsa) {
        (Some(algorithm), Some(rsa)) => {
            let location = super::logout::redirect_uri_of(
                "SAMLResponse",
                destination,
                &document,
                relay_state,
                Some((&algorithm, rsa)),
            )?;
            Ok(super::login::redirect_location(
                realm, location, headers, false,
            ))
        }
        _ => super::login::redirect_binding(
            realm,
            destination,
            &document,
            relay_state,
            headers,
            false,
        ),
    }
}

/// `SamlProtocol.finishBrowserLogout`: the `LogoutResponse` to the noted binding URI (`failedLogout` without one), and
/// the `LOGOUT` event of its own builder. `client` is the logout session's (`session.getContext().getClient()`),
/// `tab` its tab, whose page the POST binding's form is.
pub async fn finish_browser_logout(
    request: &Request,
    realm: &Realm,
    us: &StoredSession,
    notes: &LogoutNotes,
    client: Option<&Client>,
    tab: &AuthSession,
) -> Result<Response, String> {
    let Some(binding_uri) = notes.binding_uri.as_deref() else {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Error,
            category: "org.keycloak.protocol.saml.SamlProtocol",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 0,
            message: "Can't finish SAML logout as there is no logout binding set.  Please configure the logout service url in the admin console for your client applications.",
        });
        return Ok(crate::theme::resources::error_page_with(
            realm,
            request,
            client,
            400,
            "failedLogout",
            &[],
        ));
    };
    let signing = notes.signature_algorithm.as_ref().map(|algorithm| Signing {
        algorithm: algorithm.clone(),
        key_name: KeyName::Transformer(notes.key_name_transformer.clone()),
        extension: (!notes.post && notes.add_extension)
            .then(|| KeyName::Transformer(notes.key_name_transformer.clone())),
    });
    // The SAML endpoint's forms provider was made before the logout session: its pages name the client, no tab.
    let mut tab = tab.clone();
    tab.tab_id.clear();
    let response = if let Some(initiator) = &notes.artifact_initiator {
        // `buildLogoutResponse` with the artifact note: the `LogoutResponse` model kept for the initiator's client
        // session, unsigned (the resolve signs it), an artifact sent.
        let message = logout_response(
            &notes.request_id,
            Some(binding_uri),
            &crate::oidc::verify::realm_url(request, realm),
        );
        let artifact = super::artifact::build_and_store(
            request, realm, &us.id, initiator, message, true, true,
        )
        .await?;
        // `userSession.removeNote(SAML_LOGOUT_INITIATOR_CLIENT_ID)`.
        session::change_user_data(&us.id, us.offline, |data| {
            data["notes"]
                .as_object_mut()
                .is_some_and(|n| n.remove(INITIATOR).is_some())
        })
        .await?;
        super::artifact::answer(
            request,
            realm,
            binding_uri,
            &artifact,
            notes.relay_state.as_deref(),
            notes.post,
            crate::oidc::browser::Headers::default(),
            false,
            None,
        )
    } else {
        answer(
            request,
            realm,
            client,
            &tab,
            &notes.request_id,
            binding_uri,
            &crate::oidc::verify::realm_url(request, realm),
            notes.relay_state.as_deref(),
            notes.post,
            signing.as_ref(),
            crate::oidc::browser::Headers::default(),
        )
        .await?
    };
    let user = crate::users::by_id(&us.user_id).await?;
    let auth_method = auth_method(&us.id).await?;
    let mut event = EventBuilder::new(realm, request);
    event
        .event("LOGOUT")
        .detail("redirect_uri", Some(binding_uri))
        .detail("auth_method", auth_method.as_deref())
        .client(client.map(|c| c.client_id.as_str()))
        .user(Some(&us.user_id))
        .session(Some(&us.id))
        .detail("username", user.as_ref().map(|u| u.username.as_str()))
        .detail(
            "response_mode",
            Some(if notes.post {
                super::POST_BINDING
            } else {
                super::REDIRECT_BINDING
            }),
        )
        .detail("SAML_LOGOUT_REQUEST_ID", Some(&notes.request_id));
    event.success();
    event.flush().await;
    Ok(response)
}

/// `UserSessionModel.getAuthMethod`: the persisted session's `authMethod`.
async fn auth_method(session_id: &str) -> Result<Option<String>, String> {
    let rows = crate::store::backend()
        .select(
            "offline_user_session",
            &[
                ("user_session_id", serde_json::json!(session_id)),
                ("offline_flag", serde_json::json!("0")),
            ],
        )
        .await?;
    Ok(rows.first().and_then(|row| {
        row.value("data")
            .as_str()
            .and_then(|d| serde_json::from_str::<serde_json::Value>(d).ok())
            .and_then(|d| d["authMethod"].as_str().map(str::to_owned))
    }))
}

/// `SAML2LogoutResponseBuilder.buildModel` as `SAMLResponseWriter` writes the `LogoutResponse`.
pub(super) fn logout_response(in_response_to: &str, destination: Option<&str>, issuer: &str) -> El {
    let mut root = El {
        ns: PROTOCOL_NS,
        ..el("samlp", "LogoutResponse")
    }
    .declare("", ASSERTION_NS)
    .declare("saml", ASSERTION_NS)
    .declare("samlp", PROTOCOL_NS);
    if let Some(d) = destination {
        root = root.attr("Destination", d);
    }
    root = root
        .attr("ID", format!("ID_{}", crate::crypto::uuid_v4()))
        .attr("InResponseTo", in_response_to)
        .attr(
            "IssueInstant",
            super::instant(crate::clock::current_time_millis()),
        )
        .attr("Version", "2.0");
    root.child(
        El {
            ns: ASSERTION_NS,
            ..el("", "Issuer")
        }
        .text(issuer),
    )
    .child(el("samlp", "Status").child(el("samlp", "StatusCode").attr("Value", STATUS_SUCCESS)))
}

/// `SAML2LogoutResponseBuilder.addExtension(new KeycloakKeySamlExtensionGenerator(keyName))`: `Extensions` after the
/// `Issuer`.
pub(super) fn with_key_extension(mut root: El, key_name: Option<&str>) -> El {
    let mut info = El {
        ns: KEY_EXT_NS,
        ..el("kckey", "KeyInfo")
    }
    .declare("kckey", KEY_EXT_NS);
    if let Some(k) = key_name {
        info = info.attr("MessageSigningKeyId", k);
    }
    let extensions = el("samlp", "Extensions").child(info);
    root.children.insert(1, extensions);
    root
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The redirect binding's signed `LogoutResponse` verifies as an SP verifies it (`verifyRedirectSignature` over
    /// `SAMLResponse`, `RelayState`, `SigAlg`), and carries the key-info `Extensions` after the `Issuer`.
    #[test]
    fn a_signed_redirect_logout_response_verifies() {
        let key = crate::crypto::RsaKey::generate(2048).unwrap();
        let document = with_key_extension(
            logout_response("ID_x", Some("http://sp.example/slo"), "http://idp/realms/r"),
            Some("kid-1"),
        );
        let xml = xml::to_string(&document);
        assert!(xml.contains("</Issuer><samlp:Extensions><kckey:KeyInfo"));
        assert!(xml.contains(r#"MessageSigningKeyId="kid-1""#));
        let location = super::super::logout::redirect_uri_of(
            "SAMLResponse",
            "http://sp.example/slo",
            &xml,
            Some("rs-1"),
            Some((&SignatureAlgorithm::RsaSha256, &key)),
        )
        .unwrap();
        let query = location.split_once('?').unwrap().1;
        assert!(query.starts_with("SAMLResponse="));
        assert!(query.contains("&RelayState=rs-1&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256&Signature="));
        // `verifyRedirectSignature`: the signature over the query before `&Signature=`.
        let (signed, signature) = query.split_once("&Signature=").unwrap();
        let signature = signature
            .replace("%2B", "+")
            .replace("%2F", "/")
            .replace("%3D", "=");
        use base64::Engine;
        use rsa::signature::Verifier;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(signature)
            .unwrap();
        rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(key.public())
            .verify(
                signed.as_bytes(),
                &rsa::pkcs1v15::Signature::try_from(bytes.as_slice()).unwrap(),
            )
            .unwrap();
    }
}
