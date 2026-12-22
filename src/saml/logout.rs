//! The front channel logout of a SAML client at the redirect and POST bindings: `SamlProtocol.frontchannelLogout`
//! (`SamlProtocol.java:708-747`), which `AuthenticationManager.frontchannelLogoutClientSession` calls for a client
//! session whose client has front-channel logout on, and `SamlService.BindingProtocol.handleSamlResponse` for the
//! client's `LogoutResponse` that comes back (the response endpoint is [`super::logout_response`]).
//!
//! The binding is `getLogoutBindingTypeForClientSession`; the artifact binding sends an artifact for the
//! `LogoutRequest` (`super::artifact`). The POST binding answers the `saml-post-form` page that
//! posts the `LogoutRequest` (signed inside the document, no `Extensions`). A client without a usable logout URL is
//! skipped with the `Failed to logout client` WARN.

use super::xml::{self, ASSERTION_NS, El, PROTOCOL_NS, el};
use crate::http1::{Request, Response};
use crate::oidc::auth_session::AuthSession;
use crate::oidc::session::StoredClientSession;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::realm::saml_metadata::SignatureAlgorithm;

/// `SamlProtocol.SAML_SINGLE_LOGOUT_SERVICE_URL_REDIRECT_ATTRIBUTE` and the other bindings'.
const SLO_REDIRECT: &str = "saml_single_logout_service_url_redirect";
const SLO_POST: &str = "saml_single_logout_service_url_post";
const SLO_ARTIFACT: &str = "saml_single_logout_service_url_artifact";
/// `KeycloakKeySamlExtensionGenerator`'s namespace.
const KEY_EXT_NS: &str = "urn:keycloak:ext:key:1.0";

/// `SamlProtocol.getLogoutBindingTypeForClientSession`'s answers.
#[derive(Debug, PartialEq, Eq)]
pub enum LogoutBinding {
    Post,
    Redirect,
    Artifact,
}

fn attribute_true(client: &Client, name: &str) -> bool {
    client.attribute(name) == Some("true")
}

fn set(client: &Client, name: &str) -> bool {
    client.attribute(name).is_some_and(|v| !v.trim().is_empty())
}

/// `getLogoutBindingTypeForClientSession`: forced POST or artifact with its URL set, the login's binding with its URL
/// set, POST when there is no redirect URL, else the redirect binding. `login_binding` is the client session's
/// `saml_binding` note.
pub fn binding_type(client: &Client, login_binding: Option<&str>) -> LogoutBinding {
    let post_set = set(client, SLO_POST);
    let redirect_set = set(client, SLO_REDIRECT);
    let artifact_set = set(client, SLO_ARTIFACT);
    let force_post = attribute_true(client, "saml.force.post.binding");
    let force_artifact = attribute_true(client, "saml.artifact.binding");
    if force_post && post_set {
        return LogoutBinding::Post;
    }
    if force_artifact && artifact_set {
        return LogoutBinding::Artifact;
    }
    // The notes hold `post` for `SAML_POST_BINDING` and `get` for the redirect binding; artifact is not ported at login.
    if login_binding == Some(super::POST_BINDING) && post_set {
        return LogoutBinding::Post;
    }
    if !redirect_set && (post_set || force_post) {
        return LogoutBinding::Post;
    }
    LogoutBinding::Redirect
}

/// `SamlProtocol.getLogoutServiceUrl` for the redirect binding (front channel): the redirect URL attribute, else the
/// client's management URL, resolved against the client's root URL; `None` when blank.
pub fn redirect_logout_url(request: &Request, realm: &Realm, client: &Client) -> Option<String> {
    let url = client
        .attribute(SLO_REDIRECT)
        .map(str::to_owned)
        .or_else(|| {
            client
                .columns
                .get("management_url")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })?;
    if url.trim().is_empty() {
        return None;
    }
    Some(resolve_relative(request, realm, client, &url))
}

/// `SamlProtocol.getLogoutServiceUrl` for the POST binding: the POST URL attribute, else the management URL.
pub fn post_logout_url(request: &Request, realm: &Realm, client: &Client) -> Option<String> {
    let url = client.attribute(SLO_POST).map(str::to_owned).or_else(|| {
        client
            .columns
            .get("management_url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    })?;
    if url.trim().is_empty() {
        return None;
    }
    Some(resolve_relative(request, realm, client, &url))
}

/// `SamlProtocol.useArtifactForLogout`: the client forces the artifact binding and has an artifact logout URL.
pub fn use_artifact_for_logout(client: &Client) -> bool {
    attribute_true(client, "saml.artifact.binding") && client.attribute(SLO_ARTIFACT).is_some()
}

/// `SamlProtocol.getLogoutServiceUrl` for the artifact binding (front channel): the artifact URL attribute, else the
/// management URL.
pub fn artifact_logout_url(request: &Request, realm: &Realm, client: &Client) -> Option<String> {
    let url = client
        .attribute(SLO_ARTIFACT)
        .map(str::to_owned)
        .or_else(|| {
            client
                .columns
                .get("management_url")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })?;
    if url.trim().is_empty() {
        return None;
    }
    Some(resolve_relative(request, realm, client, &url))
}

/// `frontchannelLogout`'s artifact branch: the client session `LOGGING_OUT`, the `LogoutRequest` kept (unsigned: the
/// resolve signs it) and its artifact sent over the login's binding (`isPostBinding(clientSession)`) with the login's
/// relay state.
fn frontchannel_artifact(
    request: &Request,
    realm: &Realm,
    client: &Client,
    user_session_id: &str,
    client_session: &StoredClientSession,
) -> Option<Response> {
    let Some(destination) = artifact_logout_url(request, realm, client) else {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.protocol.saml.SamlProtocol",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 0,
            message: &format!(
                "Failed to logout client {}, skipping this client.  Please configure the logout service url in the admin console for your client applications.",
                client.client_id
            ),
        });
        return None;
    };
    // `SAML2LogoutRequestBuilder` as the `ArtifactResponse`'s writer writes it (`saml:` prefixes).
    let mut name = el("saml", "NameID");
    if let Some(format) = client_session.note(super::login::SAML_NAME_ID_FORMAT) {
        name = name.attr("Format", format);
    }
    if let Some(value) = client_session.note(super::login::SAML_NAME_ID) {
        name = name.text(value);
    }
    let message = El {
        ns: PROTOCOL_NS,
        ..el("samlp", "LogoutRequest")
    }
    .attr("Destination", destination.clone())
    .attr("ID", format!("ID_{}", crate::crypto::uuid_v4()))
    .attr(
        "IssueInstant",
        super::instant(crate::clock::current_time_millis()),
    )
    .attr("Version", "2.0")
    .child(el("saml", "Issuer").text(crate::oidc::verify::realm_url(request, realm)))
    .child(name)
    .child(el("samlp", "SessionIndex").text(format!("{user_session_id}::{}", client.id)));
    // `addExtensionsElementWithKeyInfo` (`saml.server.signature.keyinfo.ext`) for a client the realm signs for, over
    // whatever binding the login used (recorded): the `LogoutRequest` kept carries the key id, the
    // resolve then signs it.
    let message = match realm.active_key("SIG", "RS256") {
        Some(key)
            if attribute_true(client, "saml.server.signature")
                && attribute_true(client, "saml.server.signature.keyinfo.ext") =>
        {
            let key_name = super::idp_logout::KeyName::Transformer(
                client
                    .attribute("saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer")
                    .unwrap_or("KEY_ID")
                    .to_owned(),
            )
            .of(key);
            super::idp_logout::with_key_extension(message, key_name.as_deref())
        }
        _ => message,
    };
    let artifact = super::artifact::build_and_store(
        request,
        realm,
        user_session_id,
        &client.id,
        message,
        true,
        false,
    );
    let post = client_session.note(super::SAML_BINDING) == Some(super::POST_BINDING)
        || attribute_true(client, "saml.force.post.binding");
    Some(super::artifact::answer(
        request,
        realm,
        &destination,
        &artifact,
        client_session.note(super::RELAY_STATE),
        post,
        crate::oidc::browser::Headers::default(),
        false,
        None,
    ))
}

/// `ResourceAdminManager.resolveUri` = `ResolveRelative.resolveRelativeUri(session, rootUrl, url)` and the property
/// replacement.
fn resolve_relative(request: &Request, realm: &Realm, client: &Client, url: &str) -> String {
    let resolved = if !url.starts_with('/') {
        url.to_owned()
    } else {
        let strip = |u: &str| u.strip_suffix('/').unwrap_or(u).to_owned();
        let frontend = crate::hostname::frontend(request, Some(realm));
        let root = client
            .columns
            .get("root_url")
            .and_then(serde_json::Value::as_str)
            .filter(|r| !r.is_empty());
        match root {
            Some("${authBaseUrl}") => format!("{}{url}", strip(&frontend)),
            Some("${authAdminUrl}") => format!(
                "{}{url}",
                strip(&crate::hostname::base_url(
                    request,
                    Some(realm),
                    crate::hostname::UrlType::Admin
                ))
            ),
            Some(r) => format!("{r}{url}"),
            None => {
                let origin = match frontend.find("://") {
                    Some(i) => match frontend[i + 3..].find('/') {
                        Some(j) => &frontend[..i + 3 + j],
                        None => frontend.as_str(),
                    },
                    None => frontend.as_str(),
                };
                format!("{origin}{url}")
            }
        }
    };
    crate::validation::replace_properties(&resolved)
}

/// `SamlProtocol.createLogoutRequest` as `SAML2LogoutRequestBuilder` and `SAMLRequestWriter` write it: the issuer, the
/// optional `Extensions` with the signing key id, the name ID of the login and the session index.
#[allow(clippy::too_many_arguments)]
pub fn logout_request(
    id: &str,
    issue_instant: i64,
    destination: &str,
    issuer: &str,
    name_id: Option<&str>,
    name_id_format: Option<&str>,
    session_index: &str,
    key_name: Option<&str>,
) -> El {
    let assertion = |name: &'static str| El {
        ns: ASSERTION_NS,
        ..el("", name)
    };
    let mut root = El {
        ns: ASSERTION_NS,
        ..el("samlp", "LogoutRequest")
    }
    .declare("", ASSERTION_NS)
    .declare("saml", ASSERTION_NS)
    .declare("samlp", PROTOCOL_NS)
    .attr("Destination", destination)
    .attr("ID", id)
    .attr("IssueInstant", super::instant(issue_instant))
    .attr("Version", "2.0");
    root = root.child(assertion("Issuer").text(issuer));
    if let Some(key_name) = key_name {
        let info = El {
            ns: KEY_EXT_NS,
            ..el("kckey", "KeyInfo")
        }
        .declare("kckey", KEY_EXT_NS)
        .attr("MessageSigningKeyId", key_name);
        root = root.child(el("samlp", "Extensions").child(info));
    }
    let mut name = assertion("NameID");
    if let Some(format) = name_id_format {
        name = name.attr("Format", format);
    }
    if let Some(value) = name_id {
        name = name.text(value);
    }
    root = root.child(name);
    root.child(el("samlp", "SessionIndex").text(session_index))
}

/// The redirect binding's URI (`BaseSAML2BindingBuilder.generateRedirectUri`): the deflated base64 document as
/// `SAMLRequest`, and when the realm signs (`signer`: the algorithm and the key) `SigAlg` and a `Signature` over the
/// added query part.
pub fn redirect_uri(
    destination: &str,
    document: &str,
    relay_state: Option<&str>,
    signer: Option<(&SignatureAlgorithm, &crate::crypto::RsaKey)>,
) -> Result<String, String> {
    redirect_uri_of("SAMLRequest", destination, document, relay_state, signer)
}

/// [`redirect_uri`] with the document as `parameter` (`SAMLRequest` or `SAMLResponse`).
pub fn redirect_uri_of(
    parameter: &str,
    destination: &str,
    document: &str,
    relay_state: Option<&str>,
    signer: Option<(&SignatureAlgorithm, &crate::crypto::RsaKey)>,
) -> Result<String, String> {
    use base64::Engine;
    use std::io::Write;
    let mut deflater =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    deflater
        .write_all(document.as_bytes())
        .map_err(|e| e.to_string())?;
    let deflated = deflater.finish().map_err(|e| e.to_string())?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(deflated);
    let separator = if destination.contains('?') { '&' } else { '?' };
    let mut added = format!("{parameter}={}", encode_all(&encoded));
    if let Some(relay_state) = relay_state {
        added.push_str("&RelayState=");
        added.push_str(&encode_all(relay_state));
    }
    if let Some((algorithm, key)) = signer {
        added.push_str("&SigAlg=");
        added.push_str(&encode_all(algorithm.xml_signature_method()));
        let signature = algorithm
            .sign_rsa(key, added.as_bytes())
            .ok_or("the realm's key cannot sign the logout message")?;
        added.push_str("&Signature=");
        added.push_str(&encode_all(&crate::crypto::b64(&signature)));
    }
    Ok(format!("{destination}{separator}{added}"))
}

/// `KeycloakUriBuilder.queryParam`'s encoding of a SAML parameter: only the unreserved characters stay (`:`, `/`, `#`,
/// `+` and `=` are percent-encoded; the oracle's `SigAlg` reads `http%3A%2F%2F...%23rsa-sha256`).
fn encode_all(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// What `SamlProtocol.frontchannelLogout` does for one client session of a SAML client: the redirect to the client's
/// logout URL, or `None` for a client session the browser need not visit (no usable logout URL, with the WARN; a
/// binding that is not ported).
pub async fn frontchannel_logout(
    request: &Request,
    realm: &Realm,
    client: &Client,
    user_session_id: &str,
    client_session: &StoredClientSession,
    logout_tab: &AuthSession,
) -> Result<Option<Response>, String> {
    let binding = binding_type(client, client_session.note(super::SAML_BINDING));
    if binding == LogoutBinding::Artifact {
        return Ok(frontchannel_artifact(
            request,
            realm,
            client,
            user_session_id,
            client_session,
        ));
    }
    let post = binding == LogoutBinding::Post;
    let url = if post {
        post_logout_url(request, realm, client)
    } else {
        redirect_logout_url(request, realm, client)
    };
    let Some(destination) = url else {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.protocol.saml.SamlProtocol",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 0,
            message: &format!(
                "Failed to logout client {}, skipping this client.  Please configure the logout service url in the admin console for your client applications.",
                client.client_id
            ),
        });
        return Ok(None);
    };
    let sign = attribute_true(client, "saml.server.signature");
    let algorithm = client
        .attribute("saml.signature.algorithm")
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
    // `addExtensionsElementWithKeyInfo`: the key id (`XmlKeyInfoKeyNameTransformer.KEY_ID`, the default).
    // The POST binding signs inside the document (`KeyInfo/KeyName`), so it adds no `Extensions`.
    let key_name = key
        .filter(|_| !post && attribute_true(client, "saml.server.signature.keyinfo.ext"))
        .map(|k| k.kid.as_str());
    let mut request_element = logout_request(
        &format!("ID_{}", crate::crypto::uuid_v4()),
        crate::clock::current_time_millis(),
        &destination,
        &crate::oidc::verify::realm_url(request, realm),
        client_session.note(super::login::SAML_NAME_ID),
        client_session.note(super::login::SAML_NAME_ID_FORMAT),
        &format!("{user_session_id}::{}", client.id),
        key_name,
    );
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
                key_name: Some(k.kid.clone()),
                certificate: certificate.der.clone(),
            };
            xml::sign(&mut request_element, &signer)
                .ok_or("the realm's key cannot sign the logout request")?;
        }
        let document = xml::to_string(&request_element);
        let mut page = super::login::post_form(
            request,
            realm,
            // The page is the logout's: the client that started it (none for a logout without one).
            realm.any_client_by_id(&logout_tab.client_uuid),
            logout_tab,
            &destination,
            &document,
            None,
            crate::oidc::browser::Headers::default(),
            false,
            true,
            None,
            None,
        )
        .await?;
        // The logout endpoint's `@NoCache`: `Cache-Control: no-cache` follows the length.
        page.headers
            .insert(1, ("Cache-Control", "no-cache".to_owned()));
        return Ok(Some(page));
    }
    let document = xml::to_string(&request_element);
    let signer = match key {
        Some(k) => match &k.material {
            crate::realm::Material::Rsa { key, .. } => Some((&algorithm, &**key)),
            _ => return Err("the realm's RS256 key is not an RSA key".into()),
        },
        None => None,
    };
    let location = redirect_uri(&destination, &document, None, signer)?;
    Ok(Some(redirect_response(realm, location)))
}

/// `Response.status(302).location(uri).header("Pragma", "no-cache").header("Cache-Control", "no-cache, no-store")`
/// as the logout endpoint's `@NoCache` leaves it.
fn redirect_response(realm: &Realm, location: String) -> Response {
    let base = crate::realm::http::security_headers(Response::new(302), Some(realm), false);
    let mut sorted = base.headers;
    sorted.push(("Cache-Control", "no-cache".to_owned()));
    sorted.push(("Location", location));
    sorted.push(("Pragma", "no-cache".to_owned()));
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(302);
    for (k, v) in sorted {
        r = r.header(k, v);
    }
    r.header("content-length", "0")
}

/// What `SamlService.BindingProtocol.handleSamlResponse` reads of the document: the root is a `StatusResponseType`
/// (`LogoutResponse`, `Response`, `ArtifactResponse`), its `Destination` and the issuer's value.
struct StatusResponse {
    destination: Option<String>,
    issuer: Option<String>,
    signed: bool,
}

/// `extractResponseDocument` (`SAMLRequestParser.parseResponseRedirectBinding` / `parseResponsePostBinding`): the MIME
/// base64 decoded, inflated for the redirect binding; `Err` for what throws (nothing in `SamlService` catches it).
fn status_response(post: bool, value: &str) -> Result<Option<StatusResponse>, String> {
    use std::io::Read;
    let bytes = super::request::mime_base64(value)
        .map_err(|e| format!("java.lang.IllegalArgumentException: {e}"))?;
    let xml = if post {
        bytes
    } else {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(bytes.as_slice())
            .read_to_end(&mut out)
            .map_err(|e| format!("java.util.zip.ZipException: {e}"))?;
        out
    };
    let text = String::from_utf8(xml).map_err(|e| e.to_string())?;
    let doc = roxmltree::Document::parse(&text)
        .map_err(|e| format!("org.keycloak.saml.common.exceptions.ParsingException: {e}"))?;
    let root = doc.root_element();
    let name = root.tag_name();
    if name.namespace() != Some(PROTOCOL_NS) || !name.name().ends_with("Response") {
        return Ok(None);
    }
    let issuer = root
        .children()
        .find(|c| c.is_element() && c.tag_name().name() == "Issuer")
        .and_then(|c| c.text())
        .map(|t| t.trim().to_owned());
    let signed = root.descendants().any(|n| {
        n.is_element()
            && n.tag_name().name() == "Signature"
            && n.tag_name().namespace() == Some(xml::DSIG_NS)
    });
    Ok(Some(StatusResponse {
        destination: root.attribute("Destination").map(str::to_owned),
        issuer,
        signed,
    }))
}

/// `SamlService.BindingProtocol.handleSamlResponse`: a client's `LogoutResponse` at `protocol/saml`. The identity
/// cookie's user session must be `LOGGING_OUT` and the issuer a SAML client; the logout then goes on with the
/// clients not yet done (`AuthenticationManager.browserLogout`). The response's signature is not verified upstream
/// either.
pub async fn handle_response(
    request: &Request,
    realm: &Realm,
    saml_response: &str,
    post: bool,
    event: &mut crate::oidc::event::EventBuilder,
) -> Result<Response, String> {
    use crate::oidc::cookies::Cookies;
    use crate::oidc::event::details;
    event.event("LOGOUT");
    let error = |event: &mut crate::oidc::event::EventBuilder,
                 code: &str,
                 message: &str,
                 cookies: Vec<String>| {
        event.error(code);
        super::error_page_cookies(request, realm, None, post, message, cookies)
    };
    let Some(status) = status_response(post, saml_response)? else {
        event.detail(details::REASON, Some("invalid_saml_response"));
        return Ok(error(
            event,
            "invalid_saml_response",
            "invalidRequestMessage",
            Vec::new(),
        ));
    };
    // `containsUnencryptedSignature`: a `ds:Signature` in the POST document, a `SigAlg` parameter in the redirect query.
    let unencrypted_signature = if post {
        status.signed
    } else {
        super::query(request).first("SigAlg").is_some()
    };
    if status.destination.is_none() && unencrypted_signature {
        event.detail(details::REASON, Some("missing_required_destination"));
        return Ok(error(
            event,
            "invalid_logout_response",
            "invalidRequestMessage",
            Vec::new(),
        ));
    }
    // `DestinationValidator.validate`: an absent destination is valid (it is optional).
    if !status
        .destination
        .as_deref()
        .is_none_or(|d| super::destination_valid(request, realm, Some(d)))
    {
        event.detail(details::REASON, Some("invalid_destination"));
        return Ok(error(
            event,
            "invalid_logout_response",
            "invalidRequestMessage",
            Vec::new(),
        ));
    }
    let mut cookies = Cookies::new(request, realm);
    let Some(auth) =
        crate::oidc::identity::authenticate_inactive(request, realm, &mut cookies).await?
    else {
        warn("Unknown saml response.");
        event.event("LOGOUT");
        return Ok(error(
            event,
            "invalid_token",
            "invalidRequestMessage",
            cookies.into_headers(),
        ));
    };
    let us = auth.session;
    if !crate::oidc::broker::is_logging_out(&us.id) {
        warn("Unknown saml response.");
        warn("UserSession is not tagged as logging out.");
        event.event("LOGOUT");
        return Ok(error(
            event,
            "invalid_logout_response",
            "invalidRequestMessage",
            cookies.into_headers(),
        ));
    }
    let issuer = status
        .issuer
        .ok_or("java.lang.NullPointerException: the response has no issuer")?;
    let Some(client) = realm.any_client_by_client_id(&issuer) else {
        event.event("LOGOUT");
        event.client(Some(&issuer));
        return Ok(error(
            event,
            "client_not_found",
            "clientNotFoundMessage",
            cookies.into_headers(),
        ));
    };
    if client.protocol.as_deref() != Some("saml") {
        event.event("LOGOUT");
        return Ok(error(
            event,
            "invalid_client",
            "Wrong client protocol.",
            cookies.into_headers(),
        ));
    }
    let mut logout_event = crate::oidc::event::EventBuilder::new(realm, request);
    let response = crate::oidc::logout::browser::resume_browser_logout(
        request,
        realm,
        cookies,
        &mut logout_event,
        &us,
        Some(client),
    )
    .await?;
    logout_event.flush().await;
    event.success();
    // The redirect binding's resource method has no `@NoCache`: the expired identity cookie's `Cache-Control`
    // (`noBackButtonCacheControlHeader`) leads. The POST binding's answer keeps the `no-cache` of the logout.
    let mut response = response;
    if post {
        // The POST binding's resource method: `@NoCache` puts `no-cache` in place of the answer's own value (the
        // redirect's, or the auto-post page of a front-channel artifact), and
        // the form request makes the answer HTML for the security headers (`DefaultSecurityHeadersProvider.isHtml`).
        for h in response.headers.iter_mut() {
            if h.0.eq_ignore_ascii_case("Cache-Control") && h.1 == "no-cache, no-store" {
                h.1 = "no-cache".to_owned();
            }
        }
    }
    if post && response.status == 302 {
        let html =
            crate::realm::http::html_security_headers(Response::new(302), Some(realm)).headers;
        let first_sorted = response
            .headers
            .iter()
            .rposition(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
            .map_or(0, |i| i + 1);
        for (k, v) in html {
            if response
                .headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(k))
            {
                continue;
            }
            let at = response
                .headers
                .iter()
                .enumerate()
                .skip(first_sorted)
                .find(|(_, (n, _))| *n > k)
                .map_or(response.headers.len(), |(i, _)| i);
            response.headers.insert(at, (k, v));
        }
    }
    if !post {
        // The SAML protocol's own `LogoutResponse` redirect keeps its `no-cache, no-store`.
        response
            .headers
            .retain(|(k, v)| !k.eq_ignore_ascii_case("Cache-Control") || v == "no-cache, no-store");
        response
            .headers
            .insert(0, ("Cache-Control", super::NO_BACK_BUTTON.to_owned()));
    }
    Ok(response)
}

fn warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.protocol.saml.SamlService",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}
