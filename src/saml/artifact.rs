//! The SAML artifact binding at the IdP: `SamlProtocol.buildArtifactAuthenticatedResponse` /
//! `buildLogoutArtifactResponse` (the message kept, an artifact sent instead: a `SAMLart` redirect or the
//! `BaseSAML2BindingBuilder.buildHtmlForm` auto-post page) and `SamlService.artifactResolutionService`
//! (`POST {realm}/protocol/saml/resolve`, a SOAP `ArtifactResolve` answered with the `ArtifactResponse` that carries the
//! message, signed then as the client requires).
//!
//! `DefaultSamlArtifactResolver` keeps the marshalled `ArtifactResponse` as a client session note and the single-use
//! store maps the artifact to the user and client session for `realm.getAccessCodeLifespan()`. keyclaw keeps both in
//! one in-memory map ([`STORE`]), like the SAML logout notes (`idp_logout::LogoutNotes`).
//!
//! The artifact (`createArtifact`): `B64(0x0004 0x0000 SHA-1(entityId) handle)`, the handle 20 random bytes.
//!
//! The assertion of a client with `saml.encrypt` is encrypted at the resolve (`super::encrypt`). The key-info
//! `Extensions` (`saml.server.signature.keyinfo.ext`) are on the front-channel `LogoutRequest` kept for a signing client
//! only (`logout::frontchannel_artifact`); the login `Response` and the `LogoutResponse` carry none. The
//! artifact a SAML SP sends to the IdP (`SamlService.handleArtifact`) is `super::artifact_sp`.

use super::xml::{self, ASSERTION_NS, El, PROTOCOL_NS, el};
use crate::http1::{Request, Response};
use crate::oidc::auth_session::AuthSession;
use crate::oidc::browser::Headers;
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::realm::saml_metadata::SignatureAlgorithm;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// `GeneralConstants.SAML_ARTIFACT_KEY`, `RELAY_STATE`.
const SAMLART: &str = "SAMLart";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const STATUS_REQUEST_DENIED: &str = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied";
const SOAP_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SOAP12_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
/// The client session note `JBossSAMLURIConstants.SAML_HTTP_ARTIFACT_BINDING.get()`.
pub const ARTIFACT_NOTE: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";

/// What an artifact stands for until it is resolved.
#[derive(Clone, Debug)]
struct Entry {
    realm_id: String,
    /// `SamlProtocol.USER_SESSION_ID` / `CLIENT_SESSION_ID` (the client's uuid).
    user_session_id: String,
    client_uuid: String,
    expires_at_ms: i64,
    /// The `ArtifactResponse` as `buildArtifactResponse` made it when the artifact was built.
    id: String,
    issue_instant: i64,
    issuer: String,
    /// The message, unsigned.
    message: El,
    /// The client session was `LOGGING_OUT` (a front-channel `LogoutRequest` or the final `LogoutResponse`).
    logging_out: bool,
    /// The final `LogoutResponse` of an SP-initiated logout: the user session is `LOGGED_OUT_UNCONFIRMED` upstream and
    /// removed at the resolve; keyclaw's browser logout has already removed it.
    logout_response: bool,
}

static STORE: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();

/// `ClientSessionModel.getAction` of the client sessions an artifact logout touched, by user session id and client
/// uuid: `LOGGING_OUT` once the client session's logout is under way over the artifact binding (the initiator's, set by
/// `SamlService.logoutRequest`; a front-channel client's, set by `SamlProtocol.frontchannelLogout`), `LOGGED_OUT` once
/// its artifact is resolved (`SamlService.artifactResolve`). Other logouts keep their state in the logout session.
static ACTIONS: OnceLock<Mutex<HashMap<(String, String), (&'static str, i64)>>> = OnceLock::new();

/// How long an action is kept: upstream's client session lives as long as its user session, whose default
/// `ssoSessionMaxLifespan` is 10 hours (36000 s). The entry is removed earlier with the user session
/// ([`forget_actions`], called by `session::remove_user_session_writes`); this bound only stops entries of a session
/// that went another way (expiry) from living for ever.
const ACTION_LIFETIME_MS: i64 = 36_000_000;

fn actions() -> std::sync::MutexGuard<'static, HashMap<(String, String), (&'static str, i64)>> {
    ACTIONS
        .get_or_init(Default::default)
        .lock()
        .expect("saml artifact client session actions")
}

/// Records an action, dropping the expired entries first (as [`build_and_store`] does for the store).
fn put_action(user_session_id: &str, client_uuid: &str, action: &'static str) {
    let now = crate::clock::current_time_millis();
    let mut a = actions();
    a.retain(|_, (_, expires)| *expires > now);
    a.insert(
        (user_session_id.to_owned(), client_uuid.to_owned()),
        (action, now + ACTION_LIFETIME_MS),
    );
}

/// `clientSession.setAction(LOGGING_OUT)` of an artifact logout.
pub fn set_logging_out_action(user_session_id: &str, client_uuid: &str) {
    put_action(user_session_id, client_uuid, "LOGGING_OUT");
}

/// The client session's `getAction` as far as the artifact logout set it; an expired entry is absent.
pub fn client_action(user_session_id: &str, client_uuid: &str) -> Option<&'static str> {
    let now = crate::clock::current_time_millis();
    actions()
        .get(&(user_session_id.to_owned(), client_uuid.to_owned()))
        .filter(|(_, expires)| *expires > now)
        .map(|(action, _)| *action)
}

/// The user session is gone: so are its client sessions' actions.
pub fn forget_actions(user_session_id: &str) {
    actions().retain(|(sid, _), _| sid != user_session_id);
}

/// `singleUseObjects().get(artifact)` of a live artifact: its `USER_SESSION_ID` and `CLIENT_SESSION_ID`.
pub fn lookup(artifact: &str) -> Option<(String, String)> {
    let now = crate::clock::current_time_millis();
    store()
        .get(artifact)
        .filter(|e| e.expires_at_ms > now)
        .map(|e| (e.user_session_id.clone(), e.client_uuid.clone()))
}

/// Whether the user session waits in `LOGGED_OUT_UNCONFIRMED`: the final `LogoutResponse` of an SP-initiated logout
/// sits unresolved in the artifact store (`AuthenticationManager.checkUserSessionOnlyHasLoggedOutClients` left the
/// session for `finishUnconfirmedUserSession` at the resolve).
pub fn logged_out_unconfirmed(user_session_id: &str) -> bool {
    let now = crate::clock::current_time_millis();
    store()
        .values()
        .any(|e| e.logout_response && e.user_session_id == user_session_id && e.expires_at_ms > now)
}

fn store() -> std::sync::MutexGuard<'static, HashMap<String, Entry>> {
    STORE
        .get_or_init(Default::default)
        .lock()
        .expect("saml artifact store")
}

/// `CustomTestingSamlArtifactResolver.buildArtifact`: the type code `{0, 5}` and the low byte of the list index.
fn custom_artifact(index: usize) -> String {
    crate::crypto::b64(&[0, 5, index as u8])
}

/// `DefaultSamlArtifactResolver.createArtifact(entityId)`.
fn create_artifact(entity_id: &str) -> String {
    if super::custom_artifact_resolver() {
        // `CustomTestingSamlArtifactResolver.buildArtifact`: its type code and the index of the kept response, one
        // byte (`ByteArrayOutputStream.write(int)`).
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return custom_artifact(index);
    }
    let mut bytes = vec![0u8, 4, 0, 0];
    bytes.extend(crate::crypto::sha1(entity_id.as_bytes()));
    bytes.extend(crate::crypto::random_bytes(20));
    crate::crypto::b64(&bytes)
}

/// `SamlProtocol.buildArtifactAndStoreResponse`: the `ArtifactResponse` around `message` kept for the client session
/// (`user_session_id`, `client_uuid`), the artifact returned.
#[allow(clippy::too_many_arguments)]
pub fn build_and_store(
    request: &Request,
    realm: &Realm,
    user_session_id: &str,
    client_uuid: &str,
    message: El,
    logging_out: bool,
    logout_response: bool,
) -> String {
    let issuer = crate::oidc::verify::realm_url(request, realm);
    let artifact = create_artifact(&issuer);
    let now = crate::clock::current_time_millis();
    let entry = Entry {
        realm_id: realm.id.clone(),
        user_session_id: user_session_id.to_owned(),
        client_uuid: client_uuid.to_owned(),
        expires_at_ms: now + realm.column_i64("access_code_lifespan") * 1000,
        id: format!("ID_{}", crate::crypto::uuid_v4()),
        issue_instant: now,
        issuer,
        message,
        logging_out,
        logout_response,
    };
    if logging_out {
        set_logging_out_action(user_session_id, client_uuid);
    }
    let mut s = store();
    s.retain(|_, e| e.expires_at_ms > now);
    s.insert(artifact.clone(), entry);
    artifact
}

/// `HtmlUtils.escapeAttribute`.
fn escape_attribute(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

/// `SamlProtocol.artifactRedirect`: the redirect URI's query replaced by `SAMLart` and `RelayState`, `Pragma` and
/// `Cache-Control: no-cache, no-store`.
pub fn redirect(
    realm: &Realm,
    redirect_uri: &str,
    artifact: &str,
    relay_state: Option<&str>,
    headers: Headers,
    html: bool,
) -> Response {
    let enc = crate::theme::login_forms::encode_query;
    let (base, fragment) = match redirect_uri.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (redirect_uri, None),
    };
    let base = base.split_once('?').map_or(base, |(b, _)| b);
    let mut location = format!("{base}?{SAMLART}={}", enc(artifact));
    if let Some(relay_state) = relay_state {
        location.push_str("&RelayState=");
        location.push_str(&enc(relay_state));
    }
    if let Some(f) = fragment {
        location.push('#');
        location.push_str(f);
    }
    super::login::redirect_location(realm, location, headers, html)
}

/// `SamlProtocol.artifactPost`: `buildHtmlForm` with `RelayState` and `SAMLart` (a `HashMap`'s order), `text/html`,
/// `Pragma` and `Cache-Control: no-cache, no-store`. `history` is the login tab whose form the browser posted
/// (`BrowserHistoryHelper` replaces the history entry with the flow's action URL).
pub fn post(
    request: &Request,
    realm: &Realm,
    redirect_uri: &str,
    artifact: &str,
    relay_state: Option<&str>,
    headers: Headers,
    history: Option<&AuthSession>,
) -> Response {
    let mut html = String::from("<HTML><HEAD><TITLE>Authentication Redirect</TITLE></HEAD>");
    html.push_str("<BODY Onload=\"document.forms[0].submit()\">");
    html.push_str(&format!(
        "<FORM METHOD=\"POST\" ACTION=\"{}\">",
        escape_attribute(redirect_uri)
    ));
    html.push_str("<p>Redirecting, please wait.</p>");
    let mut inputs = Vec::new();
    if let Some(relay_state) = relay_state {
        inputs.push(("RelayState", relay_state));
    }
    inputs.push((SAMLART, artifact));
    for (name, value) in inputs {
        html.push_str(&format!(
            "<INPUT TYPE=\"HIDDEN\" NAME=\"{name}\" VALUE=\"{}\"/>",
            escape_attribute(value)
        ));
    }
    html.push_str("<NOSCRIPT><P>JavaScript is disabled. We strongly recommend to enable it. Click the button below to continue.</P><INPUT TYPE=\"SUBMIT\" VALUE=\"CONTINUE\" /></NOSCRIPT></FORM></BODY></HTML>");
    if let Some(tab) = history
        && request.method == "POST"
    {
        let mut finished = tab.clone();
        finished.execution = None;
        let url = crate::oidc::browser::action_url(
            request,
            realm,
            &finished,
            None,
            crate::oidc::browser::AUTHENTICATE_PATH,
        );
        html = crate::oidc::browser::with_history_replace(&html, &url);
    }
    let mut sorted =
        crate::realm::http::html_security_headers(Response::new(200), Some(realm)).headers;
    sorted.push(("Cache-Control", "no-cache, no-store".to_owned()));
    sorted.push(("Content-Type", "text/html".to_owned()));
    sorted.push(("Pragma", "no-cache".to_owned()));
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut r = Response::new(200);
    for (k, v) in headers.0 {
        r = r.header(k, v);
    }
    r = r.header("content-length", html.len().to_string());
    for (k, v) in sorted {
        r = r.header(k, v);
    }
    r.body(html)
}

/// The answer to the browser: [`post`] when `post_binding`, else [`redirect`].
#[allow(clippy::too_many_arguments)]
pub fn answer(
    request: &Request,
    realm: &Realm,
    redirect_uri: &str,
    artifact: &str,
    relay_state: Option<&str>,
    post_binding: bool,
    headers: Headers,
    html: bool,
    history: Option<&AuthSession>,
) -> Response {
    if post_binding {
        post(
            request,
            realm,
            redirect_uri,
            artifact,
            relay_state,
            headers,
            history,
        )
    } else {
        redirect(realm, redirect_uri, artifact, relay_state, headers, html)
    }
}

/// A message's namespace declarations that its ancestors already made: dropped, as the writer of the
/// `ArtifactResponse` (`SAMLResponseWriter.write(ArtifactResponseType)`) leaves them out.
pub(super) fn without_redundant(mut e: El, scope: &[(&'static str, &'static str)]) -> El {
    e.declares.retain(|d| !scope.contains(d));
    let mut now = scope.to_vec();
    now.extend(e.declares.iter().copied());
    e.children = e
        .children
        .into_iter()
        .map(|c| without_redundant(c, &now))
        .collect();
    e
}

/// The `ArtifactResponse` element (`SamlProtocolUtils.buildArtifactResponse`).
fn artifact_response(
    id: &str,
    in_response_to: Option<&str>,
    issue_instant: i64,
    issuer: &str,
    status: &str,
    message: Option<El>,
) -> El {
    let declares = [
        ("", ASSERTION_NS),
        ("saml", ASSERTION_NS),
        ("samlp", PROTOCOL_NS),
    ];
    let mut root = el("samlp", "ArtifactResponse")
        .declare("", ASSERTION_NS)
        .declare("saml", ASSERTION_NS)
        .declare("samlp", PROTOCOL_NS)
        .attr("ID", id);
    if let Some(r) = in_response_to {
        root = root.attr("InResponseTo", r);
    }
    root = root
        .attr("IssueInstant", super::instant(issue_instant))
        .attr("Version", "2.0")
        .child(el("saml", "Issuer").text(issuer))
        .child(el("samlp", "Status").child(el("samlp", "StatusCode").attr("Value", status)));
    if let Some(m) = message {
        root = root.child(without_redundant(m, &declares));
    }
    root
}

/// `Soap.SoapMessageBuilder.build()`: the SOAP 1.1 envelope as SAAJ writes it, `text/xml`, `@NoCache`.
fn soap(realm: &Realm, status: u16, body: &str) -> Response {
    let text = format!(
        "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"{SOAP_NS}\"><SOAP-ENV:Header/><SOAP-ENV:Body>{body}</SOAP-ENV:Body></SOAP-ENV:Envelope>"
    );
    let r = Response::new(status)
        .header("content-length", text.len().to_string())
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "text/xml")
        .length_by_vertx();
    crate::realm::http::security_headers(r, Some(realm), false).body(text)
}

/// `Soap.createFault().reason("").detail("").build()`.
fn fault(realm: &Realm) -> Response {
    soap(
        realm,
        500,
        "<SOAP-ENV:Fault><faultcode>SOAP-ENV:Server</faultcode><faultstring/><detail/></SOAP-ENV:Fault>",
    )
}

/// The parsed `ArtifactResolve`.
struct Resolve {
    id: Option<String>,
    issuer: Option<String>,
    artifact: Option<String>,
    /// The `ArtifactResolve` element's text, for its signature.
    xml: String,
    signed: bool,
}

enum Parsed {
    /// Not a SOAP message: `Soap.extractSoapMessage` throws.
    NotSoap,
    /// A SOAP body without an `ArtifactResolve`.
    Other,
    Resolve(Resolve),
}

fn parse(body: &str) -> Parsed {
    let Ok(doc) = roxmltree::Document::parse(body) else {
        return Parsed::NotSoap;
    };
    let root = doc.root_element();
    let soap_ns = root.tag_name().namespace();
    if root.tag_name().name() != "Envelope" || !matches!(soap_ns, Some(SOAP_NS | SOAP12_NS)) {
        return Parsed::NotSoap;
    }
    let Some(body_el) = root.children().find(|n| {
        n.is_element() && n.tag_name().name() == "Body" && n.tag_name().namespace() == soap_ns
    }) else {
        return Parsed::NotSoap;
    };
    let Some(message) = body_el.children().find(|n| n.is_element()) else {
        return Parsed::Other;
    };
    if message.tag_name().name() != "ArtifactResolve"
        || message.tag_name().namespace() != Some(PROTOCOL_NS)
    {
        return Parsed::Other;
    }
    let child_text = |ns: &str, name: &str| {
        message
            .children()
            .find(|n| {
                n.is_element()
                    && n.tag_name().name() == name
                    && n.tag_name().namespace() == Some(ns)
            })
            .map(|n| n.text().unwrap_or("").trim().to_owned())
    };
    Parsed::Resolve(Resolve {
        id: message.attribute("ID").map(str::to_owned),
        issuer: child_text(ASSERTION_NS, "Issuer"),
        artifact: child_text(PROTOCOL_NS, "Artifact").filter(|a| !a.is_empty()),
        xml: body[message.range()].to_owned(),
        signed: message.children().any(|n| {
            n.is_element()
                && n.tag_name().name() == "Signature"
                && n.tag_name().namespace() == Some(xml::DSIG_NS)
        }),
    })
}

fn attribute_true(client: &Client, name: &str) -> bool {
    client.attribute(name) == Some("true")
}

/// `POST {realm}/protocol/saml/resolve` (`@Consumes application/soap+xml, text/xml`).
pub async fn resolution_service(request: &Request, realm: &Realm) -> Option<Response> {
    let media = request.header("Content-Type").map(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    });
    if !matches!(media.as_deref(), Some("text/xml" | "application/soap+xml")) {
        return None;
    }
    let body = String::from_utf8_lossy(&request.body).into_owned();
    let resolve = match parse(&body) {
        Parsed::NotSoap => {
            crate::oidc::log_uncaught(
                "java.lang.RuntimeException: jakarta.xml.soap.SOAPException: the request is not a SOAP message",
            );
            return Some(crate::realm::http::json(
                Some(realm),
                500,
                r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
            ));
        }
        Parsed::Other => {
            log_error(
                "Artifact resolution endpoint obtained request that contained no ArtifactResolve message",
            );
            return Some(fault(realm));
        }
        Parsed::Resolve(r) => r,
    };
    Some(match artifact_resolve(request, realm, &resolve).await {
        Ok(r) => r,
        Err(e) => {
            log_error(&format!("Failure during ArtifactResolve: {e}"));
            empty(request, realm, &resolve, None, STATUS_REQUEST_DENIED)
        }
    })
}

fn log_error(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.protocol.saml.SamlService",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// `emptyArtifactResponseMessage`: a new `ArtifactResponse` without a message.
fn empty(
    request: &Request,
    realm: &Realm,
    resolve: &Resolve,
    client: Option<&Client>,
    status: &str,
) -> Response {
    let root = artifact_response(
        &format!("ID_{}", crate::crypto::uuid_v4()),
        resolve.id.as_deref().filter(|i| !i.trim().is_empty()),
        crate::clock::current_time_millis(),
        &crate::oidc::verify::realm_url(request, realm),
        status,
        None,
    );
    respond(realm, root, client, None).unwrap_or_else(|e| {
        log_error(&e);
        fault(realm)
    })
}

/// `artifactResponseMessage`: signed as the client requires and its assertion encrypted (`postBinding`: assertions
/// signed, encrypted, then the document signed), in the envelope.
fn respond(
    realm: &Realm,
    mut root: El,
    client: Option<&Client>,
    encryption: Option<&super::encrypt::Encryption>,
) -> Result<Response, String> {
    // `encryptDocument` of a message without assertion (a logout message sent as an artifact): `getSAMLNSPrefix` throws
    // `IllegalStateException`, which `artifactResolve` answers as `RequestDenied`
    // (`BaseSAML2BindingBuilder.java:299`).
    let encrypt = |root: &mut El| match encryption {
        Some(_) if !contains_assertion(root) => {
            Err("Unable to find assertion in saml response document".to_owned())
        }
        Some(e) => e.encrypt_document(root),
        None => Ok(()),
    };
    let mut encrypted = false;
    if let Some(client) = client {
        let sign_document = attribute_true(client, "saml.server.signature");
        let sign_assertion = attribute_true(client, "saml.assertion.signature");
        if sign_document || sign_assertion {
            let algorithm = client
                .attribute("saml.signature.algorithm")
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
            let key_name = super::idp_logout::KeyName::Transformer(
                client
                    .attribute("saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer")
                    .unwrap_or("KEY_ID")
                    .to_owned(),
            )
            .of(key);
            let digest = |data: &[u8]| algorithm.digest(data);
            let sign = |data: &[u8]| algorithm.sign_rsa(rsa, data);
            let signer = xml::Signer {
                method: algorithm.xml_signature_method(),
                digest_method: algorithm.xml_digest_method(),
                digest: &digest,
                sign: &sign,
                key_name,
                certificate: certificate.der.clone(),
            };
            if sign_assertion {
                sign_assertions(&mut root, &signer)?;
            }
            encrypt(&mut root)?;
            encrypted = true;
            if sign_document {
                xml::sign(&mut root, &signer).ok_or("the realm's key cannot sign")?;
            }
        }
    }
    if !encrypted {
        encrypt(&mut root)?;
    }
    let mut text = String::new();
    xml::write_saaj(&root, &mut text);
    Ok(soap(realm, 200, &text))
}

fn contains_assertion(e: &El) -> bool {
    e.children
        .iter()
        .any(|c| (c.name == "Assertion" && c.ns == ASSERTION_NS) || contains_assertion(c))
}

fn sign_assertions(e: &mut El, signer: &xml::Signer) -> Result<(), String> {
    for c in &mut e.children {
        if c.name == "Assertion" && c.ns == ASSERTION_NS {
            xml::sign(c, signer).ok_or("the realm's key cannot sign the assertion")?;
        } else {
            sign_assertions(c, signer)?;
        }
    }
    Ok(())
}

/// `SamlService.artifactResolve`. `Err` is what upstream throws (caught as `RequestDenied`).
async fn artifact_resolve(
    request: &Request,
    realm: &Realm,
    resolve: &Resolve,
) -> Result<Response, String> {
    let Some(artifact) = resolve.artifact.as_deref() else {
        log_error("Artifact to resolve was null");
        return Ok(empty(request, realm, resolve, None, STATUS_REQUEST_DENIED));
    };
    let now = crate::clock::current_time_millis();
    let entry = store()
        .get(artifact)
        .filter(|e| e.realm_id == realm.id && e.expires_at_ms > now)
        .cloned();
    let Some(entry) = entry else {
        log_error(&format!("No data stored for artifact {artifact}"));
        return Ok(empty(request, realm, resolve, None, STATUS_SUCCESS));
    };
    if !entry.logout_response {
        let Some(us) =
            crate::oidc::session::load(&entry.user_session_id, false, &entry.client_uuid).await?
        else {
            log_error(&format!(
                "UserSession with id: {}, that corresponds to artifact: {artifact} does not exist.",
                entry.user_session_id
            ));
            return Ok(empty(request, realm, resolve, None, STATUS_SUCCESS));
        };
        if us.client.is_none() {
            log_error(&format!(
                "ClientSession with id: {}, that corresponds to artifact: {artifact} and UserSession: {} does not exist.",
                entry.client_uuid, entry.user_session_id
            ));
            return Ok(empty(request, realm, resolve, None, STATUS_SUCCESS));
        }
    }
    // `getAndCheckClientModel`.
    let client = realm
        .any_client_by_id(&entry.client_uuid)
        .ok_or("client_not_found")?;
    if !client.enabled {
        return Err("client_disabled".into());
    }
    let standard_flow = client
        .columns
        .get("standard_flow_enabled")
        .and_then(serde_json::Value::as_bool);
    if client.bearer_only || standard_flow == Some(false) {
        return Err("not_allowed".into());
    }
    let issuer = resolve
        .issuer
        .as_deref()
        .ok_or("java.lang.NullPointerException: the ArtifactResolve has no issuer")?;
    if client.client_id != issuer {
        log_error(&format!(
            "Resolve message with wrong issuer. Artifact was issued for client {}, however ArtifactResolveMessage came from client {issuer}.",
            client.client_id
        ));
        return Err("invalid_saml_artifact".into());
    }
    if attribute_true(client, "saml.client.signature") {
        let verified = resolve.signed
            && super::signature::client_locator(&realm.id, client)
                .is_ok_and(|l| super::signature::verify_document(&resolve.xml, &l).is_ok());
        if !verified {
            log_error("request validation failed");
            return Ok(empty(request, realm, resolve, Some(client), STATUS_SUCCESS));
        }
    }
    // `resolveArtifact` and the single-use store's `remove`.
    if store().remove(artifact).is_none() {
        return Ok(empty(request, realm, resolve, Some(client), STATUS_SUCCESS));
    }
    // A `LOGGING_OUT` client session becomes `LOGGED_OUT`; keyclaw's browser logout keeps that state in the logout
    // session and has already finished the user session of a final `LogoutResponse`
    // (`AuthenticationManager.finishUnconfirmedUserSession`).
    if entry.logging_out {
        // `clientSessionModel.setAction(LOGGED_OUT)`.
        put_action(&entry.user_session_id, &entry.client_uuid, "LOGGED_OUT");
    }
    if entry.logout_response {
        // `AuthenticationManager.finishUnconfirmedUserSession`: the unconfirmed user session is removed.
        crate::store::backend()
            .execute(&crate::oidc::session::remove_user_session_writes(
                &entry.user_session_id,
                false,
            ))
            .await?;
        super::idp_logout::forget_logout_notes(&entry.user_session_id);
    }
    let root = artifact_response(
        &entry.id,
        resolve.id.as_deref().filter(|i| !i.trim().is_empty()),
        entry.issue_instant,
        &entry.issuer,
        STATUS_SUCCESS,
        Some(entry.message),
    );
    // `setupEncryption`: an unusable encryption key answers the empty response without client.
    let encryption = match super::encrypt::setup(&realm.id, client) {
        Ok(e) => e,
        Err(e) => {
            log_error(&format!("Failed to obtain encryption key for client: {e}"));
            return Ok(empty(request, realm, resolve, None, STATUS_SUCCESS));
        }
    };
    respond(realm, root, Some(client), encryption.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_artifact_starts_with_the_type_code_and_the_source_id() {
        // The oracle's head for `http://sp.example/realms/art` (saml_idp_artifact_login).
        let a = create_artifact("http://sp.example/realms/art");
        assert_eq!(a.len(), 60);
        assert!(a.starts_with("AAQAAJblshKi1chM0h3hNhWJYJgy4Q8/"));
    }

    #[test]
    fn the_custom_resolver_artifact_is_two_type_bytes_and_an_index_byte() {
        // `ArtifactBindingCustomResolverTest.testCustomArtifact` reads bytes 0 and 1 as 0 and 5 and byte 2 as the index.
        assert_eq!(custom_artifact(1), "AAUB");
        assert_eq!(custom_artifact(257), "AAUB");
    }

    #[test]
    fn a_resolve_is_parsed_out_of_the_envelope() {
        let body = format!(
            r#"<soap:Envelope xmlns:soap="{SOAP_NS}"><soap:Body><samlp:ArtifactResolve xmlns:samlp="{PROTOCOL_NS}" ID="ID_r"><saml:Issuer xmlns:saml="{ASSERTION_NS}">sp</saml:Issuer><samlp:Artifact>AAQ</samlp:Artifact></samlp:ArtifactResolve></soap:Body></soap:Envelope>"#
        );
        let Parsed::Resolve(r) = parse(&body) else {
            panic!("not a resolve")
        };
        assert_eq!(r.id.as_deref(), Some("ID_r"));
        assert_eq!(r.issuer.as_deref(), Some("sp"));
        assert_eq!(r.artifact.as_deref(), Some("AAQ"));
        assert!(r.xml.starts_with("<samlp:ArtifactResolve") && !r.signed);
        assert!(matches!(parse("not xml"), Parsed::NotSoap));
    }

    #[test]
    fn the_message_inside_drops_the_declarations_in_scope() {
        let message = el("samlp", "Response")
            .declare("samlp", PROTOCOL_NS)
            .declare("saml", ASSERTION_NS)
            .attr("ID", "ID_m")
            .child(
                el("saml", "Assertion")
                    .declare("", ASSERTION_NS)
                    .attr("ID", "ID_a"),
            );
        let root = artifact_response(
            "ID_x",
            Some("ID_r"),
            0,
            "http://idp",
            STATUS_SUCCESS,
            Some(message),
        );
        let mut text = String::new();
        xml::write_saaj(&root, &mut text);
        assert_eq!(
            text,
            format!(
                r#"<samlp:ArtifactResponse xmlns="{ASSERTION_NS}" xmlns:saml="{ASSERTION_NS}" xmlns:samlp="{PROTOCOL_NS}" ID="ID_x" InResponseTo="ID_r" IssueInstant="1970-01-01T00:00:00.000Z" Version="2.0"><saml:Issuer>http://idp</saml:Issuer><samlp:Status><samlp:StatusCode Value="{STATUS_SUCCESS}"/></samlp:Status><samlp:Response ID="ID_m"><saml:Assertion ID="ID_a"/></samlp:Response></samlp:ArtifactResponse>"#
            )
        );
    }
}
