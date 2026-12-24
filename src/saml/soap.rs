//! The SAML SOAP binding at `POST {realm}/protocol/saml` (`SamlService.soapBinding`, `@Consumes` `text/xml` and
//! `application/soap+xml`), which hands the message to `SamlEcpProfileService`.
//!
//! The SOAP body's first element is what `Soap.toSamlHttpPostMessage` base64-encodes as a `SAMLRequest`
//! (`PostBindingProtocol.execute`): [`handle`] does the same and runs [`super::process`] with the POST binding, inside
//! [`active`] mode, where this binding's differences are one-liners at their places in the POST path: errors are
//! SOAP faults (`error()` of the profile service, [`fault`]), `isDestinationRequired()` is false, the cookie of a
//! browser logout is not looked at (a SOAP client has none), and a `LogoutRequest` is answered with its
//! `LogoutResponse` in the answer ([`super::idp_logout`]).
//!
//! An `AuthnRequest` is the ECP profile (`SamlEcpProfileService`): the client must allow it
//! (`saml.allow.ecp.flow`), the request is passive and its flow is `saml ecp`, whose one execution,
//! `http-basic-authenticator` ([`basic`]), reads the `Authorization` header. A success makes the identity cookies and
//! a user session that is transient (`USER_SESSION_PERSISTENT_STATE`): it is gone when the answer is sent
//! ([`ecp_authenticate`]); the answer is the SOAP message with the `ecp:Response` header ([`ecp_response`]).
//!
//! Not ported: brute-force protection of the basic authenticator, the user storage `user-password-map-arq`
//! component's password check, and a `LogoutRequest` with the identity cookie of a browser.

use super::boxed;
use super::xml::{self, ASSERTION_NS, El, PROTOCOL_NS};
use crate::http1::{Request, Response};
use crate::oidc::auth_session::{self, AuthSession, RootSession};
use crate::oidc::browser::{self, Headers};
use crate::oidc::cookies::Cookies;
use crate::oidc::event::{EventBuilder, details};
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::users::User;

const SOAP_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const SOAP12_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
const ECP_NS: &str = "urn:oasis:names:tc:SAML:2.0:profiles:SSO:ecp";
const NEXT_ACTOR: &str = "http://schemas.xmlsoap.org/soap/actor/next";

tokio::task_local! {
    static ACTIVE: ();
}

/// Whether the request being handled came over the SOAP binding.
pub fn active() -> bool {
    ACTIVE.try_with(|_| ()).is_ok()
}

/// `@Consumes({"application/soap+xml", MediaType.TEXT_XML})`.
pub fn content_type(request: &Request) -> bool {
    request.header("Content-Type").is_some_and(|c| {
        let media = c.split(';').next().unwrap_or("").trim();
        media.eq_ignore_ascii_case("text/xml") || media.eq_ignore_ascii_case("application/soap+xml")
    })
}

/// `soapBinding(InputStream)`.
pub async fn handle(request: &Request, realm: &Realm) -> Response {
    let body = String::from_utf8_lossy(&request.body).into_owned();
    let Some(element) = body_element(&body) else {
        // `Soap.extractSoapMessage` throws, outside the profile service's `try`.
        crate::oidc::log_uncaught("java.lang.RuntimeException: Error creating fault message.");
        return crate::realm::http::json(
            Some(realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        );
    };
    let params = super::Params(vec![(
        "SAMLRequest".to_owned(),
        crate::crypto::b64(element.as_bytes()),
    )]);
    let mut event = EventBuilder::new(realm, request);
    let answer = ACTIVE
        .scope((), async {
            boxed(|| super::process(request, realm, &params, true, &mut event)).await
        })
        .await;
    let response = match answer {
        Ok(Some(response)) => response,
        Ok(None) => fault_with(realm, "SOAP-ENV:Server", "", Some("")),
        Err(e) => {
            // `authenticate`'s `catch (Exception e)`: the exception's message, or the reason when it has none.
            const REASON: &str = "Some error occurred while processing the AuthnRequest.";
            let detail = match e.strip_prefix("java.").and_then(|r| r.split_once(": ")) {
                Some((_, message)) => message.to_owned(),
                None => REASON.to_owned(),
            };
            fault_with(realm, "SOAP-ENV:Server", REASON, Some(&detail))
        }
    };
    event.flush().await;
    response
}

/// `Soap.extractSoapMessage`: the first element of the SOAP body, as text; the namespaces its ancestors declare are
/// declared on it (the DOM it is imported from keeps them in scope). `None` when there is none.
fn body_element(text: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(text).ok()?;
    let root = doc.root_element();
    let ns = root.tag_name().namespace();
    if root.tag_name().name() != "Envelope" || !matches!(ns, Some(SOAP_NS | SOAP12_NS)) {
        return None;
    }
    let body = root.children().find(|n| {
        n.is_element() && n.tag_name().name() == "Body" && n.tag_name().namespace() == ns
    })?;
    let element = body.children().find(|n| n.is_element())?;
    let raw = &text[element.range()];
    let tag_end = start_tag_name_end(raw)?;
    let declared = declared_namespaces(raw)?;
    let mut inherited = String::new();
    if let Some(parent) = element.parent() {
        for ns in parent.namespaces() {
            let name = match ns.name() {
                Some(prefix) => format!("xmlns:{prefix}"),
                None => "xmlns".to_owned(),
            };
            if !declared.contains(&name) {
                inherited.push_str(&format!(
                    " {name}=\"{}\"",
                    ns.uri()
                        .replace('&', "&amp;")
                        .replace('"', "&quot;")
                        .replace('<', "&lt;")
                ));
            }
        }
    }
    Some(format!("{}{inherited}{}", &raw[..tag_end], &raw[tag_end..]))
}

/// The end of the start tag's name.
fn start_tag_name_end(raw: &str) -> Option<usize> {
    raw.char_indices()
        .skip(1)
        .find(|(_, c)| c.is_whitespace() || *c == '>' || *c == '/')
        .map(|(i, _)| i)
}

/// The names of the `xmlns` attributes the start tag declares.
fn declared_namespaces(raw: &str) -> Option<Vec<String>> {
    let bytes = raw.as_bytes();
    let mut i = start_tag_name_end(raw)?;
    let mut names = Vec::new();
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' || bytes[i] == b'/' {
            return Some(names);
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name = &raw[start..i];
        while i < bytes.len() && (bytes[i] == b'=' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        let quote = *bytes.get(i)?;
        i += 1;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        i += 1;
        if name == "xmlns" || name.starts_with("xmlns:") {
            names.push(name.to_owned());
        }
    }
}

/// `Soap.SoapMessageBuilder.build(status)`: the SOAP 1.1 envelope as SAAJ writes it (`text/xml`, `@NoCache`), the
/// namespaces in `declares` on the envelope, `header` the header's content, `body` the message, written without the
/// declarations the envelope already made.
pub(super) fn message(
    realm: &Realm,
    status: u16,
    declares: &[(&'static str, &'static str)],
    header: &str,
    body: &El,
) -> Response {
    let body = super::artifact::without_redundant(body.clone(), declares);
    let mut text = String::new();
    xml::write_saaj(&body, &mut text);
    envelope(realm, status, declares, header, &Headers::default(), &text)
}

/// The SOAP 1.1 envelope text as SAAJ writes it, around `body`.
fn envelope_text(declares: &[(&'static str, &'static str)], header: &str, body: &str) -> String {
    let mut names: Vec<(String, &str)> = vec![("xmlns:SOAP-ENV".to_owned(), SOAP_NS)];
    names.extend(declares.iter().map(|(p, ns)| (format!("xmlns:{p}"), *ns)));
    names.sort();
    let declarations: String = names
        .iter()
        .map(|(name, ns)| format!(" {name}=\"{ns}\""))
        .collect();
    let header = if header.is_empty() {
        "<SOAP-ENV:Header/>".to_owned()
    } else {
        format!("<SOAP-ENV:Header>{header}</SOAP-ENV:Header>")
    };
    format!(
        "<SOAP-ENV:Envelope{declarations}>{header}<SOAP-ENV:Body>{body}</SOAP-ENV:Body></SOAP-ENV:Envelope>"
    )
}

/// `Soap.createMessage().addToBody(document)` as a request body: the document inside a SAAJ envelope.
pub(super) fn request_text(body: &El) -> String {
    let mut text = String::new();
    xml::write_saaj(body, &mut text);
    envelope_text(&[], "", &text)
}

fn envelope(
    realm: &Realm,
    status: u16,
    declares: &[(&'static str, &'static str)],
    header: &str,
    headers: &Headers,
    body: &str,
) -> Response {
    let text = envelope_text(declares, header, body);
    let mut r = Response::new(status);
    for (name, value) in &headers.0 {
        r = r.header(name, value.clone());
    }
    let r = r
        .header("content-length", text.len().to_string())
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "text/xml")
        .length_by_vertx();
    crate::realm::http::security_headers(r, Some(realm), false).body(text)
}

/// `Soap.createFault().code(code).reason(reason)` with an optional `detail`, `INTERNAL_SERVER_ERROR`.
fn fault_with(realm: &Realm, code: &str, reason: &str, detail: Option<&str>) -> Response {
    let text = |tag: &str, value: &str| {
        if value.is_empty() {
            format!("<{tag}/>")
        } else {
            format!("<{tag}>{}</{tag}>", super::xml_escape(value))
        }
    };
    let mut body = format!(
        "<SOAP-ENV:Fault>{}{}",
        text("faultcode", code),
        text("faultstring", reason)
    );
    if let Some(detail) = detail {
        body.push_str(&text("detail", detail));
    }
    body.push_str("</SOAP-ENV:Fault>");
    envelope(realm, 500, &[], "", &Headers::default(), &body)
}

/// `error()` of the profile service's `PostBindingProtocol`: `Soap.createFault().code("error").reason(message)`.
pub(super) fn fault(realm: &Realm, message: &str) -> Response {
    fault_with(realm, "error", message, None)
}

/// `buildErrorResponse` of the ECP profile: `Soap.createMessage().addToBody(document).build()`; `body` is the
/// document as written, with the cookies of `headers` before the message's headers.
pub(super) fn error_message(realm: &Realm, headers: Headers, body: &str) -> Response {
    envelope(realm, 200, &[], "", &headers, body)
}

/// `SamlProtocol.buildAuthenticatedResponse` of the ECP profile: the response in the SOAP body, the `ecp:Response`
/// header with the assertion consumer URL and, for a client that signs requests, `ecp:RequestAuthenticated`;
/// `headers` hold the cookies.
pub(super) fn ecp_response(
    realm: &Realm,
    client: &Client,
    redirect: &str,
    root: El,
    headers: Headers,
) -> Response {
    let declares = [
        ("ecp", ECP_NS),
        ("saml", ASSERTION_NS),
        ("samlp", PROTOCOL_NS),
    ];
    let mut header = format!(
        "<ecp:Response AssertionConsumerServiceURL=\"{}\" SOAP-ENV:actor=\"{NEXT_ACTOR}\" SOAP-ENV:mustUnderstand=\"1\"/>",
        super::xml_escape(redirect)
    );
    if client.attribute("saml.client.signature") == Some("true") {
        header.push_str(&format!(
            "<ecp:RequestAuthenticated SOAP-ENV:actor=\"{NEXT_ACTOR}\" SOAP-ENV:mustUnderstand=\"1\"/>"
        ));
    }
    let body = super::artifact::without_redundant(root, &declares);
    let mut text = String::new();
    xml::write_saaj(&body, &mut text);
    envelope(realm, 200, &declares, &header, &headers, &text)
}

/// What `HttpBasicAuthenticator` made of the request.
enum Basic {
    /// `userSuccessAction`.
    Success(Box<User>, String),
    /// `context.failure(INVALID_USER, 401)`: a wrong password or a disabled user.
    Failure,
    /// Only `context.attempted()`: no usable credentials, or no such user.
    Attempted,
    /// The authenticator threw (`handleBrowserException`): undecodable credentials, or no password to read.
    Threw(String),
}

/// `HttpBasicAuthenticator.getUsernameAndPassword`: `None` without a `Basic` header (or with more than two words);
/// the password is `None` for credentials without a colon (`new String[]{val}`); `Err` is the `RuntimeException` of
/// undecodable credentials.
fn credentials(request: &Request) -> Result<Option<(String, Option<String>)>, String> {
    let mut encoded = None;
    for (name, value) in &request.headers {
        if !name.eq_ignore_ascii_case("Authorization") || !value.starts_with("Basic ") {
            continue;
        }
        let words: Vec<&str> = value.split_whitespace().collect();
        if words.len() != 2 {
            return Ok(None);
        }
        encoded = Some(words[1].to_owned());
    }
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    let decoded = super::request::mime_base64(&encoded)
        .map_err(|_| "java.lang.RuntimeException: Failed to parse credentials.".to_owned())?;
    let value = String::from_utf8_lossy(&decoded).into_owned();
    Ok(Some(match value.split_once(':') {
        Some((user, password)) => (user.to_owned(), Some(password.to_owned())),
        None => (value, None),
    }))
}

/// `HttpBasicAuthenticator.authenticate`.
async fn basic(
    request: &Request,
    realm: &Realm,
    root_id: &str,
    tab: &mut AuthSession,
    event: &mut EventBuilder,
) -> Result<Basic, String> {
    let credentials = match credentials(request) {
        Ok(c) => c,
        Err(e) => {
            event.detail("code_id", Some(root_id));
            return Ok(Basic::Threw(e));
        }
    };
    let Some((username, password)) = credentials else {
        event.detail("code_id", Some(root_id));
        return Ok(Basic::Attempted);
    };
    // "to allow success/failure logging for brute force". The details go in the oracle's order (`code_id` before
    // `username`; a successful login puts `consent` before both, so the caller records its own).
    let record = |event: &mut EventBuilder| {
        event
            .detail("code_id", Some(root_id))
            .detail(details::USERNAME, Some(&username));
    };
    tab.attempted_username = Some(username.clone());
    let Some(user) = crate::users::by_username(&realm.id, &username).await? else {
        record(event);
        return Ok(Basic::Attempted);
    };
    // `usernameAndPassword[1]` of credentials without a colon.
    let Some(password) = password else {
        record(event);
        return Ok(Basic::Threw(
            "java.lang.ArrayIndexOutOfBoundsException: Index 1 out of bounds for length 1"
                .to_owned(),
        ));
    };
    if !valid_password(realm, &user, &password).await? {
        record(event);
        event.user(Some(&user.id));
        event.error("invalid_user_credentials");
        return Ok(Basic::Failure);
    }
    if !user.enabled {
        record(event);
        event.user(Some(&user.id));
        event.error("user_disabled");
        return Ok(Basic::Failure);
    }
    Ok(Basic::Success(Box::new(user), username))
}

/// `user.credentialManager().isValid(UserCredentialModel.password(password))`: the user's LDAP provider, then the
/// stored credential.
async fn valid_password(realm: &Realm, user: &User, password: &str) -> Result<bool, String> {
    if user.service_account_client_link.is_some() {
        return Ok(false);
    }
    if crate::ldap::valid_password(realm, user, Some(password)).await? == Some(true) {
        return Ok(true);
    }
    let Some(stored) = user.password() else {
        return Ok(false);
    };
    Ok(
        crate::credential::StoredPassword::parse(&stored.secret_data, &stored.credential_data)
            .is_some_and(|parsed| crate::credential::verify(password, &parsed)),
    )
}

/// The `saml ecp` flow, passive (`handleBrowserAuthenticationRequest` with `isPassive`): the basic authenticator, then
/// the login response (`finishAuthentication`) or `NoPassive` (`sendError(PASSIVE_LOGIN_REQUIRED)`) when it left a
/// challenge; an authenticator that only attempted fails the flow (`invalidUserMessage`, an HTML page).
#[allow(clippy::too_many_arguments)]
pub(super) async fn ecp_authenticate(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    cookies: Cookies<'_>,
    mut headers: Headers,
    redirect: &str,
    relay_state: Option<&str>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    event
        .detail(details::AUTH_METHOD, Some("saml"))
        .detail("redirect_uri", Some(&tab.redirect_uri));
    match basic(request, realm, &root.id, &mut tab, event).await? {
        Basic::Success(user, username) => {
            event
                .detail("consent", Some("no_consent_required"))
                .detail("code_id", Some(&root.id))
                .detail(details::USERNAME, Some(&username));
            root.tabs.push(tab.clone());
            auth_session::store(root.clone());
            let sid = root.id.clone();
            let response = boxed(|| {
                browser::finish(
                    request,
                    realm,
                    client,
                    &sid,
                    &tab,
                    browser::Authenticated::Form {
                        user: *user,
                        executions: Vec::new(),
                    },
                    cookies,
                    headers,
                    event,
                    false,
                )
            })
            .await?;
            // `USER_SESSION_PERSISTENT_STATE` is TRANSIENT: no user session outlives the request.
            crate::store::backend()
                .execute(&crate::oidc::session::remove_user_session_writes(
                    &sid, false,
                ))
                .await?;
            Ok(response)
        }
        Basic::Failure => {
            let binding = "soap";
            super::passive_error(
                request,
                realm,
                client,
                redirect,
                &root,
                &tab,
                relay_state,
                binding,
                cookies,
                headers,
            )
            .await
            .map(|r| r.unwrap_or_else(|| fault(realm, "invalidRequestMessage")))
        }
        Basic::Attempted => {
            event.error("invalid_user_credentials");
            Ok(flow_error_page(
                request,
                realm,
                client,
                &root,
                &tab,
                cookies,
                headers,
                "invalidUserMessage",
            )
            .await)
        }
        Basic::Threw(e) => {
            // `AuthenticationProcessor.handleBrowserException`: `failedAuthentication`, the `LOGIN` event as
            // `invalid_user_credentials` and the error page.
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.services",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: &format!("KC-SERVICES0013: Failed authentication: {e}"),
            });
            event.error("invalid_user_credentials");
            Ok(flow_error_page(
                request,
                realm,
                client,
                &root,
                &tab,
                cookies,
                headers,
                "unexpectedErrorHandlingRequestMessage",
            )
            .await)
        }
    }
}

/// The 400 error page of a failed flow (`AuthenticationProcessor.handleBrowserException`'s `failedAuthentication`): the
/// tab's page, after the cookies the request set.
#[allow(clippy::too_many_arguments)]
async fn flow_error_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root: &RootSession,
    tab: &AuthSession,
    cookies: Cookies<'_>,
    mut headers: Headers,
    message: &str,
) -> Response {
    headers.cookies(cookies);
    let finished = AuthSession {
        execution: None,
        ..tab.clone()
    };
    let mut page = crate::oidc::browser::tab_error_page_with(
        request,
        realm,
        client,
        &root.id,
        &finished,
        headers,
        false,
        400,
        message,
        &[],
        true,
        None,
    )
    .await;
    // `@NoCache` of the resource method follows the content length.
    let at = page
        .headers
        .iter()
        .position(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map_or(0, |i| i + 1);
    if !page
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("Cache-Control"))
    {
        page.headers
            .insert(at, ("Cache-Control", "no-cache".to_owned()));
    }
    page
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_body_element_keeps_the_namespaces_of_its_ancestors() {
        let soap = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><s:Body> <samlp:LogoutRequest ID="a"/></s:Body></s:Envelope>"#;
        let element = body_element(soap).unwrap();
        assert!(element.starts_with("<samlp:LogoutRequest"));
        assert!(element.contains(r#"xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol""#));
        assert!(element.contains(r#"ID="a""#));
        assert!(roxmltree::Document::parse(&element).is_ok());
    }

    #[test]
    fn a_declaration_the_element_makes_is_not_repeated() {
        let soap = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:p="urn:x"><s:Body><p:A xmlns:p="urn:y"/></s:Body></s:Envelope>"#;
        let element = body_element(soap).unwrap();
        assert!(roxmltree::Document::parse(&element).is_ok(), "{element}");
    }

    #[test]
    fn what_is_not_a_soap_message_has_no_body_element() {
        assert!(body_element("hello").is_none());
        assert!(body_element(r#"<a xmlns="urn:x"><b/></a>"#).is_none());
    }
}
