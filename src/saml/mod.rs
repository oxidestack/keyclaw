//! The SAML identity provider endpoint, `GET|POST /realms/{realm}/protocol/saml` (`SamlService`,
//! `RedirectBindingProtocol` / `PostBindingProtocol`): an SP-initiated `AuthnRequest` up to the login page.
//!
//! [`handle`] is `BindingProtocol.execute` for the two bindings: `basicChecks`, `handleSamlRequest` (decode, find the
//! client by the request's issuer, `checkClientValidity`, the destination, the assertion consumer URL against the
//! client's redirect URIs), the authentication session of protocol `saml` with the notes `SamlService.loginRequest`
//! sets, and `handleBrowserAuthenticationRequest`: the POST binding redirects to `login-actions/authenticate`
//! (`redirectToAuthentication`), the redirect binding renders the flow's first form itself.
//!
//! Not ported here: the login response of an authenticated user and the existing SSO session,
//! `LogoutRequest` of an SP (SP-initiated logout), the artifact binding, the
//! `IsPassive` error response over the POST binding (the theme's
//! `saml-post-form` page).
//!
//! The authentication session has no protocol field in keyclaw (`oidc::auth_session::AuthSession`): a tab of
//! protocol `saml` is the one whose client notes hold `saml_binding` ([`is_saml_tab`]).

pub mod artifact;
pub mod artifact_sp;
pub mod backchannel;
pub mod broker;
pub mod broker_endpoint;
pub mod broker_logout;
mod certificate_text;
pub mod decrypt;
pub mod encrypt;
pub mod idp_logout;
pub mod login;
pub mod logout;
pub mod metadata_keys;
pub mod one_time_use;
pub mod request;
pub mod response;
pub mod signature;
pub mod soap;
pub mod xml;

use crate::http1::{Request, Response};
use crate::main_plane::boxed;
use crate::oidc::auth_session::{self, AuthSession, RootSession};
use crate::oidc::browser::{self, FormState, Headers, NO_BACK_BUTTON};
use crate::oidc::cookies::Cookies;
use crate::oidc::event::{EventBuilder, details};
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::Client;
use request::{AuthnRequest, Binding, Decoded};

/// `SamlProtocol.SAML_BINDING` and its values.
pub const SAML_BINDING: &str = "saml_binding";
pub const POST_BINDING: &str = "post";
pub const REDIRECT_BINDING: &str = "get";
/// `SamlProtocol.SAML_SOAP_BINDING`.
pub const SOAP_BINDING: &str = "soap";
/// `GeneralConstants.RELAY_STATE`, `GeneralConstants.NAMEID_FORMAT`, `SamlProtocol.SAML_REQUEST_ID`,
/// `SamlProtocol.SAML_IDP_INITIATED_LOGIN`, `OIDCLoginProtocol.LOGIN_HINT_PARAM`.
pub const RELAY_STATE: &str = "RelayState";
pub const NAMEID_FORMAT: &str = "NAMEID_FORMAT";
pub const SAML_REQUEST_ID: &str = "SAML_REQUEST_ID";
pub const SAML_IDP_INITIATED_LOGIN: &str = "saml_idp_initiated_login";
const LOGIN_HINT: &str = "login_hint";
/// `SamlProtocol.SAML_LOGIN_REQUEST_FORCEAUTHN` (an auth note) and `SAML_FORCEAUTHN_REQUIREMENT`.
pub const FORCEAUTHN_NOTE: &str = "SAML_LOGIN_REQUEST_FORCEAUTHN";

/// Whether an authentication tab belongs to the SAML protocol.
pub fn is_saml_tab(tab: &AuthSession) -> bool {
    tab.note(SAML_BINDING).is_some()
}

/// The values of a parameter set: `@QueryParam` / `@FormParam` take the first one.
struct Params(Vec<(String, String)>);

impl Params {
    fn first(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

fn url_decode(value: &str) -> String {
    percent_decode(&value.replace('+', " "))
}

/// The parameters of a request's query in order, the name decoded and the value as received
/// (`KeycloakUriInfo.getQueryParameters(false)` of Keycloak 26.8.4). [`query`] and the redirect binding's signature
/// ([`signature::verify_redirect`]) both read the query through it, so a parameter has one name for both.
fn encoded_query(request: &Request) -> impl Iterator<Item = (String, &str)> {
    request
        .target
        .split_once('?')
        .map_or("", |(_, q)| q)
        .split(crate::realm::http::QUERY_SEPARATORS)
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (url_decode(k), v)
        })
}

fn query(request: &Request) -> Params {
    Params(
        encoded_query(request)
            .map(|(k, v)| (k, url_decode(v)))
            .collect(),
    )
}

fn form_content_type(request: &Request) -> bool {
    request.header("Content-Type").is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    })
}

/// The answer for `{realm}/protocol/saml`, or `None` for a request this endpoint does not answer.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if let Some(sso_name) = tail.strip_prefix("protocol/saml/clients/")
        && !sso_name.is_empty()
        && !sso_name.contains('/')
        && request.method == "GET"
    {
        return idp_initiated(request, &percent_decode(name), &percent_decode(sso_name)).await;
    }
    if tail == "protocol/saml/resolve" {
        if request.method != "POST" {
            return None;
        }
        let realm = crate::realm::realm(&percent_decode(name))?;
        return crate::stack::debug_boxed(|| artifact::resolution_service(request, &realm)).await;
    }
    if !matches!(tail, "protocol/saml" | "protocol/saml/") {
        return None;
    }
    let soap_request = request.method == "POST" && soap::content_type(request);
    let post = match request.method.as_str() {
        "GET" => false,
        "POST" if form_content_type(request) || soap_request => true,
        _ => return None,
    };
    let realm = crate::realm::realm(&percent_decode(name))?;
    // `RealmsResource.resolveRealmAndUpdateSession`: a realm `frontendUrl` that does not build fails the resource.
    if let Some(e) = crate::oidc::uri_failure(request, &realm) {
        crate::oidc::log_uncaught(&e);
        return Some(crate::realm::http::json(
            Some(&realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        ));
    }
    if soap_request {
        return Some(crate::stack::debug_boxed(|| soap::handle(request, &realm)).await);
    }
    let params = if post {
        if let Some(refused) = crate::oidc::form_refused(request, &realm) {
            return Some(refused);
        }
        Params(crate::oidc::form(request))
    } else {
        query(request)
    };
    let mut event = EventBuilder::new(&realm, request);
    let answer = match boxed(|| process(request, &realm, &params, post, &mut event)).await {
        Ok(Some(response)) => response,
        Ok(None) => return None,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            let mut page = crate::theme::resources::server_error(&realm, "unknown_error");
            if !post {
                // `noBackButtonCacheControlHeader` was set on the session's response before the exception.
                page.headers
                    .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
            }
            page
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

/// `ErrorPage.error` with the cache header the resource method sets: `noBackButtonCacheControlHeader` first for the
/// redirect binding, `@NoCache` after the length for the POST binding; `cookies` are the ones an authentication
/// session created before the error added.
fn error_page(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    post: bool,
    message: &str,
) -> Response {
    error_page_cookies(request, realm, client, post, message, Vec::new())
}

fn error_page_cookies(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    post: bool,
    message: &str,
    cookies: Vec<String>,
) -> Response {
    error_page_full(request, realm, client, 400, post, message, cookies)
}

/// [`error_page`] with a status (the artifact resolution's 500 pages).
pub(super) fn error_page_status(
    request: &Request,
    realm: &Realm,
    status: u16,
    message: &str,
    post: bool,
) -> Response {
    error_page_full(request, realm, None, status, post, message, Vec::new())
}

fn error_page_full(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
    status: u16,
    post: bool,
    message: &str,
    cookies: Vec<String>,
) -> Response {
    // The SOAP binding's `error()`: a SOAP fault with the message key.
    if soap::active() {
        return soap::fault(realm, message);
    }
    let mut page =
        crate::theme::resources::error_page_with(realm, request, client, status, message, &[]);
    page.headers
        .retain(|(k, _)| !k.eq_ignore_ascii_case("Cache-Control"));
    let cookies = cookies.into_iter().map(|c| ("Set-Cookie", c));
    if post {
        let at = page
            .headers
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |i| i + 1);
        page.headers
            .insert(at, ("Cache-Control", "no-cache".to_owned()));
        for (i, c) in cookies.enumerate() {
            page.headers.insert(i, c);
        }
    } else {
        page.headers
            .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
        for (i, c) in cookies.enumerate() {
            page.headers.insert(i + 1, c);
        }
    }
    page
}

async fn process(
    request: &Request,
    realm: &Realm,
    params: &Params,
    post: bool,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    let saml_request = params.first("SAMLRequest");
    let saml_response = params.first("SAMLResponse");
    let artifact = params.first("SAMLart");
    // `basicChecks`.
    if crate::oidc::ssl_required(realm, request) {
        event.event("LOGIN");
        event.error("ssl_required");
        return Ok(Some(error_page(
            request,
            realm,
            None,
            post,
            "httpsRequiredMessage",
        )));
    }
    if !realm.column_bool("enabled") {
        event.event("LOGIN_ERROR");
        event.error("realm_disabled");
        return Ok(Some(error_page(
            request,
            realm,
            None,
            post,
            "realmNotEnabledMessage",
        )));
    }
    if saml_request.is_none() && saml_response.is_none() && artifact.is_none() {
        event.event("LOGIN");
        event.error("saml_token_not_found");
        return Ok(Some(error_page(
            request,
            realm,
            None,
            post,
            "invalidRequestMessage",
        )));
    }
    // `RedirectBindingProtocol.basicChecks` of Keycloak 26.8.4.
    if !post
        && signature::repeated_redirect_parameter(encoded_query(request).map(|(k, _)| k)).is_some()
    {
        event.event("LOGIN");
        event.error("invalid_request");
        return Ok(Some(error_page(
            request,
            realm,
            None,
            post,
            "invalidRequestMessage",
        )));
    }
    if let Some(artifact) = artifact {
        // `handleArtifact`: the message the SP's resolution service returns is handled as if the SP had
        // sent it over this request's binding.
        let (response, xml) = match crate::stack::debug_boxed(|| {
            artifact_sp::resolve(request, realm, artifact, post, event)
        })
        .await?
        {
            artifact_sp::Resolved::Page(page, answered) => {
                return Ok(Some(if answered {
                    artifact_sp::without_security_headers(page)
                } else {
                    page
                }));
            }
            artifact_sp::Resolved::Message { response, xml } => (response, xml),
        };
        let encoded = if post {
            crate::crypto::b64(xml.as_bytes())
        } else {
            artifact_sp::deflate_base64(&xml)?
        };
        let mut again = vec![(
            if response {
                "SAMLResponse"
            } else {
                "SAMLRequest"
            }
            .to_owned(),
            encoded,
        )];
        if let Some(relay_state) = params.first("RelayState") {
            again.push(("RelayState".to_owned(), relay_state.to_owned()));
        }
        let answer = Box::pin(process(request, realm, &Params(again), post, event)).await?;
        return Ok(answer.map(artifact_sp::without_security_headers));
    }
    let Some(saml_request) = saml_request else {
        // `handleSamlResponse`: the logout response of an SP.
        let response = saml_response.unwrap_or_default();
        return crate::stack::debug_boxed(|| {
            logout::handle_response(request, realm, response, post, event)
        })
        .await
        .map(Some);
    };
    let binding = if post {
        Binding::Post
    } else {
        Binding::Redirect
    };
    let authn = match request::decode(binding, saml_request) {
        Decoded::Exception(message) => {
            // `Base64.getMimeDecoder().decode` throws an `IllegalArgumentException` nothing catches.
            return Err(format!("java.lang.IllegalArgumentException: {message}"));
        }
        Decoded::Unparsable => {
            event.event("LOGIN");
            event.error("invalid_token");
            return Ok(Some(error_page(
                request,
                realm,
                None,
                post,
                "invalidRequestMessage",
            )));
        }
        Decoded::Other(_) => {
            event.event("LOGIN");
            // The SOAP binding records no reason (recorded: `saml_soap_binding`).
            if !soap::active() {
                event.detail(details::REASON, Some("Unhandled SAML document type: "));
            }
            event.error("invalid_token");
            return Ok(Some(error_page(
                request,
                realm,
                None,
                post,
                "invalidRequestMessage",
            )));
        }
        Decoded::Logout(logout) => {
            event.event("LOGOUT");
            let client = match check_client_validity(
                request,
                realm,
                logout.issuer.as_deref(),
                post,
                event,
            ) {
                Ok(c) => c,
                Err(r) => return Ok(Some(r)),
            };
            if let Some(refused) = verify_client_signature(
                request,
                realm,
                client,
                saml_request,
                params.first("RelayState"),
                post,
                event,
            ) {
                return Ok(Some(refused));
            }
            return boxed(|| {
                idp_logout::logout_request(
                    request,
                    realm,
                    client,
                    &logout,
                    params.first("RelayState"),
                    post,
                    event,
                )
            })
            .await;
        }
        Decoded::Authn(authn) => *authn,
    };
    event.event("LOGIN");
    let client = match check_client_validity(request, realm, authn.issuer.as_deref(), post, event) {
        Ok(c) => c,
        Err(r) => return Ok(Some(r)),
    };
    if let Some(refused) = verify_client_signature(
        request,
        realm,
        client,
        saml_request,
        params.first("RelayState"),
        post,
        event,
    ) {
        return Ok(Some(refused));
    }
    // `isDestinationRequired() && destination == null && containsUnencryptedSignature`.
    if !soap::active() && authn.destination.is_none() && contains_signature(request, post, &authn) {
        event.detail(details::REASON, Some("missing_required_destination"));
        event.error("invalid_request");
        return Ok(Some(error_page(
            request,
            realm,
            Some(client),
            post,
            "invalidRequestMessage",
        )));
    }
    if let Some(refused) = policy(request, realm, client, Some(&authn), post, event)? {
        return Ok(Some(refused));
    }
    // `loginRequest` names the client on the event first.
    event.client(Some(&client.client_id));
    boxed(|| {
        login_request(
            request,
            realm,
            client,
            &authn,
            params.first("RelayState"),
            post,
            event,
        )
    })
    .await
}

/// `triggerSamlEvent(new SamlAuthnRequestContext(..))` (`authn`) or `SamlLogoutRequestContext`: the client policies
/// refuse with `invalidRequestMessage`, the policy's error on the event.
pub(super) fn policy(
    request: &Request,
    realm: &Realm,
    client: &Client,
    authn: Option<&AuthnRequest>,
    post: bool,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    use crate::realm::client_policies as cp;
    let facts = cp::ClientFacts::of(realm, client);
    let mut trigger = cp::Trigger::new(if authn.is_some() {
        cp::Event::SamlAuthnRequest
    } else {
        cp::Event::SamlLogoutRequest
    });
    trigger.client = Some(&facts);
    trigger.saml = Some(cp::SamlFacts {
        redirect: !post && !soap::active(),
        management_url: client
            .columns
            .get("management_url")
            .and_then(serde_json::Value::as_str),
        acs_url: authn.and_then(|a| a.acs_url.as_deref()),
        requested_binding: authn.and_then(|a| a.protocol_binding.as_deref()),
    });
    match cp::run(realm, &mut trigger) {
        Ok(_) => Ok(None),
        Err(cp::Refusal::Runtime(message)) => Err(message),
        Err(cp::Refusal::Policy { error, detail }) => {
            event
                .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                .detail(details::CLIENT_POLICY_ERROR, Some(&error))
                .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
            event.error(&error);
            // The session's client is set (`session.getContext().setClient(client)`), so the page's restart link
            // names it.
            Ok(Some(error_page(
                request,
                realm,
                Some(client),
                post,
                "invalidRequestMessage",
            )))
        }
    }
}

/// `realm.getClientByClientId(issuer)` and `checkClientValidity`: the client, or the error page.
fn check_client_validity<'a>(
    request: &Request,
    realm: &'a Realm,
    issuer: Option<&str>,
    post: bool,
    event: &mut EventBuilder,
) -> Result<&'a Client, Response> {
    let client = issuer.and_then(|issuer| realm.any_client_by_client_id(issuer));
    let Some(client) = client else {
        event.detail(details::REASON, Some("Cannot_match_source_hash"));
        event.event("LOGIN");
        event.error("client_not_found");
        return Err(error_page(
            request,
            realm,
            None,
            post,
            "invalidRequestMessage",
        ));
    };
    check_client_state(request, realm, client, post, event)?;
    // `session.getContext().setClient(client)` (`SamlService.java:313`).
    crate::logging::mdc_request_put("clientId", Some(&client.client_id));
    Ok(client)
}

/// `checkClientValidity(client)`: the error page when the client is disabled, bearer-only, without the standard flow
/// or not a SAML client.
pub(super) fn check_client_state(
    request: &Request,
    realm: &Realm,
    client: &Client,
    post: bool,
    event: &mut EventBuilder,
) -> Result<(), Response> {
    for (refused, error, message) in [
        (
            !client.enabled,
            "client_disabled",
            "loginRequesterNotEnabledMessage",
        ),
        (client.bearer_only, "not_allowed", "bearerOnlyMessage"),
        (
            !client
                .columns
                .get("standard_flow_enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true),
            "not_allowed",
            "standardFlowDisabledMessage",
        ),
    ] {
        if refused {
            event.event("LOGIN");
            event.error(error);
            return Err(error_page(request, realm, None, post, message));
        }
    }
    if client.protocol.as_deref() != Some("saml") {
        event.event("LOGIN");
        event.error("invalid_client");
        return Err(error_page(
            request,
            realm,
            None,
            post,
            "Wrong client protocol.",
        ));
    }
    Ok(())
}

/// `handleSamlRequest`'s `if (samlClient.requiresClientSignature()) verifySignature(documentHolder, client)`: the
/// error page with `invalid_signature` when the request's signature does not verify (`signature`), `None` when it does
/// or the client does not require one.
fn verify_client_signature(
    request: &Request,
    realm: &Realm,
    client: &Client,
    saml_request: &str,
    relay_state: Option<&str>,
    post: bool,
    event: &mut EventBuilder,
) -> Option<Response> {
    if !client_flag(client, "saml.client.signature") {
        return None;
    }
    let verified = signature::client_locator(&realm.id, client)
        .map_err(signature::Failure::Invalid)
        .and_then(|locator| {
            if post {
                let bytes = request::mime_base64(saml_request)?;
                let xml = String::from_utf8(bytes).map_err(|e| e.to_string())?;
                signature::verify_document(&xml, &locator).map(drop)
            } else {
                let xml = request::redirect_xml(saml_request);
                let processed = signature::Redirect {
                    param: "SAMLRequest",
                    message: saml_request,
                    relay_state,
                    xml: xml.as_deref(),
                };
                // `verifyRedirectSignature` wraps every exception, a failed key load's too, in a
                // `VerificationException`.
                signature::verify_redirect(encoded_query(request), &processed, &locator).map_err(
                    |f| match f {
                        signature::Failure::Load(cause) => signature::Failure::Invalid(format!(
                            "java.lang.RuntimeException: {cause}"
                        )),
                        invalid => invalid,
                    },
                )
            }
        });
    let cause = match verified {
        Ok(()) => return None,
        Err(signature::Failure::Invalid(cause)) => cause,
        // The POST binding's `RuntimeException` escapes `handleSamlRequest`: `KeycloakErrorHandler`'s 500.
        Err(signature::Failure::Load(cause)) => {
            crate::oidc::log_uncaught(&format!("java.lang.RuntimeException: {cause}"));
            return Some(crate::realm::http::json(
                Some(realm),
                500,
                r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
            ));
        }
    };
    // `SamlService.logger.error("request validation failed", e)`.
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.protocol.saml.SamlService",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!(
            "request validation failed: org.keycloak.common.VerificationException: {cause}"
        ),
    });
    event.error("invalid_signature");
    Some(error_page(
        request,
        realm,
        Some(client),
        post,
        "invalidRequesterMessage",
    ))
}

/// `containsUnencryptedSignature`: a `ds:Signature` in the POST document, a `SigAlg` parameter in the redirect query.
fn contains_signature(request: &Request, post: bool, authn: &AuthnRequest) -> bool {
    if post {
        authn.has_signature
    } else {
        query(request).first("SigAlg").is_some()
    }
}

/// `SamlClient.forcePostBinding()`: the attribute `saml.force.post.binding`, true when unset (`SamlClient` reads
/// `Boolean.valueOf` of the attribute, so an absent attribute is false).
fn client_flag(client: &Client, name: &str) -> bool {
    client
        .attribute(name)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `login-protocol.saml.knownProtocols` (`DestinationValidator.forProtocolMap`): scheme and its default port,
/// `http=80, https=443` unless the `spi-login-protocol--saml--known-protocols` option says otherwise.
static KNOWN_PROTOCOLS: std::sync::OnceLock<Vec<(String, u32)>> = std::sync::OnceLock::new();

const DEFAULT_PROTOCOLS: [(&str, u32); 2] = [("http", 80), ("https", 443)];

/// Reads the option at server start (`commands.rs`, beside the other provider factories' `init`).
/// Whether `--spi-saml-artifact-resolver--provider=0005` names the testsuite's `CustomTestingSamlArtifactResolver`
/// (`ArtifactBindingCustomResolverTest`'s `@SetDefaultProvider`), whose artifact is the type code `0, 5` and one index
/// byte.
static CUSTOM_ARTIFACT_RESOLVER: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) fn custom_artifact_resolver() -> bool {
    CUSTOM_ARTIFACT_RESOLVER.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn init(config: &crate::config::Config) {
    let resolver = config
        .value("spi-saml-artifact-resolver--provider")
        .or_else(|| config.value("spi-saml-artifact-resolver-provider"));
    CUSTOM_ARTIFACT_RESOLVER.store(
        resolver.is_some_and(|v| v.trim() == "0005"),
        std::sync::atomic::Ordering::Relaxed,
    );
    let option = config
        .value("spi-login-protocol--saml--known-protocols")
        .or_else(|| config.value("spi-login-protocol-saml-known-protocols"));
    let known = match option {
        // `Config.Scope.getArray` splits on commas; an item that is not `scheme=port` is ignored.
        Some(value) => value
            .split(',')
            .filter_map(|item| {
                let (scheme, port) = item.split_once('=')?;
                let (scheme, port) = (scheme.trim(), port.trim());
                let valid = scheme
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
                valid.then(|| port.parse().ok().map(|p| (scheme.to_owned(), p)))?
            })
            .collect(),
        None => DEFAULT_PROTOCOLS
            .iter()
            .map(|(s, p)| ((*s).to_owned(), *p))
            .collect(),
    };
    let _ = KNOWN_PROTOCOLS.set(known);
}

/// `DestinationValidator.validate(expected, actual)`: the destination equals the expected URI, or the expected one
/// with its scheme's default port added (when it has none) or removed (when it is the scheme's default).
pub(crate) fn destination_matches(expected: &str, actual: &str) -> bool {
    if expected == actual {
        return true;
    }
    let Some((scheme, rest)) = expected.split_once("://") else {
        return false;
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
            (h, p.parse::<u32>().ok())
        }
        _ => (authority, None),
    };
    let default_known = |f: &dyn Fn(&(String, u32)) -> bool| -> Option<(String, u32)> {
        match KNOWN_PROTOCOLS.get() {
            Some(known) => known.iter().find(|e| f(e)).cloned(),
            None => DEFAULT_PROTOCOLS
                .iter()
                .map(|(s, p)| ((*s).to_owned(), *p))
                .find(|e| f(e)),
        }
    };
    let updated = match port {
        None => default_known(&|(s, _)| s == scheme)
            .map(|(_, p)| format!("{scheme}://{host}:{p}{path}")),
        Some(p) => default_known(&|(_, q)| *q == p)
            .filter(|(s, _)| s == scheme)
            .map(|_| format!("{scheme}://{host}{path}")),
    };
    updated.as_deref() == Some(actual)
}

/// `BindingProtocol.validateDestination` against the realm's SAML endpoint (`Urls.samlRequestEndpoint`).
fn destination_valid(request: &Request, realm: &Realm, destination: Option<&str>) -> bool {
    let Some(destination) = destination else {
        // `destinationValidator.validate(expected, null)`: false; `isDestinationRequired()` is true for both bindings.
        return false;
    };
    let expected = format!(
        "{}/protocol/saml",
        crate::oidc::verify::realm_base(request, realm).join("")
    );
    destination_matches(&expected, destination)
}

#[allow(clippy::too_many_arguments)]
async fn login_request(
    request: &Request,
    realm: &Realm,
    client: &Client,
    authn: &AuthnRequest,
    relay_state: Option<&str>,
    post: bool,
    event: &mut EventBuilder,
) -> Result<Option<Response>, String> {
    // The ECP profile (`SamlEcpProfileService.loginRequest`): the client must allow it, the request is passive and its
    // `Destination` is the request's own URL (always valid).
    let soap = soap::active();
    if soap && !client_flag(client, "saml.allow.ecp.flow") {
        return Err("java.lang.RuntimeException: Client is not allowed to use ECP profile.".into());
    }
    // `validateDestination`: an absent `Destination` is refused for a client that signs its requests.
    if !soap && authn.destination.is_none() && client_flag(client, "saml.client.signature") {
        event.detail(details::REASON, Some("missing_destination_required"));
        event.error("invalid_saml_authn_request");
        return Ok(Some(error_page(
            request,
            realm,
            Some(client),
            post,
            "invalidRequestMessage",
        )));
    }
    if let Some(destination) = authn.destination.as_deref().filter(|_| !soap)
        && !destination_valid(request, realm, Some(destination))
    {
        event.detail(details::REASON, Some("invalid_destination"));
        event.error("invalid_saml_authn_request");
        return Ok(Some(error_page(
            request,
            realm,
            Some(client),
            post,
            "invalidRequestMessage",
        )));
    }
    // `getBindingType(requestAbstractType)`.
    let endpoint_binding = if post { POST_BINDING } else { REDIRECT_BINDING };
    let artifact = authn.protocol_binding.as_deref()
        == Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact");
    let mut binding = match authn.protocol_binding.as_deref() {
        // The profile service's `getBindingType(requestAbstractType)` is the SOAP binding whatever the request says.
        _ if soap => SOAP_BINDING,
        Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST") => POST_BINDING,
        Some(_) if artifact => endpoint_binding,
        Some(_) => REDIRECT_BINDING,
        None => endpoint_binding,
    };
    if client_flag(client, "saml.force.post.binding") {
        binding = POST_BINDING;
    }
    let force_artifact = client_flag(client, "saml.artifact.binding");
    // The assertion consumer service URL.
    let redirect = match authn.acs_url.as_deref().filter(|u| *u != "null") {
        Some(uri) => crate::admin::redirect_uri::verify(request, realm, client, uri),
        None => {
            let attribute = if artifact || force_artifact {
                "saml_artifact_binding_url"
            } else if binding == POST_BINDING {
                "saml_assertion_consumer_url_post"
            } else {
                "saml_assertion_consumer_url_redirect"
            };
            client
                .attribute(attribute)
                .filter(|u| !u.trim().is_empty())
                .or_else(|| {
                    client
                        .columns
                        .get("management_url")
                        .and_then(serde_json::Value::as_str)
                })
                .map(str::to_owned)
        }
    };
    let Some(redirect) = redirect else {
        event.error("invalid_redirect_uri");
        return Ok(Some(error_page(
            request,
            realm,
            Some(client),
            post,
            "invalidRedirectUriMessage",
        )));
    };

    // `createAuthenticationSession`.
    let mut cookies = Cookies::new(request, realm);
    let mut headers = Headers::default();
    let mut root = boxed(|| root_session(request, realm, &mut cookies)).await?;
    let mut tab = AuthSession {
        tab_id: auth_session::new_tab_id(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: redirect.clone(),
        action: "AUTHENTICATE".into(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        // `SamlProtocol.getClientData`.
        client_data: auth_session::client_data(Some(&redirect), None, Some(binding), relay_state),
    };
    auth_session::set_context(&root, &tab);
    if artifact || force_artifact {
        tab.set_note("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact", "true");
    }
    tab.set_note(SAML_BINDING, binding);
    if let Some(relay_state) = relay_state {
        tab.set_note(RELAY_STATE, relay_state);
    }
    tab.set_note(SAML_REQUEST_ID, &authn.id);
    // `NameIDPolicy`.
    if let Some(format) = authn.name_id_policy_format.as_deref()
        && !client_flag(client, "saml_force_name_id_format")
    {
        if !matches!(
            format,
            "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
                | "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
                | "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
                | "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
        ) {
            event.detail(details::REASON, Some("unsupported_nameid_format"));
            event.error("invalid_saml_authn_request");
            auth_session::remove_tab(&root.id, &tab.tab_id);
            return Ok(Some(error_page_cookies(
                request,
                realm,
                Some(client),
                post,
                "unsupportedNameIdFormatMessage",
                cookies.into_headers(),
            )));
        }
        tab.set_note(NAMEID_FORMAT, format);
    }
    // The `Subject`'s `NameID` is the login hint.
    if let Some(hint) = authn.subject_name_id.as_deref() {
        tab.set_note(LOGIN_HINT, hint);
    }
    let mut state = crate::oidc::login_actions::required_actions::state(&root.id, &tab.tab_id);
    if authn.force_authn == Some(true) {
        state.set_note(FORCEAUTHN_NOTE, "true");
        crate::oidc::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
    }
    let passive = soap || authn.is_passive == Some(true);
    if soap {
        return boxed(|| {
            soap::ecp_authenticate(
                request,
                realm,
                client,
                root,
                tab,
                cookies,
                headers,
                &redirect,
                relay_state,
                event,
            )
        })
        .await
        .map(Some);
    }

    // `handleBrowserAuthenticationRequest`.
    if !post || passive {
        // `authenticateOnly` with the identity cookie: the SSO session answers at once.
        if let Some(response) = boxed(|| {
            sso_login(
                request,
                realm,
                client,
                &mut root,
                &tab,
                &mut cookies,
                &mut headers,
                event,
                passive,
            )
        })
        .await?
        {
            return Ok(Some(post_no_cache(request, response)));
        }
    }
    if passive {
        // `@NoCache` of the POST resource method, the no-back-button header of the GET one.
        if !post {
            headers.push("Cache-Control", NO_BACK_BUTTON);
        }
        // `authenticateOnly` finds no SSO session here: `sendError(PASSIVE_LOGIN_REQUIRED)`.
        return boxed(|| {
            passive_error(
                request,
                realm,
                client,
                &redirect,
                &root,
                &tab,
                relay_state,
                binding,
                cookies,
                headers,
            )
        })
        .await
        .map(|r| r.map(|r| post_no_cache(request, r)));
    }
    if !post {
        headers.push("Cache-Control", NO_BACK_BUTTON);
    }
    let restart = crate::stack::debug_boxed(|| auth_session::restart_cookie(realm, &tab)).await?;
    cookies.set(crate::oidc::cookies::AUTH_RESTART, &restart);
    if post {
        // `redirectToFlow`: the flow runs at login-actions.
        headers.cookies(cookies);
        // `@NoCache` of the POST resource method.
        headers.push("Cache-Control", "no-cache");
        let location = browser::action_url(
            request,
            realm,
            &tab,
            None,
            crate::oidc::browser::AUTHENTICATE_PATH,
        );
        root.tabs.push(tab);
        auth_session::store(root);
        event.rollback();
        return Ok(Some(headers.redirect(realm, &location, true)));
    }
    boxed(|| first_form(request, realm, client, root, tab, cookies, headers, event))
        .await
        .map(Some)
}

/// `processor.authenticate()` for a request without an SSO session: the browser flow's first challenge.
#[allow(clippy::too_many_arguments)]
async fn first_form(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let flow = boxed(|| browser::browser_flow_for(realm, client)).await?;
    let mut acr_store = browser::acr_store(&root.id, &tab);
    let org_step = crate::stack::debug_boxed(|| {
        crate::oidc::organization::step(realm, &flow, &root.id, &tab, None, None)
    })
    .await?;
    // The test providers' pass-through, decided ahead of the walk as at the authorization endpoint: the
    // executions after it see the user it sets, a failed one is attempted.
    let pass = boxed(|| browser::pass_through(realm, &flow, None)).await?;
    let completed: Vec<&str> = pass.attempted.iter().map(String::as_str).collect();
    let pass_user = pass
        .user
        .as_ref()
        .map(|u| browser::PassThroughUser::new(browser::UserFacts::of(realm, u, &[])));
    let started = boxed(|| {
        browser::start_at_authorize_after(
            realm,
            &flow,
            None,
            org_step.as_ref(),
            None,
            &mut acr_store,
            &completed,
            Some(&request.headers),
            pass_user.as_ref(),
        )
    })
    .await?;
    browser::save_acr_store(&root.id, &tab.tab_id, &acr_store);
    browser::store_pass_through_caught(&flow, &root.id, &tab.tab_id, &pass);
    let pass_set = pass_user
        .as_ref()
        .is_some_and(browser::PassThroughUser::reached);
    let step = match started {
        browser::Started::Step(step) => step,
        browser::Started::WithUser { successful: true } if pass_set => {
            let Some(user) = pass.user else {
                return Err("a pass-through without its user".into());
            };
            return boxed(|| {
                crate::oidc::login_actions::pass_through_login(
                    request, realm, client, &flow, root, tab, user, cookies, headers, event,
                )
            })
            .await;
        }
        browser::Started::WithUser { .. } => {
            return Err("a browser flow that finishes without a user is not supported".into());
        }
    };
    headers.cookies(cookies);
    let form = match step {
        browser::Step::Challenge(e, browser::Form::IdpRedirect) => {
            tab.execution = Some(e.id.clone());
            let Some(location) = crate::stack::debug_boxed(|| {
                browser::idp_redirect_location(request, realm, &mut tab, e, None)
            })
            .await?
            else {
                return Err("identity provider redirector without a target".into());
            };
            root.tabs.push(tab);
            auth_session::store(root);
            event.rollback();
            return Ok(headers.redirect_with(realm, 303, &location, false));
        }
        browser::Step::Challenge(e, browser::Form::Organization) => {
            let Some(step) = org_step.as_ref() else {
                return Err("organization authenticator without a decision".into());
            };
            crate::stack::debug_boxed(|| {
                crate::oidc::organization::commit(step, &root.id, &mut tab, None)
            })
            .await?;
            tab.execution = Some(e.id.clone());
            let root_id = root.id.clone();
            let response = crate::stack::debug_boxed(|| {
                crate::oidc::organization::respond(
                    request,
                    realm,
                    client,
                    &root_id,
                    &mut tab,
                    &step.outcome,
                    std::collections::BTreeMap::new(),
                    headers,
                    event,
                    false,
                )
            })
            .await;
            root.tabs.push(tab);
            auth_session::store(root);
            return Ok(response);
        }
        browser::Step::Challenge(e, form) => {
            if let Some(step) = org_step.as_ref() {
                crate::stack::debug_boxed(|| {
                    crate::oidc::organization::commit(step, &root.id, &mut tab, Some(form))
                })
                .await?;
            }
            tab.execution = Some(e.id.clone());
            form
        }
        browser::Step::NoUser => {
            if let Some(step) = org_step.as_ref() {
                crate::stack::debug_boxed(|| {
                    crate::oidc::organization::commit(step, &root.id, &mut tab, None)
                })
                .await?;
            }
            // The processor's event details (`AuthenticationProcessor.authenticate`), recorded for the pass-through's
            // `UNKNOWN_USER`.
            event
                .detail(details::AUTH_METHOD, Some("saml"))
                .detail("code_id", Some(&root.id))
                .detail("redirect_uri", Some(&tab.redirect_uri));
            let root_id = root.id.clone();
            let response = crate::stack::debug_boxed(|| {
                browser::unknown_user_page(
                    request, realm, client, &root_id, &tab, headers, false, event,
                )
            })
            .await;
            root.tabs.push(tab);
            auth_session::store(root);
            return Ok(response);
        }
    };
    let mut state_form = FormState::default();
    if let (true, Some(user)) = (pass_set, pass.user.as_ref()) {
        // The flow stops after the pass-through set its user: the form of that user.
        state_form = crate::oidc::login_actions::pass_through_form(&root.id, &tab, user, form);
    } else if let Some(_user) = browser::user_set_before_password_form(&root.id, &tab.tab_id)
        .filter(|_| form == browser::Form::UsernamePassword)
    {
        state_form.username_hidden = true;
    } else if let Some(hint) = tab.note(LOGIN_HINT) {
        state_form
            .form_data
            .insert("username".into(), hint.to_owned());
    }
    headers.0.retain(|_| true);
    let root_id = root.id.clone();
    let response = boxed(|| {
        browser::form_page(
            request, realm, client, &root_id, &mut tab, form, state_form, headers,
        )
    })
    .await;
    root.tabs.push(tab);
    auth_session::store(root);
    event.rollback();
    Ok(response)
}

/// The POST resource method's `@NoCache`: `Cache-Control: no-cache` follows the length.
fn post_no_cache(request: &Request, mut response: Response) -> Response {
    if request.method == "POST"
        && let Some(i) = response
            .headers
            .iter()
            .position(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        response
            .headers
            .insert(i + 1, ("Cache-Control", "no-cache".to_owned()));
    }
    response
}

/// `SamlProtocol.sendError` for `IsPassive` (`samlErrorMessage`): the `NoPassive` status in a `Response` to the assertion
/// consumer URL over the binding of the login (POST when the client forces it); the tab goes first.
#[allow(clippy::too_many_arguments)]
async fn passive_error(
    request: &Request,
    realm: &Realm,
    client: &Client,
    redirect: &str,
    root: &RootSession,
    tab: &AuthSession,
    relay_state: Option<&str>,
    binding: &str,
    cookies: Cookies<'_>,
    mut headers: Headers,
) -> Result<Option<Response>, String> {
    let post = binding == POST_BINDING || client_flag(client, "saml.force.post.binding");
    auth_session::remove_tab(&root.id, &tab.tab_id);
    headers.cookies(cookies);
    crate::stack::debug_boxed(|| {
        error_message(
            request,
            realm,
            client,
            redirect,
            &root.id,
            tab,
            relay_state,
            post,
            STATUS_NO_PASSIVE,
            None,
            headers,
            true,
            None,
        )
    })
    .await
    .map(Some)
}

/// `JBossSAMLURIConstants.STATUS_NO_PASSIVE` / `STATUS_REQUEST_DENIED`.
const STATUS_NO_PASSIVE: &str = "urn:oasis:names:tc:SAML:2.0:status:NoPassive";
const STATUS_REQUEST_DENIED: &str = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied";

/// `SamlProtocol.sendError(client, clientData, ALREADY_LOGGED_IN)` (`SessionCodeChecks.initialVerifyAuthSession`): the
/// login form's URL asked for after the login finished, with the identity cookie still valid. `AuthnFailed` with the
/// message `authentication_expired` goes to `redirect` (already verified) over POST when the client forces it or the
/// client data's response mode is `post`, with the client data's state as `RelayState`. No authentication session:
/// the page has no `checkAuthSession` script. The login forms provider still holds the status and the error
/// (`message`) of the page `restartAuthenticationSessionFromCookie` rendered first, so the form's status is 400 and
/// it shows that error.
pub async fn already_logged_in(
    request: &Request,
    realm: &Realm,
    client: &Client,
    redirect: &str,
    response_mode: Option<&str>,
    state: Option<&str>,
    message: &str,
) -> Result<Response, String> {
    let post =
        client_flag(client, "saml.force.post.binding") || response_mode == Some(POST_BINDING);
    let tab = AuthSession {
        tab_id: String::new(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: redirect.to_owned(),
        action: String::new(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: String::new(),
    };
    let mut response = crate::stack::debug_boxed(|| {
        error_message(
            request,
            realm,
            client,
            redirect,
            "",
            &tab,
            state,
            post,
            STATUS_AUTHN_FAILED,
            Some("authentication_expired"),
            Headers::default(),
            false,
            Some(message),
        )
    })
    .await?;
    if post {
        response.status = 400;
    }
    Ok(response)
}

/// `JBossSAMLURIConstants.STATUS_AUTHNFAILED`.
const STATUS_AUTHN_FAILED: &str = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed";

/// `SamlProtocol.sendError(authSession, CONSENT_DENIED, null)`, the consent screen's cancel for a SAML client:
/// `translateErrorToSAMLStatus` gives `RequestDenied` with no message, sent in a `Response` to the tab's redirect URI
/// over the login's binding (`isPostBinding`) with the tab's `RelayState`; an IdP-initiated login gets the error page
/// with `consentDenied` instead. The caller removes the tab afterwards (`removeTabIdInAuthenticationSession` in
/// `sendError`'s `finally`), so the page still carries the authentication session.
pub async fn consent_denied(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
) -> Result<Response, String> {
    if tab.note(SAML_IDP_INITIATED_LOGIN) == Some("true") {
        return Ok(crate::stack::debug_boxed(|| {
            browser::tab_error_page(
                request,
                realm,
                client,
                root_id,
                tab,
                headers,
                false,
                400,
                "consentDenied",
                &[],
            )
        })
        .await);
    }
    let post = tab.note(SAML_BINDING) == Some(POST_BINDING)
        || client_flag(client, "saml.force.post.binding");
    crate::stack::debug_boxed(|| {
        error_message(
            request,
            realm,
            client,
            &tab.redirect_uri,
            root_id,
            tab,
            tab.note(RELAY_STATE),
            post,
            STATUS_REQUEST_DENIED,
            None,
            headers,
            true,
            None,
        )
    })
    .await
}

/// `SamlProtocol.authenticated` when no name ID mapper or format gives a value: `samlErrorMessage` with
/// `InvalidNameIDPolicy` to the tab's redirect URI over the login's binding, after the user session was attached.
pub async fn invalid_name_id_policy(
    request: &Request,
    realm: &Realm,
    client: &Client,
    root_id: &str,
    tab: &AuthSession,
    headers: Headers,
) -> Result<Response, String> {
    let post = tab.note(SAML_BINDING) == Some(POST_BINDING)
        || client_flag(client, "saml.force.post.binding");
    // `samlErrorMessage(null, ...)`: no authentication session, so the page has no `checkAuthSession` script.
    let mut response = crate::stack::debug_boxed(|| {
        error_message(
            request,
            realm,
            client,
            &tab.redirect_uri,
            root_id,
            tab,
            tab.note(RELAY_STATE),
            post,
            STATUS_INVALID_NAME_ID_POLICY,
            None,
            headers,
            false,
            None,
        )
    })
    .await?;
    // The login form's POST: `BrowserHistoryHelper` adds its `history.replaceState` script to the page.
    if post && request.method == "POST" {
        let mut finished = tab.clone();
        finished.execution = None;
        let url = browser::action_url(request, realm, &finished, None, browser::AUTHENTICATE_PATH);
        let body = browser::with_history_replace(&String::from_utf8_lossy(&response.body), &url);
        for h in &mut response.headers {
            if h.0.eq_ignore_ascii_case("content-length") {
                h.1 = body.len().to_string();
            }
        }
        response.body = body.into_bytes();
    }
    Ok(response)
}

/// `JBossSAMLURIConstants.STATUS_INVALID_NAMEIDPOLICY`.
const STATUS_INVALID_NAME_ID_POLICY: &str =
    "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy";

/// `samlErrorMessage`: `SAML2ErrorResponseBuilder`'s `Response` (`Responder` with `status` as its second-level code) to
/// `redirect` over the POST or redirect binding, signed with the realm's key when the client requires the realm's
/// signature (the document over POST, the query over the redirect binding).
#[allow(clippy::too_many_arguments)]
async fn error_message(
    request: &Request,
    realm: &Realm,
    client: &Client,
    redirect: &str,
    root_id: &str,
    tab: &AuthSession,
    relay_state: Option<&str>,
    post: bool,
    status: &str,
    status_message: Option<&str>,
    headers: Headers,
    page_root: bool,
    message: Option<&str>,
) -> Result<Response, String> {
    use xml::el;
    let issuer = crate::oidc::verify::realm_url(request, realm);
    let document = el("samlp", "Response")
        .declare("samlp", xml::PROTOCOL_NS)
        .declare("saml", xml::ASSERTION_NS)
        .attr("Destination", redirect)
        .attr("ID", format!("ID_{}", crate::crypto::secure_uuid()))
        .attr("IssueInstant", instant(crate::clock::current_time_millis()))
        .attr("Version", "2.0")
        .child(el("saml", "Issuer").text(issuer))
        .child({
            let status = el("samlp", "Status").child(
                el("samlp", "StatusCode")
                    .attr("Value", "urn:oasis:names:tc:SAML:2.0:status:Responder")
                    .child(el("samlp", "StatusCode").attr("Value", status)),
            );
            match status_message {
                Some(message) => status.child(el("samlp", "StatusMessage").text(message)),
                None => status,
            }
        });
    if soap::active() {
        // The profile service's `buildErrorResponse`: the unsigned document in the SOAP body, the cookies set so far.
        let body = {
            let mut text = String::new();
            xml::write_saaj(&document, &mut text);
            text
        };
        let _ = (root_id, tab, post);
        return Ok(soap::error_message(realm, headers, &body));
    }
    let signing = idp_logout::Signing::of_error_response(client);
    let relay_state = relay_state.filter(|s| !s.is_empty());
    crate::stack::debug_boxed(|| {
        idp_logout::answer_document(
            request,
            realm,
            Some(client),
            tab,
            document,
            redirect,
            relay_state,
            post,
            signing.as_ref(),
            headers,
            // The authentication session still exists when the page is rendered (`checkAuthSession`), unless
            // `samlErrorMessage` was called without it.
            page_root.then_some(root_id),
            message,
        )
    })
    .await
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `XMLTimeUtil.getIssueInstant`: `yyyy-MM-dd'T'HH:mm:ss.SSS'Z'` of epoch milliseconds.
fn instant(millis: i64) -> String {
    let days = millis.div_euclid(86_400_000);
    let ms = millis.rem_euclid(86_400_000);
    // Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        ms / 3_600_000,
        ms / 60_000 % 60,
        ms / 1000 % 60,
        ms % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::Request;
    use crate::crypto::damaged;

    #[test]
    fn every_text_is_a_query_an_address_or_neither() {
        for text in damaged::variants("SAMLResponse=%2BaB%C3%A9&RelayState=r;SigAlg=s") {
            super::url_decode(&text);
            let request = Request {
                method: "GET".into(),
                target: format!("/p?{text}"),
                headers: Vec::new(),
                body: Vec::new(),
                peer: None,
                forwarded_for: None,
            };
            super::query(&request);
        }
        let here = "https://sso.example:443/realms/r?q=1#f";
        for text in damaged::variants(here) {
            super::destination_matches(&text, here);
            super::destination_matches(here, &text);
        }
    }

    #[test]
    fn instants_format_like_the_issue_instant() {
        assert_eq!(
            super::instant(1_794_268_483_577),
            "2026-11-09T23:54:43.577Z"
        );
        assert_eq!(super::instant(0), "1970-01-01T00:00:00.000Z");
    }

    /// `DestinationValidator`: the expected URI with its scheme's default port added or removed matches too.
    #[test]
    fn a_destination_may_leave_out_or_add_the_default_port() {
        use super::destination_matches as ok;
        assert!(ok(
            "http://h/realms/r/protocol/saml",
            "http://h/realms/r/protocol/saml"
        ));
        assert!(ok(
            "http://h/realms/r/protocol/saml",
            "http://h:80/realms/r/protocol/saml"
        ));
        assert!(ok(
            "https://h:443/realms/r/protocol/saml",
            "https://h/realms/r/protocol/saml"
        ));
        assert!(!ok(
            "http://h:8080/realms/r/protocol/saml",
            "http://h/realms/r/protocol/saml"
        ));
        assert!(!ok(
            "http://h/realms/r/protocol/saml",
            "http://h:123/realms/r/protocol/saml"
        ));
        assert!(!ok(
            "http://h/realms/r/protocol/saml",
            "https://h/realms/r/protocol/saml"
        ));
    }
}

/// `createAuthenticationSession`'s root session: the cookie's, else one with the id of the identity cookie's user
/// session (an existing root of that id reused), else a new one; a root this request makes gets its cookies.
async fn root_session(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
) -> Result<RootSession, String> {
    if let Some(root) =
        crate::stack::debug_boxed(|| crate::oidc::authorize::current_root(request, realm)).await?
    {
        return Ok(root);
    }
    let sso =
        crate::stack::debug_boxed(|| crate::oidc::identity::authenticate(request, realm, cookies))
            .await?;
    let root = match sso.map(|s| s.session.id) {
        Some(id) => match auth_session::root(realm, &id) {
            Some(root) => root,
            None => {
                let root = RootSession {
                    id,
                    realm_id: realm.id.clone(),
                    timestamp: crate::clock::current_time(),
                    tabs: Vec::new(),
                };
                auth_session::store(root.clone());
                root
            }
        },
        None => auth_session::create_root(realm),
    };
    let value =
        crate::stack::debug_boxed(|| auth_session::signed_cookie_value(realm, &root.id)).await?;
    cookies.set("AUTH_SESSION_ID", &value);
    cookies.set_with(
        "KC_AUTH_SESSION_HASH",
        &auth_session::id_hash(&root.id),
        Some(60),
        crate::oidc::cookies::Scope::FederationJs,
    );
    Ok(root)
}

/// The cookie authenticator of the browser flow at the SAML endpoint: with a valid identity cookie (and no
/// `ForceAuthn`), the SSO session's login answers with the response (`AuthenticationManager.finishedRequiredActions`).
/// The restart cookie is set first (`handleBrowserAuthenticationRequest`, not for a passive request). Required
/// actions and consent of an SSO login are not run here.
#[allow(clippy::too_many_arguments)]
async fn sso_login<'a>(
    request: &'a Request,
    realm: &Realm,
    client: &Client,
    root: &mut RootSession,
    tab: &AuthSession,
    cookies: &mut Cookies<'a>,
    headers: &mut Headers,
    event: &mut EventBuilder,
    passive: bool,
) -> Result<Option<Response>, String> {
    let flow = boxed(|| browser::browser_flow_for(realm, client)).await?;
    if !browser::cookie_enabled(&flow) {
        return Ok(None);
    }
    let state = crate::oidc::login_actions::required_actions::state(&root.id, &tab.tab_id);
    if state.note(FORCEAUTHN_NOTE) == Some("true") {
        return Ok(None);
    }
    let Some(sso) =
        crate::stack::debug_boxed(|| crate::oidc::identity::authenticate(request, realm, cookies))
            .await?
    else {
        return Ok(None);
    };
    if request.method != "POST" {
        headers.push("Cache-Control", NO_BACK_BUTTON);
    }
    if !passive {
        let restart =
            crate::stack::debug_boxed(|| auth_session::restart_cookie(realm, tab)).await?;
        cookies.set(crate::oidc::cookies::AUTH_RESTART, &restart);
    }
    root.tabs.push(tab.clone());
    auth_session::store(root.clone());
    let mut jar = Cookies::new(request, realm);
    std::mem::swap(&mut jar, cookies);
    let mut gathered = Headers::default();
    std::mem::swap(&mut gathered, headers);
    let authenticated = browser::Authenticated::Cookie {
        user: sso.user,
        session: Box::new(sso.session),
        state_checker: sso.state_checker,
    };
    crate::stack::debug_boxed(|| {
        browser::finish(
            request,
            realm,
            client,
            &root.id,
            tab,
            authenticated,
            jar,
            gathered,
            event,
            false,
        )
    })
    .await
    .map(Some)
}

/// `SamlService.getOrCreateLoginSessionForIdpInitiatedSso`: the root session (its cookies set on `cookies`) and a
/// new tab of `client` with the client's POST, management or redirect URL as its redirect URI, `None` when the client
/// has none of them (`getUrlAndBindingForIdpInitiatedSso`). `relay_state` `None` is the client's
/// `saml_idp_initiated_sso_relay_state`. Shared by `protocol/saml/clients/{name}` and the SAML broker endpoint's
/// `endpoint/clients/{name}` (`SAMLEndpoint.samlIdpInitiatedSSO`).
pub(crate) async fn idp_initiated_login_session(
    request: &Request,
    realm: &Realm,
    client: &Client,
    relay_state: Option<&str>,
    cookies: &mut Cookies<'_>,
) -> Result<Option<(RootSession, AuthSession)>, String> {
    // `getUrlAndBindingForIdpInitiatedSso`: the POST URL, the management URL (POST), the redirect URL.
    let attribute = |name: &str| {
        client
            .attribute(name)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    let management = client
        .columns
        .get("management_url")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let target = attribute("saml_assertion_consumer_url_post")
        .map(|u| (u, POST_BINDING))
        .or_else(|| management.map(|u| (u, POST_BINDING)))
        .or_else(|| {
            attribute("saml_assertion_consumer_url_redirect").map(|u| (u, REDIRECT_BINDING))
        });
    let Some((redirect, binding)) = target else {
        return Ok(None);
    };
    let relay_state = relay_state
        .map(str::to_owned)
        .or_else(|| {
            client
                .attribute("saml_idp_initiated_sso_relay_state")
                .map(str::to_owned)
        })
        .filter(|r| !r.trim().is_empty());
    let root = boxed(|| root_session(request, realm, cookies)).await?;
    let mut tab = AuthSession {
        tab_id: auth_session::new_tab_id(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: redirect.clone(),
        action: "AUTHENTICATE".into(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: auth_session::client_data(
            Some(&redirect),
            None,
            Some(binding),
            relay_state.as_deref(),
        ),
    };
    auth_session::set_context(&root, &tab);
    tab.set_note(SAML_BINDING, binding);
    tab.set_note(SAML_IDP_INITIATED_LOGIN, "true");
    if let Some(relay_state) = &relay_state {
        tab.set_note(RELAY_STATE, relay_state);
    }
    Ok(Some((root, tab)))
}

/// `SamlService.idpInitiatedSSO`: `GET {realm}/protocol/saml/clients/{name}`, the client whose
/// `saml_idp_initiated_sso_url_name` is `name` logged in without a request (the browser flow, or the SSO session).
async fn idp_initiated(request: &Request, realm_name: &str, sso_name: &str) -> Option<Response> {
    let realm = crate::realm::realm(realm_name)?;
    let relay_state = query(request).first("RelayState").map(str::to_owned);
    let mut event = EventBuilder::new(&realm, request);
    let answer = match boxed(|| {
        idp_initiated_in(
            request,
            &realm,
            sso_name,
            relay_state.as_deref(),
            &mut event,
        )
    })
    .await
    {
        Ok(response) => response,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            let mut page = crate::theme::resources::server_error(&realm, "unknown_error");
            page.headers
                .insert(0, ("Cache-Control", NO_BACK_BUTTON.to_owned()));
            page
        }
    };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

async fn idp_initiated_in(
    request: &Request,
    realm: &Realm,
    sso_name: &str,
    relay_state: Option<&str>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    event.event("LOGIN");
    let client = realm
        .clients
        .iter()
        .find(|c| c.attribute("saml_idp_initiated_sso_url_name") == Some(sso_name));
    let Some(client) = client else {
        event.error("client_not_found");
        return Ok(error_page(
            request,
            realm,
            None,
            false,
            "clientNotFoundMessage",
        ));
    };
    if !client.enabled {
        event.error("client_disabled");
        return Ok(error_page(
            request,
            realm,
            None,
            false,
            "clientDisabledMessage",
        ));
    }
    if client.protocol.as_deref() != Some("saml") {
        event.error("invalid_client");
        return Ok(error_page(
            request,
            realm,
            None,
            false,
            "Wrong client protocol.",
        ));
    }
    // `session.getContext().setClient(client)` (`SamlService.java:988`).
    crate::logging::mdc_request_put("clientId", Some(&client.client_id));
    event.client(Some(&client.client_id));
    let mut cookies = Cookies::new(request, realm);
    let mut headers = Headers::default();
    let Some((mut root, tab)) =
        boxed(|| idp_initiated_login_session(request, realm, client, relay_state, &mut cookies))
            .await?
    else {
        event.error("invalid_redirect_uri");
        return Ok(error_page(
            request,
            realm,
            None,
            false,
            "invalidRedirectUriMessage",
        ));
    };
    if let Some(response) = boxed(|| {
        sso_login(
            request,
            realm,
            client,
            &mut root,
            &tab,
            &mut cookies,
            &mut headers,
            event,
            false,
        )
    })
    .await?
    {
        return Ok(response);
    }
    headers.push("Cache-Control", NO_BACK_BUTTON);
    let restart = crate::stack::debug_boxed(|| auth_session::restart_cookie(realm, &tab)).await?;
    cookies.set(crate::oidc::cookies::AUTH_RESTART, &restart);
    boxed(|| first_form(request, realm, client, root, tab, cookies, headers, event)).await
}
