//! The authorization endpoint, `GET /realms/{realm}/protocol/openid-connect/auth` (`AuthorizationEndpoint.buildGet`)
//! for the authorization code flow: the realm and client checks (error pages), the redirect URI, response type and
//! scope checks (errors redirected to the client), the authentication session (`createAuthenticationSession`,
//! `updateAuthenticationSession`) and the browser flow: SSO by the identity cookie (a redirect with a code), else the
//! login form. A request without exactly one `client_id` is answered by `theme::resources`.
//!
//! `GET /realms/{realm}/protocol/openid-connect/registrations` (`AuthorizationEndpoint.register`) is the
//! same endpoint with the `REGISTER` action: registration allowed (or an organization invitation `token`), the same
//! checks and authentication session, then the registration flow's form ([`super::registration`]).

pub(crate) mod request_jwe;
pub(crate) mod response_jwe;

use super::auth_session::{self, AuthSession, RootSession};
use super::browser::{self, Authenticated, FormState, HeaderSet, Headers, NO_BACK_BUTTON};
use super::client_jws;
use super::cookies::{self, Cookies};
use super::event::{EventBuilder, details};
use crate::http1::{Request, Response};
use crate::main_plane::boxed;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::realm::model::Client;
use crate::theme::resources::error_page;

/// The request parameters (`MultivaluedMap.getFirst`).
struct Query(Vec<(String, String)>);

impl Query {
    fn parse(request: &Request) -> Query {
        let query = request.target.split_once('?').map_or("", |(_, q)| q);
        Query(
            query
                .split(crate::realm::http::QUERY_SEPARATORS)
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (
                        percent_decode(&k.replace('+', " ")),
                        percent_decode(&v.replace('+', " ")),
                    )
                })
                .collect(),
        )
    }

    fn first(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// `AuthzEndpointQueryStringParser.checkDuplicated` over every parameter `parseRequest` reads (each one except
    /// the known ones it leaves to other parsers): one with more than one value.
    fn duplicated(&self) -> bool {
        const UNREAD: [&str; 5] = [
            "request",
            "request_uri",
            "client_assertion_type",
            "client_assertion",
            "client_secret",
        ];
        self.0.iter().enumerate().any(|(i, (k, _))| {
            !UNREAD.contains(&k.as_str()) && self.0[i + 1..].iter().any(|(other, _)| other == k)
        })
    }
}

/// `AuthzEndpointRequestParser.parseRequest`: the known parameters read through `getAndValidateParameter`, in
/// order (`max_age` is read as an integer, without a length check; `client_id` already named the client).
const VALIDATED_PARAMS: [&str; 18] = [
    "response_type",
    "response_mode",
    "redirect_uri",
    "state",
    "scope",
    "login_hint",
    "prompt",
    "kc_idp_hint",
    "kc_action",
    "nonce",
    "claims",
    "acr_values",
    "display",
    "ui_locales",
    "code_challenge",
    "code_challenge_method",
    "dpop_jkt",
    "client_id",
];

/// `OIDCProviderConfig`: the OIDC login protocol factory's limits on the authorization request's known parameters.
struct ParamLimits {
    /// `req-params-default-max-size` (`DEFAULT_REQ_PARAMS_DEFAULT_MAX_SIZE`, 4000).
    default_max: usize,
    /// `req-params-max-size--<param>`, configured for a known parameter.
    per_param: Vec<(&'static str, usize)>,
    /// `add-req-params-fail-fast` (false).
    fail_fast: bool,
    /// `add-req-params-max-number` (`DEFAULT_ADDITIONAL_REQ_PARAMS_MAX_NUMBER`, 5).
    add_max_number: usize,
    /// `add-req-params-max-size` (`DEFAULT_ADDITIONAL_REQ_PARAMS_MAX_SIZE`, 2000).
    add_max_size: usize,
    /// `add-req-params-max-overall-size` (`DEFAULT_ADDITIONAL_REQ_PARAMS_MAX_OVERALL_SIZE`, `Integer.MAX_VALUE`).
    add_max_overall: usize,
}

static LIMITS: std::sync::OnceLock<ParamLimits> = std::sync::OnceLock::new();

/// The option `spi-login-protocol--openid-connect--<name>` (or its legacy single-dash spelling).
fn protocol_option(config: &crate::config::Config, name: &str) -> Option<String> {
    config
        .value(&format!("spi-login-protocol--openid-connect--{name}"))
        .or_else(|| config.value(&format!("spi-login-protocol-openid-connect-{name}")))
}

/// `OIDCProviderConfig(Config.Scope)`: the limits read once at startup (`Config.Scope.getInt`, `getBoolean`).
pub fn init(config: &crate::config::Config) {
    let int =
        |name: &str| protocol_option(config, name).and_then(|v| v.trim().parse::<usize>().ok());
    let per_param = VALIDATED_PARAMS
        .iter()
        .filter_map(|p| int(&format!("req-params-max-size--{p}")).map(|n| (*p, n)))
        .collect();
    let _ = LIMITS.set(ParamLimits {
        default_max: int("req-params-default-max-size").unwrap_or(4000),
        per_param,
        fail_fast: protocol_option(config, "add-req-params-fail-fast")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true")),
        add_max_number: int("add-req-params-max-number").unwrap_or(ADD_MAX_NUMBER),
        add_max_size: int("add-req-params-max-size").unwrap_or(ADD_MAX_SIZE),
        add_max_overall: int("add-req-params-max-overall-size").unwrap_or(ADD_MAX_OVERALL),
    });
}

/// `OIDCProviderConfig.getMaxLengthForTheParameter`: the configured value, else `DEFAULT_MAX_PARAMS_SIZES`
/// (`login_hint` 255), else the default maximum.
fn max_length(limits: Option<&ParamLimits>, name: &str) -> usize {
    if let Some(n) = limits.and_then(|l| l.per_param.iter().find(|(p, _)| *p == name)) {
        return n.1;
    }
    if name == "login_hint" {
        return 255;
    }
    limits.map_or(4000, |l| l.default_max)
}

/// `AuthzEndpointRequestParser.getAndValidateParameter` over the known parameters: a value longer than allowed
/// (Java `String.length`, UTF-16 units) is ignored with a WARN, or, with fail-fast, refuses the request (`Err` with
/// the parameter's name).
fn validate_lengths(query: Query) -> Result<Query, String> {
    let limits = LIMITS.get();
    validate_lengths_with(query, limits.is_some_and(|l| l.fail_fast))
}

/// `getAndValidateParameter` over a pushed request's or a request object's parameters: the over-long known ones
/// dropped, or with fail-fast the `ErrorResponseException` text `parseRequest` throws.
fn parse_params(params: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
    validate_lengths(Query(params.to_vec()))
        .map(|q| q.0)
        .map_err(|name| {
            format!(
                "org.keycloak.services.ErrorResponseException: The size of OIDC parameter '{name}' is longer than allowed."
            )
        })
}

/// `ParEndpointRequestParserProcessor.parseRequest` over the pushed form: the query-string parse (length limits),
/// the client's `request.object.required`, then a pushed `request` through `ParEndpointRequestObjectParser` (its
/// parameters replace the form's, absent ones included). The parameters the PAR endpoint checks and the processor's
/// exception text (`Err`, logged and answered by the caller), or `Ok(None)` for a request object whose encryption is
/// not ported.
pub(super) fn parse_pushed(
    realm: &Realm,
    client: &Client,
    form: &[(String, String)],
) -> Result<Option<Vec<(String, String)>>, String> {
    let parsed = parse_params(form)?;
    // The query-string parser's `extractAdditionalReqParams`, then the request-object parser's into the same map:
    // only their fail-fast exceptions matter here (the pushed form is stored as it came).
    let mut additional = AdditionalParams::new();
    extract_additional_from(form, &mut additional)?;
    let form = Query(form.to_vec());
    let request_param = form.first("request");
    if let Some(m) = request_object_required(client, request_param.is_some(), false) {
        return Err(format!("java.lang.RuntimeException: {m}"));
    }
    let Some(object) = request_param else {
        return Ok(Some(parsed));
    };
    let Some(claims) = request_object_params(realm, client, object)? else {
        return Ok(None);
    };
    let parsed = Query(parsed);
    let object = parse_params(&claims)?;
    replace_request_params(&parsed, object, parsed.first("client_id"))
        .and_then(|q| extract_additional_from(&claims, &mut additional).map(|()| Some(q.0)))
}

/// `ParEndpointRequestObjectParser.parseRequest` after the parse of `validated` (the query's or the pushed form's
/// parameters): the object's `client_id` must match, its `response_type` replaces the earlier one when present
/// (unchecked), and every other known parameter is the object's (`replaceIfNotNull` overridden to the new value,
/// absent included). Unknown parameters of `validated` stay.
fn replace_request_params(
    validated: &Query,
    object: Vec<(String, String)>,
    client_id: Option<&str>,
) -> Result<Query, String> {
    let object = Query(object);
    if let (Some(c), Some(own)) = (object.first("client_id"), client_id)
        && c != own
    {
        return Err(
            "java.lang.IllegalArgumentException: The client_id parameter doesn't match the one from OIDC 'request' or 'request_uri'"
                .into(),
        );
    }
    let known = |name: &str| VALIDATED_PARAMS.contains(&name) || name == "max_age";
    let mut params: Vec<(String, String)> = Vec::new();
    for name in VALIDATED_PARAMS.iter().copied().chain(["max_age"]) {
        let value = match name {
            "response_type" | "client_id" => object.first(name).or_else(|| validated.first(name)),
            _ => object.first(name),
        };
        if let Some(v) = value {
            params.push((name.to_owned(), v.to_owned()));
        }
    }
    params.extend(validated.0.iter().filter(|(k, _)| !known(k)).cloned());
    Ok(Query(params))
}

fn validate_lengths_with(query: Query, fail_fast: bool) -> Result<Query, String> {
    let limits = LIMITS.get();
    let mut dropped: Vec<&str> = Vec::new();
    for name in VALIDATED_PARAMS {
        let Some(value) = query.first(name) else {
            continue;
        };
        let length = value.encode_utf16().count();
        let max = max_length(limits, name);
        if length > max {
            parser_warn(&format!(
                "The size of OIDC parameter '{name}' size is longer ({length}) than allowed ({max}). {}",
                if fail_fast {
                    "Request not allowed."
                } else {
                    "Ignoring the parameter."
                }
            ));
            if fail_fast {
                return Err(name.to_owned());
            }
            dropped.push(name);
        }
    }
    if dropped.is_empty() {
        return Ok(query);
    }
    Ok(Query(
        query
            .0
            .into_iter()
            .filter(|(k, _)| !dropped.contains(&k.as_str()))
            .collect(),
    ))
}

fn parser_warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.protocol.oidc.endpoints.request.AuthzEndpointRequestParser",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// The parameters `AuthorizationEndpointRequest` keeps as client notes (`performActionOnParameters`), in order.
/// `AuthorizationEndpoint.LOGIN_SESSION_NOTE_ADDITIONAL_REQ_PARAMS_PREFIX`.
pub const ADDITIONAL_REQ_PARAMS_PREFIX: &str = "client_request_param_";

const ADD_MAX_NUMBER: usize = 5;
const ADD_MAX_SIZE: usize = 2000;
const ADD_MAX_OVERALL: usize = i32::MAX as usize;

/// `AuthzEndpointRequestParser.KNOWN_REQ_PARAMS`: never additional parameters (`display` is not among them).
const KNOWN_REQ_PARAMS: &[&str] = &[
    "client_id",
    "response_type",
    "response_mode",
    "redirect_uri",
    "state",
    "scope",
    "login_hint",
    "prompt",
    "kc_idp_hint",
    "kc_action",
    "nonce",
    "max_age",
    "ui_locales",
    "request",
    "request_uri",
    "claims",
    "acr_values",
    "code_challenge",
    "code_challenge_method",
    "dpop_jkt",
    "client_assertion_type",
    "client_assertion",
    "client_secret",
];

/// `AuthorizationEndpointRequest.additionalReqParams`: one map filled by every parser of a request in turn (the
/// query string's, then a request object's or a pushed request's), the later parser's value replacing an earlier one
/// of the same name. Kept in insertion order; the map's iteration order is not contract.
type AdditionalParams = Vec<(String, String)>;

/// `AuthzEndpointRequestParser.extractAdditionalReqParams` over one parser's parameters (`keySet`, each name once,
/// with its `getParameter` value), into the request's map. The parameters outside `KNOWN_REQ_PARAMS` with a non-blank
/// value, until one goes past a limit of the `login-protocol` `openid-connect` SPI (`add-req-params-max-number`,
/// counting the map's entries from earlier parsers; `-max-overall-size`, counting this parser's values only;
/// `-max-size`; lengths in UTF-16 units as `String.length`): that one ends the list, or with
/// `add-req-params-fail-fast` throws the `ErrorResponseException` whose text is the `Err`.
fn extract_additional<'a>(
    params: impl IntoIterator<Item = (&'a str, &'a str)>,
    out: &mut AdditionalParams,
) -> Result<(), String> {
    let limits = LIMITS.get();
    let fail_fast = limits.is_some_and(|l| l.fail_fast);
    let max_number = limits.map_or(ADD_MAX_NUMBER, |l| l.add_max_number);
    let max_size = limits.map_or(ADD_MAX_SIZE, |l| l.add_max_size);
    let max_overall = limits.map_or(ADD_MAX_OVERALL, |l| l.add_max_overall);
    let exceeded = |message: String| {
        if fail_fast {
            Err(format!(
                "org.keycloak.services.ErrorResponseException: {message}"
            ))
        } else {
            Ok(())
        }
    };
    let mut overall = 0usize;
    let mut seen: Vec<&str> = Vec::new();
    for (name, value) in params {
        // `keySet()`: each name once, read with `getParameter` (the first value).
        if seen.contains(&name) {
            continue;
        }
        seen.push(name);
        if KNOWN_REQ_PARAMS.contains(&name) || value.trim().is_empty() {
            continue;
        }
        let length = value.encode_utf16().count();
        if out.len() >= max_number {
            return exceeded(format!(
                "The maximum number of allowed parameters ({max_number}) is exceeded."
            ));
        }
        if length.saturating_add(overall) > max_overall {
            return exceeded(format!(
                "The OIDC additional parameter '{name}'s size ({length}) exceeds the maximum allowed size of all parameters ({max_overall})."
            ));
        }
        if length > max_size {
            return exceeded(format!(
                "The OIDC additional parameter '{name}'s size is longer ({length}) than allowed ({max_size})."
            ));
        }
        overall += length;
        match out.iter_mut().find(|(n, _)| n == name) {
            Some(entry) => value.clone_into(&mut entry.1),
            None => out.push((name.to_owned(), value.to_owned())),
        }
    }
    Ok(())
}

/// [`extract_additional`] over a parameter list (a query, a pushed form, a request object's claims).
fn extract_additional_from(
    params: &[(String, String)],
    out: &mut AdditionalParams,
) -> Result<(), String> {
    extract_additional(params.iter().map(|(k, v)| (k.as_str(), v.as_str())), out)
}

const NOTE_PARAMS: [&str; 11] = [
    "state",
    "scope",
    "login_hint",
    "prompt",
    "nonce",
    "response_mode",
    "code_challenge",
    "code_challenge_method",
    "acr_values",
    "claims",
    "dpop_jkt",
];

/// `AuthorizationEndpoint.Action`: what the endpoint does once the request checks out.
enum Action {
    /// `CODE`: the browser flow.
    Code,
    /// `REGISTER`: the registration flow (an organization invitation `token` checked already).
    Register,
    /// `FORGOT_CREDENTIALS`: the realm's reset-credentials flow.
    ForgotCredentials,
}

/// The answer for `GET /realms/{realm}/protocol/openid-connect/auth` with one `client_id` (or `registrations`), or
/// `None` for any other request.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    let (register, forgot) = match tail {
        "protocol/openid-connect/auth" | "protocol/openid-connect/auth/" => (false, false),
        "protocol/openid-connect/registrations" | "protocol/openid-connect/registrations/" => {
            (true, false)
        }
        "protocol/openid-connect/forgot-credentials"
        | "protocol/openid-connect/forgot-credentials/" => (false, true),
        _ => return None,
    };
    // `buildGet` reads the query parameters, `buildPost` the decoded form parameters (none unless the body is a form).
    let post = match request.method.as_str() {
        "GET" => false,
        "POST" => true,
        "PUT" | "DELETE" | "PATCH" => {
            let realm = crate::realm::realm(&percent_decode(name))?;
            return Some(crate::realm::http::json(
                Some(&realm),
                405,
                r#"{"error":"HTTP 405 Method Not Allowed"}"#,
            ));
        }
        _ => return None,
    };
    let realm = crate::realm::realm(&percent_decode(name))?;
    // `RealmsResource.resolveRealmAndUpdateSession`: a realm `frontendUrl` that does not build fails the resource.
    if let Some(e) = super::uri_failure(request, &realm) {
        super::log_uncaught(&e);
        return Some(crate::realm::http::json(
            Some(&realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        ));
    }
    let url_query = Query::parse(request);
    let query = if post {
        Query(super::form(request))
    } else {
        Query(url_query.0.clone())
    };
    let mut event = EventBuilder::new(&realm, request);
    let action = if register {
        // `registrations(@QueryParam("token"))`: the invitation token comes from the URL for both methods.
        match crate::stack::debug_boxed(|| {
            registration_action(request, &realm, &url_query, &mut event)
        })
        .await
        {
            Ok(Ok(action)) => action,
            Ok(Err(refused)) => {
                crate::stack::debug_boxed(|| event.flush()).await;
                return Some(refused);
            }
            Err(e) => {
                super::log_uncaught(&e);
                crate::stack::debug_boxed(|| event.flush()).await;
                return Some(crate::theme::resources::server_error(
                    &realm,
                    "unknown_error",
                ));
            }
        }
    } else if forgot {
        // `forgotCredentials()`: the `RESET_PASSWORD` event, and the realm must allow it, else the error page before
        // any session.
        event.event("RESET_PASSWORD");
        if !realm.column_bool("reset_password_allowed") {
            return Some(error_page(
                &realm,
                request,
                400,
                "resetCredentialNotAllowedMessage",
            ));
        }
        Action::ForgotCredentials
    } else {
        event.event("LOGIN");
        Action::Code
    };
    // `buildPost`'s form limits, after the `registrations` locator's checks.
    if post && let Some(refused) = super::form_refused(request, &realm) {
        return Some(refused);
    }
    if (post || register || forgot) && query.0.iter().filter(|(k, _)| k == "client_id").count() != 1
    {
        // `AuthorizationEndpointRequestParserProcessor.getClientId`: the WARN, the event's reason and error, and the
        // error page, after `register()`'s checks for `registrations` (a GET of `auth` without exactly one
        // `client_id` is answered by `theme::resources`).
        let reason = "Parameter 'client_id' not present or present multiple times in the HTTP request parameters";
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.protocol.oidc.endpoints.request.AuthorizationEndpointRequestParserProcessor",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 1,
            message: reason,
        });
        event.detail(details::REASON, Some(reason));
        let answer = page_error(
            request,
            &realm,
            &mut event,
            "invalid_request",
            400,
            "invalidRequestMessage",
        );
        crate::stack::debug_boxed(|| event.flush()).await;
        return Some(answer);
    }
    let answer =
        match crate::stack::debug_boxed(|| process(request, &realm, &query, &mut event, action))
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => return None,
            Err(e) => {
                super::log_uncaught(&e);
                crate::theme::resources::server_error(&realm, "unknown_error")
            }
        };
    crate::stack::debug_boxed(|| event.flush()).await;
    Some(answer)
}

/// `performActionOnParameters`' split of `kc_action`: without a `:` the whole value and no parameter; with one,
/// Java's `split(":")` (trailing empty strings dropped) and its first two strings, or the
/// `ArrayIndexOutOfBoundsException` its `splits[0]` / `splits[1]` throws when fewer remain.
fn kc_action_split(value: &str) -> Result<(&str, Option<&str>), String> {
    if !value.contains(':') {
        return Ok((value, None));
    }
    let mut splits: Vec<&str> = value.split(':').collect();
    while splits.last().is_some_and(|s| s.is_empty()) {
        splits.pop();
    }
    match splits.as_slice() {
        [action, parameter, ..] => Ok((action, Some(parameter))),
        _ => Err(format!(
            "java.lang.ArrayIndexOutOfBoundsException: Index {0} out of bounds for length {0}",
            splits.len()
        )),
    }
}

/// `ErrorPageException` before the authentication session exists: the event's error and the error page.
fn page_error(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
    error: &str,
    status: u16,
    message: &str,
) -> Response {
    event.error(error);
    error_page(realm, request, status, message)
}

/// [`page_error`] once the client is the context's (`session.getContext().setClient`).
#[allow(clippy::too_many_arguments)]
fn client_page_error(
    request: &Request,
    realm: &Realm,
    client: &Client,
    event: &mut EventBuilder,
    error: &str,
    status: u16,
    message: &str,
    parameters: &[&str],
) -> Response {
    event.error(error);
    crate::theme::resources::error_page_with(
        realm,
        request,
        Some(client),
        status,
        message,
        parameters,
    )
}

/// `OIDCResponseType.parse`: the space-separated types, or `None` for an unknown type, none, or `none` combined.
pub(super) fn parse_response_type(response_type: &str) -> Option<Vec<&str>> {
    let types: Vec<&str> = response_type.split(' ').filter(|t| !t.is_empty()).collect();
    let known = !types.is_empty()
        && types
            .iter()
            .all(|t| matches!(*t, "code" | "token" | "id_token" | "none"))
        && !(types.contains(&"none") && types.len() > 1);
    known.then_some(types)
}

/// `OIDCResponseType.parse`'s `IllegalArgumentException` message for a response type it refuses (`None`: an empty
/// one, whose exception carries no message).
pub(super) fn response_type_reason(response_type: &str) -> Option<&'static str> {
    let words: Vec<&str> = response_type.split(' ').filter(|t| !t.is_empty()).collect();
    if words
        .iter()
        .any(|t| !matches!(*t, "code" | "token" | "id_token" | "none"))
    {
        Some("Unsupported response_type")
    } else if words.len() > 1 {
        Some("'None' not allowed with some other response_type")
    } else {
        None
    }
}

/// `checkResponseType`'s flow checks: the reason a client may not use the response types (standard flow first, then
/// implicit), or `None`.
pub(super) fn flow_not_allowed(client: &Client, types: &[&str]) -> Option<&'static str> {
    let flag = |column: &str, default: bool| {
        client
            .columns
            .get(column)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(default)
    };
    let implicit = types.contains(&"token") || types.contains(&"id_token");
    if (types.contains(&"code") || types.contains(&"none")) && !flag("standard_flow_enabled", true)
    {
        return Some(
            "Client is not allowed to initiate browser login with given response_type. Standard flow is disabled for the client.",
        );
    }
    if implicit && !flag("implicit_flow_enabled", false) {
        return Some(
            "Client is not allowed to initiate browser login with given response_type. Implicit flow is disabled for the client.",
        );
    }
    None
}

/// `OIDCAdvancedConfigWrapper.getRequestObjectRequired`: the client's `request.object.required` refusing a request
/// without the request object it names (the exception message), or `None`.
pub(super) fn request_object_required(
    client: &Client,
    has_request: bool,
    has_request_uri: bool,
) -> Option<&'static str> {
    match client.attribute("request.object.required") {
        Some("request or request_uri") if !has_request && !has_request_uri => {
            Some("Client is required to use 'request' or 'request_uri' parameter.")
        }
        Some("request only") if !has_request => {
            Some("Client is required to use 'request' parameter.")
        }
        Some("request_uri only") if !has_request_uri => {
            Some("Client is required to use 'request_uri' parameter.")
        }
        _ => None,
    }
}

/// `AuthzEndpointRequestParser.parseRequest` over the query's parameters (`validated`) for a pushed request or a
/// request object (`second`, length-checked already): its `client_id` must match, a differing `response_type` sets
/// the invalid-request message, and each known parameter it holds replaces the query's (`replaceIfNotNull`). `Err`
/// is the exception `parseRequest` throws.
fn merge_request_params(
    validated: &Query,
    second: Vec<(String, String)>,
    client_id: &str,
) -> Result<(Query, Option<&'static str>), String> {
    let second_first = |name: &str| {
        second
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    if second_first("client_id").is_some_and(|c| c != client_id) {
        return Err(
            "java.lang.IllegalArgumentException: The client_id parameter doesn't match the one from OIDC 'request' or 'request_uri'"
                .into(),
        );
    }
    let mut invalid_message = None;
    if let (Some(q), Some(p)) = (
        validated.first("response_type"),
        second_first("response_type"),
    ) && q != p
    {
        invalid_message = Some("Parameter response_type does not match");
    }
    let mut params: Vec<(String, String)> = Vec::new();
    for name in VALIDATED_PARAMS.iter().copied().chain(["max_age"]) {
        if let Some(v) = second_first(name).or_else(|| validated.first(name)) {
            params.push((name.to_owned(), v.to_owned()));
        }
    }
    params.extend(
        validated
            .0
            .iter()
            .filter(|(k, _)| !params.iter().any(|(n, _)| n == k))
            .cloned()
            .collect::<Vec<_>>(),
    );
    Ok((Query(params), invalid_message))
}

/// `new AuthzEndpointRequestObjectParser(session, requestObject, client)`: `decodeClientJWT` with the request-object
/// validator. A JWE (a header with `enc`) is checked against the client's `request.object.encryption.alg` and
/// `request.object.encryption.enc`, decrypted with the realm's encryption key ([`request_jwe`]), and its
/// content taken as a nested JWS when it parses as one (validated and verified as below; any exception there falls
/// back to reading the content as JSON), else as the JSON claims, which a client with a
/// `request.object.signature.alg` other than `none` may not send. A JWS has an algorithm in the header, the client's
/// `request.object.signature.alg` if set, the signature verified with the client's secret (HMAC) or keys (`none`
/// taken unverified). No `request_uri` claim. The claims as parameters (`getParameter`: a value node's text, anything
/// else its JSON), `Ok(None)` for an encryption not ported, or the exception's text.
fn request_object_params(
    realm: &Realm,
    client: &Client,
    object: &str,
) -> Result<Option<Vec<(String, String)>>, String> {
    Ok(request_object_claims(realm, client, object)?.map(|(claims, _)| claim_params(&claims)))
}

/// [`request_object_params`] with the claims as parsed (`AUTHZ_REQUEST_OBJECT`) and whether the object was a JWE
/// (`AUTHZ_REQUEST_OBJECT_ENCRYPTED`), the client-policy executors' view of it.
fn request_object_claims(
    realm: &Realm,
    client: &Client,
    object: &str,
) -> Result<Option<(serde_json::Map<String, serde_json::Value>, bool)>, String> {
    use serde_json::Value;
    let header = jose_header(object)?;
    let claims = if header.get("enc").is_some() {
        // The validator's JWE branch.
        let raw_alg = header.get("alg").and_then(Value::as_str);
        if client
            .attribute("request.object.encryption.alg")
            .is_some_and(|requested| Some(requested) != raw_alg)
        {
            return Err("java.lang.RuntimeException: Request object encrypted with different algorithm than client requested algorithm".into());
        }
        if client
            .attribute("request.object.encryption.enc")
            .is_some_and(|requested| Some(requested) != header.get("enc").and_then(Value::as_str))
        {
            return Err("java.lang.RuntimeException: Request object content encrypted with different algorithm than client requested algorithm".into());
        }
        let content = match request_jwe::decrypt(realm, object, &header)? {
            request_jwe::Decrypted::Content(c) => c,
            request_jwe::Decrypted::NotPorted => return Ok(None),
        };
        // `JOSEParser.parse(new String(content))`: a nested JWS is validated and verified; any exception falls
        // through to the content as JSON.
        let nested = String::from_utf8_lossy(&content).into_owned();
        let as_jws = jose_header(&nested)
            .ok()
            .filter(|h| h.get("enc").is_none())
            .and_then(|_| client_jws::Jws::parse(&nested).ok())
            .and_then(|jws| validate_jws(client, &jws).ok().map(|()| jws));
        match as_jws {
            Some(jws) => verify_jws(&realm.id, client, &jws),
            // `rejectUnsignedContentIfSignatureRequired` (Keycloak 26.8.4): `none` asks for no signature.
            None if client
                .attribute("request.object.signature.alg")
                .is_some_and(|requested| requested != "none") =>
            {
                return Err("java.lang.RuntimeException: Request object signature algorithm is required but decrypted JWE content is not a signed JWS".into());
            }
            None => match serde_json::from_slice::<Value>(&content) {
                Ok(Value::Object(m)) => Some(m),
                // `readValue(content, JsonNode.class)` of another node: no field is found in it.
                Ok(_) => Some(serde_json::Map::new()),
                Err(_) => {
                    return Err("java.lang.RuntimeException: Failed to deserialize JWT".into());
                }
            },
        }
    } else {
        let jws = client_jws::Jws::parse(object)
            .map_err(|_| "java.lang.RuntimeException: Failed to build JWS")?;
        validate_jws(client, &jws)?;
        verify_jws(&realm.id, client, &jws)
    };
    let claims = claims
        .ok_or("java.lang.RuntimeException: Failed to verify signature on 'request' object")?;
    if claims.contains_key("request_uri") {
        return Err("java.lang.RuntimeException: The request_uri claim should not be set in the request object".into());
    }
    Ok(Some((claims, header.get("enc").is_some())))
}

/// `SecureParContentsExecutor.getParRetrievedRequestParameters`, the part read from the pushed request object: the
/// names `AuthzEndpointRequestObjectParser.parseRequest` leaves in the parsed request (the parameters
/// `performActionOnParameters` and `client_id`, `response_type`, `redirect_uri`, `max_age` and `ui_locales` names
/// present in the object, `kc_action_parameter` when `kc_action` carries one, the other claims whose text is not
/// blank). `Ok(None)` for an encryption not ported, or the parser's exception text.
pub(crate) fn par_object_names(
    realm: &Realm,
    client: &Client,
    object: &str,
) -> Result<Option<Vec<String>>, String> {
    const KNOWN: &[&str] = &[
        "kc_idp_hint",
        "kc_action",
        "display",
        "acr_values",
        "claims",
        "code_challenge_method",
        "code_challenge",
        "login_hint",
        "nonce",
        "prompt",
        "response_mode",
        "scope",
        "state",
        "dpop_jkt",
        "client_id",
        "response_type",
        "redirect_uri",
        "max_age",
        "ui_locales",
    ];
    // `KNOWN_REQ_PARAMS` that are not additional parameters either.
    const NOT_ADDITIONAL: &[&str] = &[
        "request",
        "request_uri",
        "client_assertion_type",
        "client_assertion",
        "client_secret",
    ];
    let Some((claims, _)) = request_object_claims(realm, client, object)? else {
        return Ok(None);
    };
    let params = claim_params(&claims);
    let mut names = Vec::new();
    for (k, v) in &params {
        if KNOWN.contains(&k.as_str()) {
            names.push(k.clone());
            if k == "kc_action" && v.contains(':') {
                names.push("kc_action_parameter".to_owned());
            }
        } else if !NOT_ADDITIONAL.contains(&k.as_str()) && !v.trim().is_empty() {
            names.push(k.clone());
        }
    }
    Ok(Some(names))
}

/// The claims as parameters (`getParameter`: a value node's text, anything else its JSON).
fn claim_params(claims: &serde_json::Map<String, serde_json::Value>) -> Vec<(String, String)> {
    use serde_json::Value;
    claims
        .iter()
        .map(|(k, v)| {
            let text = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            (k.clone(), text)
        })
        .collect()
}

/// `JOSEParser.parse`'s header: the first part as JSON.
fn jose_header(object: &str) -> Result<serde_json::Value, String> {
    let header = object.split('.').next().unwrap_or_default();
    client_jws::java_b64url_decode(header)
        .ok()
        .and_then(|h| serde_json::from_slice(&h).ok())
        .ok_or_else(|| "java.lang.RuntimeException: Failed to parse JWT header".into())
}

/// The request-object validator's JWS branch: an algorithm in the header, the client's
/// `request.object.signature.alg` if set.
fn validate_jws(client: &Client, jws: &client_jws::Jws) -> Result<(), String> {
    let Some(alg) = jws.alg.as_deref() else {
        return Err(
            "java.lang.RuntimeException: Request object signed algorithm not specified".into(),
        );
    };
    if client
        .attribute("request.object.signature.alg")
        .is_some_and(|requested| requested != alg)
    {
        return Err("java.lang.RuntimeException: Request object signed with different algorithm than client requested algorithm".into());
    }
    Ok(())
}

/// `verifyJWS`: the content's JSON object when the signature verifies (`none` unverified), else `None`.
fn verify_jws(
    realm_id: &str,
    client: &Client,
    jws: &client_jws::Jws,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let alg = jws.alg.as_deref().unwrap_or_default();
    let verified = match client_jws::verifier_kind(alg) {
        Some(false) => client
            .secret
            .as_deref()
            .is_some_and(|secret| client_jws::verify_hmac(secret, alg, jws)),
        Some(true) => {
            client_jws::client_public_key(realm_id, client, jws.kid.as_deref(), Some(alg))
                .ok()
                .flatten()
                .is_some_and(|key| client_jws::verify_asymmetric(&key, alg, jws))
        }
        None => alg == "none",
    };
    verified
        .then(|| serde_json::from_slice::<serde_json::Value>(&jws.content).ok())
        .flatten()
        .and_then(|v| match v {
            serde_json::Value::Object(m) => Some(m),
            _ => None,
        })
}

/// `ServicesLogger.invalidRequest` (KC-SERVICES0097, WARN) for the exception `parseRequest` caught.
pub(super) fn log_invalid_request(exception: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!("KC-SERVICES0097: Invalid request: {exception}"),
    });
}

/// `OIDCResponseMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResponseMode {
    Query,
    Jwt,
    Fragment,
    FormPost,
    QueryJwt,
    FragmentJwt,
    FormPostJwt,
}

impl ResponseMode {
    const ALL: [(&'static str, ResponseMode); 7] = [
        ("query", ResponseMode::Query),
        ("jwt", ResponseMode::Jwt),
        ("fragment", ResponseMode::Fragment),
        ("form_post", ResponseMode::FormPost),
        ("query.jwt", ResponseMode::QueryJwt),
        ("fragment.jwt", ResponseMode::FragmentJwt),
        ("form_post.jwt", ResponseMode::FormPostJwt),
    ];

    /// `OIDCResponseMode.parse`: the default for the response type (fragment for implicit or hybrid), `jwt` as the
    /// type's JARM default, else the value itself (`Err` for an unknown one).
    pub(super) fn parse(mode: Option<&str>, types: &[&str]) -> Result<ResponseMode, ()> {
        let implicit = implicit_or_hybrid(types);
        match mode {
            None if implicit => Ok(ResponseMode::Fragment),
            None => Ok(ResponseMode::Query),
            Some("jwt") if implicit => Ok(ResponseMode::FragmentJwt),
            Some("jwt") => Ok(ResponseMode::QueryJwt),
            Some(v) => Self::ALL
                .iter()
                .find(|(name, _)| *name == v)
                .map(|(_, m)| *m)
                .ok_or(()),
        }
    }

    /// `OIDCResponseMode.parseWhenInvalidResponseType`: `query` for none or an unknown value.
    fn when_invalid_type(mode: Option<&str>) -> ResponseMode {
        match mode {
            Some("jwt") => ResponseMode::QueryJwt,
            Some(v) => Self::ALL
                .iter()
                .find(|(name, _)| *name == v)
                .map_or(ResponseMode::Query, |(_, m)| *m),
            None => ResponseMode::Query,
        }
    }

    /// `toString().toLowerCase()`, the event's `response_mode` detail.
    pub(super) fn detail(self) -> &'static str {
        match self {
            ResponseMode::Query => "query",
            ResponseMode::Jwt => "jwt",
            ResponseMode::Fragment => "fragment",
            ResponseMode::FormPost => "form_post",
            ResponseMode::QueryJwt => "query_jwt",
            ResponseMode::FragmentJwt => "fragment_jwt",
            ResponseMode::FormPostJwt => "form_post_jwt",
        }
    }
}

/// `OIDCResponseType.isImplicitOrHybridFlow`.
pub(super) fn implicit_or_hybrid(types: &[&str]) -> bool {
    types.contains(&"token") || types.contains(&"id_token")
}

/// `checkResponseType`'s response-mode part: the parsed mode (the event's `response_mode` detail set), or the mode the
/// error is answered in with its description (an unknown mode, `query` for an implicit or hybrid flow, `query.jwt`
/// for one without an encrypted authorization response).
pub(super) fn response_mode_check(
    client: &Client,
    types: &[&str],
    raw: Option<&str>,
    event: &mut EventBuilder,
) -> Result<ResponseMode, (ResponseMode, &'static str)> {
    let Ok(mode) = ResponseMode::parse(raw, types) else {
        return Err((ResponseMode::Query, "Invalid parameter: response_mode"));
    };
    event.detail("response_mode", Some(mode.detail()));
    let implicit = implicit_or_hybrid(types);
    if implicit && mode == ResponseMode::Query {
        return Err((
            ResponseMode::Query,
            "Response_mode 'query' not allowed for implicit or hybrid flow",
        ));
    }
    let encrypted = |name: &str| client.attribute(name).is_some_and(|v| !v.trim().is_empty());
    if implicit
        && mode == ResponseMode::QueryJwt
        && !(encrypted("authorization.encrypted.response.alg")
            && encrypted("authorization.encrypted.response.enc"))
    {
        return Err((
            mode,
            "Response_mode 'query.jwt' is allowed only when the authorization response token is encrypted",
        ));
    }
    Ok(mode)
}

/// `checkOIDCParams`: an ID token needs a `nonce`, except for a pure OAuth2 `token` request.
pub(super) fn oidc_params_refusal(
    types: &[&str],
    oidc: bool,
    nonce: Option<&str>,
) -> Option<&'static str> {
    if !oidc && types == ["token"] {
        return None;
    }
    (types.contains(&"id_token") && nonce.is_none()).then_some("Missing parameter: nonce")
}

/// `checkPKCEParams` (RFC 7636 section 4): not for an implicit flow; with the client's `pkce.code.challenge.method`
/// the method must be it and the challenge valid, else a method needs a challenge, a challenge's method must be
/// `plain` or `S256` and the challenge valid.
pub(super) fn pkce_refusal(
    client: &Client,
    types: &[&str],
    challenge: Option<&str>,
    method: Option<&str>,
) -> Option<&'static str> {
    // `isImplicitFlow`: an ID token or access token without a code.
    if implicit_or_hybrid(types) && !types.contains(&"code") {
        return None;
    }
    // `isValidPkceCodeChallenge`: 43 to 128 characters of `[0-9a-zA-Z\-.~_]`.
    let valid = |c: &str| {
        let n = c.encode_utf16().count();
        (43..=128).contains(&n)
            && c.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '~' | '_'))
    };
    match client
        .attribute("pkce.code.challenge.method")
        .filter(|m| !m.is_empty())
    {
        Some(enforced) => {
            let Some(method) = method else {
                return Some("Missing parameter: code_challenge_method");
            };
            if method != enforced {
                return Some(
                    "Invalid parameter: code challenge method is not matching the configured one",
                );
            }
            let Some(challenge) = challenge else {
                return Some("Missing parameter: code_challenge");
            };
            (!valid(challenge)).then_some("Invalid parameter: code_challenge")
        }
        None => {
            let Some(challenge) = challenge else {
                return method.map(|_| "Missing parameter: code_challenge");
            };
            if method.is_some_and(|m| m != "S256" && m != "plain") {
                return Some("Invalid parameter: code_challenge_method");
            }
            (!valid(challenge)).then_some("Invalid parameter: code_challenge")
        }
    }
}

/// `redirectErrorToClient`: the error (and description) with the state and the issuer (unless the client excludes
/// it), in the response mode (a JWT mode's response encrypted for a client that asks for it). An encryption failure
/// is the error handler's 500.
#[allow(clippy::too_many_arguments)]
pub(super) fn redirect_error_in(
    request: &Request,
    realm: &Realm,
    client: &Client,
    redirect_uri: &str,
    mode: ResponseMode,
    error: &str,
    description: Option<&str>,
    state: Option<&str>,
) -> Option<Response> {
    let issuer = super::verify::realm_url(request, realm);
    let mut params: Vec<(&str, &str)> = vec![("error", error)];
    if let Some(d) = description {
        params.push(("error_description", d));
    }
    if let Some(s) = state {
        params.push(("state", s));
    }
    if !excludes(client, EXCLUDE_ISSUER) {
        params.push(("iss", &issuer));
    }
    let mut headers = Headers::default();
    headers.push("Cache-Control", NO_BACK_BUTTON);
    auth_response(
        request,
        realm,
        client,
        redirect_uri,
        mode,
        &params,
        &issuer,
        None,
        headers,
    )
    .unwrap_or_else(|e| {
        super::log_uncaught(&e);
        Some(crate::theme::resources::server_error(
            realm,
            "unknown_error",
        ))
    })
}

/// `OIDCAdvancedConfigWrapper.isExcludeSessionStateFromAuthResponse`.
pub(super) const EXCLUDE_SESSION_STATE: &str = "exclude.session.state.from.auth.response";
/// `OIDCAdvancedConfigWrapper.isExcludeIssuerFromAuthResponse`.
pub(super) const EXCLUDE_ISSUER: &str = "exclude.issuer.from.auth.response";

/// A boolean client attribute that is `true`.
pub(super) fn excludes(client: &Client, attribute: &str) -> bool {
    client
        .attribute(attribute)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `OIDCRedirectUriBuilder.fromUri(redirectUri, responseMode, ...).build()`: the parameters in the query, the fragment
/// or a `form_post` page, or as the claims of the authorization response JWT (`JWTRedirectUriBuilder`: `iss`, `aud`,
/// `exp` and the parameters; `scope` for a `token` response) carried as `response` in the JWT mode's way. `issuer` is
/// the JWT's `iss` (the client session's `iss` note, else the request's realm URL); `token_scope` the client
/// session's `scope` note when its response type is exactly `token`. The JWT is encrypted for a client that asks for
/// it ([`response_jwe`]); `Err` is the exception that encryption throws. Never `Ok(None)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn auth_response(
    request: &Request,
    realm: &Realm,
    client: &Client,
    redirect_uri: &str,
    mode: ResponseMode,
    params: &[(&str, &str)],
    issuer: &str,
    token_scope: Option<&str>,
    headers: Headers,
) -> Result<Option<Response>, String> {
    let jwt_mode = matches!(
        mode,
        ResponseMode::QueryJwt | ResponseMode::FragmentJwt | ResponseMode::FormPostJwt
    );
    let response_jwt;
    let jwt_params: [(&str, &str); 1];
    let params = if jwt_mode {
        // `session.tokens().encodeAndEncrypt(responseJWT)`.
        response_jwt = response_jwe::encode_and_encrypt(
            &realm.id,
            client,
            authorization_response_jwt(realm, client, params, issuer, token_scope)?,
        )?;
        jwt_params = [("response", response_jwt.as_str())];
        &jwt_params[..]
    } else {
        params
    };
    Ok(Some(match mode {
        ResponseMode::FormPost | ResponseMode::FormPostJwt => {
            // The form's action, without the answer's parameters either.
            let action = browser::redirect_with(redirect_uri, false, &[]);
            form_post_page(realm, &action, params, headers)
        }
        ResponseMode::Fragment | ResponseMode::FragmentJwt => {
            // `encodedFragment`: the JWT takes the place of the redirect URI's own fragment.
            let redirect_uri = match redirect_uri.split_once('#') {
                Some((rest, _)) if jwt_mode => rest,
                _ => redirect_uri,
            };
            let location = browser::redirect_with(redirect_uri, true, params);
            headers.redirect(realm, &absolute_location(request, &location), request)
        }
        // `jwt` is resolved to `query.jwt` or `fragment.jwt` by `OIDCResponseMode.parse`.
        ResponseMode::Query | ResponseMode::QueryJwt | ResponseMode::Jwt => {
            let location = browser::redirect_with(redirect_uri, false, params);
            headers.redirect(realm, &absolute_location(request, &location), request)
        }
    }))
}

/// `Response.status(302).location(URI)` under RESTEasy Reactive (`ResponseBuilderImpl.location`): a URI without a
/// scheme (a client's relative redirect URI, `/admin/master/console` of `security-admin-console`) is resolved
/// against the request's scheme and host after proxy headers and the deployment root (`http-relative-path`), so a
/// `Forwarded` host and proto reach the `Location` (oracle). An absolute URI is kept as it is.
fn absolute_location(request: &Request, uri: &str) -> String {
    if has_scheme(uri) {
        return uri.to_owned();
    }
    let slash = if uri.starts_with('/') { "" } else { "/" };
    format!("{}{slash}{uri}", crate::hostname::request_origin(request))
}

/// `URI.isAbsolute`: a scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`) before the first `:`, which comes before
/// any `/`, `?` or `#`.
fn has_scheme(uri: &str) -> bool {
    let Some(colon) = uri.find(':') else {
        return false;
    };
    let scheme = &uri[..colon];
    scheme
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// `JWTRedirectUriBuilder.build`'s `AuthorizationResponseToken`: `exp` (now plus the access code lifespan), `iss`,
/// `aud` (the client), then the parameters as other claims (an `iss` parameter is written again, as Jackson writes
/// the field and the other claim), signed with the client's `authorization.signed.response.alg` or the realm's
/// default (`TokenCategory.AUTHORIZATION_RESPONSE`).
fn authorization_response_jwt(
    realm: &Realm,
    client: &Client,
    params: &[(&str, &str)],
    issuer: &str,
    token_scope: Option<&str>,
) -> Result<String, String> {
    let q = crate::json::json_string;
    let exp = crate::clock::current_time() + realm.column_i64("access_code_lifespan");
    let mut payload = format!(
        r#"{{"exp":{exp},"iss":{},"aud":{}"#,
        q(issuer),
        q(&client.client_id)
    );
    let mut claims: Vec<(&str, &str)> = params.to_vec();
    if let Some(scope) = token_scope {
        claims.push(("scope", scope));
    }
    for (k, v) in claims {
        payload.push_str(&format!(",{}:{}", q(k), q(v)));
    }
    payload.push('}');
    let alg =
        super::password::signature_algorithm(realm, client, "authorization.signed.response.alg");
    super::password::sign(realm, &alg, "JWT", &payload)
}

/// `FormPostRedirectUriBuilder.build`: the auto-submitting form (`200`, `text/html`) after the gathered headers, with
/// the HTML security headers.
fn form_post_page(
    realm: &Realm,
    redirect_uri: &str,
    params: &[(&str, &str)],
    headers: Headers,
) -> Response {
    let mut html = String::from(
        "<HTML>  <HEAD>    <TITLE>OIDC Form_Post Response</TITLE>  </HEAD>  <BODY Onload=\"document.forms[0].submit()\">",
    );
    html.push_str(&format!(
        "    <FORM METHOD=\"POST\" ACTION=\"{}\">",
        escape_attribute(redirect_uri)
    ));
    for (name, value) in params {
        html.push_str(&format!(
            "  <INPUT TYPE=\"HIDDEN\" NAME=\"{name}\" VALUE=\"{}\" />",
            escape_attribute(value)
        ));
    }
    html.push_str("      <NOSCRIPT>        <P>JavaScript is disabled. We strongly recommend to enable it. Click the button below to continue .</P>        <INPUT name=\"continue\" TYPE=\"SUBMIT\" VALUE=\"CONTINUE\" />      </NOSCRIPT>    </FORM>  </BODY></HTML>");
    let mut sorted =
        crate::realm::http::html_security_headers(Response::new(200), Some(realm)).headers;
    sorted.push(("Content-Type", "text/html".to_owned()));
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

/// `HtmlUtils.escapeAttribute`.
pub(crate) fn escape_attribute(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '&' => out.push_str("&amp;"),
            c => out.push(c),
        }
    }
    out
}

/// `DefaultSecurityHeadersProvider.addHeaders`: a response without a media type (a redirect) gets the set its
/// request's media type chooses (REST for JSON or XML, HTML for a form).
pub(super) fn form_request(request: &Request) -> HeaderSet<'_> {
    HeaderSet::Request(request)
}

/// `RedirectUtils.verifyRedirectUri(session, redirectUri, client, requireRedirectUri)`: without a parameter, the
/// client's only redirect URI when it has exactly one without a wildcard and the request is not OpenID Connect.
pub(super) fn verify_redirect(
    request: &Request,
    realm: &Realm,
    client: &Client,
    param: Option<&str>,
    oidc: bool,
) -> Option<String> {
    match param {
        Some(uri) => crate::admin::redirect_uri::verify(request, realm, client, uri),
        None if oidc => None,
        // `getSingleValidRedirectUri`: the only valid redirect, cut at its `/*`, taken as it is.
        None => match client.redirect_uris.as_slice() {
            [only] if only == "urn:ietf:wg:oauth:2.0:oob" => {
                crate::admin::redirect_uri::verify(request, realm, client, only)
            }
            [only] => Some(match only.find("/*") {
                Some(i) => only[..i].to_owned(),
                None => only.clone(),
            }),
            _ => None,
        },
    }
}

/// `AuthorizationEndpoint.register(token)`: the `REGISTER` event, the invitation `token` checked
/// (`preHandleActionToken`, which sets the organization), and registration allowed (`Organizations
/// .isRegistrationAllowed`: an organization, or the realm's setting), else the error page before any session.
async fn registration_action(
    request: &Request,
    realm: &Realm,
    query: &Query,
    event: &mut EventBuilder,
) -> Result<Result<Action, Response>, String> {
    event.event("REGISTER");
    let mut organization = false;
    if let Some(token) = query.first("token") {
        match crate::stack::debug_boxed(|| {
            super::action_token::pre_handle(request, realm, event, token, None)
        })
        .await?
        {
            Ok(_) => organization = true,
            Err(refused) => return Ok(Err(refused)),
        }
    }
    if !organization && !realm.registration_allowed {
        return Ok(Err(error_page(
            realm,
            request,
            400,
            "registrationNotAllowedMessage",
        )));
    }
    Ok(Ok(Action::Register))
}

/// `updateAuthenticationSession`'s ACR part: the essential `acr` values of the `claims` parameter (checked against the
/// client's minimum, and forcing the level), else the requested or default ones, mapped to levels; the lowest is the
/// `requested-level-of-authentication` note. `Err` for an essential value below the minimum or not a level.
fn requested_level_of_authentication(
    realm: &Realm,
    client: &Client,
    tab: &mut AuthSession,
    query: &Query,
) -> Result<(), ()> {
    use super::acr;
    let map = acr::loa_map(client, realm);
    let claims = query.first("claims");
    let mut values = acr::required_values(claims);
    let essential = !values.is_empty();
    if essential {
        if acr::enforce_minimum(values.clone(), client, realm) != values {
            log_acr(
                crate::logging::Level::Error,
                "Requested essential acr value list contains values lower than the client minimum. Please doublecheck the client configuration or correct ACR passed in the 'claims' parameter.",
            );
            return Err(());
        }
        tab.set_note(acr::FORCE_LEVEL_OF_AUTHENTICATION, "true");
    } else {
        values = acr::values(claims, query.first("acr_values"), client, realm);
    }
    let mut lowest: Option<i64> = None;
    for value in &values {
        let level = match map.iter().find(|(k, _)| k == value) {
            Some((_, level)) => *level,
            None => match value.parse::<i64>() {
                Ok(level) => level,
                Err(_) if essential => {
                    log_acr(
                        crate::logging::Level::Error,
                        &format!(
                            "Requested essential acr value '{value}' is not a number and it is not mapped in the ACR-To-Loa mappings of realm or client. Please doublecheck ACR-to-LOA mapping or correct ACR passed in the 'claims' parameter."
                        ),
                    );
                    return Err(());
                }
                Err(_) => {
                    log_acr(
                        crate::logging::Level::Warn,
                        &format!(
                            "Requested acr value '{value}' is not a number and it is not mapped in the ACR-To-Loa mappings of realm or client. Please doublecheck ACR-to-LOA mapping or correct used ACR."
                        ),
                    );
                    acr::MINIMUM_LOA
                }
            },
        };
        lowest = Some(lowest.map_or(level, |l| l.min(level)));
    }
    if let Some(level) = lowest {
        tab.set_note(acr::REQUESTED_LEVEL_OF_AUTHENTICATION, &level.to_string());
    }
    Ok(())
}

/// `AuthorizationEndpoint`'s `logger.errorf`/`warnf` about a requested acr value (`AuthorizationEndpoint.java:355,371,376`).
fn log_acr(level: crate::logging::Level, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category: "org.keycloak.protocol.oidc.endpoints.AuthorizationEndpoint",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

async fn process(
    request: &Request,
    realm: &Realm,
    query: &Query,
    event: &mut EventBuilder,
    action: Action,
) -> Result<Option<Response>, String> {
    let Some(client_id) = query.first("client_id") else {
        return Ok(None);
    };
    // `checkSsl`, `checkRealm`.
    if super::ssl_required(realm, request) {
        return Ok(Some(page_error(
            request,
            realm,
            event,
            "ssl_required",
            400,
            "httpsRequiredMessage",
        )));
    }
    if !realm.column_bool("enabled") {
        return Ok(Some(page_error(
            request,
            realm,
            event,
            "realm_disabled",
            403,
            "realmNotEnabledMessage",
        )));
    }
    // `triggerOnEvent(new PreAuthorizationRequestContext(clientId, params))`: before `checkClient`, over the client
    // looked up by id (the conditions vote on it; none when unknown). A refusal is the error page with the policy's
    // detail.
    if crate::realm::client_policies::has_enabled_policies(realm) {
        use crate::realm::client_policies::{ClientFacts, Event, PreAuthFacts, Refusal, Trigger};
        let found = realm.any_client_by_client_id(client_id);
        let facts = found.map(|c| ClientFacts::of(realm, c));
        let mut trigger = Trigger::new(Event::PreAuthorizationRequest);
        trigger.client = facts.as_ref();
        trigger.request = Some(request);
        trigger.realm = Some(realm);
        trigger.pre_auth = Some(PreAuthFacts {
            client_id,
            params: &query.0,
            redirect_flow: found.map(|c| {
                let flag = |column: &str| {
                    c.columns
                        .get(column)
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                };
                flag("standard_flow_enabled") || flag("implicit_flow_enabled")
            }),
        });
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(Refusal::Runtime(m)) => return Err(m),
            Err(Refusal::Policy {
                error: code,
                detail,
            }) => {
                event
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&code))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                return Ok(Some(page_error(request, realm, event, &code, 400, &detail)));
            }
        }
    }
    // `checkClient`.
    event.client(Some(client_id));
    let Some(client) = realm.any_client_by_client_id(&client_id) else {
        return Ok(Some(page_error(
            request,
            realm,
            event,
            "client_not_found",
            400,
            "clientNotFoundMessage",
        )));
    };
    if !client.enabled {
        return Ok(Some(page_error(
            request,
            realm,
            event,
            "client_disabled",
            400,
            "clientDisabledMessage",
        )));
    }
    if client.bearer_only {
        return Ok(Some(page_error(
            request,
            realm,
            event,
            "not_allowed",
            403,
            "bearerOnlyMessage",
        )));
    }
    if client
        .protocol
        .as_deref()
        .is_some_and(|p| p != "openid-connect")
    {
        event.detail(details::REASON, Some("Wrong client protocol."));
        return Ok(Some(page_error(
            request,
            realm,
            event,
            "invalid_client",
            400,
            "Wrong client protocol.",
        )));
    }
    // `session.getContext().setClient(client)` (`AuthorizationEndpoint.java:309`): the MDC's `clientId`.
    crate::logging::mdc_request_put("clientId", Some(&client.client_id));
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::CLIENT_ID,
        &client.client_id,
    );

    // `AuthorizationEndpointRequestParserProcessor.parseRequest`: the known parameters' length limits. An
    // `ErrorResponseException` (fail-fast) is caught there: `invalidRequest` (KC-SERVICES0097) and the error page.
    let mut invalid_request = |exception: &str| {
        log_invalid_request(exception);
        Ok(Some(client_page_error(
            request,
            realm,
            client,
            event,
            "invalid_request",
            400,
            "invalidRequestMessage",
            &[],
        )))
    };
    let validated = match validate_lengths(Query(query.0.clone())) {
        Ok(q) => q,
        Err(name) => {
            return invalid_request(&format!(
                "org.keycloak.services.ErrorResponseException: The size of OIDC parameter '{name}' is longer than allowed."
            ));
        }
    };
    // The query-string parser's `extractAdditionalReqParams`, the last step of its `parseRequest`: a fail-fast
    // exception there is the processor's caught exception.
    let mut additional = AdditionalParams::new();
    if let Err(e) = extract_additional_from(&query.0, &mut additional) {
        return invalid_request(&e);
    }
    // `request` and `request_uri` (raw parameters): a pushed request's or a request object's parameters replace the
    // query's (`AuthzEndpointParParser`, `AuthzEndpointRequestObjectParser`, `replaceIfNotNull`).
    let raw_request_uri = query.first("request_uri");
    let par = raw_request_uri.is_some_and(super::par::is_par_request_uri);
    // `AuthorizationEndpointRequestParserProcessor.parseRequest`: a duplicated query parameter is the request's
    // invalid-request message, and the request returns as the query string parsed it (no `request`, `request_uri`
    // or dynamic scopes).
    let duplicated = query.duplicated();
    // `AuthzEndpointQueryStringParser.validateResponseTypeParameter`: an OpenID request (`isResponseTypeParameterRequired`:
    // `openid` in the query's `scope`, no PAR `request_uri`) must carry `response_type` in the query even when a request
    // object holds one; without it the request returns as the query string parsed it, as for a duplicated parameter.
    let missing_response_type = super::tokens::is_oidc_request(query.first("scope"))
        && !par
        && query.first("response_type").is_none();
    if missing_response_type {
        parser_warn("Missing parameter 'response_type' in the OAuth 2.0 request parameters");
    }
    let mut invalid_message = if missing_response_type {
        Some("Missing parameter: response_type")
    } else {
        duplicated.then_some("duplicated parameter")
    };
    let query_only = duplicated || missing_response_type;
    if !query_only && query.first("request").is_some() && raw_request_uri.is_some() {
        return invalid_request(
            "java.lang.RuntimeException: Illegal to use both 'request' and 'request_uri' parameters together",
        );
    }
    if let Some(m) = request_object_required(
        client,
        query.first("request").is_some(),
        raw_request_uri.is_some(),
    )
    .filter(|_| !query_only)
    {
        return invalid_request(&format!("java.lang.RuntimeException: {m}"));
    }
    // `PAR_DPOP_PROOF_JKT` of a pushed request: the thumbprint of the proof sent to the PAR endpoint.
    let mut par_dpop_jkt: Option<String> = None;
    // `AUTHZ_REQUEST_OBJECT` and whether it was encrypted, for the client-policy executors.
    let mut parsed_object: Option<(serde_json::Map<String, serde_json::Value>, bool)> = None;
    let original_params = validated.0.clone();
    let merged = match raw_request_uri.filter(|_| !query_only) {
        Some(uri) if par => {
            let pushed = match super::par::take(realm, uri) {
                Ok(p) => p,
                Err(super::par::Missing::NotFound) => {
                    return invalid_request(
                        "java.lang.RuntimeException: PAR not found. not issued or used multiple times.",
                    );
                }
                Err(super::par::Missing::Expired) => {
                    return invalid_request("java.lang.RuntimeException: PAR expired.");
                }
            };
            par_dpop_jkt = pushed
                .iter()
                .find(|(k, _)| k == super::par::PAR_DPOP_PROOF_JKT)
                .map(|(_, v)| v.clone());
            let pushed_object = pushed
                .iter()
                .find(|(k, _)| k == "request")
                .map(|(_, v)| v.as_str());
            if let Some(object) = pushed_object {
                // `AuthzEndpointParParser.parseRequest` with a pushed request object: `ParEndpointRequestObjectParser`,
                // the object's parameters replacing the query's.
                let claims = match request_object_claims(realm, client, object) {
                    Ok(Some((map, encrypted))) => {
                        let claims = claim_params(&map);
                        parsed_object = Some((map, encrypted));
                        claims
                    }
                    // A key agreement or content encryption not ported (`request_jwe`).
                    Ok(None) => return Ok(None),
                    Err(e) => return invalid_request(&e),
                };
                match parse_params(&claims)
                    .and_then(|object| replace_request_params(&validated, object, Some(client_id)))
                    .and_then(|q| extract_additional_from(&claims, &mut additional).map(|()| q))
                {
                    Ok(q) => q,
                    Err(e) => return invalid_request(&e),
                }
            } else {
                // `AuthzEndpointParParser`'s own `parseRequest` over the pushed map, `par.created.time` and
                // `par.dpop.proof.jkt` among its keys.
                match parse_params(&pushed)
                    .and_then(|known| merge_request_params(&validated, known, client_id))
                    .and_then(|m| extract_additional_from(&pushed, &mut additional).map(|()| m))
                {
                    Ok((q, m)) => {
                        invalid_message = m;
                        q
                    }
                    Err(e) => return invalid_request(&e),
                }
            }
        }
        Some(uri) => {
            // `request_uri` by reference: `RedirectUtils.verifyRedirectUri` against the client's `request.uris`
            // (`getAttributeMultivalued`), then `HttpClientProvider.getString` and the request-object parser.
            let mut with_request_uris = client.clone();
            with_request_uris.redirect_uris = client
                .attribute("request.uris")
                .filter(|v| !v.is_empty())
                .map(|v| v.split("##").map(str::to_owned).collect())
                .unwrap_or_default();
            let Some(request_uri) =
                crate::admin::redirect_uri::verify(request, realm, &with_request_uris, uri)
            else {
                return invalid_request(
                    "java.lang.RuntimeException: Specified 'request_uri' not allowed for this client.",
                );
            };
            let retrieved =
                match crate::outgoing::blocking(|| crate::outgoing::get_string(&request_uri)) {
                    Ok(body) => body,
                    Err(e) => return invalid_request(&e),
                };
            match request_object_claims(realm, client, &retrieved) {
                Ok(Some((map, encrypted))) => {
                    let claims = claim_params(&map);
                    parsed_object = Some((map, encrypted));
                    match parse_params(&claims)
                        .and_then(|object| merge_request_params(&validated, object, client_id))
                        .and_then(|m| extract_additional_from(&claims, &mut additional).map(|()| m))
                    {
                        Ok((q, m)) => {
                            invalid_message = m;
                            q
                        }
                        Err(e) => return invalid_request(&e),
                    }
                }
                // A key agreement or content encryption not ported (`request_jwe`).
                Ok(None) => return Ok(None),
                Err(e) => return invalid_request(&e),
            }
        }
        None => match query.first("request").filter(|_| !query_only) {
            // `AuthzEndpointRequestObjectParser`: the request object's claims replace the query's parameters.
            Some(object) => match request_object_claims(realm, client, object) {
                Ok(Some((map, encrypted))) => {
                    let claims = claim_params(&map);
                    parsed_object = Some((map, encrypted));
                    match parse_params(&claims)
                        .and_then(|object| merge_request_params(&validated, object, client_id))
                        .and_then(|m| extract_additional_from(&claims, &mut additional).map(|()| m))
                    {
                        Ok((q, m)) => {
                            invalid_message = m;
                            q
                        }
                        Err(e) => return invalid_request(&e),
                    }
                }
                // A key agreement or content encryption not ported (`request_jwe`).
                Ok(None) => return Ok(None),
                Err(e) => return invalid_request(&e),
            },
            None => validated,
        },
    };
    // `PROMPT_VALUE_CREATE.equals(params.getFirst(PROMPT))`: the request's own parameters, not a request object's.
    let prompt_create = query.first("prompt") == Some("create");
    let query = &merged;
    // The processor's last step with dynamic scopes on: `getAuthorizationRequestContextFromScopes` may throw, caught
    // as the other parse failures.
    if !query_only
        && let Some(m) = super::tokens::scope_regexp_failure(realm, client, query.first("scope"))
    {
        return invalid_request(&format!("java.util.regex.PatternSyntaxException: {m}"));
    }

    // `checkRedirectUri`.
    let scope = query.first("scope");
    let redirect_param = query.first("redirect_uri");
    event.detail("redirect_uri", redirect_param);
    let oidc = super::tokens::is_oidc_request(scope);
    let Some(redirect_uri) = verify_redirect(request, realm, client, redirect_param, oidc) else {
        return Ok(Some(client_page_error(
            request,
            realm,
            client,
            event,
            "invalid_redirect_uri",
            400,
            "invalidParameterMessage",
            &["redirect_uri"],
        )));
    };

    // `checkResponseType`.
    let state = query.first("state");
    let response_mode = query.first("response_mode");
    let Some(response_type) = query.first("response_type") else {
        let description = "Missing parameter: response_type";
        event.detail(details::REASON, Some(description));
        event.error("invalid_request");
        return Ok(redirect_error_in(
            request,
            realm,
            client,
            &redirect_uri,
            ResponseMode::when_invalid_type(response_mode),
            "invalid_request",
            Some(description),
            state,
        ));
    };
    event.detail("response_type", Some(response_type));
    let Some(types) = parse_response_type(response_type) else {
        let reason = response_type_reason(response_type);
        if reason.is_some() {
            event.detail(details::REASON, reason);
        }
        event.error("invalid_request");
        return Ok(redirect_error_in(
            request,
            realm,
            client,
            &redirect_uri,
            ResponseMode::when_invalid_type(response_mode),
            "unsupported_response_type",
            None,
            state,
        ));
    };
    let mode = match response_mode_check(client, &types, response_mode, event) {
        Ok(mode) => mode,
        Err((mode, description)) => {
            event.detail(details::REASON, Some(description));
            event.error("invalid_request");
            return Ok(redirect_error_in(
                request,
                realm,
                client,
                &redirect_uri,
                mode,
                "invalid_request",
                Some(description),
                state,
            ));
        }
    };
    if let Some(description) = flow_not_allowed(client, &types) {
        event.detail(details::REASON, Some(description));
        event.error("not_allowed");
        return Ok(redirect_error_in(
            request,
            realm,
            client,
            &redirect_uri,
            mode,
            "unauthorized_client",
            Some(description),
            state,
        ));
    }
    // `checkParRequired` (the raw `request_uri`), `checkInvalidRequestMessage`.
    let par_required = client
        .attribute("require.pushed.authorization.requests")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let invalid = if par_required && !par {
        Some("Pushed Authorization Request is only allowed.")
    } else {
        invalid_message
    };
    if let Some(description) = invalid {
        if par_required && !par {
            event.detail(details::REASON, Some(description));
        }
        event.error("invalid_request");
        return Ok(redirect_error_in(
            request,
            realm,
            client,
            &redirect_uri,
            mode,
            "invalid_request",
            Some(description),
            state,
        ));
    }
    // `checkValidScope`.
    let aliases = boxed(|| super::organization::enabled_aliases(realm)).await?;
    let dynamic = |s: &str| super::organization::valid_dynamic_scope(realm, client, s, &aliases);
    if !super::tokens::is_valid_scope_with(realm, client, scope, &dynamic) {
        let description = "Invalid scopes: ".to_owned() + scope.unwrap_or_default();
        event.detail(details::REASON, Some(&description));
        event.error("invalid_request");
        return Ok(redirect_error_in(
            request,
            realm,
            client,
            &redirect_uri,
            mode,
            "invalid_scope",
            Some(&description),
            state,
        ));
    }
    // `checkOIDCParams`, `checkPKCEParams`.
    let refusal = oidc_params_refusal(&types, oidc, query.first("nonce")).or_else(|| {
        pkce_refusal(
            client,
            &types,
            query.first("code_challenge"),
            query.first("code_challenge_method"),
        )
    });
    if let Some(description) = refusal {
        event.detail(details::REASON, Some(description));
        event.error("invalid_request");
        return Ok(redirect_error_in(
            request,
            realm,
            client,
            &redirect_uri,
            mode,
            "invalid_request",
            Some(description),
            state,
        ));
    }
    // `createAuthenticationSession`.
    let mut cookies = Cookies::new(request, realm);
    let mut headers = Headers::default();
    // Whether this request stored the root session: an uncaught exception rolls the store back.
    let mut created_root = false;
    let mut root = match boxed(|| current_root(request, realm)).await? {
        Some(root) => root,
        None => {
            created_root = true;
            let root =
                match boxed(|| user_session_from_identity_cookie(request, realm, &mut cookies))
                    .await?
                {
                    // `getRootAuthenticationSession(realm, userSessionId)`: an existing root of that id (with the tabs
                    // other requests left in it) is reused, not re-created.
                    Some(id) if auth_session::root(realm, &id).is_some() => {
                        auth_session::root(realm, &id).expect("checked")
                    }
                    Some(id) => {
                        let root = RootSession {
                            id,
                            realm_id: realm.id.clone(),
                            timestamp: crate::clock::current_time(),
                            tabs: Vec::new(),
                        };
                        auth_session::store(root.clone());
                        root
                    }
                    None => auth_session::create_root(realm),
                };
            let value = boxed(|| auth_session::signed_cookie_value(realm, &root.id)).await?;
            cookies.set("AUTH_SESSION_ID", &value);
            cookies.set_with(
                "KC_AUTH_SESSION_HASH",
                &auth_session::id_hash(&root.id),
                Some(60),
                crate::oidc::cookies::Scope::FederationJs,
            );
            root
        }
    };
    let response_type = response_type.to_owned();
    let mut tab = AuthSession {
        tab_id: auth_session::new_tab_id(),
        client_uuid: client.id.clone(),
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        action: "AUTHENTICATE".into(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: auth_session::client_data(
            Some(&redirect_uri),
            Some(&response_type),
            response_mode,
            state,
        ),
    };
    // `session.getContext().setAuthenticationSession(authSession)` (`AuthorizationEndpointBase.java:213`), before
    // `updateAuthenticationSession`: the MDC's `authenticationSessionId` and `authenticationTabId` for the rest of
    // the request, whichever path then saves the tab.
    auth_session::set_context(&root, &tab);
    // `triggerOnEvent(new AuthorizationRequestContext(...))`: a refusal removes the tab and redirects the error to the
    // client, with the session cookies already added.
    {
        let facts = crate::realm::client_policies::ClientFacts::of(realm, client);
        let mut trigger = crate::realm::client_policies::Trigger::new(
            crate::realm::client_policies::Event::AuthorizationRequest,
        );
        let issuer_url = super::verify::realm_url(request, realm);
        trigger.client = Some(&facts);
        trigger.dpop_jkt = par_dpop_jkt.as_deref().or(query.first("dpop_jkt"));
        // `AcrCondition` reads `AcrUtils.getAcrValues`; only a realm with enabled policies needs them.
        let acr_values = if crate::realm::client_policies::has_enabled_policies(realm) {
            super::acr::values(
                query.first("claims"),
                query.first("acr_values"),
                client,
                realm,
            )
        } else {
            Vec::new()
        };
        trigger.auth = Some(crate::realm::client_policies::AuthFacts {
            acr_values: &acr_values,
            response_type: &response_type,
            scope: query.first("scope"),
            nonce: query.first("nonce"),
            state: query.first("state"),
            code_challenge: query.first("code_challenge"),
            code_challenge_method: query.first("code_challenge_method"),
            response_mode: query.first("response_mode"),
            redirect_uri: Some(&redirect_uri),
            claims: query.first("claims"),
            request_object: Some(crate::realm::client_policies::RequestObjectFacts {
                params: &original_params,
                object: parsed_object.as_ref().map(|(m, _)| m),
                encrypted: parsed_object.as_ref().is_some_and(|(_, e)| *e),
                par: original_params.iter().any(|(k, _)| k == "request_uri"),
                issuer: &issuer_url,
            }),
        });
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(outcome) => {
                // `AuthenticationFlowSelectorExecutor`: the flow the login runs and the level it reaches, as the
                // authentication session's auth notes.
                if let Some((alias, loa)) = outcome.auth_flow {
                    let mut state =
                        super::login_actions::required_actions::state(&root.id, &tab.tab_id);
                    state.set_note(super::acr::REQUESTED_AUTHENTICATION_FLOW, &alias);
                    if let Some(loa) = loa {
                        state.set_note(
                            super::acr::AUTHENTICATION_FLOW_LEVEL_OF_AUTHENTICATION,
                            &loa.to_string(),
                        );
                    }
                    super::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
                }
            }
            Err(crate::realm::client_policies::Refusal::Runtime(m)) => return Err(m),
            Err(crate::realm::client_policies::Refusal::Policy { error, detail }) => {
                event
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&error))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                event.error(&error);
                auth_session::remove_tab(&root.id, &tab.tab_id);
                let answer = redirect_error_in(
                    request,
                    realm,
                    client,
                    &redirect_uri,
                    mode,
                    &error,
                    Some(&detail),
                    state,
                );
                return Ok(answer.map(|mut a| {
                    a.headers.splice(
                        0..0,
                        cookies
                            .into_headers()
                            .into_iter()
                            .map(|c| ("Set-Cookie", c)),
                    );
                    a
                }));
            }
        }
    }
    // `updateAuthenticationSession`.
    tab.set_note("response_type", &response_type);
    if let Some(r) = redirect_param {
        tab.set_note("redirect_uri", r);
    }
    tab.set_note("iss", &super::verify::realm_url(request, realm));
    for name in NOTE_PARAMS {
        if let Some(v) = query.first(name) {
            tab.set_note(name, v);
        }
    }
    // `setClientScopesInSession`: the scopes the request resolves to now are the authentication session's client scopes,
    // which the consent grant (`processConsent`) stores later whatever the client has gained meanwhile.
    {
        let ids: Vec<&str> =
            super::tokens::requested_client_scopes(realm, client, query.first("scope"))
                .into_iter()
                .map(|s| match s {
                    super::tokens::Scope::Scope(cs) | super::tokens::Scope::Dynamic(cs, _) => {
                        cs.id.as_str()
                    }
                    super::tokens::Scope::Client(c) => c.id.as_str(),
                })
                .collect();
        let mut state = super::login_actions::required_actions::state(&root.id, &tab.tab_id);
        state.set_note(
            super::login_actions::consent::CLIENT_SCOPES_NOTE,
            &ids.join(","),
        );
        super::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
    }
    // "if dpop_jkt is specified in an authorization request sent to Authorization Endpoint, it is overwritten by one
    // in PAR request" (`AuthorizationEndpoint.java:196-201`).
    if let Some(jkt) = &par_dpop_jkt {
        tab.set_note("dpop_jkt", jkt);
    }
    if let Some(max_age) = query.first("max_age") {
        tab.set_note("max_age", max_age);
    }
    // `updateAuthenticationSession`: the request's additional parameters as `client_request_param_<name>` notes, and
    // `authorization_details` among them as its own note.
    for (name, value) in &additional {
        tab.set_note(&format!("{ADDITIONAL_REQ_PARAMS_PREFIX}{name}"), value);
    }
    if let Some((_, details)) = additional
        .iter()
        .find(|(n, _)| n == "authorization_details")
    {
        tab.set_note("authorization_details", details);
    }
    // `performActionOnParameters`: with a `:`, `kc_action.split(":")`'s first two strings are `kc_action` and
    // `kc_action_parameter`; fewer than two throw out of the endpoint.
    if let Some(action) = query.first("kc_action") {
        use super::login_actions::required_actions::{KC_ACTION, KC_ACTION_PARAMETER};
        match kc_action_split(action) {
            Ok((action, parameter)) => {
                tab.set_note(KC_ACTION, action);
                if let Some(parameter) = parameter {
                    tab.set_note(KC_ACTION_PARAMETER, parameter);
                }
            }
            Err(exception) => {
                // `KeycloakErrorHandler`: 500 `unknown_error` with the cookies already added to the response; the
                // transaction, and with it a root session this request created, is rolled back.
                super::log_uncaught(&exception);
                if created_root {
                    auth_session::remove_tab(&root.id, &tab.tab_id);
                }
                let mut answer = crate::theme::resources::server_error(realm, "unknown_error");
                let set_cookies = cookies.into_headers();
                answer
                    .headers
                    .splice(0..0, set_cookies.into_iter().map(|c| ("Set-Cookie", c)));
                return Ok(Some(answer));
            }
        }
    }
    if let Some(locales) = query.first("ui_locales") {
        tab.set_note(
            crate::theme::messages::locale::CLIENT_REQUEST_LOCALE,
            locales,
        );
    }
    if requested_level_of_authentication(realm, client, &mut tab, query).is_err() {
        // `ErrorPageException` with the authentication session: its page, with the session's cookies.
        event.detail(
            details::REASON,
            Some("Invalid requested essential acr value"),
        );
        event.error("invalid_request");
        let mut page_headers = Headers::default();
        page_headers.cookies(cookies);
        let page = boxed(|| {
            browser::tab_error_page(
                request,
                realm,
                client,
                &root.id,
                &tab,
                page_headers,
                false,
                400,
                "invalidParameterMessage",
                &["claims"],
            )
        })
        .await;
        root.tabs.push(tab);
        auth_session::store(root);
        return Ok(Some(page));
    }
    for c in cookies.drain() {
        headers.push("Set-Cookie", c);
    }
    headers.push("Cache-Control", NO_BACK_BUTTON);

    // `prompt=create` (OpenID Connect Prompt Create 1.0, 4.1): the registration form whatever the action, once
    // `Organizations.isRegistrationAllowed` (no organization in this request's context: the realm's setting), else an
    // `ErrorPageException` with the authentication session; no event either way.
    if prompt_create && !realm.registration_allowed {
        let page = boxed(|| {
            browser::tab_error_page(
                request,
                realm,
                client,
                &root.id,
                &tab,
                headers,
                false,
                400,
                "registrationNotAllowedMessage",
                &[],
            )
        })
        .await;
        root.tabs.push(tab);
        auth_session::store(root);
        return Ok(Some(page));
    }
    if prompt_create || matches!(action, Action::Register) {
        // `buildRegister`: no restart cookie; the registration flow's form.
        return boxed(|| {
            super::registration::start(request, realm, client, root, tab, cookies, headers, event)
        })
        .await
        .map(Some);
    }

    if matches!(action, Action::ForgotCredentials) {
        // `buildForgotCredential`: no restart cookie; the reset-credentials flow's first form.
        return boxed(|| {
            super::login_actions::reset_credentials::start(
                request, realm, client, root, tab, cookies, headers, event,
            )
        })
        .await
        .map(Some);
    }

    // `handleBrowserAuthenticationRequest`: the restart cookie (not for a passive request: `prompt=none` only
    // checks for SSO, `authenticateOnly`), then the browser flow.
    let prompt = query.first("prompt").unwrap_or_default();
    let passive = prompt.split(' ').any(|p| p == "none");
    if !passive {
        let restart = boxed(|| auth_session::restart_cookie(realm, &tab)).await?;
        cookies.set(cookies::AUTH_RESTART, &restart);
    }
    if par && !passive {
        // `buildAuthorizationCodeAuthorizationResponse`: a PAR request is redirected to the flow
        // (`AuthenticationProcessor.redirectToFlow`, `getLastExecutionUrl`), which then runs at login-actions.
        event
            .detail(details::AUTH_METHOD, Some("openid-connect"))
            .detail("auth_type", Some("code"))
            .detail("code_id", Some(&root.id));
        headers.cookies(cookies);
        let location = browser::action_url(
            request,
            realm,
            &tab,
            None,
            crate::oidc::browser::AUTHENTICATE_PATH,
        );
        // `getLastExecutionUrl` without a current execution: the redirect's target runs the flow from its start
        // (the cookie, the organization authenticator, the first form).
        tab.execution = None;
        root.tabs.push(tab);
        auth_session::store(root);
        event.rollback();
        return Ok(Some(headers.redirect(
            realm,
            &location,
            form_request(request),
        )));
    }
    event
        .detail(details::AUTH_METHOD, Some("openid-connect"))
        .detail("auth_type", Some("code"))
        .detail("code_id", Some(&root.id));
    let flow =
        boxed(|| browser::browser_flow_for_tab(realm, client, &root.id, &tab.tab_id)).await?;
    let forced_login = prompt.split(' ').any(|p| p == "login");
    // `CookieAuthenticator`: an SSO session that needs re-authentication (`OIDCLoginProtocol.
    // requireReauthentication`: `prompt=login`, or `max_age` past its `AUTH_TIME`) only sets the flow's user.
    let mut reauthenticate: Option<crate::users::User> = None;
    // The SSO session of a cookie login in an organization's scope (`CookieAuthenticator.isOrganizationContext`).
    let mut sso_login: Option<super::identity::AuthResult> = None;
    let mut step_up = false;
    // `AcrStore` of the authentication: the requested level (`updateAuthenticationSession`), the cookie's levels.
    let mut acr_store = browser::acr_store(&root.id, &tab);
    if browser::cookie_enabled(&flow) {
        if let Some(sso) =
            boxed(|| super::identity::authenticate(request, realm, &mut cookies)).await?
        {
            acr_store.set_map_from_user_session(
                sso.session
                    .notes
                    .get(super::acr::LOA_MAP)
                    .and_then(serde_json::Value::as_str),
            );
            let auth_time = sso
                .session
                .notes
                .get("AUTH_TIME")
                .and_then(serde_json::Value::as_str)
                .and_then(|t| t.parse::<i64>().ok())
                .unwrap_or(0);
            let expired = query
                .first("max_age")
                .and_then(|m| m.parse::<i64>().ok())
                .is_some_and(|m| auth_time + m < crate::clock::current_time())
                || boxed(|| {
                    super::login_actions::required_actions::kc_action_reauthentication(
                        realm, &tab, auth_time,
                    )
                })
                .await?;
            // `getHighestAuthenticatedLevelFromPreviousAuthentication` over the flow's LoA conditions' max ages: a
            // requested level above it is a step-up (the cookie alone is not enough), the level kept either way.
            let configs = boxed(|| browser::execution_configs(realm)).await?;
            let max_ages = super::acr::flow_max_ages(&flow, &configs);
            // `getRequestedLevelOfAuthentication` with the cookie's user set: the `kc_action`'s level too.
            acr_store.kc_action = Some(super::acr::kc_action_level(
                &tab, &sso.user, &flow, &configs,
            ));
            if forced_login || expired {
                // Full re-authentication: no level.
                acr_store.set_current(super::acr::NO_LOA);
                acr_store.forced_reauthentication = true;
                reauthenticate = Some(sso.user);
            } else if acr_store.requested_level() > acr_store.highest_previous(&max_ages) {
                acr_store.set_current(acr_store.highest_previous(&max_ages));
                step_up = true;
                reauthenticate = Some(sso.user);
            } else {
                // Cookie only authentication, at the previous level.
                acr_store.set_current(acr_store.highest_previous(&max_ages));
                browser::save_acr_store(&root.id, &tab.tab_id, &acr_store);
                if boxed(|| super::organization::is_organization_context(realm, &tab)).await? {
                    // `CookieAuthenticator`: re-authenticating in the scope of an organization, the organization
                    // authenticator must resolve the organization first (`SSO_AUTH` set, attempted).
                    sso_login = Some(sso);
                } else {
                    return boxed(|| {
                        cookie_login(
                            request, realm, client, root, tab, sso, cookies, headers, event,
                        )
                    })
                    .await
                    .map(Some);
                }
            }
        }
    }
    if passive && sso_login.is_none() {
        return passive_login_required(
            request,
            realm,
            client,
            &redirect_uri,
            mode,
            state,
            cookies,
            headers,
        );
    }
    // `authenticateOnly`: the flow's first challenge, or its end without a user.
    let hint = query.first("kc_idp_hint");
    // `OrganizationAuthenticator.authenticate`, with the user the cookie authenticator set.
    let cookie_user = match (&sso_login, &reauthenticate) {
        (Some(sso), _) => Some((&sso.user, true)),
        (None, Some(user)) => Some((user, false)),
        (None, None) => None,
    };
    let org_step =
        boxed(|| super::organization::step(realm, &flow, &root.id, &tab, None, cookie_user))
            .await?;
    let facts = cookie_user.map(|(u, _)| browser::UserFacts::of(realm, u, &[]));
    // The step-up state before the flow's walk changes it (the LoA conditions read it again for `SETUP_REQUIRED`).
    let acr_before = acr_store.clone();
    // Deployed script authenticators before the login form: they run here, with the cookie's user or a
    // null one; a failure, an `attempted()` of a required one or a challenge ends the request.
    let mut scripts_done = match crate::stack::debug_boxed(|| {
        super::login_actions::script_authenticator::before_form(
            &flow,
            request,
            realm,
            client,
            &tab,
            cookie_user.map(|(u, _)| u),
        )
    })
    .await
    {
        Ok(done) => done,
        Err((done, stop)) => {
            root.tabs.push(tab.clone());
            let response = crate::stack::debug_boxed(|| {
                super::login_actions::script_authenticator::stop_page(
                    request, realm, client, &flow, root, tab, headers, cookies, event, None, &done,
                    stop, false, true,
                )
            })
            .await;
            return Ok(Some(response));
        }
    };
    // The test providers' `expected-param-authenticator`s, decided from the request's parameters.
    if browser::find_execution(&flow, browser::EXPECTED_PARAM).is_some() {
        let configs = boxed(|| browser::execution_configs(realm)).await?;
        scripts_done.extend(browser::expected_param_outcomes(&flow, &tab, &configs));
    }
    // The browser x509 authenticator (`X509ClientCertificateAuthenticator`), decided ahead of the walk from the
    // request's client certificate: an attempted one ends `ATTEMPTED` (its errors show on the next form), a
    // confirmed one is the walk's challenge.
    let mut x509_errors: Vec<String> = Vec::new();
    let mut x509_info: Option<String> = None;
    let mut x509_user: Option<crate::users::User> = None;
    let mut x509_confirm = true;
    if cookie_user.is_none()
        && !crate::tls::client_certificates().is_empty()
        && let Some(e) = browser::find_execution(&flow, browser::X509_BROWSER)
    {
        use super::password::x509::browser::{Decision, authenticate};
        let mut identity = None;
        match boxed(|| authenticate(realm, e, event, &mut identity)).await? {
            Decision::Attempted { errors, info } => {
                scripts_done.push(format!("{}{}", browser::ATTEMPTED, e.id));
                x509_errors = errors;
                x509_info = info;
            }
            Decision::Confirm { user, confirm, .. } => {
                x509_user = Some(user);
                x509_confirm = confirm;
            }
        }
        if identity.is_some() {
            tab.attempted_username = identity;
        }
    }
    // `SpnegoAuthenticator.authenticate` with an `Authorization` header, decided ahead of the walk: an authenticated
    // user is the flow's user like the pass-through's (the execution is `completed`); anything else is not walked.
    let mut spnego_user: Option<crate::users::User> = None;
    if cookie_user.is_none()
        && let Some(e) = browser::find_execution(&flow, browser::SPNEGO)
        && let Some(header) = request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str())
    {
        if let crate::kerberos::federation::Outcome::Authenticated { user, .. } =
            boxed(|| crate::kerberos::federation::authenticate_header(realm, header)).await?
        {
            scripts_done.push(e.id.clone());
            spnego_user = Some(user);
        }
    }
    if !scripts_done.is_empty() {
        super::login_actions::script_authenticator::save_scripts_done(
            &root.id,
            &tab.tab_id,
            &scripts_done,
        );
    }
    let mut completed: Vec<&str> = scripts_done.iter().map(String::as_str).collect();
    // The test providers' pass-through authenticator (`PassThroughAuthenticator`), decided ahead
    // of the walk: the user it sets is the flow's user when the walk ends successful without one (a flow that completes
    // without a form); a failed one is attempted.
    let mut pass =
        boxed(|| browser::pass_through(realm, &flow, cookie_user.map(|(u, _)| u.id.as_str())))
            .await?;
    if pass.user.is_none() {
        pass.user = spnego_user;
    }
    completed.extend(pass.attempted.iter().map(String::as_str));
    // The executions after a reached pass-through see the user it sets.
    let pass_user = pass
        .user
        .as_ref()
        .filter(|_| facts.is_none())
        .map(|u| browser::PassThroughUser::new(browser::UserFacts::of(realm, u, &[])))
        // A pass-through whose lookup threw a `ModelDuplicateException` ends the flow where the walk reaches it.
        .or_else(|| browser::thrown_probe(&pass).filter(|_| facts.is_none()));
    let started = boxed(|| {
        browser::start_at_authorize_after(
            realm,
            &flow,
            hint,
            org_step.as_ref(),
            facts.as_ref(),
            &mut acr_store,
            &completed,
            Some(&request.headers),
            pass_user.as_ref(),
        )
    })
    .await?;
    if let Some(exception) = &pass.thrown
        && pass_user
            .as_ref()
            .is_some_and(browser::PassThroughUser::reached)
    {
        headers.cookies(cookies);
        let page = boxed(|| {
            browser::thrown_page(
                request, realm, client, &root.id, &tab, headers, false, event, exception,
            )
        })
        .await;
        root.tabs.push(tab);
        auth_session::store(root);
        return Ok(Some(page));
    }
    let user_set = pass_user
        .as_ref()
        .is_some_and(browser::PassThroughUser::reached);
    browser::save_acr_store(&root.id, &tab.tab_id, &acr_store);
    browser::store_pass_through_caught(&flow, &root.id, &tab.tab_id, &pass);
    if let Some(sso) = sso_login {
        if let (browser::Started::WithUser { successful: true }, Some(step)) =
            (&started, org_step.as_ref())
        {
            // The organization authenticator's `success`: the SSO session's login.
            boxed(|| super::organization::commit(step, &root.id, &mut tab, None)).await?;
            return boxed(|| {
                cookie_login(
                    request, realm, client, root, tab, sso, cookies, headers, event,
                )
            })
            .await
            .map(Some);
        }
        if passive {
            // `authenticateOnly`'s challenge for a passive request.
            return passive_login_required(
                request,
                realm,
                client,
                &redirect_uri,
                mode,
                state,
                cookies,
                headers,
            );
        }
    }
    let step = match started {
        browser::Started::Step(step) => step,
        browser::Started::WithUser { successful: false } => {
            // `authenticateOnly`: the flow ended unsuccessful with the cookie's user (a step-up whose levels are all
            // valid already, below the requested one).
            headers.cookies(cookies);
            let root_id = root.id.clone();
            let response = boxed(|| {
                browser::unknown_user_page(
                    request, realm, client, &root_id, &tab, headers, false, event,
                )
            })
            .await;
            root.tabs.push(tab);
            auth_session::store(root);
            return Ok(Some(response));
        }
        browser::Started::WithUser { successful: true } => {
            // `authenticateOnly`: the flow succeeded for the cookie's user with the executions it could not run left
            // `SETUP_REQUIRED` (a step-up into a required form the user holds no credential for): the authenticators'
            // required actions, then the end of the authentication.
            let passthrough = reauthenticate.is_none() && user_set;
            if passthrough {
                reauthenticate = pass.user;
            }
            let Some(user) = reauthenticate.take() else {
                return Err("a browser flow that succeeds without a form is not supported".into());
            };
            let configs = boxed(|| browser::execution_configs(realm)).await?;
            let user_facts = browser::UserFacts::of(realm, &user, &[]);
            let ctx = browser::Ctx {
                completed: &[],
                user: Some(&user_facts),
                configs: &configs,
                organizations: Some(realm.attribute("organizationsEnabled") == Some("true")),
                redirector: None,
                organization: None,
                headers: Some(&request.headers),
                pass_through: None,
            };
            let loa = std::cell::RefCell::new(acr_before);
            let setup = browser::setup_required_from(&flow, &ctx, Some(&loa));
            browser::save_acr_store(&root.id, &tab.tab_id, &acr_store);
            let mut state = super::login_actions::required_actions::state(&root.id, &tab.tab_id);
            state.user_id = Some(user.id.clone());
            super::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
            super::login_actions::set_up_required(&root.id, &tab.tab_id, &setup, &ctx);
            // The authorization endpoint's redirect to the required action carries the generic security headers
            // (a JAX-RS resource outside the login forms), as the broker endpoint's does; so does the end of a flow
            // the test providers' pass-through completed.
            let ending = super::login_actions::Ending {
                generic_headers: passthrough || !setup.is_empty(),
                broker_event: false,
            };
            return boxed(|| {
                super::login_actions::authenticated_with(
                    request,
                    realm,
                    client,
                    root,
                    tab,
                    user,
                    Vec::new(),
                    cookies,
                    headers,
                    event,
                    ending,
                )
            })
            .await
            .map(Some);
        }
    };
    let form = match step {
        browser::Step::Challenge(e, browser::Form::IdpRedirect) => {
            // `IdentityProviderAuthenticator.redirect`: `forceChallenge` with a `303` to the broker.
            tab.execution = Some(e.id.clone());
            let Some(location) =
                boxed(|| browser::idp_redirect_location(request, realm, &mut tab, e, hint)).await?
            else {
                return Err("identity provider redirector without a target".into());
            };
            headers.cookies(cookies);
            root.tabs.push(tab);
            auth_session::store(root);
            event.rollback();
            return Ok(Some(headers.redirect_with(realm, 303, &location, request)));
        }
        browser::Step::Challenge(e, browser::Form::Organization) => {
            let Some(step) = org_step.as_ref() else {
                return Err("organization authenticator without a decision".into());
            };
            boxed(|| super::organization::commit(step, &root.id, &mut tab, None)).await?;
            tab.execution = Some(e.id.clone());
            headers.cookies(cookies);
            let root_id = root.id.clone();
            let response = boxed(|| {
                super::organization::respond(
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
            return Ok(Some(response));
        }
        browser::Step::Challenge(e, browser::Form::DenyAccess) => {
            // `DenyAccessAuthenticator.authenticate`: `context.failure(ACCESS_DENIED, <401 error page>)` already in
            // `authenticateOnly`; the page carries the session cookies (as at login-actions).
            event.error("access_denied");
            let configs = boxed(|| browser::execution_configs(realm)).await?;
            let message = configs
                .get(&e.id)
                .and_then(|c| c.get("denyErrorMessage"))
                .filter(|m| !m.is_empty())
                .map_or("access-denied", String::as_str);
            headers.cookies(cookies);
            let root_id = root.id.clone();
            let response = boxed(|| {
                browser::tab_error_page(
                    request,
                    realm,
                    client,
                    &root_id,
                    &tab,
                    headers,
                    false,
                    401,
                    message,
                    &[],
                )
            })
            .await;
            root.tabs.push(tab);
            auth_session::store(root);
            return Ok(Some(response));
        }
        browser::Step::Challenge(e, form) => {
            if let Some(step) = org_step.as_ref() {
                boxed(|| super::organization::commit(step, &root.id, &mut tab, Some(form))).await?;
            }
            tab.execution = Some(e.id.clone());
            form
        }
        browser::Step::NoUser => {
            if let Some(step) = org_step.as_ref() {
                boxed(|| super::organization::commit(step, &root.id, &mut tab, None)).await?;
            }
            headers.cookies(cookies);
            let root_id = root.id.clone();
            let response = boxed(|| {
                browser::unknown_user_page(
                    request, realm, client, &root_id, &tab, headers, false, event,
                )
            })
            .await;
            root.tabs.push(tab);
            auth_session::store(root);
            return Ok(Some(response));
        }
    };
    if let (browser::Form::X509, Some(user), false) = (form, &x509_user, x509_confirm) {
        // `confirmationPageDisallowed`: `context.success(CLIENT_CERT)` with the user set, no page to click through.
        let mut state = super::login_actions::required_actions::state(&root.id, &tab.tab_id);
        state.user_id = Some(user.id.clone());
        super::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
        return boxed(|| {
            super::login_actions::x509_success(
                request, realm, client, root, tab, &flow, cookies, headers, event,
            )
        })
        .await
        .map(Some);
    }
    headers.cookies(cookies);
    let mut state_form = FormState::default();
    if let (true, Some(user)) = (user_set, pass.user.as_ref()) {
        // The flow stops after the test providers' pass-through set its user: the form of that user.
        state_form = super::login_actions::pass_through_form(&root.id, &tab, user, form);
    } else if let (browser::Form::X509, Some(user)) = (form, &x509_user) {
        // `context.setUser(user)` before `forceChallenge(createSuccessResponse)`: the confirmation page's user.
        let mut state = super::login_actions::required_actions::state(&root.id, &tab.tab_id);
        state.user_id = Some(user.id.clone());
        super::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
    } else if let (Some(user), browser::Form::Otp | browser::Form::RecoveryCodes) =
        (&reauthenticate, form)
    {
        // A step-up to a second factor (`OTPFormAuthenticator.authenticate` for the cookie's user).
        let mut state = super::login_actions::required_actions::state(&root.id, &tab.tab_id);
        state.user_id = Some(user.id.clone());
        super::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
        state_form = super::login_actions::second_factor_state(form, &tab, user, None, None, false);
        // `AuthenticationContextBean.getAttemptedUsername`: without the `ATTEMPTED_USERNAME` note, the user's.
        state_form
            .attempted_username
            .get_or_insert_with(|| user.username.clone());
        state_form.info = forwarded_info(&tab, step_up);
    } else if let (Some(user), browser::Form::WebAuthn | browser::Form::WebAuthnPasswordless) =
        (&reauthenticate, form)
    {
        // A step-up into a WebAuthn form (`WebAuthnAuthenticator.authenticate` for the cookie's user).
        let mut state = super::login_actions::required_actions::state(&root.id, &tab.tab_id);
        state.user_id = Some(user.id.clone());
        super::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
        state_form.info = forwarded_info(&tab, step_up);
    } else if let (Some(user), browser::Form::PushButton) = (&reauthenticate, form) {
        // A step-up into the test providers' push button (`PushButtonAuthenticator.authenticate` shows the cookie's
        // user).
        let mut state = super::login_actions::required_actions::state(&root.id, &tab.tab_id);
        state.user_id = Some(user.id.clone());
        super::login_actions::required_actions::put_state(&root.id, &tab.tab_id, state);
    } else if let Some(user) = reauthenticate {
        // `UsernamePasswordForm.authenticate` with the user set: the password only, with the forwarded
        // re-authentication message.
        browser::set_user_before_password_form(&root.id, &tab.tab_id, &user);
        state_form.username_hidden = true;
        state_form.show_username = true;
        state_form.attempted_username = Some(user.username.clone());
        state_form.info = forwarded_info(&tab, step_up);
    } else if let Some(user) = browser::user_set_before_password_form(&root.id, &tab.tab_id)
        .filter(|_| form == browser::Form::UsernamePassword)
    {
        // The organization authenticator set the user: the password only.
        let _ = user;
        state_form.username_hidden = true;
    } else if let Some(hint) = query.first("login_hint") {
        state_form
            .form_data
            .insert("username".into(), hint.to_owned());
    }
    state_form.x509_errors = x509_errors;
    if x509_info.is_some() {
        state_form.info = x509_info;
    }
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
    Ok(Some(response))
}

/// `CookieAuthenticator`'s forwarded info message for the flow's first form with the cookie's user: `REAUTHENTICATE` on a
/// full re-authentication; on a step-up `AUTHENTICATE_STRONG` for a `kc_action`, else none.
pub(super) fn forwarded_info(tab: &AuthSession, step_up: bool) -> Option<String> {
    match step_up {
        false => Some("reauthenticate".into()),
        true => tab
            .note(super::login_actions::required_actions::KC_ACTION)
            .map(|_| "authenticateStrong".into()),
    }
}

/// `prompt=none` without a login the cookie alone completes: `OIDCLoginProtocol.sendError` of `login_required`
/// (`buildErrorRedirectUri`) in the request's response mode, with no event (the builder's `LOGIN` is never sent).
#[allow(clippy::too_many_arguments)]
fn passive_login_required(
    request: &Request,
    realm: &Realm,
    client: &Client,
    redirect_uri: &str,
    mode: ResponseMode,
    state: Option<&str>,
    cookies: Cookies<'_>,
    mut headers: Headers,
) -> Result<Option<Response>, String> {
    headers.cookies(cookies);
    let issuer = super::verify::realm_url(request, realm);
    let mut params: Vec<(&str, &str)> = vec![("error", "login_required")];
    if let Some(s) = state {
        params.push(("state", s));
    }
    if !excludes(client, EXCLUDE_ISSUER) {
        params.push(("iss", &issuer));
    }
    auth_response(
        request,
        realm,
        client,
        redirect_uri,
        mode,
        &params,
        &issuer,
        None,
        headers,
    )
}

/// The end of a login by the identity cookie (`CookieAuthenticator`'s success, or the flow's after an SSO
/// re-authentication in an organization's scope): the required actions, the consent screen, or the redirect with a code
/// for the SSO session.
#[allow(clippy::too_many_arguments)]
pub(super) async fn cookie_login(
    request: &Request,
    realm: &Realm,
    client: &Client,
    mut root: RootSession,
    mut tab: AuthSession,
    sso: super::identity::AuthResult,
    cookies: Cookies<'_>,
    mut headers: Headers,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    // `nextRequiredAction`: the required actions (the `kc_action` last), then the consent screen.
    let mut user = sso.user;
    use super::login_actions::required_actions::SsoRequired;
    let required = crate::stack::debug_boxed(|| {
        super::login_actions::required_actions::sso_required_action(
            realm, client, &root.id, &mut tab, &mut user,
        )
    })
    .await?;
    if let SsoRequired::Refused(refused) = &required {
        // The identity cookies stay, the restart cookie is set (recorded).
        headers.cookies(cookies);
        return Ok(crate::stack::debug_boxed(|| {
            super::login_actions::required_actions::answer_refused_sso(
                request, realm, client, &root.id, &tab, headers, event, refused,
            )
        })
        .await);
    }
    if let SsoRequired::Action(action) = required {
        headers.cookies(cookies);
        event.rollback();
        let state = super::login_actions::required_actions::state(&root.id, &tab.tab_id);
        let mut phase = super::login_actions::required_actions::Phase {
            request,
            realm,
            client,
            root,
            tab,
            state,
            user,
        };
        return Ok(
            super::login_actions::required_actions::redirect_to_required_actions(
                &mut phase,
                Some(&action),
                headers,
                form_request(request),
            ),
        );
    }
    let sso = super::identity::AuthResult { user, ..sso };
    if crate::stack::debug_boxed(|| {
        super::login_actions::consent::required(realm, client, &tab, &sso.user, event)
    })
    .await?
    {
        headers.cookies(cookies);
        event.rollback();
        return Ok(super::login_actions::consent::redirect(
            request,
            realm,
            client,
            root,
            tab,
            sso.user,
            &[],
            headers,
            form_request(request),
        ));
    }
    root.tabs.push(tab.clone());
    auth_session::store(root.clone());
    let authenticated = Authenticated::Cookie {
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
            &tab,
            authenticated,
            cookies,
            headers,
            event,
            form_request(request),
        )
    })
    .await
}

/// What `CookieAuthenticator.authenticate` decides where the flow runs from its start at login-actions.
pub(super) enum CookieAuth {
    /// No cookie authenticator in the flow, or no SSO session.
    None,
    /// The cookie alone authenticates the tab (its level saved into the tab's state).
    Sso(super::identity::AuthResult),
    /// `attempted` with the SSO session's user set: a full re-authentication (`prompt=login`, `max_age`, a
    /// `kc_action`'s max auth age; no level) or a step-up (the previous level kept). The store is not saved.
    Reauthenticate {
        user: crate::users::User,
        step_up: bool,
        store: super::acr::AcrStore,
    },
}

/// `CookieAuthenticator.authenticate` where the flow runs from its start at login-actions (a pushed request's redirect,
/// `AuthenticationProcessor.redirectToFlow`, or a restarted flow).
pub(super) async fn cookie_authenticate(
    request: &Request,
    realm: &Realm,
    flow: &[crate::realm::model::Execution],
    root_id: &str,
    tab: &AuthSession,
    cookies: &mut Cookies<'_>,
) -> Result<CookieAuth, String> {
    if !browser::cookie_enabled(flow) {
        return Ok(CookieAuth::None);
    }
    let Some(sso) =
        crate::stack::debug_boxed(|| super::identity::authenticate(request, realm, cookies))
            .await?
    else {
        return Ok(CookieAuth::None);
    };
    let mut acr_store = browser::acr_store(root_id, tab);
    acr_store.set_map_from_user_session(
        sso.session
            .notes
            .get(super::acr::LOA_MAP)
            .and_then(serde_json::Value::as_str),
    );
    let auth_time = sso
        .session
        .notes
        .get("AUTH_TIME")
        .and_then(serde_json::Value::as_str)
        .and_then(|t| t.parse::<i64>().ok())
        .unwrap_or(0);
    let forced = tab
        .note("prompt")
        .unwrap_or_default()
        .split(' ')
        .any(|p| p == "login");
    let expired = tab
        .note("max_age")
        .and_then(|m| m.parse::<i64>().ok())
        .is_some_and(|m| auth_time + m < crate::clock::current_time())
        || crate::stack::debug_boxed(|| {
            super::login_actions::required_actions::kc_action_reauthentication(
                realm, tab, auth_time,
            )
        })
        .await?;
    let configs = crate::stack::debug_boxed(|| browser::execution_configs(realm)).await?;
    let max_ages = super::acr::flow_max_ages(flow, &configs);
    acr_store.kc_action = Some(super::acr::kc_action_level(tab, &sso.user, flow, &configs));
    if forced || expired {
        acr_store.set_current(super::acr::NO_LOA);
        acr_store.forced_reauthentication = true;
        return Ok(CookieAuth::Reauthenticate {
            user: sso.user,
            step_up: false,
            store: acr_store,
        });
    }
    let previous = acr_store.highest_previous(&max_ages);
    acr_store.set_current(previous);
    if acr_store.requested_level() > previous {
        return Ok(CookieAuth::Reauthenticate {
            user: sso.user,
            step_up: true,
            store: acr_store,
        });
    }
    browser::save_acr_store(root_id, &tab.tab_id, &acr_store);
    Ok(CookieAuth::Sso(sso))
}

/// `getCurrentRootAuthenticationSession`: the root session the request's `AUTH_SESSION_ID` names, signed by the
/// realm's active `HS512` key.
pub async fn current_root(request: &Request, realm: &Realm) -> Result<Option<RootSession>, String> {
    let Some(value) = super::identity::request_cookie(request, "AUTH_SESSION_ID") else {
        return Ok(None);
    };
    let Some(id) = auth_session::verify_cookie_value(realm, &value) else {
        return Ok(None);
    };
    Ok(auth_session::root(realm, &id))
}

/// `getUserSessionFromAuthenticationCookie` where `getCurrentRootAuthenticationSession` found no root session: the
/// `AUTH_SESSION_ID` cookie names no existing root (`getAuthSessionCookies` is null), so the user session comes from
/// the identity cookie (`getUserSessionFromIdentityCookie`: `authenticateIdentityCookie(session, realm, true)`, which
/// expires a cookie that does not authenticate). A valid one makes the new root session take the user session's id.
/// (Its disabled-user branch cannot be reached: an identity cookie of a disabled user does not authenticate.)
pub(super) async fn user_session_from_identity_cookie(
    request: &Request,
    realm: &Realm,
    cookies: &mut Cookies<'_>,
) -> Result<Option<String>, String> {
    Ok(
        crate::stack::debug_boxed(|| super::identity::authenticate(request, realm, cookies))
            .await?
            .map(|sso| sso.session.id),
    )
}
