//! Pushed authorization requests (RFC 9126): `POST /realms/{realm}/protocol/openid-connect/ext/par/request`
//! (`ParEndpoint.request`) authenticates the client, checks the pushed parameters as the authorization endpoint would
//! and keeps them single-use (`SingleUseObjectProvider`, process memory here) under the key of the answered
//! `request_uri`; the authorization endpoint takes them back once ([`take`], `AuthzEndpointParParser`).
//!
//! A DPoP proof sent with the push is validated (`DPoPUtil.handleDPoPHeader`), must match a pushed `dpop_jkt`
//! (`checkParDPoPParams`) and its thumbprint is kept with the pushed parameters for the code exchange.
//!
//! Not ported: client policies; a pushed request object whose key agreement or content encryption is not ported
//! answers as an unserved path.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use super::event::{EventBuilder, details};
use super::{CorsMode, Params, client_auth, reply};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::{json, percent_decode, security_headers};

/// `ParEndpoint.REQUEST_URI_PREFIX`.
pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// `ParEndpoint.PAR_DPOP_PROOF_JKT`: the pushed parameter holding the thumbprint of the push's DPoP proof.
pub const PAR_DPOP_PROOF_JKT: &str = "par.dpop.proof.jkt";

const EXPOSED: &[&str] = &["Access-Control-Allow-Methods"];

/// A pushed request: the first value of each form parameter (`flattenDecodedFormParametersToParamsMap`) and when it
/// was pushed (`par.created.time`, milliseconds of the system clock).
struct Pushed {
    params: Vec<(String, String)>,
    created_ms: i64,
    expires_ms: i64,
}

fn store() -> &'static Mutex<HashMap<String, Pushed>> {
    static STORE: OnceLock<Mutex<HashMap<String, Pushed>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn system_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// `ParConfig.getRequestUriLifespan`: the realm's `parRequestUriLifespan` (seconds, 60 by default).
fn lifespan(realm: &Realm) -> i64 {
    realm
        .attribute("parRequestUriLifespan")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(60)
}

/// Why a `request_uri` gives no pushed parameters (`AuthzEndpointParParser`'s exceptions).
#[derive(Debug, PartialEq)]
pub enum Missing {
    /// "PAR not found. not issued or used multiple times."
    NotFound,
    /// "PAR expired."
    Expired,
}

/// `ParEndpoint.PAR_CREATED_TIME`: the stored map's entry for when the request was pushed.
pub const PAR_CREATED_TIME: &str = "par.created.time";

/// `AuthzEndpointParParser(session, client, requestUri)`: the pushed parameters of a PAR `request_uri`, removed from
/// the store whatever happens next (a later client mismatch does not give them back). As the stored map, they end
/// with `par.created.time` (which the parser's `extractAdditionalReqParams` reads as an additional parameter).
pub fn take(realm: &Realm, request_uri: &str) -> Result<Vec<(String, String)>, Missing> {
    let key = &request_uri[REQUEST_URI_PREFIX.len().min(request_uri.len())..];
    let now = system_millis();
    let removed = {
        let mut map = store().lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, p| p.expires_ms > now);
        map.remove(key)
    };
    let pushed = removed.ok_or(Missing::NotFound)?;
    if now - pushed.created_ms < lifespan(realm) * 1000 {
        let mut params = pushed.params;
        params.retain(|(k, _)| k != PAR_CREATED_TIME);
        params.push((PAR_CREATED_TIME.to_owned(), pushed.created_ms.to_string()));
        Ok(params)
    } else {
        Err(Missing::Expired)
    }
}

/// What `SecureParContentsExecutor` reads from the single-use store: the names of the pushed parameters of a PAR
/// `request_uri` (`singleUseStore.get(key).keySet()`), `None` when nothing is stored under it (not issued, used, or
/// removed). Not destructive, and an expired entry is read as it is (the store's own lifetime is not the PAR one).
pub fn peek_names(request_uri: &str) -> Option<Vec<String>> {
    let key = &request_uri[REQUEST_URI_PREFIX.len().min(request_uri.len())..];
    let now = system_millis();
    let mut map = store().lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, p| p.expires_ms > now);
    map.get(key)
        .map(|p| p.params.iter().map(|(k, _)| k.clone()).collect())
}

/// One pushed parameter of a PAR `request_uri` without taking it (`singleUseStore.get(key).get(name)`).
pub fn peek_param(request_uri: &str, name: &str) -> Option<String> {
    let key = &request_uri[REQUEST_URI_PREFIX.len().min(request_uri.len())..];
    let now = system_millis();
    let mut map = store().lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, p| p.expires_ms > now);
    map.get(key)?
        .params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

/// `singleUseStore.remove(key)`: drops the pushed request of a PAR `request_uri`.
pub fn remove(request_uri: &str) {
    let key = &request_uri[REQUEST_URI_PREFIX.len().min(request_uri.len())..];
    store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(key);
}

/// `AuthorizationEndpointRequestParserProcessor.getRequestUriType`: a PAR `request_uri` (prefix compared ignoring
/// case).
pub fn is_par_request_uri(request_uri: &str) -> bool {
    request_uri.to_lowercase().starts_with(REQUEST_URI_PREFIX)
}

/// The answer for the PAR endpoint, or `None` for any other path.
pub async fn handle(request: &Request) -> Option<Response> {
    let rest = request.path().strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if !matches!(
        tail,
        "protocol/openid-connect/ext/par/request" | "protocol/openid-connect/ext/par/request/"
    ) {
        return None;
    }
    let Some(realm) = crate::realm::realm(&percent_decode(name)) else {
        return Some(json(None, 404, r#"{"error":"Realm does not exist"}"#));
    };
    let realm = &*realm;
    match request.method.as_str() {
        "POST" => {}
        // No `@OPTIONS` resource: RESTEasy's automatic answer.
        "OPTIONS" => {
            return Some(
                security_headers(
                    Response::new(200).header("Allow", "HEAD, POST, OPTIONS"),
                    Some(realm),
                    false,
                )
                .header("content-length", "0"),
            );
        }
        _ => {
            return Some(json(
                Some(realm),
                405,
                r#"{"error":"HTTP 405 Method Not Allowed"}"#,
            ));
        }
    }
    if let Some(e) = super::uri_failure(request, realm) {
        super::log_uncaught(&e);
        return Some(json(
            Some(realm),
            500,
            r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
        ));
    }
    // `ParEndpoint.request`'s form limits.
    if let Some(refused) = super::form_refused(request, realm) {
        return Some(refused);
    }
    let mut event = EventBuilder::new(realm, request);
    event.event("PUSHED_AUTHORIZATION_REQUEST");
    // `None`: a pushed request object whose encryption is not ported (answered as an unserved path).
    let answer = push(request, realm, &mut event).await;
    event.flush().await;
    answer
}

/// `ParEndpoint.request`; `None` for a pushed request object whose encryption is not ported.
async fn push(request: &Request, realm: &Realm, event: &mut EventBuilder) -> Option<Response> {
    let params = Params(super::form(request));
    // `throwErrorResponseException`: the description as the event's `detail`, then the error.
    let error = |event: &mut EventBuilder,
                 status: u16,
                 error: &str,
                 description: &str,
                 mode: CorsMode<'_>| {
        event.detail("detail", Some(description));
        event.error(error);
        reply::json_error(request, realm, status, error, description, mode, EXPOSED)
    };
    // `checkSsl`, `checkRealm`.
    if super::ssl_required(realm, request) {
        return Some(reply::json_error(
            request,
            realm,
            403,
            "invalid_request",
            "HTTPS required",
            CorsMode::All,
            EXPOSED,
        ));
    }
    if !realm.column_bool("enabled") {
        return Some(reply::json_error(
            request,
            realm,
            403,
            "access_denied",
            "Realm not enabled",
            CorsMode::All,
            EXPOSED,
        ));
    }
    // `authorizeClient`: any failure of `AuthorizeClientUtil.authorizeClient` (a bearer-only client included).
    let client = match client_auth::authenticate_client(request, realm, &params, event) {
        Ok(c) if !c.bearer_only => c,
        _ => {
            return Some(error(
                event,
                401,
                "invalid_request",
                "Authentication failed.",
                CorsMode::None,
            ));
        }
    };
    event.client(Some(&client.client_id));
    let cors = CorsMode::Client(client);
    if params.0.iter().any(|(k, _)| k == "request_uri") {
        return Some(error(
            event,
            400,
            "invalid_request",
            "It is not allowed to include request_uri to PAR.",
            cors,
        ));
    }
    // `DPoPUtil.handleDPoPHeader` (RFC 9449 section 10.1), no client requirement.
    let proof = match super::dpop::handle_header(request, realm, None) {
        Ok(proof) => proof,
        Err(refusal) => {
            return Some(match super::dpop::refuse(&refusal, event) {
                Some(message) => reply::json_error(
                    request,
                    realm,
                    400,
                    "invalid_request",
                    &message,
                    cors,
                    EXPOSED,
                ),
                None => json(
                    Some(realm),
                    500,
                    r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
                ),
            });
        }
    };
    // `ParEndpointRequestParserProcessor.parseRequest`: the length limits (fail-fast included), the request object
    // requirement and a pushed request object. Any exception there is logged, sends an `invalid_request` event and
    // becomes `ErrorPageException(INVALID_REQUEST)`, which `ParEndpoint` rethrows with its message
    // (`invalidRequestMessage`) as `invalid_request_object` when the push carries `request`, else `invalid_request`.
    let parsed = match super::authorize::parse_pushed(realm, client, &params.0) {
        Ok(Some(parsed)) => parsed,
        // A request object whose encryption is not ported.
        Ok(None) => return None,
        Err(exception) => {
            super::authorize::log_invalid_request(&exception);
            event.error("invalid_request");
            let kind = if params.first("request").is_some() {
                "invalid_request_object"
            } else {
                "invalid_request"
            };
            return Some(error(event, 400, kind, "invalidRequestMessage", cors));
        }
    };
    let first = |name: &str| {
        parsed
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    // The processor's last step with dynamic scopes on: `getAuthorizationRequestContextFromScopes` may throw; its
    // catch logs `invalidRequest` and throws `ErrorPageException(INVALID_REQUEST)`, a JSON error here.
    if let Some(m) = super::tokens::scope_regexp_failure(realm, client, first("scope")) {
        super::authorize::log_invalid_request(&format!(
            "java.util.regex.PatternSyntaxException: {m}"
        ));
        event.error("invalid_request");
        return Some(reply::json_error(
            request,
            realm,
            400,
            "invalid_request",
            "invalidRequestMessage",
            CorsMode::None,
            &[],
        ));
    }
    // `checkRedirectUri`.
    let scope = first("scope");
    let oidc = super::tokens::is_oidc_request(scope);
    event.detail("redirect_uri", first("redirect_uri"));
    if super::authorize::verify_redirect(request, realm, client, first("redirect_uri"), oidc)
        .is_none()
    {
        event.error("invalid_redirect_uri");
        return Some(error(
            event,
            400,
            "invalid_request",
            "Invalid parameter: redirect_uri",
            cors,
        ));
    }
    // `checkResponseType`.
    let Some(response_type) = first("response_type") else {
        // The checker's event error; `throwAsCorsErrorResponseException` adds none.
        event.detail(details::REASON, Some("Missing parameter: response_type"));
        event.error("invalid_request");
        return Some(reply::json_error(
            request,
            realm,
            400,
            "invalid_request",
            "Missing parameter: response_type",
            cors,
            EXPOSED,
        ));
    };
    event.detail("response_type", Some(response_type));
    let Some(types) = super::authorize::parse_response_type(response_type) else {
        return Some(error(
            event,
            400,
            "invalid_request",
            "Unsupported response type",
            cors,
        ));
    };
    // `checkResponseType`'s response mode, thrown as `CorsErrorResponseException` (400).
    if let Err((_, description)) =
        super::authorize::response_mode_check(client, &types, first("response_mode"), event)
    {
        event.detail(details::REASON, Some(description));
        event.error("invalid_request");
        return Some(reply::json_error(
            request,
            realm,
            400,
            "invalid_request",
            description,
            cors,
            EXPOSED,
        ));
    }
    if let Some(description) = super::authorize::flow_not_allowed(client, &types) {
        event.detail(details::REASON, Some(description));
        event.error("not_allowed");
        return Some(reply::json_error(
            request,
            realm,
            401,
            "unauthorized_client",
            description,
            cors,
            EXPOSED,
        ));
    }
    // `checkValidScope`, thrown as `invalid_request`; dynamic `organization:<alias>` scopes as at the authorization
    // endpoint (`OrganizationScope.toClientScope`).
    let aliases = match super::organization::enabled_aliases(realm).await {
        Ok(aliases) => aliases,
        Err(e) => {
            super::log_uncaught(&e);
            return Some(json(
                Some(realm),
                500,
                r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
            ));
        }
    };
    let dynamic = |s: &str| super::organization::valid_dynamic_scope(realm, client, s, &aliases);
    if !super::tokens::is_valid_scope_with(realm, client, scope, &dynamic) {
        let description = "Invalid scopes: ".to_owned() + scope.unwrap_or_default();
        event.detail(details::REASON, Some(&description));
        return Some(error(event, 400, "invalid_request", &description, cors));
    }
    // `checkOIDCParams`, `checkPKCEParams`.
    let refusal =
        super::authorize::oidc_params_refusal(&types, oidc, first("nonce")).or_else(|| {
            super::authorize::pkce_refusal(
                client,
                &types,
                first("code_challenge"),
                first("code_challenge_method"),
            )
        });
    // `checkParDPoPParams`.
    let dpop_mismatch = proof
        .as_ref()
        .zip(first("dpop_jkt"))
        .is_some_and(|(p, jkt)| p.thumbprint != jkt);
    let refusal = refusal.or_else(|| {
        dpop_mismatch.then_some("DPoP Proof public key thumbprint does not match dpop_jkt.")
    });
    if let Some(description) = refusal {
        event.detail(details::REASON, Some(description));
        event.error("invalid_request");
        return Some(reply::json_error(
            request,
            realm,
            400,
            "invalid_request",
            description,
            cors,
            EXPOSED,
        ));
    }
    // `triggerOnEvent(new PushedAuthorizationRequestContext(...))`: a refusal answers 400 with the policy's error.
    {
        let facts = crate::realm::client_policies::ClientFacts::of(realm, client);
        let mut trigger = crate::realm::client_policies::Trigger::new(
            crate::realm::client_policies::Event::PushedAuthorizationRequest,
        );
        trigger.client = Some(&facts);
        trigger.client_assertion = params.first("client_assertion");
        trigger.client_assertion_type = params.first("client_assertion_type");
        let issuer_url = super::verify::realm_url(request, realm);
        trigger.issuer = Some(&issuer_url);
        trigger.auth = Some(crate::realm::client_policies::AuthFacts {
            response_type,
            ..Default::default()
        });
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(crate::realm::client_policies::Refusal::Runtime(m)) => {
                super::log_uncaught(&m);
                return Some(json(
                    Some(realm),
                    500,
                    r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#,
                ));
            }
            Err(crate::realm::client_policies::Refusal::Policy {
                error: code,
                detail,
            }) => {
                event
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&code))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                return Some(error(event, 400, &code, &detail, cors));
            }
        }
    }

    let key = crate::crypto::uuid_v4();
    let request_uri = format!("{REQUEST_URI_PREFIX}{key}");
    let expires_in = lifespan(realm);
    let mut flat: Vec<(String, String)> = Vec::new();
    for (k, v) in params.0 {
        if !flat.iter().any(|(n, _)| *n == k) {
            flat.push((k, v));
        }
    }
    // "If DPoP Proof exists, its public key needs to be matched with the one with Token Request afterward".
    if let Some(p) = &proof {
        flat.retain(|(k, _)| k != PAR_DPOP_PROOF_JKT);
        flat.push((PAR_DPOP_PROOF_JKT.to_owned(), p.thumbprint.clone()));
    }
    let now = system_millis();
    store().lock().unwrap_or_else(|e| e.into_inner()).insert(
        key,
        Pushed {
            params: flat,
            created_ms: now,
            expires_ms: now + expires_in.max(0) * 1000,
        },
    );
    // `ParEndpoint.request` sends no success event.
    let body = format!(
        r#"{{"request_uri":{},"expires_in":{expires_in}}}"#,
        crate::json::json_string(&request_uri)
    );
    Some(reply::json(request, realm, 201, body, cors, EXPOSED, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_uri_type_ignores_the_prefix_case() {
        assert!(is_par_request_uri("urn:ietf:params:oauth:request_uri:abc"));
        assert!(is_par_request_uri("URN:IETF:params:oauth:request_uri:"));
        assert!(!is_par_request_uri("https://client.example/request.jwt"));
    }
}
