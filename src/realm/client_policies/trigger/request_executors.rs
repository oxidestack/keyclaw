//! The executors that read the authorization request's request object, the pushed authorization request and the
//! client assertion: `secure-request-object` (`SecureRequestObjectExecutor`), `intent-client-bind-checker`
//! (`IntentClientBindCheckExecutor`) and `secure-client-authentication-assertion`
//! (`SecureClientAuthenticationAssertionExecutor`).

use serde_json::{Map, Value};

use super::{Model, Refusal, Trigger, npe, refuse};

/// `session.getAttribute(AUTHZ_REQUEST_OBJECT)` and `AUTHZ_REQUEST_OBJECT_ENCRYPTED` of an `AuthorizationRequestContext`,
/// with the request's own parameters (`getRequestParameters()`, not the merged request) and the realm issuer.
#[derive(Debug, Clone, Copy)]
pub struct RequestObjectFacts<'a> {
    /// The endpoint's request parameters as received (the query string or the posted form).
    pub params: &'a [(String, String)],
    /// The parsed request object's claims; `None` when no request object was parsed.
    pub object: Option<&'a Map<String, Value>>,
    /// The request object was a JWE.
    pub encrypted: bool,
    /// `isParRequest()`: the request parameters contain `request_uri`, whatever its origin (`containsKey`).
    pub par: bool,
    /// `Urls.realmIssuer`.
    pub issuer: &'a str,
}

impl RequestObjectFacts<'_> {
    fn first(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// `JsonNode.asLong()`: a number's long value, a text parsed (0 when it does not parse), a boolean as 0 or 1, 0 for
/// anything else.
fn as_long(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Value::String(s) => s.trim().parse::<i64>().unwrap_or(0),
        Value::Bool(b) => i64::from(*b),
        _ => 0,
    }
}

/// `JsonNode.asText()`: a value node's text, empty for an array or object.
fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => String::new(),
        other => other.to_string(),
    }
}

/// The parameters `AuthzEndpointRequestParser.KNOWN_REQ_PARAMS` holds.
const KNOWN_REQ_PARAMS: [&str; 24] = [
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
    "",
];

fn integer(e: &Model, name: &str, default: i64) -> i64 {
    e.string(name)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(default)
}

/// `SecureRequestObjectExecutor.executeOnAuthorizationRequest`.
pub(super) fn secure_request_object(e: &Model, t: &Trigger) -> Result<(), Refusal> {
    let Some(facts) = t.auth.and_then(|a| a.request_object) else {
        return Ok(());
    };
    // `throwClientPolicyException`: `invalid_request_object` is `invalid_request_uri` on a pushed request.
    let thrown = |error: &str, message: &str| {
        if facts.par && error == "invalid_request_object" {
            refuse("invalid_request_uri", message)
        } else {
            refuse(error, message)
        }
    };
    if facts.first("request").is_none() && facts.first("request_uri").is_none() {
        return Err(thrown(
            "invalid_request",
            "Missing parameter: 'request' or 'request_uri'",
        ));
    }
    let Some(object) = facts.object.filter(|o| !o.is_empty()) else {
        return Err(thrown(
            "invalid_request",
            "Invalid parameter: : 'request' or 'request_uri'",
        ));
    };
    if facts.first("scope").is_none() && !object.contains_key("scope") {
        return Err(thrown(
            "invalid_request",
            "Parameter 'scope' missing in the request parameters or in 'request' object",
        ));
    }
    let now = crate::clock::current_time();
    let Some(exp) = object.get("exp").map(as_long) else {
        return Err(thrown(
            "invalid_request_object",
            "Missing parameter in the 'request' object: exp",
        ));
    };
    if now > exp {
        return Err(refuse("invalid_request_object", "Request Expired"));
    }
    let skew = integer(e, "allowed-clock-skew", 15);
    if e.boolean("verify-nbf").unwrap_or(true) {
        let Some(nbf) = object.get("nbf").map(as_long) else {
            return Err(thrown(
                "invalid_request_object",
                "Missing parameter in the 'request' object: nbf",
            ));
        };
        if now < nbf - skew {
            return Err(thrown(
                "invalid_request_object",
                "Request not yet being processed",
            ));
        }
        if exp - nbf > integer(e, "available-period", 3600) {
            return Err(thrown(
                "invalid_request_object",
                "Request's available period is long",
            ));
        }
    }
    if let Some(iat) = object.get("iat").map(as_long)
        && now < iat - skew
    {
        return Err(thrown(
            "invalid_request_object",
            "Request issued in the future",
        ));
    }
    let Some(audience) = object.get("aud") else {
        return Err(thrown(
            "invalid_request_object",
            "Missing parameter in the 'request' object: aud",
        ));
    };
    let aud: Vec<String> = match audience {
        Value::Array(items) => items.iter().map(as_text).collect(),
        other => vec![as_text(other)],
    };
    if aud.is_empty() {
        return Err(thrown(
            "invalid_request_object",
            "Missing parameter value in the 'request' object: aud",
        ));
    }
    if !aud.iter().any(|a| a == facts.issuer) {
        return Err(thrown(
            "invalid_request_object",
            "Invalid parameter in the 'request' object: aud",
        ));
    }
    // Every known parameter of the query string must be in the request object with the same value.
    let mismatch = KNOWN_REQ_PARAMS
        .iter()
        .filter(|p| !p.is_empty())
        .any(|param| {
            facts.params.iter().any(|(k, _)| k == param)
                && !(matches!(*param, "request" | "request_uri")
                    || object
                        .get(*param)
                        .filter(|v| !v.is_null())
                        .is_some_and(|v| Some(as_text(v).as_str()) == facts.first(param)))
        });
    if mismatch {
        return Err(thrown(
            "invalid_request",
            "Invalid parameter. Parameters in 'request' object not matching with request parameters",
        ));
    }
    if e.boolean("encryption-required").unwrap_or(false) && !facts.encrypted {
        return Err(refuse(
            "invalid_request_object",
            "Request object not encrypted",
        ));
    }
    Ok(())
}

/// `SecureCibaSignedAuthenticationRequestExecutor.executeOnBackchannelAuthenticationRequest`.
pub(super) fn secure_ciba_signed(e: &Model, t: &Trigger) -> Result<(), Refusal> {
    let Some(facts) = t.ciba else {
        return Ok(());
    };
    let bad = |message: &str| Err(refuse("invalid_request", message));
    let first = |name: &str| facts.params.iter().find(|(k, _)| k == name);
    if first("request").is_none() && first("request_uri").is_none() {
        return bad("Missing parameter: 'request' or 'request_uri'");
    }
    let Some(object) = facts.signed.filter(|o| !o.is_empty()) else {
        return bad("Invalid parameter: : 'request' or 'request_uri'");
    };
    let now = crate::clock::current_time();
    let Some(exp) = object.get("exp").map(as_long) else {
        return bad("Missing parameter in the signed authentication request: exp");
    };
    if now > exp {
        return bad("Request Expired");
    }
    let Some(nbf) = object.get("nbf").map(as_long) else {
        return bad("Missing parameter in the signed authentication request: nbf");
    };
    if now < nbf {
        return bad("Request not yet being processed");
    }
    if exp - nbf > integer(e, "available-period", 3600) {
        return bad("signed authentication request's available period is long");
    }
    let Some(audience) = object.get("aud") else {
        return bad("Missing parameter in the 'request' object: aud");
    };
    let aud: Vec<String> = match audience {
        Value::Array(items) => items.iter().map(as_text).collect(),
        other => vec![as_text(other)],
    };
    if aud.is_empty() {
        return bad("Missing parameter value in the 'request' object: aud");
    }
    if !aud.iter().any(|a| a == facts.issuer) {
        return bad("Invalid parameter in the 'request' object: aud");
    }
    let Some(iss) = object.get("iss") else {
        return bad("Missing parameter in the 'request' object: iss");
    };
    let client = t.client.ok_or_else(|| {
        npe("Cannot invoke \"org.keycloak.models.ClientModel.getClientId()\" because \"client\" is null")
    })?;
    if as_text(iss) != client.client_id {
        return bad("Invalid parameter in the 'request' object: iss");
    }
    if !object.contains_key("iat") {
        return bad("Missing parameter in the signed authentication request: iat");
    }
    if !object.contains_key("jti") {
        return bad("Missing parameter in the signed authentication request: jti");
    }
    Ok(())
}

/// `IntentClientBindCheckExecutor.checkIntentClientBind`.
pub(super) fn intent_client_bind(e: &Model, t: &Trigger) -> Result<(), Refusal> {
    let endpoint = e.string("intent-client-bind-check-endpoint");
    let valid = endpoint
        .as_deref()
        .is_some_and(|u| u.starts_with("http://") || u.starts_with("https://"));
    let Some(endpoint) = endpoint.filter(|_| valid) else {
        return Err(refuse(
            "server_error",
            "invalid Intent Client Bind Check Endpoint setting",
        ));
    };
    let client = t
        .client
        .ok_or_else(|| npe("Cannot invoke \"org.keycloak.models.ClientModel.getClientId()\" because \"client\" is null"))?;
    let intent = retrieve_intent_id(e, t.auth.and_then(|a| a.claims))?;
    let body =
        serde_json::json!({ "intent_id": intent, "client_id": client.client_id }).to_string();
    let answer = crate::outgoing::blocking(|| crate::outgoing::post_json(&endpoint, &body));
    let bad = || {
        refuse(
            "invalid_request",
            "checking intent bound with client failed",
        )
    };
    let answer = answer.map_err(|_| bad())?;
    // `asJson(IntentBindCheckResponse.class)`: a body that is not a JSON object, or has a member other than `is_bound`
    // (`FAIL_ON_UNKNOWN_PROPERTIES`), is an `IOException`.
    let parsed: Value = serde_json::from_slice(&answer.body).map_err(|_| bad())?;
    let Value::Object(members) = parsed else {
        return Err(bad());
    };
    if members.keys().any(|k| k != "is_bound") {
        return Err(bad());
    }
    match members.get("is_bound") {
        Some(Value::Bool(true)) => Ok(()),
        Some(Value::Bool(false)) => Err(refuse(
            "invalid_request",
            "The intent is not bound with the client",
        )),
        None | Some(Value::Null) => Err(npe(
            "Cannot invoke \"java.lang.Boolean.booleanValue()\" because \"response.isBound\" is null",
        )),
        Some(_) => Err(bad()),
    }
}

/// `retrieveIntentId`: the essential `ID_TOKEN` claim named by `intent-name`, read from the request's `claims`.
fn retrieve_intent_id(e: &Model, claims: Option<&str>) -> Result<String, Refusal> {
    let invalid = |m: &str| refuse("invalid_request", m);
    let claims = claims
        .filter(|c| !c.is_empty())
        .ok_or_else(|| invalid("no claim for an intent value in an authorization request"))?;
    let name = e
        .string("intent-name")
        .filter(|n| !n.is_empty())
        .ok_or_else(|| invalid("invalid intent name setting"))?;
    let parsed: Value =
        serde_json::from_str(claims).map_err(|_| invalid("invalid claim for an intent value"))?;
    let Value::Object(root) = parsed else {
        return Err(invalid("invalid claim for an intent value"));
    };
    let id_token = root.get("id_token").and_then(Value::as_object);
    let Some(claim) = id_token.and_then(|m| m.get(&name)).filter(|v| !v.is_null()) else {
        return Err(invalid("no claim for an intent value for ID token"));
    };
    let essential = claim
        .get("essential")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !essential {
        return Err(invalid(
            "not specifying a claim for an intent as essential claim",
        ));
    }
    match claim.get("value") {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Null) | None => Err(invalid("invalid intent value")),
        Some(other) => Ok(as_text(other)),
    }
}

/// `SecureClientAuthenticationAssertionExecutor.validateClientAssertion`: a confidential client that sent a
/// `client_assertion` of the JWT bearer type must have sent a well-formed one whose single audience is the realm's
/// issuer.
pub(super) fn client_assertion(t: &Trigger) -> Result<(), Refusal> {
    let client = t
        .client
        .ok_or_else(|| npe("Cannot invoke \"org.keycloak.models.ClientModel.isPublicClient()\" because \"client\" is null"))?;
    if client.public_client {
        return Ok(());
    }
    let (Some(kind), Some(assertion)) = (t.client_assertion_type, t.client_assertion) else {
        return Ok(());
    };
    if kind != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
        return Ok(());
    }
    // `String.split` drops trailing empty strings.
    let mut parts: Vec<&str> = assertion.split('.').collect();
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    if parts.len() < 2 || parts.len() > 3 {
        return Err(refuse("invalid_request", "invalid client assertion format"));
    }
    let content =
        crate::oidc::client_jws::java_b64url_decode(parts[1]).map_err(Refusal::Runtime)?;
    let token: Value = serde_json::from_slice(&content)
        .map_err(|_| refuse("invalid_request", "invalid client assertion"))?;
    let audience = match token.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let issuer = t.issuer.unwrap_or_default();
    if audience.len() != 1 || audience[0] != issuer {
        return Err(refuse(
            "invalid_request",
            "invalid audience in client assertion",
        ));
    }
    Ok(())
}

/// `PreAuthorizationRequestContext`: the client id and the query parameters, and what the lookup by client id found.
#[derive(Debug, Clone, Copy)]
pub struct PreAuthFacts<'a> {
    pub client_id: &'a str,
    /// The endpoint's request parameters (`getRequestParameters()`).
    pub params: &'a [(String, String)],
    /// `isStandardFlowEnabled() || isImplicitFlowEnabled()` of `realm.getClientByClientId(clientId)`; `None` when
    /// there is no such client.
    pub redirect_flow: Option<bool>,
}

impl PreAuthFacts<'_> {
    fn first(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// `SecureRedirectUrisEnforcerExecutor.executeOnEvent` for `PRE_AUTHORIZATION_REQUEST`: the `redirect_uri` parameter
/// of a client with a redirect-based flow is validated as a parameter (`verifyRedirectUri(param, true)`).
pub(super) fn pre_auth_redirect(e: &Model, t: &Trigger) -> Result<(), Refusal> {
    let pre = t
        .pre_auth
        .ok_or_else(|| npe("Cannot invoke a method of \"PreAuthorizationRequestContext\""))?;
    let Some(redirect_flow) = pre.redirect_flow else {
        return Err(refuse("invalid_request", "Invalid parameter: clientId"));
    };
    if !redirect_flow {
        return Ok(());
    }
    let config = super::super::redirect_uris::Config::of(|name| e.get(name).cloned());
    // `new URI(null)`.
    let uri = pre
        .first("redirect_uri")
        .ok_or_else(|| npe("Cannot invoke \"String.length()\" because \"this.input\" is null"))?;
    super::super::redirect_uris::verify_uri(&config, uri, true)
}

/// `SecureParContentsExecutor.executeOnEvent`: the `request_uri` must be there and be a PAR one, the pushed request
/// must still be in the store (`PAR not found. not issued or used multiple times.`), and every name of the query
/// but `request_uri` must be one of the pushed names (`PAR request did not include necessary parameters`, which also
/// removes the pushed request). A pushed request object (`request`) counts by its claim names (`authorize::par_object_names`).
pub(super) fn par_contents(t: &Trigger) -> Result<(), Refusal> {
    let pre = t
        .pre_auth
        .ok_or_else(|| npe("Cannot invoke a method of \"PreAuthorizationRequestContext\""))?;
    let Some(request_uri) = pre.first("request_uri") else {
        return Err(refuse("invalid_request", "request_uri not included."));
    };
    if !crate::oidc::par::is_par_request_uri(request_uri) {
        return Err(refuse("invalid_request", "PAR request_uri not included."));
    }
    let Some(pushed) = crate::oidc::par::peek_names(request_uri) else {
        return Err(refuse(
            "invalid_request",
            "PAR not found. not issued or used multiple times.",
        ));
    };
    let mut pushed = pushed;
    if let Some(object) = crate::oidc::par::peek_param(request_uri, "request") {
        // `getParRetrievedRequestParameters`: the pushed names other than `request` plus the object's. The parser's
        // exception (the object is validated again here) escapes the executor as a runtime exception.
        let (Some(realm), Some(client_id)) = (t.realm, Some(pre.client_id)) else {
            return Ok(());
        };
        let Some(client) = realm.any_client_by_client_id(client_id) else {
            return Err(npe(
                "Cannot invoke \"org.keycloak.models.ClientModel\" method on a null client",
            ));
        };
        pushed.retain(|n| n != "request");
        match crate::oidc::authorize::par_object_names(realm, client, &object) {
            Ok(Some(names)) => pushed.extend(names),
            Ok(None) => return Ok(()),
            Err(e) => return Err(Refusal::Runtime(e)),
        }
    }
    if pre
        .params
        .iter()
        .any(|(k, _)| k != "request_uri" && !pushed.contains(k))
    {
        crate::oidc::par::remove(request_uri);
        return Err(refuse(
            "invalid_request",
            "PAR request did not include necessary parameters",
        ));
    }
    Ok(())
}
