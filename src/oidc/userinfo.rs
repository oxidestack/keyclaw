//! `GET|POST /realms/{realm}/protocol/openid-connect/userinfo` (`UserInfoEndpoint`): the access token from the
//! `Authorization` header or the `access_token` form parameter, errors only as a `WWW-Authenticate` challenge with an
//! empty `text/plain` body (`OAuth2Error.json(false)`), and the claims of the userinfo mappers as a JSON map.

use super::event::{EventBuilder, details};
use super::password::now_millis;
use super::tokens::{self, Claims, Context, Target};
use super::{CorsMode, Params, reply, verify};
use crate::http1::{Request, Response};
use crate::json::{JMap, JValue};
use crate::realm::Realm;
use crate::realm::http::{html_security_headers, security_headers};
use crate::users;

/// `DPoPUtil.DPOP_SUPPORTED_ALGS` as the challenge lists them (the discovery document's DPoP algorithms).
const DPOP_ALGS: &str = "PS384 RS384 EdDSA ES384 ES256 RS256 ES512 PS256 PS512 RS512";

/// An `OAuth2Error` under construction: the scheme of the presented token and the CORS mode the answer is sent with.
struct Challenge<'a> {
    scheme: Option<String>,
    cors: CorsMode<'a>,
}

impl<'a> Challenge<'a> {
    /// `OAuth2Error.build` without JSON: the challenge, `Access-Control-Expose-Headers` gaining `WWW-Authenticate`.
    fn build(
        &self,
        request: &Request,
        realm: &Realm,
        status: u16,
        error: Option<(&str, &str)>,
    ) -> Response {
        let mut challenge = if self.scheme.as_deref() == Some("DPoP") {
            format!(r#"DPoP algs="{DPOP_ALGS}", realm="{}""#, realm.name)
        } else {
            format!(r#"Bearer realm="{}""#, realm.name)
        };
        if let Some((error, description)) = error {
            challenge.push_str(&format!(
                r#", error="{error}", error_description="{description}""#
            ));
        }
        let r = reply::cors(
            Response::new(status),
            request,
            self.cors,
            &["Access-Control-Allow-Methods", "WWW-Authenticate"],
        )
        .header("content-length", "0")
        .length_by_vertx();
        let mut headers = vec![
            ("Content-Type", "text/plain;charset=utf-8".to_owned()),
            ("WWW-Authenticate", challenge),
        ];
        headers.extend(page_security_headers(request, realm, status));
        reply::sorted(r, headers)
    }
}

/// The security headers of a `text/plain` answer: the HTML set for a form request, the generic set otherwise.
fn page_security_headers(
    request: &Request,
    realm: &Realm,
    status: u16,
) -> Vec<(&'static str, String)> {
    if is_form(request) {
        html_security_headers(Response::new(status), Some(realm)).headers
    } else {
        security_headers(Response::new(status), Some(realm), false).headers
    }
}

fn is_form(request: &Request) -> bool {
    request.header("Content-Type").is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    })
}

/// `AppAuthManager.extractAuthorizationHeaderTokenOrReturnNull`: a `Bearer` (any case) or `DPoP` scheme and a token.
fn authorization_header(request: &Request) -> Option<(String, String)> {
    let header = request.header("Authorization")?;
    let parts: Vec<&str> = header.split_whitespace().collect();
    let [scheme, token] = parts.as_slice() else {
        return None;
    };
    if !scheme.eq_ignore_ascii_case("bearer") && *scheme != "DPoP" {
        return None;
    }
    Some(((*scheme).to_owned(), (*token).to_owned()))
}

pub async fn handle(request: &Request, realm: &Realm) -> Result<Response, String> {
    // More than one `Authorization` header is a `NotAuthorizedException` (RESTEasy's plain JSON 401, no challenge);
    // the admin and account APIs read the first header only (both recorded from 26.5.3).
    if request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
        .count()
        > 1
    {
        return Ok(crate::realm::http::json(
            Some(realm),
            401,
            r#"{"error":"HTTP 401 Unauthorized"}"#,
        ));
    }
    let mut challenge = Challenge {
        scheme: None,
        cors: CorsMode::None,
    };
    let mut token: Option<String> = None;
    if let Some((scheme, t)) = authorization_header(request) {
        challenge.scheme = Some(scheme);
        token = Some(t);
    }
    if request.method == "POST" && is_form(request) {
        let params = Params(super::form(request));
        let count = params.0.iter().filter(|(k, _)| k == "access_token").count();
        if count > 1 {
            return Ok(challenge.build(
                request,
                realm,
                400,
                Some(("invalid_request", "Duplicate parameter")),
            ));
        }
        if let Some(t) = params.first("access_token") {
            if token.is_some() {
                challenge.cors = CorsMode::All;
                return Ok(challenge.build(
                    request,
                    realm,
                    400,
                    Some((
                        "invalid_request",
                        "More than one method used for including an access token",
                    )),
                ));
            }
            challenge.scheme = Some("Bearer".into());
            token = Some(t.to_owned());
        }
    }
    challenge.cors = CorsMode::All;
    let mut event = EventBuilder::new(realm, request);
    event
        .event("USER_INFO_REQUEST")
        .detail(details::AUTH_METHOD, Some(details::VALIDATE_ACCESS_TOKEN));
    let answer = issue_user_info(request, realm, challenge, token, &mut event).await;
    event.flush().await;
    answer
}

/// `TokenVerifier.verify()` over the realm's keys as `UserInfoEndpoint` runs it, with the `VerificationException`
/// message a failure carries: `withDefaultChecks().realmUrl(...)` (issuer, type, active) with
/// `DPoPUtil.withDPoPVerifier` (the DPoP feature is on by default: `Bearer` or `DPoP` types, then the scheme and the
/// token's client).
fn verify_token(
    request: &Request,
    realm: &Realm,
    encoded: &str,
    scheme: Option<&str>,
    now: i64,
) -> Result<verify::Token, super::dpop::Refusal> {
    use super::dpop::Refusal;
    let t = verify_signed(request, realm, encoded, now).map_err(Refusal::Invalid)?;
    super::dpop::check_scheme(request, realm, scheme == Some("DPoP"), encoded, &t.claims)?;
    Ok(t)
}

/// The checks before the DPoP ones: the key, signature, issuer, type and activity.
fn verify_signed(
    request: &Request,
    realm: &Realm,
    encoded: &str,
    now: i64,
) -> Result<verify::Token, String> {
    use serde_json::Value;
    let parts: Vec<&str> = encoded.split('.').collect();
    // `new JWSInput(token)`: three base64url parts and a JSON header.
    let header = (parts.len() == 3)
        .then(|| crate::crypto::b64url_decode(parts[0]))
        .flatten()
        .filter(|_| {
            parts[1..]
                .iter()
                .all(|p| crate::crypto::b64url_decode(p).is_some())
        })
        .and_then(|h| serde_json::from_slice::<Value>(&h).ok())
        .ok_or("Failed to parse JWT")?;
    // `SignatureProvider.verifier(kid)`: the key the header's `kid` names; `DefaultKeyManager.getKey` finds none for a
    // `null` kid, so a token without one is refused even when the realm's active key signed it (scenario
    // `oidc_token_without_kid`).
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    let has_key = header
        .get("kid")
        .and_then(Value::as_str)
        .is_some_and(|kid| {
            realm.keys.iter().any(|k| {
                k.kid == kid && k.key_use == "SIG" && k.status().enabled() && k.algorithm == alg
            })
        });
    if !has_key {
        return Err("Key not found".into());
    }
    // `readJsonContent(AccessToken.class)`, then the signature.
    if crate::crypto::b64url_decode(parts[1])
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .is_none_or(|v| !v.is_object())
    {
        return Err("Failed to read access token from JWT".into());
    }
    let Some(t) = verify::decode_by_kid(realm, encoded) else {
        return Err(
            "org.keycloak.exceptions.TokenSignatureInvalidException: Invalid token signature"
                .into(),
        );
    };
    let realm_url = verify::realm_url(request, realm);
    if t.text("iss") != Some(realm_url.as_str()) {
        return Err(format!("Invalid token issuer. Expected '{realm_url}'"));
    }
    if !t
        .typ()
        .is_some_and(|typ| typ.eq_ignore_ascii_case("Bearer") || typ.eq_ignore_ascii_case("DPoP"))
    {
        return Err(format!(
            "Token type is incorrect. Expected '[Bearer, DPoP]' but was '{}'",
            t.typ().unwrap_or("null")
        ));
    }
    if !t.is_active(now) {
        return Err("Token is not active".into());
    }
    Ok(t)
}

/// `UserInfoEndpoint.issueUserInfo`.
async fn issue_user_info(
    request: &Request,
    realm: &Realm,
    mut challenge: Challenge<'_>,
    token: Option<String>,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    // `triggerOnEvent(new UserInfoRequestContext(...))`: before the token is looked at, and before the context's client
    // is set (the conditions that read the client see none).
    {
        let mut trigger = crate::realm::client_policies::Trigger::new(
            crate::realm::client_policies::Event::UserinfoRequest,
        );
        trigger.request = Some(request);
        trigger.realm = Some(realm);
        trigger.presented_token = token.as_deref();
        match crate::realm::client_policies::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(crate::realm::client_policies::Refusal::Runtime(m)) => return Err(m),
            Err(crate::realm::client_policies::Refusal::Policy { error, detail }) => {
                event
                    .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
                    .detail(details::CLIENT_POLICY_ERROR, Some(&error))
                    .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(&detail));
                event.error(&error);
                // `OAuth2Error.error(...)` knows only these; any other code (`invalid_dpop_proof`) is an
                // `IllegalArgumentException`, an uncaught 500.
                if !matches!(
                    error.as_str(),
                    "invalid_grant"
                        | "invalid_request"
                        | "unauthorized_client"
                        | "unsupported_grant_type"
                        | "invalid_scope"
                        | "invalid_client"
                        | "invalid_token"
                        | "insufficient_scope"
                        | "server_error"
                ) {
                    return Err(format!(
                        "java.lang.IllegalArgumentException: Unrecognized OAuth 2.0 error: {error}"
                    ));
                }
                // `.status(cpe.getErrorStatus())`: 400 whatever the code.
                return Ok(challenge.build(
                    request,
                    realm,
                    400,
                    Some((error.as_str(), detail.as_str())),
                ));
            }
        }
    }
    let Some(encoded) = token else {
        event.detail(details::REASON, Some("Missing token"));
        event.error("invalid_token");
        return Ok(challenge.build(request, realm, 401, None));
    };
    let failed = |c: &Challenge<'_>, event: &mut EventBuilder, reason: &str| {
        event.detail(details::REASON, Some(reason));
        event.error("invalid_token");
        c.build(
            request,
            realm,
            401,
            Some(("invalid_token", "Token verification failed")),
        )
    };
    let now_ms = now_millis();
    let now = crate::clock::seconds(now_ms);
    // `TokenVerifier.withDefaultChecks().realmUrl(...)` with the DPoP verifier.
    let t = match verify_token(request, realm, &encoded, challenge.scheme.as_deref(), now) {
        Ok(t) => t,
        Err(super::dpop::Refusal::Invalid(reason)) => {
            return Ok(failed(&challenge, event, &reason));
        }
        // `JWKParser` does not know the proof's key type: an uncaught exception, not a verification failure.
        Err(super::dpop::Refusal::Uncaught(e)) => return Err(e),
    };
    if !t
        .text("scope")
        .is_some_and(|s| s.split(' ').any(|w| w == "openid"))
    {
        event.detail(details::REASON, Some("Missing openid scope"));
        event.error("access_denied");
        return Ok(challenge.build(
            request,
            realm,
            403,
            Some(("insufficient_scope", "Missing openid scope")),
        ));
    }
    let Some(client) = t
        .text("azp")
        .and_then(|azp| realm.any_client_by_client_id(azp))
    else {
        event.error("client_not_found");
        return Ok(challenge.build(
            request,
            realm,
            401,
            Some(("invalid_token", "Client not found")),
        ));
    };
    if t.iat() < verify::client_not_before(realm, client) {
        return Ok(failed(&challenge, event, "Stale token"));
    }
    if verify::is_revoked(t.jti(), now) {
        // `TokenVerifier.verify`: "JWT check failed for check " + the check's `Object.toString()`.
        let reason = format!(
            "JWT check failed for check org.keycloak.protocol.oidc.TokenManager$TokenRevocationCheck@{}",
            &crate::crypto::uuid_v4()[..8]
        );
        return Ok(failed(&challenge, event, &reason));
    }
    challenge.cors = CorsMode::Client(client);
    let invalid = |c: &Challenge<'_>, description: &str| {
        c.build(request, realm, 401, Some(("invalid_token", description)))
    };
    if client
        .protocol
        .as_deref()
        .is_some_and(|p| p != "openid-connect")
    {
        event.detail(details::REASON, Some("Wrong client protocol"));
        event.error("invalid_client");
        return Ok(invalid(&challenge, "Wrong client protocol"));
    }
    // `session.getContext().setClient(clientModel)` (`UserInfoEndpoint.java:231`).
    crate::logging::mdc_request_put("clientId", Some(&client.client_id));
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::CLIENT_ID,
        &client.client_id,
    );
    event.client(Some(&client.client_id));
    if !client.enabled {
        event.error("client_disabled");
        return Ok(invalid(&challenge, "Client disabled"));
    }
    event.session(t.text("sid"));
    let lookup = verify::access_lookup(&t);
    let stored = match verify::find_valid_session(realm, &t, client, lookup, now_ms).await? {
        // `UserSessionUtil.findValidSession`: the valid session becomes the context's (`UserSessionUtil.java:267`).
        Ok(s) => {
            crate::tracing_provider::trace_attribute(
                crate::tracing_provider::attributes::SESSION_ID,
                &s.id,
            );
            s
        }
        Err(code) => {
            event.error(code);
            return Ok(invalid(&challenge, code));
        }
    };
    let Some(user) = users::by_id(&stored.user_id).await? else {
        event.error("user_not_found");
        return Ok(invalid(&challenge, "User not found"));
    };
    event
        .user(Some(&user.id))
        .detail(details::USERNAME, Some(&user.username));
    if !verify::user_enabled(realm, &user).await? {
        event.error("user_disabled");
        return Ok(invalid(&challenge, "User disabled"));
    }
    // KEYCLOAK-6771 Certificate Bound Token (RFC 8705 section 3).
    if super::mtls::bound_client(client) {
        let claims = &t.claims;
        let has_cnf = claims.get("cnf").is_some_and(|c| !c.is_null());
        if !super::mtls::verify_binding(super::mtls::confirmation_of(claims).as_deref(), has_cnf) {
            event.detail(details::REASON, Some(super::mtls::CERT_VERIFY_ERROR_DESC));
            event.error("not_allowed");
            return Ok(invalid(&challenge, super::mtls::CERT_VERIFY_ERROR_DESC));
        }
    }

    // `transformUserInfoAccessToken` from the client session context of the token's scope, then
    // `generateUserInfoClaims`.
    let mut role_ids = user.role_ids.clone();
    for g in &user.groups {
        role_ids.extend(users::group_role_ids_with_parents(g).await?);
    }
    let mut ctx = Context::new(realm, client, &user, &role_ids, t.text("scope"), "rt");
    ctx.user_session_notes = stored.note_strings();
    if let Some(c) = &stored.client {
        ctx.client_session_notes = c.note_strings();
    }
    ctx.session_id = Some(stored.id.clone());
    tokens::load_mapper_inputs(&mut ctx).await?;
    let mut info = Claims::default();
    if let Err(failure) = tokens::apply_mappers(&ctx, &mut info, Target::UserInfo) {
        return Err(failure.text().into());
    }
    let jwe = super::authorize::response_jwe::encrypt_by;
    let userinfo = &super::authorize::response_jwe::USERINFO;
    let encrypt = client.attribute(USER_INFO_ENCRYPTED_RESPONSE_ALG).is_some();
    let (body, content_type) = if let Some(signed_alg) =
        client.attribute(USER_INFO_RESPONSE_SIGNATURE_ALG)
    {
        // `claims.put("iss", ..)`, `claims.put("aud", clientId)`: the audience a string here.
        let claims = user_info_claims_signed(
            &info,
            &user.id,
            &verify::realm_url(request, realm),
            &client.client_id,
        );
        let alg =
            super::password::signature_algorithm(realm, client, USER_INFO_RESPONSE_SIGNATURE_ALG);
        let signed = super::password::sign(realm, &alg, "JWT", &claims)?;
        // A failed encryption is `error.status(500).build()`: the bare challenge with a 500.
        let body = if encrypt {
            match jwe(&realm.id, client, userinfo, Some("JWT"), signed) {
                Ok(b) => b,
                Err(_) => return Ok(challenge.build(request, realm, 500, None)),
            }
        } else {
            signed
        };
        event.detail(details::SIGNATURE_REQUIRED, Some("true"));
        event.detail(details::SIGNATURE_ALGORITHM, Some(signed_alg));
        (body, "application/jwt")
    } else if encrypt {
        let claims = user_info_claims(&info, &user.id);
        let body = match jwe(&realm.id, client, userinfo, None, claims) {
            Ok(b) => b,
            Err(_) => return Ok(challenge.build(request, realm, 500, None)),
        };
        event.detail(details::SIGNATURE_REQUIRED, Some("false"));
        (body, "application/jwt")
    } else {
        event.detail(details::SIGNATURE_REQUIRED, Some("false"));
        (user_info_claims(&info, &user.id), "application/json")
    };
    event.success();
    Ok(reply::entity(
        request,
        realm,
        200,
        body,
        content_type,
        challenge.cors,
        &["Access-Control-Allow-Methods"],
        &[("Cache-Control", "no-cache".into())],
    ))
}

/// `OIDCConfigAttributes.USER_INFO_RESPONSE_SIGNATURE_ALG`.
const USER_INFO_RESPONSE_SIGNATURE_ALG: &str = "user.info.response.signature.alg";
/// `OIDCConfigAttributes.USER_INFO_ENCRYPTED_RESPONSE_ALG`.
const USER_INFO_ENCRYPTED_RESPONSE_ALG: &str = "user.info.encrypted.response.alg";

/// `TokenManager.generateUserInfoClaims`: a `HashMap` of `sub`, the mapped claims and the role maps (written in key
/// order; Java's is not contract).
pub(super) fn user_info_claims(info: &Claims, user_id: &str) -> String {
    user_info_claim_map(info, user_id, None)
}

/// The claims of a signed userinfo: `iss` and a string `aud` put over the mapped ones (`issueUserInfo`).
fn user_info_claims_signed(info: &Claims, user_id: &str, issuer: &str, audience: &str) -> String {
    user_info_claim_map(info, user_id, Some((issuer, audience)))
}

fn user_info_claim_map(info: &Claims, user_id: &str, signed: Option<(&str, &str)>) -> String {
    let mut claims = JMap::new();
    claims.insert(
        "sub".into(),
        JValue::str(info.sub.clone().unwrap_or_else(|| user_id.to_owned())),
    );
    if let Some(iss) = &info.iss {
        claims.insert("iss".into(), JValue::str(iss.clone()));
    }
    if !info.aud.is_empty() {
        claims.insert(
            "aud".into(),
            JValue::List(info.aud.iter().map(|a| JValue::str(a.clone())).collect()),
        );
    }
    for (k, v) in info.other.iter() {
        claims.insert(k.clone(), v.clone());
    }
    let roles = |set: &std::collections::BTreeSet<String>| {
        let mut m = JMap::new();
        m.insert(
            "roles".to_owned(),
            JValue::List(set.iter().map(|n| JValue::str(n.clone())).collect()),
        );
        JValue::Map(m)
    };
    if let Some(r) = &info.realm_access {
        claims.insert("realm_access".into(), roles(r));
    }
    if let Some(ra) = &info.resource_access {
        let mut m = JMap::new();
        for (client_id, set) in ra.iter() {
            m.insert(client_id.clone(), roles(set));
        }
        claims.insert("resource_access".into(), JValue::Map(m));
    }
    if let Some((issuer, audience)) = signed {
        claims.insert("iss".into(), JValue::str(issuer.to_owned()));
        claims.insert("aud".into(), JValue::str(audience.to_owned()));
    }
    let mut out = String::new();
    crate::json::write_map(&claims, &mut out);
    out
}
