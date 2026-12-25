//! `POST /realms/{realm}/protocol/openid-connect/token/introspect` (`TokenIntrospectionEndpoint` with
//! `AccessTokenIntrospectionProvider` and `RefreshTokenIntrospectionProvider`): a confidential client asks whether a
//! token is active; an active token's basic claims are re-mapped by the introspection mappers.

use super::event::{EventBuilder, details};
use super::password::{self, now_millis};
use super::tokens::{self, Claims, Context, Target};
use super::{CorsMode, Params, client_auth, refresh, reply, verify};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::users;

pub async fn handle(request: &Request, realm: &Realm) -> Result<Response, String> {
    let mut event = EventBuilder::new(realm, request);
    event.event("INTROSPECT_TOKEN");
    let answer = endpoint(request, realm, &mut event).await;
    event.flush().await;
    answer
}

/// `TokenIntrospectionEndpoint.introspect`.
async fn endpoint(
    request: &Request,
    realm: &Realm,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let error = |status: u16, error: &str, description: &str| {
        reply::json_error(
            request,
            realm,
            status,
            error,
            description,
            CorsMode::None,
            &[],
        )
    };
    // `throwErrorResponseException`: the description as the `detail` detail, then the error.
    let refuse = |event: &mut EventBuilder, status: u16, description: &str| {
        event.detail("detail", Some(description));
        event.error("invalid_request");
        error(status, "invalid_request", description)
    };
    if super::ssl_required(realm, request) {
        return Ok(error(403, "invalid_request", "HTTPS required"));
    }
    if !realm.column_bool("enabled") {
        return Ok(error(403, "access_denied", "Realm not enabled"));
    }
    let params = Params(super::form(request));
    let client = match client_auth::authenticate_client(request, realm, &params, event) {
        Ok(c) => c,
        // `AuthorizeClientUtil` throws an `ErrorResponseException` for a client of another protocol, which
        // `authorizeClient` rethrows; every other failure becomes "Authentication failed.".
        Err(a) if a.status == 400 && a.body.contains("Wrong client protocol.") => {
            return Ok(reply::json(
                request,
                realm,
                a.status,
                a.body,
                CorsMode::None,
                &[],
                &[],
            ));
        }
        Err(_) => return Ok(refuse(event, 401, "Authentication failed.")),
    };
    event.client(Some(&client.client_id));
    if client.public_client {
        return Ok(refuse(event, 403, "Client not allowed."));
    }
    if params.duplicated() {
        return Ok(refuse(event, 400, "duplicated parameter"));
    }
    let hint = params.first("token_type_hint").unwrap_or("access_token");
    let Some(encoded) = params.first("token") else {
        return Ok(refuse(event, 400, "Token not provided."));
    };
    let (refresh_hint, rpt) = match hint {
        "access_token" => (false, false),
        "refresh_token" => (true, false),
        // `RPTIntrospectionProviderFactory.ID`.
        "requesting_party_token" => (false, true),
        other => {
            return Ok(refuse(
                event,
                400,
                &format!("Unsupported token type [{other}]."),
            ));
        }
    };
    // `triggerOnEvent(new TokenIntrospectContext(formParams))`: a refusal is `throwErrorResponseException`, so the
    // `detail` detail and `invalid_request` come after the policy's own details.
    {
        use crate::realm::client_policies::{ClientFacts, Event, Refusal, Trigger};
        let facts = ClientFacts::of(realm, client);
        let mut trigger = Trigger::new(Event::TokenIntrospect);
        trigger.client = Some(&facts);
        trigger.request = Some(request);
        trigger.realm = Some(realm);
        trigger.client_assertion = params.first("client_assertion");
        trigger.client_assertion_type = params.first("client_assertion_type");
        let issuer_url = verify::realm_url(request, realm);
        trigger.issuer = Some(&issuer_url);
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
                event.error(&code);
                return Ok(refuse(event, 400, &detail));
            }
        }
    }
    // `AccessTokenIntrospectionProvider.introspect`: a `jwt` claim only when `Accept` is exactly `application/jwt`
    // and the authenticated client allows it.
    let jwt_client = (request.header("Accept") == Some("application/jwt")
        && client.attribute_true("client.introspection.response.allow.jwt.claim.enabled"))
    .then_some(client);
    let body = match introspect(
        request,
        realm,
        encoded,
        refresh_hint,
        rpt,
        jwt_client,
        event,
    )
    .await?
    {
        Some(active) => active,
        None => r#"{"active":false}"#.to_owned(),
    };
    Ok(reply::json(
        request,
        realm,
        200,
        body,
        CorsMode::None,
        &[],
        &[("Cache-Control", "no-cache".into())],
    ))
}

/// `introspectionChecks` then the active answer; `None` for an inactive token. Each failed check records its reason
/// and error, as `AccessTokenIntrospectionProvider` and `RefreshTokenIntrospectionProvider` do.
async fn introspect(
    request: &Request,
    realm: &Realm,
    encoded: &str,
    refresh_hint: bool,
    rpt: bool,
    jwt_client: Option<&crate::realm::model::Client>,
    event: &mut EventBuilder,
) -> Result<Option<String>, String> {
    let fail = |event: &mut EventBuilder, reason: &str, error: &str| {
        event.detail(details::REASON, Some(reason));
        event.error(error);
        Ok(None)
    };
    let now_ms = now_millis();
    let now = crate::clock::seconds(now_ms);
    // `verifyToken`: the signature (`SignatureProvider.verifier(kid)`: by the header's kid alone, scenario
    // `oidc_token_without_kid`) and the issuer only.
    let token = match verify::decode_by_kid(realm, encoded) {
        Some(t) if t.text("iss") == Some(verify::realm_url(request, realm).as_str()) => t,
        _ => return fail(event, "Access token JWT check failed", "invalid_token"),
    };
    event
        .detail(details::TOKEN_ID, token.jti())
        .detail(details::TOKEN_TYPE, token.typ());
    // `verifyToken`'s trace writes on the current span (`AccessTokenIntrospectionProvider.java:236-242`): the
    // verified token's issuer, session id and id (a null value is no attribute), access and refresh tokens alike.
    crate::tracing_provider::trace_token(token.text("iss"), token.text("sid"), token.jti());
    // `verifyClient`: the token's own client.
    let azp = token.text("azp");
    event.detail(details::TOKEN_ISSUED_FOR, azp);
    let azp_text = azp.unwrap_or("null");
    let Some(client) = azp.and_then(|azp| realm.any_client_by_client_id(azp)) else {
        return fail(
            event,
            &format!("Could not find client for {azp_text}"),
            "client_not_found",
        );
    };
    if !client.enabled {
        return fail(
            event,
            &format!("Client with clientId {azp_text} is disabled"),
            "client_disabled",
        );
    }
    if token.iat() < verify::client_not_before(realm, client)
        || !token.is_active(now)
        || verify::is_revoked(token.jti(), now)
    {
        return fail(
            event,
            &format!("Introspection access token for {azp_text} client: JWT check failed"),
            "invalid_token",
        );
    }
    event.session(token.text("sid"));
    let lookup = if refresh_hint {
        verify::refresh_lookup(&token)
    } else {
        verify::access_lookup(&token)
    };
    let mut stored = match verify::find_valid_session(realm, &token, client, lookup, now_ms).await?
    {
        // `UserSessionValidationResult.validSession`: `session.getContext().setUserSession(...)` traces its id.
        Ok(s) => {
            crate::tracing_provider::trace_attribute(
                crate::tracing_provider::attributes::SESSION_ID,
                &s.id,
            );
            s
        }
        Err(code) => {
            return fail(
                event,
                &format!("Introspection access token for {azp_text} client: {code}"),
                code,
            );
        }
    };
    // A transient session carries its user, loaded and checked enabled by `transient_session`.
    let (user, enabled) = match stored.transient_user.take() {
        Some(u) => (Some(*u), true),
        None => {
            let user = users::by_id(&stored.user_id).await?;
            let enabled = match &user {
                Some(u) => verify::user_enabled(realm, u).await?,
                None => false,
            };
            (user, enabled)
        }
    };
    event.user(user.as_ref().map(|u| u.id.as_str()));
    let user = match user {
        Some(u) if enabled && token.iat() >= u.not_before => u,
        found => {
            let reason = format!("Could not find valid user from user session {}", stored.id);
            let error = if found.is_none() {
                "user_not_found"
            } else {
                "user_disabled"
            };
            return fail(event, &reason, error);
        }
    };
    let role_ids = verify::user_role_ids(&user).await?;
    if stored.offline && !verify::offline_access_granted(realm, client, &user, &role_ids) {
        return fail(
            event,
            "Offline session invalid because offline access not granted anymore",
            "session_expired",
        );
    }
    if refresh_hint
        && realm.column_bool("revoke_refresh_token")
        && let Some(typ @ ("Refresh" | "Offline")) = token.typ()
    {
        let key = refresh::reuse_key(token.claims.get("reuse_id"));
        let mut notes = stored
            .client
            .as_ref()
            .map(|c| c.notes.clone())
            .unwrap_or_default();
        let jti = token.jti().unwrap_or("").to_owned();
        if refresh::validate_token_reuse(realm, &key, &jti, token.iat(), &mut notes, false).is_err()
        {
            return fail(
                event,
                &format!(
                    "Realm revoke refresh token, token type is {typ} and token is not eligible for introspection"
                ),
                "invalid_token",
            );
        }
    }

    if rpt {
        event.success();
        return Ok(Some(rpt_metadata(&token.claims)));
    }

    // `transformAccessToken`: the basic claims of the token, then the introspection mappers.
    let text = |name: &str| token.text(name).map(str::to_owned);
    let aud = match token.claims.get("aud") {
        Some(serde_json::Value::String(a)) => vec![a.clone()],
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .filter_map(|a| a.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    };
    let mut claims = Claims {
        jti: text("jti"),
        typ: text("typ"),
        sub: text("sub"),
        iat: token.num("iat"),
        exp: token.num("exp"),
        azp: text("azp"),
        iss: text("iss"),
        nonce: text("nonce"),
        scope: text("scope"),
        sid: text("sid"),
        aud,
        cnf_jkt: super::dpop::confirmation_of(&token.claims),
        cnf_x5t: super::mtls::confirmation_of(&token.claims),
        ..Claims::default()
    };
    if stored.client.is_some() {
        let mut ctx = Context::new(realm, client, &user, &role_ids, token.text("scope"), "rt");
        ctx.user_session_notes = stored.note_strings();
        if let Some(c) = &stored.client {
            ctx.client_session_notes = c.note_strings();
        }
        ctx.session_id = Some(stored.id.clone());
        tokens::load_mapper_inputs(&mut ctx).await?;
        if let Err(failure) = tokens::apply_mappers(&ctx, &mut claims, Target::Introspection) {
            return Err(failure.text().into());
        }
    }
    // `client_id`, `scope` dropped when blank, `username` when absent, `token_type`, `active`.
    if claims.scope.as_deref().is_some_and(|s| s.trim().is_empty()) {
        claims.scope = None;
    }
    let username_present = claims.other.contains_key(&"username".to_owned());
    // `ObjectNode.put("client_id", azp)`: a mapped `client_id` claim (the service account's note mapper) keeps its
    // place and takes the value.
    let azp = crate::json::json_string(claims.azp.as_deref().unwrap_or(""));
    let mut extra = String::new();
    if claims.other.contains_key(&"client_id".to_owned()) {
        claims.other.insert(
            "client_id".to_owned(),
            crate::json::JValue::str(claims.azp.clone().unwrap_or_default()),
        );
    } else {
        extra.push_str(&format!(r#","client_id":{azp}"#));
    }
    let mut json = claims.to_json();
    // `session.tokens().encode(accessToken)`: the transformed token, signed and typed as the authenticated
    // client's access token is (`DefaultTokenManager.signatureAlgorithm`, `type`).
    let jwt = match jwt_client {
        Some(c) => {
            let alg = password::signature_algorithm(realm, c, "access.token.signed.response.alg");
            let typ = if c.attribute_true("access.token.header.type.rfc9068") {
                "at+jwt"
            } else {
                "JWT"
            };
            Some(password::sign(realm, &alg, typ, &json)?)
        }
        None => None,
    };
    json.pop();
    if !username_present {
        let username = match claims.other.get(&"preferred_username".to_owned()) {
            Some(crate::json::JValue::Json(serde_json::Value::String(s))) => s.clone(),
            _ => user.username.clone(),
        };
        extra.push_str(&format!(
            r#","username":{}"#,
            crate::json::json_string(&username)
        ));
    }
    extra.push_str(&format!(
        r#","token_type":{},"active":true}}"#,
        claims
            .typ
            .as_deref()
            .map_or("null".to_owned(), crate::json::json_string)
    ));
    if json.len() > 1 {
        json.push_str(&extra);
    } else {
        json.push_str(&extra[1..]);
    }
    if let Some(jwt) = jwt {
        json.pop();
        json.push_str(&format!(r#","jwt":{}}}"#, crate::json::json_string(&jwt)));
    }
    event.success();
    Ok(Some(json))
}

/// `RPTIntrospectionProvider.introspect`'s answer: a fresh `AccessToken` carrying only `jti`, `exp`, `nbf`, `iat`,
/// `aud`, `typ` and `acr` of the token (absent ones are no member; one audience is a string), then the
/// `authorization` claim's permissions as `UmaPermissionRepresentation` (`scopes`, `rsid`, `rsname`, `resource_id`,
/// `resource_scopes`; empty scope sets are no member), and `active`. Members are written in that order by hand:
/// the claim map is not insertion-ordered.
fn rpt_metadata(claims: &serde_json::Value) -> String {
    use serde_json::Value;
    let mut members: Vec<String> = Vec::new();
    let mut member = |name: &str, value: &Value| {
        members.push(format!("{}:{value}", crate::json::json_string(name)))
    };
    for name in ["jti", "exp", "nbf", "iat", "aud", "typ", "acr"] {
        match claims.get(name) {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) if name == "aud" => match items.as_slice() {
                [] => {}
                [one] => member(name, one),
                _ => member(name, &Value::Array(items.clone())),
            },
            Some(value) => member(name, value),
        }
    }
    if let Some(authorization) = claims.get("authorization").filter(|a| a.is_object()) {
        let permissions: Vec<String> = authorization
            .get("permissions")
            .and_then(Value::as_array)
            .map(|all| {
                all.iter()
                    .map(|p| {
                        let scopes = p
                            .get("scopes")
                            .filter(|s| s.as_array().is_some_and(|a| !a.is_empty()));
                        let mut m: Vec<String> = Vec::new();
                        let mut put = |name: &str, value: &Value| {
                            m.push(format!("{}:{value}", crate::json::json_string(name)))
                        };
                        if let Some(scopes) = scopes {
                            put("scopes", scopes);
                        }
                        for (from, to) in [
                            ("rsid", "rsid"),
                            ("rsname", "rsname"),
                            ("rsid", "resource_id"),
                        ] {
                            if let Some(v) = p.get(from).filter(|v| !v.is_null()) {
                                put(to, v);
                            }
                        }
                        if let Some(scopes) = scopes {
                            put("resource_scopes", scopes);
                        }
                        format!("{{{}}}", m.join(","))
                    })
                    .collect()
            })
            .unwrap_or_default();
        members.push(format!(r#""permissions":[{}]"#, permissions.join(",")));
    }
    members.push(r#""active":true"#.to_owned());
    format!("{{{}}}", members.join(","))
}
