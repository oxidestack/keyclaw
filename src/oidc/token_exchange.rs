//! `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` (`TokenExchangeGrantType`, served while
//! `token-exchange` (v1) or `token-exchange-standard` (v2) is on).
//!
//! The providers are tried in `order()` (`standard` before `default`): `StandardTokenExchangeProvider.supports` and,
//! with `token-exchange` on, `V1TokenExchangeProvider` (which supports every request). keyclaw ports v1's
//! internal-to-internal exchange: a subject access token of this realm exchanged for an access (and refresh) token of
//! the requesting client or of an audience client, the latter gated on `ClientPermissions.canExchangeTo` (the FGAP v1
//! `token-exchange.permission.client.<id>` scope permission over the realm's permissions client).
//!
//! Not ported (answered `unsupported_grant_type`, `docs/divergences.md`): the standard (v2) exchange itself,
//! impersonation (`requested_subject`), exchange to an identity provider (`requested_issuer`), the SAML 2.0 requested token type, and the `TOKEN_EXCHANGE_REQUEST` client-policy event.

mod external;

use serde_json::{Value, json};

use super::event::{EventBuilder, details};
use super::tokens::{self, Claims, Context};
use super::{Answer, CorsMode, Params, password, session, verify};
use crate::authz::evaluation::{Evaluator, Snapshot, Subject};
use crate::authz::evaluation_v1::V1;
use crate::http1::Request;
use crate::json::{JValue, ObjectWriter};
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::store::{self, Write};
use crate::{crypto, users};

/// `OAuth2Constants.TOKEN_EXCHANGE_GRANT_TYPE`.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const REFRESH_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:refresh_token";
const SAML2_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:saml2";
const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";

/// The token-id shortcut of an exchanged token (`onrtna:`, verified on the oracle): the grant context names no grant
/// type the encoder knows.
const SHORTCUT: &str = "na";

/// `TokenExchangeGrantTypeFactory.isSupported`.
pub fn supported() -> bool {
    v1_enabled() || standard_enabled()
}

fn v1_enabled() -> bool {
    crate::realm::features::enabled("token-exchange")
}

fn standard_enabled() -> bool {
    crate::realm::features::enabled("token-exchange-standard")
}

/// `TokenExchangeGrantType.getSupportedMultivaluedRequestParameters`.
pub const MULTIVALUED: [&str; 2] = ["audience", "resource"];

/// How the exchange stops early.
enum Stop<'a> {
    Answer(Answer<'a>),
    /// A path keyclaw does not serve.
    Unsupported,
}

impl<'a> From<Answer<'a>> for Stop<'a> {
    fn from(a: Answer<'a>) -> Self {
        Stop::Answer(a)
    }
}

/// `CorsErrorResponseException` after `event.detail(REASON, reason)` (when given) and `event.error(error)`.
fn refuse<'a>(
    event: &mut EventBuilder,
    reason: Option<&str>,
    error: &str,
    status: u16,
    oauth_error: &'static str,
    description: &str,
    client: &'a Client,
) -> Answer<'a> {
    if let Some(r) = reason {
        event.detail(details::REASON, Some(r));
    }
    event.error(error);
    Answer::error(status, oauth_error, description, CorsMode::Client(client))
}

pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    let unsupported = || {
        Answer::error(
            400,
            "unsupported_grant_type",
            "Unsupported grant_type",
            CorsMode::None,
        )
    };
    event
        .detail(details::AUTH_METHOD, Some("token_exchange"))
        .client(Some(&client.client_id));
    // The providers by `order()`: `standard` (10) before `default` (0).
    if standard_enabled() {
        match standard_supports(client.attribute("standard.token.exchange.enabled"), params) {
            Ok(()) => {
                if let Err(answer) = trigger_policy(realm, client, params, event) {
                    return answer;
                }
                return match crate::stack::debug_boxed(|| {
                    standard_exchange(request, realm, client, params, event)
                })
                .await
                {
                    Ok(answer) | Err(Stop::Answer(answer)) => answer,
                    Err(Stop::Unsupported) => unsupported(),
                };
            }
            Err(reason) if !v1_enabled() => {
                return refuse(
                    event,
                    Some(reason),
                    "invalid_request",
                    400,
                    "invalid_request",
                    reason,
                    client,
                );
            }
            Err(_) => {}
        }
    }
    // `V1TokenExchangeProvider.supports` holds for every request.
    if let Err(answer) = trigger_policy(realm, client, params, event) {
        return answer;
    }
    match crate::stack::debug_boxed(|| exchange(request, realm, client, params, event)).await {
        Ok(answer) | Err(Stop::Answer(answer)) => answer,
        Err(Stop::Unsupported) => unsupported(),
    }
}

/// `session.clientPolicy().triggerOnEvent(new TokenExchangeRequestContext(exchange))` once a provider supports the
/// request: a refusal is the event's `CorsErrorResponseException` with the policy's error and detail.
fn trigger_policy<'a>(
    realm: &Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<(), Answer<'a>> {
    use crate::realm::client_policies as cp;
    let facts = cp::ClientFacts::of(realm, client);
    let mut trigger = cp::Trigger::new(cp::Event::TokenExchangeRequest);
    trigger.client = Some(&facts);
    trigger.scope_param = params.first("scope");
    match cp::run(realm, &mut trigger) {
        Ok(_) => Ok(()),
        Err(cp::Refusal::Runtime(message)) => match server_error(&message) {
            Stop::Answer(answer) => Err(answer),
            Stop::Unsupported => unreachable!("server_error answers"),
        },
        Err(cp::Refusal::Policy { error, detail }) => Err(password::client_policy_error(
            event,
            &error,
            &detail,
            CorsMode::Client(client),
        )),
    }
}

/// `StandardTokenExchangeProvider.tokenExchange`: the subject token is an access token of the realm, exchanged for a
/// token issued to the requesting client. An audience client other than the requester, an ID token or SAML 2.0
/// requested token type, and a client that requires consent are not ported (`unsupported_grant_type`).
async fn standard_exchange<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<Answer<'a>, Stop<'a>> {
    event.detail("requested_token_type", params.first("requested_token_type"));
    let subject_token = params.first("subject_token").unwrap_or_default();
    let Some(subject) =
        crate::stack::debug_boxed(|| verify_identity_token(request, realm, subject_token))
            .await
            .map_err(|e| server_error(&e))?
    else {
        return Err(refuse(
            event,
            Some("subject_token validation failure"),
            "invalid_token",
            400,
            "invalid_request",
            "Invalid token",
            client,
        )
        .into());
    };
    event.user(Some(&subject.user.id));
    event.detail(details::USERNAME, Some(&subject.user.username));
    if subject.claims.get("sid").is_some() {
        event.session(Some(&subject.session.id));
    }
    event.detail("subject_token_client_id", subject.claims["azp"].as_str());
    // `getRequestedTokenType`.
    let requested_token_type = match params.first("requested_token_type") {
        None => ACCESS_TOKEN_TYPE,
        Some(t) if t == ACCESS_TOKEN_TYPE => t,
        Some(t) if t == REFRESH_TOKEN_TYPE => {
            // `isUseRefreshToken` and `standard.token.exchange.enableRefreshRequestedTokenType` other than `NO`.
            if client.attribute("use.refresh.tokens") != Some("false")
                && client.attribute("standard.token.exchange.enableRefreshRequestedTokenType")
                    == Some("SAME_SESSION")
            {
                t
            } else {
                return Err(unsupported_type(event, client).into());
            }
        }
        Some(t) if t == SAML2_TOKEN_TYPE => return Err(unsupported_type(event, client).into()),
        Some(_) => return Err(unsupported_type(event, client).into()),
    };
    event.detail("requested_token_type", Some(requested_token_type));
    // `getTargetAudienceClients`: the requester itself without an `audience` parameter.
    for (name, audience) in &params.0 {
        if name == "audience" && *audience != client.client_id {
            return Err(Stop::Unsupported);
        }
    }
    // `validateAudience`.
    if client.public_client {
        return Err(refuse(
            event,
            Some("Public client is not allowed to exchange token"),
            "invalid_client",
            400,
            "invalid_client",
            "Public client is not allowed to exchange token",
            client,
        )
        .into());
    }
    if !client.enabled {
        return Err(Stop::Unsupported);
    }
    let holder = subject.claims["azp"]
        .as_str()
        .and_then(|azp| realm.any_client_by_client_id(azp));
    if !holder.is_some_and(|h| h.id == client.id)
        && !has_audience(&subject.claims, &client.client_id)
    {
        return Err(refuse(
            event,
            Some("client is not within the token audience"),
            "not_allowed",
            403,
            "access_denied",
            "Client is not within the token audience",
            client,
        )
        .into());
    }
    if client.consent_required {
        return Err(Stop::Unsupported);
    }
    // `getRequestedScope`: the `scope` parameter as is.
    let scope = params.first("scope").unwrap_or_default().to_owned();
    crate::stack::debug_boxed(|| {
        issue(
            request,
            realm,
            client,
            client,
            event,
            subject,
            requested_token_type,
            &scope,
        )
    })
    .await
    .map_err(|e| server_error(&e))
}

/// `requested_token_type unsupported` of the standard provider.
fn unsupported_type<'a>(event: &mut EventBuilder, client: &'a Client) -> Answer<'a> {
    refuse(
        event,
        Some("requested_token_type unsupported"),
        "invalid_request",
        400,
        "invalid_request",
        "requested_token_type unsupported",
        client,
    )
}

/// `StandardTokenExchangeProvider.supports` for a client whose `standard.token.exchange.enabled` attribute is
/// `enabled`: `Err` carries `context.getUnsupportedReason()`.
fn standard_supports(enabled: Option<&str>, params: &Params) -> Result<(), &'static str> {
    if params.first("requested_subject").is_some() {
        return Err("Parameter 'requested_subject' is not supported for standard token exchange");
    }
    if params.first("requested_issuer").is_some() {
        return Err("Parameter 'requested_issuer' is not supported for standard token exchange");
    }
    if params.first("subject_issuer").is_some() {
        return Err("Parameter 'subject_issuer' is not supported for standard token exchange");
    }
    if !enabled.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        return Err("Standard token exchange is not enabled for the requested client");
    }
    if params.first("subject_token").is_none() {
        return Err("Parameter 'subject_token' required for standard token exchange");
    }
    match params.first("subject_token_type") {
        None => Err("Parameter 'subject_token_type' required for standard token exchange"),
        Some(t) if t != ACCESS_TOKEN_TYPE => {
            Err("Parameter 'subject_token' supports access tokens only")
        }
        Some(_) => Ok(()),
    }
}

/// The uncaught-exception answer (`KeycloakErrorHandler`).
fn server_error<'a>(message: &str) -> Stop<'a> {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.services.error.KeycloakErrorHandler",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message: &format!("Uncaught server error: {message}"),
    });
    Stop::Answer(Answer::error(
        500,
        "unknown_error",
        "For more on this error consult the server log.",
        CorsMode::None,
    ))
}

/// The verified subject token: its claims, user and user session.
struct Exchanged {
    claims: Value,
    user: users::User,
    session: session::StoredSession,
    /// The subject came from an external identity provider (`exchangeExternalToken`): no subject token, so no token
    /// holder or audience to check and none of its scopes.
    external: bool,
}

/// `V1TokenExchangeProvider.tokenExchange`.
async fn exchange<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<Answer<'a>, Stop<'a>> {
    let mut subject = None;
    if let Some(subject_token) = params.first("subject_token") {
        let subject_token_type = params.first("subject_token_type");
        // `isExternalInternalTokenExchangeRequest` / `getSubjectIssuer`.
        let subject_issuer = match params.first("subject_issuer") {
            Some(i) => Some(i.to_owned()),
            None if subject_token_type == Some(JWT_TOKEN_TYPE) => {
                match unverified_issuer(subject_token) {
                    Ok(iss) => iss,
                    Err(()) => {
                        return Err(refuse(
                            event,
                            Some("unable to parse jwt subject_token"),
                            "invalid_token",
                            400,
                            "invalid_request",
                            "Invalid token type, must be access token",
                            client,
                        )
                        .into());
                    }
                }
            }
            None => None,
        };
        if let Some(issuer) = subject_issuer.filter(|i| *i != verify::realm_url(request, realm)) {
            // `isExternalInternalTokenExchangeRequest`; with only `token-exchange-standard` on, the v2 provider
            // is not ported.
            if !v1_enabled() {
                return Err(Stop::Unsupported);
            }
            event.detail("subject_issuer", Some(&issuer));
            let subject = crate::stack::debug_boxed(|| {
                external::exchange(
                    request,
                    realm,
                    client,
                    params,
                    event,
                    &issuer,
                    subject_token,
                )
            })
            .await?;
            return crate::stack::debug_boxed(|| {
                exchange_client_to_client(request, realm, client, params, event, Some(subject))
            })
            .await;
        }
        if subject_token_type.is_some_and(|t| t != ACCESS_TOKEN_TYPE) {
            return Err(refuse(
                event,
                Some("subject_token supports access tokens only"),
                "invalid_token",
                400,
                "invalid_request",
                "Invalid token type, must be access token",
                client,
            )
            .into());
        }
        match crate::stack::debug_boxed(|| verify_identity_token(request, realm, subject_token))
            .await
            .map_err(|e| server_error(&e))?
        {
            Some(s) => subject = Some(s),
            None => {
                return Err(refuse(
                    event,
                    Some("subject_token validation failure"),
                    "invalid_token",
                    400,
                    "invalid_request",
                    "Invalid token",
                    client,
                )
                .into());
            }
        }
    }
    if params.first("requested_subject").is_some() || params.first("requested_issuer").is_some() {
        return Err(Stop::Unsupported);
    }
    crate::stack::debug_boxed(|| {
        exchange_client_to_client(request, realm, client, params, event, subject)
    })
    .await
}

/// `getSubjectIssuer` for a JWT subject token: its `iss`, unverified (`JWSInput.readJsonContent`).
fn unverified_issuer(token: &str) -> Result<Option<String>, ()> {
    let payload = token.split('.').nth(1).ok_or(())?;
    let bytes = crypto::b64url_decode(payload).ok_or(())?;
    let claims: Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if !claims.is_object() {
        return Err(());
    }
    Ok(claims["iss"].as_str().map(str::to_owned))
}

/// `AuthenticationManager.verifyIdentityToken(checkActive, checkTokenType, no audience, not a cookie)`: signature,
/// issuer, `Bearer` type, activity, realm not-before, revocation, the `azp` client, its valid user session
/// (`findValidSessionForAccessToken`, `isClientValid`) and the user (`isUserValid`).
async fn verify_identity_token(
    request: &Request,
    realm: &Realm,
    encoded: &str,
) -> Result<Option<Exchanged>, String> {
    let now_ms = crate::clock::current_time_millis();
    let now = crate::clock::seconds(now_ms);
    // `SignatureProvider.verifier(kid)`: no key for a token without `kid` (scenario `oidc_token_without_kid_exchange`).
    let Some(token) = verify::decode_by_kid(realm, encoded) else {
        return Ok(None);
    };
    if token.text("iss") != Some(verify::realm_url(request, realm).as_str())
        || !token
            .typ()
            .is_some_and(|t| t.eq_ignore_ascii_case("Bearer"))
        || !token.is_active(now)
        || token.iat() < realm.not_before
        || verify::is_revoked(token.jti(), now)
    {
        return Ok(None);
    }
    let Some(holder) = token
        .text("azp")
        .and_then(|azp| realm.any_client_by_client_id(azp))
    else {
        return Ok(None);
    };
    let stored = match crate::stack::debug_boxed(|| {
        verify::find_valid_session(realm, &token, holder, verify::access_lookup(&token), now_ms)
    })
    .await?
    {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    if !holder.enabled || token.iat() < verify::client_not_before(realm, holder) {
        return Ok(None);
    }
    let Some(user) = crate::stack::debug_boxed(|| users::by_id(&stored.user_id)).await? else {
        return Ok(None);
    };
    if !crate::stack::debug_boxed(|| verify::user_enabled(realm, &user)).await?
        || token.iat() < user.not_before
    {
        return Ok(None);
    }
    Ok(Some(Exchanged {
        claims: token.claims.clone(),
        user,
        session: stored,
        external: false,
    }))
}

/// `AbstractTokenExchangeProvider.exchangeClientToClient` with v1's overrides.
async fn exchange_client_to_client<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
    subject: Option<Exchanged>,
) -> Result<Answer<'a>, Stop<'a>> {
    // `getRequestedTokenType`.
    let requested_token_type = match params.first("requested_token_type") {
        None => REFRESH_TOKEN_TYPE,
        Some(t) if t == ACCESS_TOKEN_TYPE || t == REFRESH_TOKEN_TYPE || t == SAML2_TOKEN_TYPE => t,
        Some(_) => {
            return Err(refuse(
                event,
                Some("requested_token_type unsupported"),
                "invalid_request",
                400,
                "invalid_request",
                "requested_token_type unsupported",
                client,
            )
            .into());
        }
    };
    event.detail("requested_token_type", Some(requested_token_type));
    // `getTargetAudienceClients`.
    let mut targets: Vec<&'a Client> = Vec::new();
    for (name, audience) in &params.0 {
        if name != "audience" {
            continue;
        }
        match realm.any_client_by_client_id(audience) {
            Some(c) => targets.push(c),
            None => {
                event
                    .detail(details::REASON, Some("audience not found"))
                    .detail("audience", Some(audience));
                event.error("client_not_found");
                return Err(Answer::error(
                    400,
                    "invalid_client",
                    "Audience not found",
                    CorsMode::Client(client),
                )
                .into());
            }
        }
    }
    if targets.is_empty() {
        targets.push(client);
    }
    // An external subject has no token: no holder to match (`disallowOnHolderOfTokenMismatch` false) or audience.
    let external = subject.as_ref().is_some_and(|s| s.external);
    let token = subject.as_ref().filter(|s| !s.external).map(|s| &s.claims);
    crate::stack::debug_boxed(|| {
        validate_audience(realm, client, event, token, &targets, !external)
    })
    .await?;
    let target = targets[0];
    let scope = requested_scope(realm, params, token, target);
    if requested_token_type == SAML2_TOKEN_TYPE {
        return Err(Stop::Unsupported);
    }
    // `exchangeClientToOIDCClient`: `attachAuthenticationSession(targetUserSession, ...)` on a null session.
    let Some(subject) = subject else {
        return Err(server_error(
            "java.lang.NullPointerException: no user session to exchange",
        ));
    };
    crate::stack::debug_boxed(|| {
        issue(
            request,
            realm,
            client,
            target,
            event,
            subject,
            requested_token_type,
            &scope,
        )
    })
    .await
    .map_err(|e| server_error(&e))
}

/// `V1TokenExchangeProvider.validateAudience`.
async fn validate_audience<'a>(
    realm: &Realm,
    client: &'a Client,
    event: &mut EventBuilder,
    token: Option<&Value>,
    targets: &[&Client],
    disallow_on_holder_mismatch: bool,
) -> Result<(), Stop<'a>> {
    let holder = token
        .and_then(|t| t["azp"].as_str())
        .and_then(|azp| realm.any_client_by_client_id(azp));
    let is_holder = holder.is_some_and(|h| h.id == client.id);
    let not_holder = |event: &mut EventBuilder| {
        Stop::Answer(refuse(
            event,
            Some("client is not the token holder"),
            "not_allowed",
            403,
            "access_denied",
            "Client is not the holder of the token",
            client,
        ))
    };
    for target in targets {
        if target.consent_required {
            event
                .detail(details::REASON, Some("audience requires consent"))
                .detail("audience", Some(&target.client_id));
            event.error("consent_denied");
            return Err(Answer::error(
                400,
                "invalid_client",
                "Client requires user consent",
                CorsMode::Client(client),
            )
            .into());
        }
        if !target.enabled {
            event
                .detail(details::REASON, Some("audience client disabled"))
                .detail("audience", Some(&target.client_id));
            event.error("client_disabled");
            return Err(Answer::error(
                400,
                "invalid_client",
                "Client disabled",
                CorsMode::Client(client),
            )
            .into());
        }
        if target.id == client.id {
            if client.public_client {
                // `forbiddenIfClientIsNotTokenHolder(disallowOnHolderOfTokenMismatch, ...)`.
                if disallow_on_holder_mismatch && !is_holder {
                    return Err(not_holder(event));
                }
            } else if !is_holder
                && let Some(t) = token
                && !has_audience(t, &client.client_id)
            {
                return Err(refuse(
                    event,
                    Some("client is not within the token audience"),
                    "not_allowed",
                    403,
                    "access_denied",
                    "Client is not within the token audience",
                    client,
                )
                .into());
            }
        } else {
            if client.public_client && disallow_on_holder_mismatch && !is_holder {
                return Err(not_holder(event));
            }
            if !crate::stack::debug_boxed(|| can_exchange_to(realm, client, target))
                .await
                .map_err(|e| server_error(&e))?
            {
                event
                    .detail(
                        details::REASON,
                        Some("client not allowed to exchange to audience"),
                    )
                    .detail("audience", Some(&target.client_id));
                event.error("not_allowed");
                return Err(Answer::error(
                    403,
                    "access_denied",
                    "Client not allowed to exchange",
                    CorsMode::Client(client),
                )
                .into());
            }
        }
    }
    Ok(())
}

/// `JsonWebToken.hasAudience`.
fn has_audience(token: &Value, audience: &str) -> bool {
    match &token["aud"] {
        Value::String(a) => a == audience,
        Value::Array(items) => items.iter().any(|a| a.as_str() == Some(audience)),
        _ => false,
    }
}

/// v1 `ClientPermissions.canExchangeTo(authorizedClient, to, token)`: the target's resource and
/// `token-exchange.permission.client.<id>` permission (with associated policies) on the realm's permissions client
/// resource server, evaluated for the requesting client's `ClientModelIdentity` (its id, its service account's roles,
/// `kc.client.id`). Under FGAP v2 (`ClientPermissionsV2`) the call is unsupported.
async fn can_exchange_to(realm: &Realm, client: &Client, target: &Client) -> Result<bool, String> {
    use crate::authz::admin_permissions as ap;
    if ap::v2_enabled() && realm.attribute(ap::ENABLED_ATTRIBUTE) == Some("true") {
        return Err("java.lang.UnsupportedOperationException: Not supported in V2".into());
    }
    crate::stack::debug_boxed(|| {
        permission_of_client(realm, client, |v1| {
            v1.client_permission(
                &target.id,
                "token-exchange.permission.client.",
                "token-exchange",
            )
        })
    })
    .await
}

/// `IdentityProviderPermissions.canExchangeTo(authorizedClient, idp)`: the identity provider's resource and
/// `token-exchange.permission.idp.<internal id>` permission (with associated policies) on the realm's permissions
/// client resource server, evaluated for the requesting client.
async fn can_exchange_to_idp(
    realm: &Realm,
    client: &Client,
    idp: &crate::realm::idps::IdentityProvider,
) -> Result<bool, String> {
    let writes =
        crate::stack::debug_boxed(|| crate::authz::admin_permissions_v1::initialize_server(realm))
            .await?;
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    crate::stack::debug_boxed(|| {
        permission_of_client(realm, client, |v1| {
            v1.idp_permission(
                &idp.internal_id,
                "token-exchange.permission.idp.",
                "token-exchange",
            )
        })
    })
    .await
}

/// `check` over the permissions client's resource server evaluated for `client` (`ClientModelIdentity`: its id, its
/// service account's roles, `kc.client.id`); no resource server is no permission.
async fn permission_of_client(
    realm: &Realm,
    client: &Client,
    check: impl FnOnce(&V1) -> bool,
) -> Result<bool, String> {
    use crate::authz::admin_permissions_v1 as v1;
    let Some(server) = v1::permissions_client(realm) else {
        return Ok(false);
    };
    let mut tables =
        crate::stack::debug_boxed(|| crate::authz::stored::resource_server_rows(&server)).await?;
    if tables.rows("resource_server").is_empty() {
        return Ok(false);
    }
    let groups = store::backend()
        .select("keycloak_group", &[("realm_id", json!(realm.id))])
        .await?;
    let mut t = groups.0;
    t.name = "keycloak_group".to_owned();
    tables.0.push(t);
    let snapshot = Snapshot::from_tables(&server, &tables);
    // `ClientModelIdentity`: roles through the service account (`UserModel.hasRole`), none without one.
    let mut effective_roles = std::collections::HashSet::new();
    if let Some(sa) =
        crate::stack::debug_boxed(|| users::service_account(&realm.id, &client.id)).await?
    {
        let mut queue = crate::stack::debug_boxed(|| verify::user_role_ids(&sa)).await?;
        while let Some(id) = queue.pop() {
            if !effective_roles.insert(id.clone()) {
                continue;
            }
            if let Some(r) = realm.roles.get(&id) {
                queue.extend(r.composites.iter().cloned());
            }
        }
    }
    let subject = Subject {
        id: client.id.clone(),
        effective_roles,
        client_id: Some(client.client_id.clone()),
        ..Default::default()
    };
    let v1 = V1 {
        eval: Evaluator {
            snapshot: &snapshot,
            realm,
            subject: &subject,
        },
        model: true,
    };
    Ok(check(&v1))
}

/// `V1TokenExchangeProvider.getRequestedScope`: the `scope` parameter (else the subject token's scope) kept to the
/// subject token's scopes and the target's default and optional client scopes (`openid` always kept).
fn requested_scope(
    realm: &Realm,
    params: &Params,
    token: Option<&Value>,
    target: &Client,
) -> String {
    let param = params.first("scope");
    let token_scope = token.and_then(|t| t["scope"].as_str());
    let dynamic = crate::realm::features::enabled("dynamic-scopes");
    let base = |s: &str| -> String {
        if dynamic {
            s.split(':').next().unwrap_or_default().to_owned()
        } else {
            s.to_owned()
        }
    };
    let mut target_scopes: std::collections::HashSet<String> =
        tokens::client_scopes(realm, target, true)
            .into_keys()
            .collect();
    target_scopes.extend(tokens::client_scopes(realm, target, false).into_keys());
    let keep_target = |scope: &str| -> String {
        tokens::java_split_space(scope)
            .into_iter()
            .filter(|s| *s == "openid" || target_scopes.contains(&base(s)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    match (param, token_scope) {
        (None, Some(ts)) => keep_target(ts),
        (Some(p), Some(ts)) => {
            let subject_scopes: std::collections::HashSet<String> =
                tokens::java_split_space(ts).into_iter().map(base).collect();
            let kept: Vec<&str> = tokens::java_split_space(p)
                .into_iter()
                .filter(|s| subject_scopes.contains(&base(s)))
                .collect();
            keep_target(&kept.join(" "))
        }
        (p, None) => p.unwrap_or_default().to_owned(),
    }
}

/// `exchangeClientToOIDCClient`: a client session of the target on the subject's user session (and one of the
/// requester when it has none), then the target's access token issued for the requester, a refresh token when asked
/// for and the requester uses them, an ID token for an OIDC scope, and `issued_token_type`.
#[allow(clippy::too_many_arguments)]
async fn issue<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    target: &'a Client,
    event: &mut EventBuilder,
    subject: Exchanged,
    requested_token_type: &str,
    scope: &str,
) -> Result<Answer<'a>, String> {
    let Exchanged {
        user,
        session: stored,
        claims,
        external,
    } = subject;
    // A subject token without `sid` (a client-credentials token) runs in a transient session: nothing of it is
    // persisted, and the token answers without a session id or refresh token (`V1TokenExchangeProvider`).
    let transient = claims.get("sid").is_none();
    let now_ms = password::now_millis();
    let now = crate::clock::seconds(now_ms);
    let issuer = verify::realm_url(request, realm);
    let offline = stored.offline;
    let flag = if offline { "1" } else { "0" };

    // `attachAuthenticationSession` for the target, then the requester's client session when it is missing.
    let mut writes = Vec::new();
    // The target's client session notes as the context's mappers read them (`acr` reads `SSO_AUTH`).
    let mut target_notes = std::collections::HashMap::new();
    let mut attached = vec![target];
    if client.id != target.id {
        attached.push(client);
    }
    for (i, c) in attached.into_iter().enumerate() {
        let existing = crate::stack::debug_boxed(|| session::load(&stored.id, offline, &c.id))
            .await?
            .and_then(|s| s.client);
        if i > 0 && existing.is_some() {
            continue;
        }
        // `attachAuthenticationSession` reuses an existing client session: the transferred notes overwrite its
        // notes, the others (`SSO_AUTH` of an earlier cookie login) stay.
        let mut notes = crate::json::JMap::new();
        if let Some(e) = &existing {
            for (k, v) in &e.notes {
                if let Some(v) = v.as_str() {
                    notes.insert(k.clone(), JValue::str(v));
                }
            }
        }
        notes.extend(session::client_notes(&c.id, &issuer, Some(scope), now));
        notes.insert(
            "userSessionStartedAt".to_owned(),
            JValue::str(stored.started.to_string()),
        );
        // A valid client session is not restarted: it keeps its `startedAt`, so tokens issued in it stay valid.
        if let Some(started) = existing.as_ref().and_then(|e| e.note("startedAt")) {
            notes.insert("startedAt".to_owned(), JValue::str(started));
        }
        if i == 0 {
            target_notes = notes
                .iter()
                .filter_map(|(k, v)| match v {
                    JValue::Json(Value::String(s)) => Some((k.clone(), s.clone())),
                    _ => None,
                })
                .collect();
        }
        let mut text = String::new();
        crate::json::write_map(&notes, &mut text);
        let data = ObjectWriter::new()
            .str("authMethod", Some("openid-connect"))
            .raw("notes", &text)
            .finish();
        if transient {
            continue;
        }
        writes.push(match existing {
            Some(e) => Write::Update {
                table: "offline_client_session",
                key: vec![
                    ("user_session_id", json!(stored.id)),
                    ("client_id", json!(c.id)),
                    ("offline_flag", json!(flag)),
                ],
                set: vec![
                    ("timestamp", json!(now)),
                    ("data", json!(data)),
                    ("version", json!(e.version + 1)),
                ],
            },
            None => Write::Insert {
                table: "offline_client_session",
                values: vec![
                    ("user_session_id", json!(stored.id)),
                    ("client_id", json!(c.id)),
                    ("offline_flag", json!(flag)),
                    ("timestamp", json!(now)),
                    ("data", json!(data)),
                    ("client_storage_provider", json!("local")),
                    ("external_client_id", json!("local")),
                    ("version", json!(0)),
                ],
            },
        });
    }

    let role_ids = crate::stack::debug_boxed(|| verify::user_role_ids(&user)).await?;
    let mut ctx = Context::new(realm, target, &user, &role_ids, Some(scope), SHORTCUT);
    ctx.user_session_notes = stored.note_strings();
    ctx.client_session_notes = target_notes;
    crate::stack::debug_boxed(|| super::tokens::load_mapper_inputs(&mut ctx)).await?;
    let offline_requested = ctx.offline_requested();
    let exp = password::access_expiration(
        realm,
        target,
        now_ms,
        now,
        stored.started,
        offline || offline_requested,
        stored.remember_me,
    );
    let (mut access, _, token_type) = password::access_token(
        &ctx,
        &issuer,
        &stored.id,
        now,
        exp,
        offline || offline_requested,
    )?;
    // `issuedFor(client)` and `addAudience(target)`.
    access.azp = Some(client.client_id.clone());
    if transient {
        access.sid = None;
    }
    if target.id != client.id && !access.aud.iter().any(|a| *a == target.client_id) {
        access.aud.push(target.client_id.clone());
    }
    let alg = password::signature_algorithm(realm, target, "access.token.signed.response.alg");
    let header_typ = if target.attribute_true("access.token.header.type.rfc9068") {
        "at+jwt"
    } else {
        "JWT"
    };
    let access_token = password::sign(realm, &alg, header_typ, &access.to_json())?;

    let mut refresh_token = None;
    let mut refresh_exp = None;
    let mut refresh_jti = None;
    let mut refresh_typ = None;
    let issued_token_type = if requested_token_type == REFRESH_TOKEN_TYPE
        && client.attribute("use.refresh.tokens") != Some("false")
        && !transient
    {
        let offline_token = offline_requested;
        let mut refresh = Claims {
            iss: access.iss.clone(),
            sub: access.sub.clone(),
            azp: Some(client.client_id.clone()),
            sid: access.sid.clone(),
            nonce: access.nonce.clone(),
            aud: vec![issuer.clone()],
            jti: Some(crypto::secure_uuid()),
            iat: Some(now),
            typ: Some(if offline_token { "Offline" } else { "Refresh" }.into()),
            cnf_jkt: password::refresh_confirmation(target, &access),
            scope: Some(ctx.scope_string(true)),
            ..Claims::default()
        };
        if !offline_token || realm.attribute("offlineSessionMaxLifespanEnabled") == Some("true") {
            refresh.exp = Some(password::refresh_expiration(
                realm,
                target,
                now,
                now,
                stored.started,
                offline_token,
                stored.remember_me,
            ));
        }
        if realm.column_bool("revoke_refresh_token") {
            refresh
                .other
                .insert("reuse_id".into(), JValue::str(crypto::uuid_v4()));
        }
        refresh_exp = refresh.exp;
        refresh_jti = refresh.jti.clone();
        refresh_typ = refresh.typ.clone();
        refresh_token = Some(password::sign(realm, "HS512", "JWT", &refresh.to_json())?);
        REFRESH_TOKEN_TYPE
    } else {
        ACCESS_TOKEN_TYPE
    };

    let id_token = if tokens::is_oidc_request(Some(scope)) {
        Some(password::id_token(&ctx, &access, &access_token, now, None)?)
    } else {
        None
    };

    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;

    // The session of an external subject is the exchange's own: the event does not name it.
    event.session((!external).then_some(stored.id.as_str()));
    password::token_details(
        event,
        &access,
        refresh_jti.as_deref(),
        refresh_typ.as_deref(),
    );
    event
        .detail("audience", Some(&target.client_id))
        .user(Some(&user.id));
    event.success();

    let mut body = password::token_response(
        &ctx,
        &access,
        &access_token,
        token_type,
        refresh_token.as_deref(),
        refresh_exp,
        id_token.as_deref(),
        now,
    )?;
    // `res.setOtherClaims(ISSUED_TOKEN_TYPE, ...)`: `@JsonAnyGetter` after the declared properties.
    if body.ends_with('}') {
        body.pop();
        if !body.ends_with('{') {
            body.push(',');
        }
        body.push_str(&format!(
            "\"issued_token_type\":{}}}",
            crate::json::json_string(issued_token_type)
        ));
    }
    Ok(Answer {
        status: 200,
        body,
        cors: CorsMode::Client(client),
        cookies: Vec::new(),
        page: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, &str)]) -> Params {
        Params(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }

    #[test]
    fn standard_provider_refusal_reasons_follow_its_check_order() {
        let p = params(&[("requested_issuer", "x"), ("requested_subject", "u")]);
        assert_eq!(
            standard_supports(None, &p),
            Err("Parameter 'requested_subject' is not supported for standard token exchange")
        );
        assert_eq!(
            standard_supports(Some("false"), &params(&[("subject_token", "t")])),
            Err("Standard token exchange is not enabled for the requested client")
        );
        let on = Some("true");
        assert_eq!(
            standard_supports(on, &params(&[])),
            Err("Parameter 'subject_token' required for standard token exchange")
        );
        assert_eq!(
            standard_supports(on, &params(&[("subject_token", "t")])),
            Err("Parameter 'subject_token_type' required for standard token exchange")
        );
        assert_eq!(
            standard_supports(
                on,
                &params(&[
                    ("subject_token", "t"),
                    ("subject_token_type", REFRESH_TOKEN_TYPE)
                ])
            ),
            Err("Parameter 'subject_token' supports access tokens only")
        );
        assert_eq!(
            standard_supports(
                on,
                &params(&[
                    ("subject_token", "t"),
                    ("subject_token_type", ACCESS_TOKEN_TYPE)
                ])
            ),
            Ok(())
        );
    }

    #[test]
    fn audiences_are_a_string_or_a_list() {
        assert!(has_audience(&json!({"aud": "a"}), "a"));
        assert!(has_audience(&json!({"aud": ["b", "a"]}), "a"));
        assert!(!has_audience(&json!({"aud": ["b"]}), "a"));
        assert!(!has_audience(&json!({}), "a"));
    }
}
