//! `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` (`JWTAuthorizationGrantType.process`, behind the
//! `jwt-authorization-grant` feature): an assertion signed by an identity provider the client trusts
//! (`JWTAuthorizationGrantValidator`, `AbstractBaseJWTValidator`), the provider's own checks
//! (`JWTAuthorizationGrantIdentityProvider`, `OIDCIdentityProvider.validateAuthorizationGrantAssertion`), the user
//! linked to the assertion's subject through the provider, and an access token on a `TRANSIENT` user session (never a
//! refresh token). Every failure is `400 invalid_grant` with the exception's message, recorded as `LOGIN_ERROR` with
//! `invalid_request` and the message as `reason`; invalid scopes answer `invalid_scope` as every grant does.
//!
//! The realm's client policies run on `JWTAuthorizationGrantContext` once the scope is checked
//! ([`crate::realm::client_policies::jwt_authorization_grant`]).

use serde_json::json;

use super::client_jws::{Claims, Jws};
use super::event::{EventBuilder, details};
use super::password::{self, Grant};
use super::{Answer, CorsMode, Params};
use crate::http1::Request;
use crate::realm::Realm;
use crate::realm::idps::{IdentityProvider, Kind};
use crate::realm::model::Client;
use crate::{store, users};

/// `OAuth2Constants.JWT_AUTHORIZATION_GRANT`.
pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// `OIDCConfigAttributes.JWT_AUTHORIZATION_GRANT_ENABLED`.
const CLIENT_GRANT_ENABLED: &str = "oauth2.jwt.authorization.grant.enabled";
/// `OIDCConfigAttributes.JWT_AUTHORIZATION_GRANT_IDP`: aliases separated by `##`.
const CLIENT_ALLOWED_IDPS: &str = "oauth2.jwt.authorization.grant.idp";

const IDENTITY_PROVIDER: &str = "identity_provider";
const IDENTITY_PROVIDER_ISSUER: &str = "identity_provider_issuer";
const IDENTITY_PROVIDER_USER_ID: &str = "identity_provider_user_id";

/// Whether the grant type is served (`JWTAuthorizationGrantTypeFactory.isSupported`).
pub fn supported() -> bool {
    crate::realm::features::enabled("jwt-authorization-grant")
}

pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    let cors = CorsMode::Client(client);
    match process(request, realm, client, params, event).await {
        Ok(answer) => answer,
        // `catch (Exception e)`: the message is the description and the event's reason.
        Err(Failure::Grant(message)) => {
            event.detail(details::REASON, message.as_deref());
            event.error("invalid_request");
            Answer::error(
                400,
                "invalid_grant",
                message.as_deref().unwrap_or("null"),
                cors,
            )
        }
        Err(Failure::Answer(answer)) => answer,
    }
}

/// How the grant stops: an exception (its message, if any) or an answer already made (`CorsErrorResponseException`).
enum Failure<'a> {
    Grant(Option<String>),
    Answer(Answer<'a>),
}

fn fail<'a, T>(message: impl Into<String>) -> Result<T, Failure<'a>> {
    Err(Failure::Grant(Some(message.into())))
}

/// `JWTAuthorizationGrantValidator.createValidator`: the assertion as `JWSInput` and its `JsonWebToken`.
fn parse_assertion<'a>(assertion: Option<&str>) -> Result<(Jws, Claims), Failure<'a>> {
    let Some(assertion) = assertion else {
        return fail("Missing parameter:assertion");
    };
    Jws::parse(assertion)
        .and_then(|jws| jws.claims().map(|c| (jws, c)))
        .or_else(|_| fail("The provided assertion is not a valid JWT"))
}

/// `Boolean.parseBoolean`.
fn parse_boolean(v: Option<&str>) -> bool {
    v.is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `OIDCAdvancedConfigWrapper.getJWTAuthorizationGrantAllowedIdentityProviders`: the attribute split with
/// `Pattern.compile("\\s*##\\s*").split` (no match: the whole value; trailing empty strings dropped).
fn allowed_identity_providers(value: Option<&str>) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    let mut parts = Vec::new();
    let mut piece_start = 0;
    let mut cursor = 0;
    while let Some(found) = value[cursor..].find("##") {
        let hashes = cursor + found;
        let match_start = cursor + value[cursor..hashes].trim_end().len();
        let after = hashes + 2;
        let match_end = after + (value[after..].len() - value[after..].trim_start().len());
        parts.push(value[piece_start..match_start].to_owned());
        piece_start = match_end;
        cursor = match_end;
    }
    if parts.is_empty() {
        return vec![value.to_owned()];
    }
    parts.push(value[piece_start..].to_owned());
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}

/// The provider factories whose providers implement `JWTAuthorizationGrantProvider`: `OIDCIdentityProvider` and its
/// subclasses, and `JWTAuthorizationGrantIdentityProvider`.
fn grant_provider(idp: &IdentityProvider) -> Option<Provider<'_>> {
    match idp.provider_id.as_str() {
        "oidc"
        | "keycloak-oidc"
        | crate::realm::idps::TEST_KEYCLOAK_OIDC
        | crate::realm::idps::LEGACY_ID_IDP
        | "google"
        | "gitlab"
        | "linkedin-openid-connect" => Some(Provider::Oidc(idp)),
        "jwt-authorization-grant"
            if crate::realm::idps::kind(&idp.provider_id) == Some(Kind::JwtGrant) =>
        {
            Some(Provider::JwtGrant(idp))
        }
        _ => None,
    }
}

/// `Integer.parseInt`'s failure message.
fn parse_int(v: &str) -> Result<i64, String> {
    v.parse::<i32>()
        .map(i64::from)
        .map_err(|_| format!("For input string: \"{v}\""))
}

/// A `JWTAuthorizationGrantProvider` and the configuration getters it answers with.
#[derive(Clone, Copy)]
enum Provider<'i> {
    Oidc(&'i IdentityProvider),
    JwtGrant(&'i IdentityProvider),
}

impl<'i> Provider<'i> {
    fn idp(self) -> &'i IdentityProvider {
        match self {
            Provider::Oidc(i) | Provider::JwtGrant(i) => i,
        }
    }

    /// `getAllowedClockSkew`: OIDC providers read `allowedClockSkew`, the plain provider
    /// `jwtAuthorizationGrantAllowedClockSkew` (blank or unparsable: 0).
    fn allowed_clock_skew(self) -> i64 {
        match self {
            Provider::Oidc(i) => i.allowed_clock_skew(),
            Provider::JwtGrant(i) => i
                .config("jwtAuthorizationGrantAllowedClockSkew")
                .and_then(|v| v.parse::<i32>().ok())
                .map_or(0, i64::from),
        }
    }

    /// `getMaxAllowedExpiration`: `Integer.parseInt(getOrDefault(..., "300"))`.
    fn max_allowed_expiration(self) -> Result<i64, String> {
        parse_int(
            self.idp()
                .config("jwtAuthorizationGrantMaxAllowedAssertionExpiration")
                .unwrap_or("300"),
        )
    }

    fn assertion_reuse_allowed(self) -> bool {
        parse_boolean(
            self.idp()
                .config("jwtAuthorizationGrantAssertionReuseAllowed"),
        )
    }

    /// `getAssertionSignatureAlg`: the plain provider treats a blank value as none, OIDC providers do not.
    fn assertion_signature_alg(self) -> Option<&'i str> {
        let alg = self
            .idp()
            .config("jwtAuthorizationGrantAssertionSignatureAlg");
        match self {
            Provider::Oidc(_) => alg,
            Provider::JwtGrant(_) => alg.filter(|a| !a.trim().is_empty()),
        }
    }

    fn limit_access_token_expiration(self) -> bool {
        parse_boolean(
            self.idp()
                .config("jwtAuthorizationGrantLimitAccessTokenExp"),
        )
    }

    /// `validateAuthorizationGrantAssertion`: the OIDC provider first requires `jwtAuthorizationGrantEnabled`; both
    /// verify the signature with the provider's keys (whatever `validateSignature` says).
    fn validate_assertion(self, realm: &Realm, jws: &Jws) -> Result<(), String> {
        let idp = self.idp();
        if let Provider::Oidc(_) = self
            && !parse_boolean(idp.config("jwtAuthorizationGrantEnabled"))
        {
            return Err(
                "JWT Authorization Granted is not enabled for the identity provider".into(),
            );
        }
        if !super::federated::verify_signature(&realm.id, idp, jws) {
            return Err("Invalid signature".into());
        }
        Ok(())
    }
}

/// `validateTokenAudience([realm issuer, token endpoint], false)`.
fn validate_audience(claims: &Claims, realm_base: &crate::hostname::Base) -> Result<(), String> {
    let issuer = realm_base.to_string();
    let token_endpoint = realm_base.join("/protocol/openid-connect/token");
    let audience = claims.aud.clone().unwrap_or_default();
    if !audience.iter().any(|a| {
        a.as_deref() == Some(issuer.as_str()) || a.as_deref() == Some(token_endpoint.as_str())
    }) {
        return Err("Invalid token audience".into());
    }
    if audience.len() > 1 {
        return Err("Multiple audiences not allowed".into());
    }
    Ok(())
}

/// `UserProvider.getUserByFederatedIdentity(realm, {alias, userId})`.
async fn user_by_federated_identity(
    realm: &Realm,
    alias: &str,
    user_id: &str,
) -> Result<Option<users::User>, String> {
    let rows = store::backend()
        .select(
            "federated_identity",
            &[
                ("realm_id", json!(realm.id)),
                ("identity_provider", json!(alias)),
                ("federated_user_id", json!(user_id)),
            ],
        )
        .await?;
    let ids: Vec<String> = rows.iter().map(|r| r.str("user_id").to_owned()).collect();
    match ids.as_slice() {
        [] => Ok(None),
        [id] => users::by_id(id).await,
        // `results` is the `List<UserEntity>`'s `toString()`: `UserEntity` has no `toString`, so each is
        // `Object.toString()` with its `hashCode()`, the id's `String.hashCode()`, in hex.
        _ => Err(format!(
            "More results found for identityProvider={alias}, userId={user_id}, results=[{}]",
            ids.iter()
                .map(|id| {
                    let hash = id
                        .encode_utf16()
                        .fold(0i32, |h, u| h.wrapping_mul(31).wrapping_add(i32::from(u)));
                    format!(
                        "org.keycloak.models.jpa.entities.UserEntity@{:x}",
                        hash as u32
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

async fn process<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<Answer<'a>, Failure<'a>> {
    let cors = CorsMode::Client(client);
    let (jws, claims) = parse_assertion(params.first("assertion"))?;
    event
        .detail(IDENTITY_PROVIDER_ISSUER, claims.iss.as_deref())
        .detail(IDENTITY_PROVIDER_USER_ID, claims.sub.as_deref());

    // validateClient
    if client.public_client {
        return fail("Public client not allowed to use authorization grant");
    }
    if !parse_boolean(client.attribute(CLIENT_GRANT_ENABLED)) {
        return fail("JWT Authorization Grant is not supported for the requested client");
    }
    // validateIssuer, validateSubject
    let Some(issuer) = claims.iss.as_deref() else {
        return fail("Missing claim: iss");
    };
    let Some(subject) = claims.sub.as_deref() else {
        return fail("Missing claim: sub");
    };

    // `AlternativeLookupProvider.lookupIdentityProviderFromIssuer`.
    let Some(idp) = realm
        .identity_providers
        .iter()
        .find(|i| i.issuer() == Some(issuer))
    else {
        return fail("No Identity Provider for provided issuer");
    };
    event.detail(IDENTITY_PROVIDER, idp.alias.as_deref());
    if !idp.enabled {
        return fail("Identity Provider is not enabled");
    }
    // Keycloak 27.0.
    if idp.link_only == Some(true) {
        return fail("Identity Provider is not allowed to perform a login");
    }
    if !idp.alias.as_deref().is_some_and(|alias| {
        allowed_identity_providers(client.attribute(CLIENT_ALLOWED_IDPS))
            .iter()
            .any(|a| a == alias)
    }) {
        return fail("Identity Provider is not allowed for the client");
    }
    let Some(provider) = grant_provider(idp) else {
        return fail("Identity Provider is not configured for JWT Authorization Grant");
    };

    let skew = provider.allowed_clock_skew();
    let max_exp = provider
        .max_allowed_expiration()
        .map_err(|m| Failure::Grant(Some(m)))?;
    super::client_auth::token_active(&claims, skew, max_exp, provider.assertion_reuse_allowed())
        .map_err(|m| Failure::Grant(Some(m)))?;
    // validateSignatureAlgorithm
    if jws.alg.is_none()
        || provider
            .assertion_signature_alg()
            .is_some_and(|a| Some(a) != jws.alg.as_deref())
    {
        return fail("Invalid signature algorithm");
    }
    validate_audience(&claims, &super::verify::realm_base(request, realm))
        .map_err(|m| Failure::Grant(Some(m)))?;
    provider
        .validate_assertion(realm, &jws)
        .map_err(|m| Failure::Grant(Some(m)))?;

    let alias = idp.alias.as_deref().unwrap_or_default();
    let user = match user_by_federated_identity(realm, alias, subject).await {
        Ok(Some(u)) => u,
        Ok(None) => return fail("User not found"),
        Err(m) => return fail(m),
    };
    // `UserStorageManager.validateFederatedUser`: a user of a disabled storage provider is never enabled.
    match super::verify::user_enabled(realm, &user).await {
        Ok(true) => {}
        Ok(false) => return fail("User is not enabled"),
        Err(m) => return fail(m),
    }
    if !user.required_actions.is_empty() {
        return fail("Account is not fully set up");
    }
    event
        .user(Some(&user.id))
        .detail(details::USERNAME, Some(&user.username));

    // getRequestedScopes
    let scope = params.first("scope");
    // `getRequestedScopes`: the dynamic-scope parser may throw; the grant's catch answers its message as
    // `invalid_grant`.
    if let Some(m) = super::tokens::scope_regexp_failure(realm, client, scope) {
        return fail(m);
    }
    if !super::tokens::is_valid_scope(realm, client, scope) {
        let description = format!("Invalid scopes: {}", scope.unwrap_or("null"));
        event.detail(details::REASON, Some(&description));
        event.error("invalid_request");
        return Err(Failure::Answer(Answer::error(
            400,
            "invalid_scope",
            &description,
            cors,
        )));
    }

    // `triggerOnEvent(new JWTAuthorizationGrantContext(...))`.
    let restricted_scopes = run_client_policies(realm, client, &jws, alias, scope, event, cors)?;

    // `createAuthenticationSession(realm, false)` and `createSessionModel`'s one tab (`JWTAuthorizationGrantType
    // .java:135-136`): the root id becomes the user session's, and the single-request session is removed however the
    // request ends (upstream through `attachAuthenticationSession` on success). Nothing reads the tab's protocol and
    // `iss`/`scope` notes here.
    let mut root = super::auth_session::create_root(realm);
    let tab = super::auth_session::create_tab(&mut root, &client.id, &client.client_id);
    let access_exp_limit = if provider.limit_access_token_expiration() {
        claims.exp
    } else {
        None
    };
    let answer = issue(
        request,
        realm,
        client,
        event,
        &user,
        scope,
        restricted_scopes,
        access_exp_limit,
        &root.id,
    )
    .await;
    super::auth_session::remove_tab(&root.id, &tab.tab_id);
    answer
}

/// The rest of [`process`] once the authentication session exists: the user session `session_id` and the access
/// token, which may not outlive `access_exp_limit`.
#[allow(clippy::too_many_arguments)]
async fn issue<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    event: &mut EventBuilder,
    user: &users::User,
    scope: Option<&str>,
    restricted_scopes: Option<Vec<String>>,
    access_exp_limit: Option<i64>,
    session_id: &str,
) -> Result<Answer<'a>, Failure<'a>> {
    let mut role_ids = user.role_ids.clone();
    for g in &user.groups {
        role_ids.extend(
            users::group_role_ids_with_parents(g)
                .await
                .map_err(|m| Failure::Grant(Some(m)))?,
        );
    }
    let grant = Grant {
        user,
        role_ids: &role_ids,
        scope,
        shortcut: "ag",
        use_refresh: false,
        transient: true,
        transient_sid: false,
        auth_method: "authorization-grant",
        state: None,
        user_notes: Box::new(|_| crate::json::JMap::new()),
        client_notes: Vec::new(),
        access_exp_limit,
        restricted_scopes,
        lightweight: false,
        response_event: None,
        authorization_details: None,
        untracked: false,
    };
    password::issue(request, realm, client, grant, event, session_id)
        .await
        .map_err(|m| Failure::Grant(Some(m)))
}

/// The realm's client policies on `JWTAuthorizationGrantContext`: the restricted scopes a downscope executor set, or
/// the refusal. A `ClientPolicyException` answers its error and description with the `client_policy_error` event
/// details; any other exception falls to the grant's generic `invalid_grant`.
fn run_client_policies<'a>(
    realm: &Realm,
    client: &Client,
    jws: &Jws,
    alias: &str,
    scope: Option<&str>,
    event: &mut EventBuilder,
    cors: CorsMode<'a>,
) -> Result<Option<Vec<String>>, Failure<'a>> {
    use crate::realm::client_policies as cp;
    let grant = cp::JwtGrant {
        payload: &jws.content,
        identity_provider: Some(alias),
        default_scopes_outside_token: super::tokens::client_scopes(realm, client, true)
            .into_values()
            .filter(|s| !s.include_in_token_scope())
            .map(|s| s.name.clone())
            .collect(),
    };
    let facts = cp::ClientFacts::of(realm, client);
    let mut trigger = cp::Trigger::new(cp::Event::JwtAuthorizationGrant);
    trigger.client = Some(&facts);
    trigger.scope_param = scope;
    trigger.jwt = Some(&grant);
    match cp::run(realm, &mut trigger).map(|o| o.restricted_scopes) {
        Ok(restricted) => Ok(restricted),
        Err(cp::Refusal::Runtime(message)) => fail(message),
        Err(cp::Refusal::Policy { error, detail }) => Err(Failure::Answer(
            super::password::client_policy_error(event, &error, &detail, cors),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_identity_providers_split_as_the_delimiter_pattern_does() {
        assert!(allowed_identity_providers(None).is_empty());
        assert_eq!(allowed_identity_providers(Some("a")), ["a"]);
        assert_eq!(
            allowed_identity_providers(Some("a ## b##c##")),
            ["a", "b", "c"]
        );
        assert_eq!(allowed_identity_providers(Some("")), [""]);
        assert_eq!(allowed_identity_providers(Some(" a ")), [" a "]);
        assert_eq!(allowed_identity_providers(Some(" a ##b ")), [" a", "b "]);
        assert!(allowed_identity_providers(Some("##")).is_empty());
        assert_eq!(allowed_identity_providers(Some("##a")), ["", "a"]);
    }

    fn claims(aud: &[&str]) -> Claims {
        Claims {
            aud: Some(aud.iter().map(|a| Some((*a).to_owned())).collect()),
            ..Claims::default()
        }
    }

    #[test]
    fn audience_is_the_issuer_or_the_token_endpoint_alone() {
        let base = crate::hostname::Base {
            prefix: "http://h/realms/r".into(),
            suffix: String::new(),
        };
        let iss = base.prefix.as_str();
        assert!(validate_audience(&claims(&[iss]), &base).is_ok());
        assert!(
            validate_audience(
                &claims(&["http://h/realms/r/protocol/openid-connect/token"]),
                &base
            )
            .is_ok()
        );
        assert_eq!(
            validate_audience(
                &claims(&["http://h/realms/r/protocol/openid-connect/token/introspect"]),
                &base
            ),
            Err("Invalid token audience".into())
        );
        assert_eq!(
            validate_audience(&Claims::default(), &base),
            Err("Invalid token audience".into())
        );
        assert_eq!(
            validate_audience(&claims(&[iss, "x"]), &base),
            Err("Multiple audiences not allowed".into())
        );
    }

    #[test]
    fn max_expiration_fails_as_integer_parse_int() {
        assert_eq!(parse_int("10"), Ok(10));
        assert_eq!(parse_int("x"), Err("For input string: \"x\"".into()));
    }
}
