//! Running the realm's client policies: `DefaultClientPolicyManager.triggerOnEvent` over the stored
//! `client-policies.profiles` / `client-policies.policies` attributes, for the contexts keyclaw triggers
//! (`ClientPolicyEvent`): the JWT authorization grant, the client-credentials grant's request and response,
//! the password grant's request and response, and dynamic client registration (`DynamicClient*Context`).
//!
//! `getEnabledClientPolicies` (the realm's enabled named policies, conditions set up first), `isSatisfied` (no
//! condition votes NO after negative logic, ABSTAIN is skipped, at least one YES), then each profile's executors in
//! order (`getClientProfileModel`: the realm's profile of that name, else the global one). The conditions read the
//! client of the request (`session.getContext().getClient()`) as [`ClientFacts`]; the registration executors rewrite
//! and check the proposed `ClientRepresentation` ([`Trigger::proposed`]).

use serde_json::Value;

mod request_executors;
pub use request_executors::{PreAuthFacts, RequestObjectFacts};

use super::{
    Policy, Profile, Ty, binds, condition_listed, executor_factory, global_profiles, node, number,
    stored_policies, stored_profiles, text,
};
use crate::json::{self, Json};
use crate::realm::Realm;
use crate::realm::model::Client;

/// `ClientPolicyEvent` of the contexts keyclaw triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    JwtAuthorizationGrant,
    ServiceAccountTokenRequest,
    ServiceAccountTokenResponse,
    ResourceOwnerPasswordCredentialsRequest,
    ResourceOwnerPasswordCredentialsResponse,
    Register,
    Registered,
    View,
    Update,
    Updated,
    Unregister,
    /// `AUTHORIZATION_REQUEST`: the authorization endpoint (`AuthorizationRequestContext`).
    AuthorizationRequest,
    /// `TOKEN_REQUEST`: the authorization code exchange (`TokenRequestContext`).
    TokenRequest,
    /// `TOKEN_REFRESH`: the refresh token grant (`TokenRefreshContext`).
    TokenRefresh,
    /// `TOKEN_RESPONSE` (`TokenResponseContext`): the authorization code grant's tokens, built.
    TokenResponse,
    /// `TOKEN_REFRESH_RESPONSE` (`TokenRefreshResponseContext`): the refresh token grant's tokens, built.
    TokenRefreshResponse,
    /// `USERINFO_REQUEST` (`UserInfoRequestContext`): triggered before the session's client is set.
    UserinfoRequest,
    /// `TOKEN_REVOKE` (`TokenRevokeContext`).
    TokenRevoke,
    /// `PUSHED_AUTHORIZATION_REQUEST` (`PushedAuthorizationRequestContext`): the PAR endpoint.
    PushedAuthorizationRequest,
    /// `LOGOUT_REQUEST` (`LogoutRequestContext`): the token logout (`refresh_token` parameter).
    LogoutRequest,
    /// `TOKEN_INTROSPECT` (`TokenIntrospectContext`).
    TokenIntrospect,
    /// `PRE_AUTHORIZATION_REQUEST` (`PreAuthorizationRequestContext`): before the authorization endpoint looks the
    /// client up; the context carries the client id and the query parameters, not the session's client.
    PreAuthorizationRequest,
    /// `BACKCHANNEL_TOKEN_REQUEST` (`BackchannelTokenRequestContext`): the CIBA grant's token request.
    BackchannelTokenRequest,
    /// `BACKCHANNEL_AUTHENTICATION_REQUEST` (`BackchannelAuthenticationRequestContext`): the CIBA endpoint, after the
    /// request is parsed and checked.
    BackchannelAuthenticationRequest,
    /// `BACKCHANNEL_TOKEN_RESPONSE` (`BackchannelTokenResponseContext`): the CIBA grant's tokens.
    BackchannelTokenResponse,
    /// `DEVICE_AUTHORIZATION_REQUEST` (`DeviceAuthorizationRequestContext`): the device authorization endpoint.
    DeviceAuthorizationRequest,
    /// `DEVICE_TOKEN_REQUEST` (`DeviceTokenRequestContext`): the device code grant, before the tokens are built.
    DeviceTokenRequest,
    /// `DEVICE_TOKEN_RESPONSE` (`DeviceTokenResponseContext`): the device code grant's tokens, built.
    DeviceTokenResponse,
    /// `TOKEN_EXCHANGE_REQUEST` (`TokenExchangeRequestContext`): the token exchange grant, once a provider supports
    /// the request and before it exchanges.
    TokenExchangeRequest,
    /// `SAML_AUTHN_REQUEST` (`SamlAuthnRequestContext`): the SAML endpoint, after the request is verified.
    SamlAuthnRequest,
    /// `SAML_LOGOUT_REQUEST` (`SamlLogoutRequestContext`): the SAML endpoint, after the request is verified.
    SamlLogoutRequest,
}

impl Event {
    /// The enum constant's name.
    pub fn name(self) -> &'static str {
        match self {
            Event::JwtAuthorizationGrant => "JWT_AUTHORIZATION_GRANT",
            Event::ServiceAccountTokenRequest => "SERVICE_ACCOUNT_TOKEN_REQUEST",
            Event::ServiceAccountTokenResponse => "SERVICE_ACCOUNT_TOKEN_RESPONSE",
            Event::ResourceOwnerPasswordCredentialsRequest => {
                "RESOURCE_OWNER_PASSWORD_CREDENTIALS_REQUEST"
            }
            Event::ResourceOwnerPasswordCredentialsResponse => {
                "RESOURCE_OWNER_PASSWORD_CREDENTIALS_RESPONSE"
            }
            Event::Register => "REGISTER",
            Event::Registered => "REGISTERED",
            Event::View => "VIEW",
            Event::Update => "UPDATE",
            Event::Updated => "UPDATED",
            Event::Unregister => "UNREGISTER",
            Event::AuthorizationRequest => "AUTHORIZATION_REQUEST",
            Event::TokenRequest => "TOKEN_REQUEST",
            Event::TokenRefresh => "TOKEN_REFRESH",
            Event::TokenResponse => "TOKEN_RESPONSE",
            Event::TokenRefreshResponse => "TOKEN_REFRESH_RESPONSE",
            Event::UserinfoRequest => "USERINFO_REQUEST",
            Event::TokenRevoke => "TOKEN_REVOKE",
            Event::PushedAuthorizationRequest => "PUSHED_AUTHORIZATION_REQUEST",
            Event::LogoutRequest => "LOGOUT_REQUEST",
            Event::TokenIntrospect => "TOKEN_INTROSPECT",
            Event::PreAuthorizationRequest => "PRE_AUTHORIZATION_REQUEST",
            Event::BackchannelTokenRequest => "BACKCHANNEL_TOKEN_REQUEST",
            Event::BackchannelAuthenticationRequest => "BACKCHANNEL_AUTHENTICATION_REQUEST",
            Event::BackchannelTokenResponse => "BACKCHANNEL_TOKEN_RESPONSE",
            Event::DeviceAuthorizationRequest => "DEVICE_AUTHORIZATION_REQUEST",
            Event::DeviceTokenRequest => "DEVICE_TOKEN_REQUEST",
            Event::DeviceTokenResponse => "DEVICE_TOKEN_RESPONSE",
            Event::TokenExchangeRequest => "TOKEN_EXCHANGE_REQUEST",
            Event::SamlAuthnRequest => "SAML_AUTHN_REQUEST",
            Event::SamlLogoutRequest => "SAML_LOGOUT_REQUEST",
        }
    }

    /// The events the client-dependent conditions vote on with the context's client (`client-roles`,
    /// `client-attributes`: `REGISTERED`, `UPDATE`, `UPDATED` and the token events other than the password grant's).
    fn reads_client(self) -> bool {
        matches!(
            self,
            Event::JwtAuthorizationGrant
                | Event::ServiceAccountTokenRequest
                | Event::ServiceAccountTokenResponse
                | Event::Registered
                | Event::Update
                | Event::Updated
                | Event::AuthorizationRequest
                | Event::TokenRequest
                | Event::TokenRefresh
                | Event::TokenResponse
                | Event::TokenRefreshResponse
                | Event::UserinfoRequest
                | Event::TokenRevoke
                | Event::PushedAuthorizationRequest
                | Event::LogoutRequest
                | Event::TokenIntrospect
                | Event::BackchannelTokenRequest
                | Event::BackchannelAuthenticationRequest
                | Event::BackchannelTokenResponse
                | Event::TokenExchangeRequest
                | Event::SamlAuthnRequest
                | Event::SamlLogoutRequest
        )
    }

    /// The SAML endpoint's events, which only `client-type` (the protocol), `client-roles` and `client-attributes` list.
    fn is_saml(self) -> bool {
        matches!(self, Event::SamlAuthnRequest | Event::SamlLogoutRequest)
    }

    /// The CIBA events, which `client-access-type` and `client-type` do not list (they abstain).
    fn is_backchannel(self) -> bool {
        matches!(
            self,
            Event::BackchannelTokenRequest
                | Event::BackchannelAuthenticationRequest
                | Event::BackchannelTokenResponse
        )
    }

    /// `REGISTER`, `UPDATE`, `REGISTERED`, `UPDATED`: the events of `ClientCRUDContext` the updater conditions vote on.
    fn is_crud(self) -> bool {
        matches!(
            self,
            Event::Register | Event::Registered | Event::Update | Event::Updated
        )
    }
}

/// The client a condition or executor reads (`session.getContext().getClient()`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ClientFacts {
    pub client_id: String,
    /// `getProtocol()`, null when not stored.
    pub protocol: Option<String>,
    pub public_client: bool,
    pub bearer_only: bool,
    pub client_authenticator_type: Option<String>,
    /// `getRolesStream()` names.
    pub roles: Vec<String>,
    pub attributes: Vec<(String, String)>,
    /// `getClientScopes(true).keySet()` / `getClientScopes(false).keySet()`.
    pub default_scopes: Vec<String>,
    pub optional_scopes: Vec<String>,
    /// `getSecret()` (`secret-rotation`).
    pub secret: Option<String>,
}

impl ClientFacts {
    /// A client of the realm's read model.
    pub fn of(realm: &Realm, client: &Client) -> ClientFacts {
        let mut roles: Vec<String> = realm
            .roles
            .values()
            .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
            .map(|r| r.name.clone())
            .collect();
        roles.sort();
        let mut attributes: Vec<(String, String)> = client
            .attributes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        attributes.sort();
        ClientFacts {
            client_id: client.client_id.clone(),
            protocol: client.protocol.clone(),
            public_client: client.public_client,
            bearer_only: client.bearer_only,
            client_authenticator_type: client.client_authenticator_type.clone(),
            roles,
            attributes,
            default_scopes: crate::oidc::tokens::client_scopes(realm, client, true)
                .into_keys()
                .collect(),
            optional_scopes: crate::oidc::tokens::client_scopes(realm, client, false)
                .into_keys()
                .collect(),
            secret: client.secret.clone(),
        }
    }

    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// The target client of `AdminClientRegisteredContext` / `AdminClientUpdatedContext` (`getTargetClient()`), as the
/// SAML executors and `secret-rotation` read it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TargetClient {
    pub facts: ClientFacts,
    pub root_url: Option<String>,
    /// `getManagementUrl()` (`adminUrl`).
    pub management_url: Option<String>,
    pub base_url: Option<String>,
    pub redirect_uris: Vec<String>,
}

impl TargetClient {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.facts.attribute(name)
    }
}

/// How a client registration request authenticated (`ClientUpdaterContextCondition.isAuthMethodMatched`): the
/// `update-client-source` value it matches, `None` for a token of another type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Updater {
    /// No token, or a bearer token whose subject and authorized party are both unknown.
    Anonymous,
    InitialAccessToken,
    RegistrationAccessToken,
    /// A bearer token naming a user or a client of the realm.
    AuthenticatedUser,
}

impl Updater {
    fn source(self) -> &'static str {
        match self {
            Updater::Anonymous => "ByAnonymous",
            Updater::InitialAccessToken => "ByInitialAccessToken",
            Updater::RegistrationAccessToken => "ByRegistrationAccessToken",
            Updater::AuthenticatedUser => "ByAuthenticatedUser",
        }
    }
}

/// The user a registration request's token names (`token.getSubject()`), as `client-updater-source-groups` and
/// `client-updater-source-roles` read it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UpdaterUser {
    /// `getGroupsStream()` names: the direct memberships.
    pub groups: Vec<String>,
    /// Every role `hasRole` grants: the direct mappings and those of the groups and their parents, composites
    /// expanded (role ids).
    pub roles: Vec<String>,
}

/// What `JWTAuthorizationGrantContext` carries that the conditions and executors read.
pub struct JwtGrant<'a> {
    /// The assertion's payload bytes (`new JWSInput(assertion).getContent()`).
    pub payload: &'a [u8],
    /// `getIdentityProvider().getAlias()`.
    pub identity_provider: Option<&'a str>,
    /// `client.getClientScopes(true)` that are not `isIncludeInTokenScope`, by name: always kept by the downscope
    /// executor.
    pub default_scopes_outside_token: Vec<String>,
}

/// What `AuthorizationRequestContext.getAuthorizationEndpointRequest()` carries that the conditions and executors read.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthFacts<'a> {
    pub response_type: &'a str,
    pub scope: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub state: Option<&'a str>,
    pub code_challenge: Option<&'a str>,
    pub code_challenge_method: Option<&'a str>,
    pub response_mode: Option<&'a str>,
    /// `AuthorizationRequestContext.getRedirectUri()`: the verified redirect URI.
    pub redirect_uri: Option<&'a str>,
    /// `getAuthorizationEndpointRequest().getClaims()`.
    pub claims: Option<&'a str>,
    /// `AcrUtils.getAcrValues(claims, acr_values, client)`, which `acr-condition` looks its `acr-property` up in.
    pub acr_values: &'a [String],
    /// The request object and the request's own parameters (`secure-request-object`); `None` on a pushed request.
    pub request_object: Option<RequestObjectFacts<'a>>,
}

/// What the `BACKCHANNEL_*` contexts carry that the conditions and executors read.
#[derive(Debug, Clone, Copy)]
pub struct CibaFacts<'a> {
    /// `CIBAAuthenticationRequest.getScope()`: the requested scope with the consent-screen default scopes appended.
    pub scope: &'a str,
    /// `BackchannelAuthenticationEndpointRequest.getBindingMessage()`.
    pub binding_message: Option<&'a str>,
    /// `getRequestParameters()`: the form as received.
    pub params: &'a [(String, String)],
    /// `session.getAttribute(CIBA_SIGNED_AUTHENTICATION_REQUEST)`: the parsed request object's claims.
    pub signed: Option<&'a serde_json::Map<String, Value>>,
    /// `Urls.realmIssuer`.
    pub issuer: &'a str,
}

/// What `SamlAuthnRequestContext` / `SamlLogoutRequestContext` carry that the SAML executors read.
#[derive(Debug, Clone, Copy, Default)]
pub struct SamlFacts<'a> {
    /// `getProtocolBinding()`: the binding of the endpoint the request arrived at (`SAML_REDIRECT_BINDING`).
    pub redirect: bool,
    /// The client's `getManagementUrl()` (`adminUrl`).
    pub management_url: Option<&'a str>,
    /// `AuthnRequestType.getAssertionConsumerServiceURL()`.
    pub acs_url: Option<&'a str>,
    /// `AuthnRequestType.getProtocolBinding()`.
    pub requested_binding: Option<&'a str>,
}

/// What `TokenRequestContext` carries: the `code_verifier` parameter and the code's PKCE data.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokenFacts<'a> {
    pub code_verifier: Option<&'a str>,
    pub code_challenge: Option<&'a str>,
    pub code_challenge_method: Option<&'a str>,
}

/// One `triggerOnEvent` call: the event and what its context exposes.
pub struct Trigger<'a> {
    pub event: Event,
    /// `session.getContext().getClient()`.
    pub client: Option<&'a ClientFacts>,
    /// The scope the request asks for: the client session's `scope` note on the client-credentials grant, the
    /// `scope` parameter on the JWT authorization grant (`client-scopes`, the downscope executor).
    pub scope_param: Option<&'a str>,
    /// The request's `client_assertion` parameter (`secure-signature-algorithm-signed-jwt`).
    pub client_assertion: Option<&'a str>,
    /// The request's `client_assertion_type` parameter (`secure-client-authentication-assertion`).
    pub client_assertion_type: Option<&'a str>,
    /// `Urls.realmIssuer` of the request.
    pub issuer: Option<&'a str>,
    pub jwt: Option<&'a JwtGrant<'a>>,
    /// The token exchange's `subject_token_type`; its subject token's payload is in [`Trigger::jwt`].
    pub subject_token_type: Option<&'a str>,
    /// `ClientCRUDContext.getToken()` on the registration events.
    pub updater: Option<Updater>,
    /// The token's user, when it has a subject that names one.
    pub updater_user: Option<&'a UpdaterUser>,
    /// The realm, for the role names `client-updater-source-roles` resolves.
    pub realm: Option<&'a Realm>,
    /// `getProposedClientRepresentation()` on `REGISTER` / `UPDATE`, rewritten by the auto-configuring executors.
    pub proposed: Option<&'a mut Value>,
    /// `getTargetClient().isConsentRequired()` on `UPDATE`.
    pub target_consent_required: Option<bool>,
    /// `client-updater-source-host`: each `trusted-hosts` list of the enabled policies ([`source_host_lists`]) with
    /// whether the request's address (`getConnection().getRemoteAddr()`) matched it, resolved by the caller (DNS).
    pub source_hosts: Vec<(Vec<String>, bool)>,
    /// The request's frontend and admin base URIs, for the relative redirect URIs `secure-redirect-uris-enforcer`
    /// resolves.
    pub base_urls: Option<&'a super::redirect_uris::BaseUrls>,
    /// An `AdminClient*Context` (the admin client resources) rather than a `DynamicClient*Context`.
    pub admin: bool,
    /// `getTargetClient()` of the admin `REGISTERED` / `UPDATED` contexts; [`Trigger::client`] is the session's client
    /// (the admin token's client on `UPDATED`).
    pub target: Option<&'a TargetClient>,
    /// The request, for the executors that read its headers (`dpop-bind-enforcer`: the `DPoP` header).
    pub request: Option<&'a crate::http1::Request>,
    /// `getAuthorizationEndpointRequest().getDpopJkt()` on `AUTHORIZATION_REQUEST`.
    pub dpop_jkt: Option<&'a str>,
    /// `TokenRevokeContext.getParams().getFirst("token")`.
    pub revoke_token: Option<&'a str>,
    /// The token a `TOKEN_REFRESH` (the `refresh_token` parameter) or `USERINFO_REQUEST` (the presented access token)
    /// carries, for `holder-of-key-enforcer`; a `TOKEN_REVOKE` uses [`Trigger::revoke_token`].
    pub presented_token: Option<&'a str>,
    /// The authorization request (`AUTHORIZATION_REQUEST`).
    pub auth: Option<AuthFacts<'a>>,
    /// The code exchange (`TOKEN_REQUEST`).
    pub token: Option<TokenFacts<'a>>,
    /// The context of `PRE_AUTHORIZATION_REQUEST`.
    pub pre_auth: Option<PreAuthFacts<'a>>,
    /// The `CIBAAuthenticationRequest` of the `BACKCHANNEL_*` events.
    pub ciba: Option<CibaFacts<'a>>,
    /// The request of a `SAML_AUTHN_REQUEST` / `SAML_LOGOUT_REQUEST`.
    pub saml: Option<SamlFacts<'a>>,
    /// `ClientSecretRotationContext.getCurrentSecret()`: an `UPDATED` from `regenerateSecret`, whose secret is already
    /// new; `secret-rotation` keeps the secret it replaced as the rotated one.
    pub force_rotation: Option<&'a str>,
}

impl<'a> Trigger<'a> {
    pub fn new(event: Event) -> Trigger<'a> {
        Trigger {
            event,
            client: None,
            scope_param: None,
            client_assertion: None,
            client_assertion_type: None,
            issuer: None,
            jwt: None,
            subject_token_type: None,
            updater: None,
            updater_user: None,
            realm: None,
            proposed: None,
            target_consent_required: None,
            source_hosts: Vec::new(),
            base_urls: None,
            admin: false,
            target: None,
            request: None,
            dpop_jkt: None,
            revoke_token: None,
            presented_token: None,
            auth: None,
            token: None,
            pre_auth: None,
            ciba: None,
            saml: None,
            force_rotation: None,
        }
    }
}

/// What the executors left for the request to apply after a trigger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The downscope executor's restricted scopes (`attachAuthenticationSession`'s `restrictedScopes`).
    pub restricted_scopes: Option<Vec<String>>,
    /// `USE_LIGHTWEIGHT_ACCESS_TOKEN_ENABLED` (`use-lightweight-access-token`).
    pub lightweight: bool,
    /// `ROTATION_ENABLED` turned off (`registration-access-token-rotation-disabled`).
    pub rotation_disabled: bool,
    /// `secret-rotation` on `REGISTERED` / `UPDATED`: what it did to the target client.
    pub secret_rotation: Option<SecretRotation>,
    /// `DPOP_BINDING_ONLY_REFRESH_TOKEN_SESSION_ATTRIBUTE` (`dpop-bind-enforcer`, `allow-only-refresh-token-binding`):
    /// the request's proof binds the refresh token only.
    pub bind_only_refresh: bool,
    /// `suppress-refresh-token-rotation` on `TOKEN_REFRESH_RESPONSE`: the response carries no refresh token.
    pub suppress_refresh_token: bool,
    /// `test-enhanced-token-mgr` on `TOKEN_RESPONSE` (`TestEnhancedPluggableTokenManagerExecutor`): the access token
    /// loses its `sub` before the response is built.
    pub drop_subject: bool,
    /// `auth-flow-enforcer` on `AUTHORIZATION_REQUEST`: the `auth-flow-alias` to set as the authentication session's
    /// `REQUESTED_AUTHENTICATION_FLOW` and the `auth-flow-loa` for its `AUTHENTICATION_FLOW_LEVEL_OF_AUTHENTICATION`
    /// (the last executor that ran wins).
    pub auth_flow: Option<(String, Option<i64>)>,
}

/// The target client's changes of `ClientSecretRotationExecutor.executeOnClientCreateOrUpdate`, in order: a new secret
/// first (`KeycloakModelUtils.generateSecret`, which also stamps `client.secret.creation.time`), then the attributes
/// (`None` removes one).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretRotation {
    pub regenerate: bool,
    pub attributes: Vec<(String, Option<String>)>,
}

/// How running the policies stops the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A `ClientPolicyException`: the request answers `error` / `detail` and records them on the event.
    Policy { error: String, detail: String },
    /// Any other exception (binding, unknown provider, null pointer).
    Runtime(String),
}

fn refuse(error: &str, detail: impl Into<String>) -> Refusal {
    Refusal::Policy {
        error: error.into(),
        detail: detail.into(),
    }
}

fn npe(message: &str) -> Refusal {
    Refusal::Runtime(message.to_owned())
}

/// A condition's vote (`ClientPolicyVote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Vote {
    Yes,
    No,
    Abstain,
}

fn yes(b: bool) -> Vote {
    if b { Vote::Yes } else { Vote::No }
}

/// A condition or executor provider set up with its configuration.
struct Model {
    id: String,
    configuration: Vec<(String, Json)>,
}

impl Model {
    fn get(&self, name: &str) -> Option<&Json> {
        self.configuration
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }

    /// A `Boolean` property: `None` when absent or null.
    fn boolean(&self, name: &str) -> Option<bool> {
        self.get(name)
            .and_then(crate::admin::realm_input::json_bool)
    }

    /// A `String` property: `None` when absent or null.
    fn string(&self, name: &str) -> Option<String> {
        self.get(name).and_then(text)
    }

    /// A `List<String>` property, `None` when absent or null.
    fn string_list(&self, name: &str) -> Option<Vec<String>> {
        match self.get(name) {
            Some(Json::Array(items)) => Some(
                items
                    .iter()
                    .map(|i| text(i).unwrap_or_else(|| "null".into()))
                    .collect(),
            ),
            _ => None,
        }
    }

    /// `isNegativeLogic`: the `Boolean` property, false when absent or null.
    fn negative_logic(&self) -> bool {
        self.boolean("is-negative-logic").unwrap_or(false)
    }

    /// `if (configuration.isAutoConfigure())`: unboxing a null `Boolean` throws.
    fn auto_configure(&self, class: &str) -> Result<bool, Refusal> {
        self.boolean("auto-configure").ok_or_else(|| {
            Refusal::Runtime(format!(
                "Cannot invoke \"java.lang.Boolean.booleanValue()\" because the return value of \"org.keycloak.services.clientpolicy.executor.{class}$Configuration.isAutoConfigure()\" is null"
            ))
        })
    }
}

/// The typed properties of each condition's `Configuration` class (`convertValue` fails on a value of another type).
fn condition_properties(id: &str) -> &'static [(&'static str, Ty)] {
    match id {
        "client-roles" => &[("roles", Ty::StrList)],
        "client-scopes" => &[("type", Ty::Str), ("scopes", Ty::StrList)],
        "client-access-type" => &[("type", Ty::StrList)],
        "client-attributes" => &[("attributes", Ty::Str)],
        "client-type" => &[("protocol", Ty::Str)],
        "client-updater-context" => &[("update-client-source", Ty::StrList)],
        "client-updater-source-host" => &[("trusted-hosts", Ty::StrList)],
        "client-updater-source-groups" => &[("groups", Ty::StrList)],
        "client-updater-source-roles" => &[("roles", Ty::StrList)],
        "grant-type" => &[("grant_types", Ty::StrList)],
        "identity-provider-alias" => &[("identity_provider_aliases", Ty::StrList)],
        _ => &[],
    }
}

/// `JsonSerialization.mapper.convertValue(config, <configuration class>)` of a stored node: an object's members, an
/// empty configuration for null or absent; anything else fails to bind.
fn configuration_members(
    config: Option<&Json>,
    what: &str,
    properties: &[(&str, Ty)],
) -> Result<Vec<(String, Json)>, Refusal> {
    let members = match config {
        None | Some(Json::Null) => return Ok(Vec::new()),
        Some(Json::Object(m)) => m.clone(),
        Some(_) => {
            return Err(Refusal::Runtime(format!(
                "Cannot construct instance of the configuration class of {what}"
            )));
        }
    };
    for (name, ty) in properties.iter().chain(&[("is-negative-logic", Ty::Bool)]) {
        if let Some((_, v)) = members.iter().find(|(k, _)| k == name)
            && !binds(*ty, v)
        {
            return Err(Refusal::Runtime(format!(
                "Cannot deserialize value of property \"{name}\" of {what}"
            )));
        }
    }
    Ok(members)
}

/// `getEnabledClientPolicies`: the realm's enabled named policies with their conditions set up (the global policies
/// of `none-security-profile` are empty).
fn enabled_policies(policies: Option<&str>) -> Result<Vec<(Policy, Vec<Model>)>, Refusal> {
    let mut out = Vec::new();
    // `getEnabledClientPolicies`: the security profile's global policies, then the realm's.
    let all = super::global_policies()
        .into_iter()
        .chain(stored_policies(policies));
    for p in all {
        if p.name.is_none() || p.enabled != Some(true) {
            continue;
        }
        let mut conditions = Vec::new();
        for c in p.conditions.iter().flatten().flatten() {
            let id = c.condition.clone().unwrap_or_else(|| "null".into());
            if !condition_listed(&id) {
                return Err(Refusal::Runtime(format!(
                    "Condition with provider ID {id} not found"
                )));
            }
            let configuration = configuration_members(
                c.configuration.as_ref(),
                &format!("condition {id}"),
                condition_properties(&id),
            )?;
            conditions.push(Model { id, configuration });
        }
        out.push((p, conditions));
    }
    Ok(out)
}

/// `getClientProfileModel`: the realm's profile of that name, else the global one, with its executors set up.
fn profile_executors(
    name: &str,
    realm_profiles: &[Profile],
) -> Result<Option<Vec<Model>>, Refusal> {
    let globals = global_profiles();
    let Some(profile) = realm_profiles
        .iter()
        .chain(globals.iter())
        .find(|p| p.name.as_deref() == Some(name))
    else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for e in profile.executors.iter().flatten().flatten() {
        let id = e.executor.clone().unwrap_or_else(|| "null".into());
        let Some((_, properties)) = executor_factory(&id, &crate::realm::features::enabled) else {
            return Err(Refusal::Runtime(format!(
                "Executor with provider ID {id} not found"
            )));
        };
        let configuration = configuration_members(
            e.configuration.as_ref(),
            &format!("executor {id}"),
            properties,
        )?;
        out.push(Model { id, configuration });
    }
    Ok(Some(out))
}

// ---------------------------------------------------------------------------------------------------------------------
// Conditions

/// The client's access type (`ClientAccessTypeCondition.getClientAccessType`).
fn access_type(public_client: bool, bearer_only: bool) -> &'static str {
    if public_client {
        "public"
    } else if bearer_only {
        "bearer-only"
    } else {
        "confidential"
    }
}

/// A `Boolean` property of the proposed representation (null when absent).
fn rep_bool(rep: &Value, name: &str) -> Option<bool> {
    crate::realm::import::boolean(crate::realm::import::field(rep, name))
}

fn rep_text(rep: &Value, name: &str) -> Option<String> {
    crate::realm::import::text(crate::realm::import::field(rep, name))
}

/// An attribute of the proposed representation (`OIDCAdvancedConfigWrapper.fromClientRepresentation`).
fn rep_attribute(rep: &Value, name: &str) -> Option<String> {
    rep.get("attributes")
        .and_then(|a| a.get(name))
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Null => None,
            other => Some(other.to_string()),
        })
}

fn set_rep_attribute(rep: &mut Value, name: &str, value: &str) {
    if !rep.get("attributes").is_some_and(Value::is_object) {
        rep["attributes"] = Value::Object(serde_json::Map::new());
    }
    rep["attributes"][name] = Value::String(value.to_owned());
}

/// `ClientRolesCondition.isRolesMatched`.
fn roles_matched(c: &Model, client: Option<&ClientFacts>) -> bool {
    let Some(client) = client else { return false };
    let Some(expected) = c.string_list("roles") else {
        return false;
    };
    expected.iter().any(|r| client.roles.contains(r))
}

/// `ClientAttributesCondition.isAttributesMatched`, over `MapperTypeSerializer.deserialize` of the `attributes` JSON.
fn attributes_matched(c: &Model, client: Option<&ClientFacts>) -> Result<bool, Refusal> {
    let Some(client) = client else {
        return Ok(false);
    };
    let Some(config) = c.string("attributes") else {
        return Ok(false);
    };
    let pairs = json::parse(&config)
        .ok_or_else(|| Refusal::Runtime(format!("Could not deserialize json: {config}")))?;
    let Json::Array(pairs) = pairs else {
        return Err(Refusal::Runtime(format!(
            "Could not deserialize json: {config}"
        )));
    };
    // `groupingBy(getKey, mapping(getValue, toUnmodifiableList()))`, in first-occurrence order.
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for pair in &pairs {
        let (key, value) = match pair {
            Json::Null => {
                return Err(npe(
                    "Cannot invoke \"org.keycloak.models.utils.MapperTypeSerializer$StringPair.getKey()\"",
                ));
            }
            Json::Object(m) => {
                let get = |n: &str| m.iter().rev().find(|(k, _)| k == n).map(|(_, v)| v);
                if get("key")
                    .or(get("value"))
                    .is_some_and(|v| matches!(v, Json::Object(_) | Json::Array(_)))
                {
                    return Err(Refusal::Runtime(format!(
                        "Could not deserialize json: {config}"
                    )));
                }
                (get("key").and_then(text), get("value").and_then(text))
            }
            _ => {
                return Err(Refusal::Runtime(format!(
                    "Could not deserialize json: {config}"
                )));
            }
        };
        let Some(key) = key else {
            return Err(npe("element cannot be mapped to a null key"));
        };
        let Some(value) = value else {
            return Err(npe(
                "Cannot invoke \"Object.getClass()\" because \"obj\" is null",
            ));
        };
        match grouped.iter_mut().find(|(k, _)| *k == key) {
            Some((_, values)) => values.push(value),
            None => grouped.push((key, vec![value])),
        }
    }
    Ok(grouped.iter().all(|(key, values)| {
        if values.len() > 1 {
            crate::admin::warn(&format!(
                "More values in the configuration of client-attributes condition for the attribute {key}. This cannot match any client"
            ));
            return false;
        }
        client.attribute(key) == Some(values[0].as_str())
    }))
}

/// `ClientScopesCondition.isScopeMatched(explicitScopes, client)`.
fn scopes_matched(
    c: &Model,
    scope_param: Option<&str>,
    client: Option<&ClientFacts>,
) -> Result<bool, Refusal> {
    let Some(client) = client else {
        return Err(npe(
            "Cannot invoke \"org.keycloak.models.ClientModel.getClientScopes(boolean)\" because \"client\" is null",
        ));
    };
    let explicit: Vec<&str> = scope_param.unwrap_or("").split(' ').collect();
    let Some(expected) = c.string_list("scopes") else {
        return Ok(false);
    };
    let Some(kind) = c.string("type") else {
        return Err(npe(
            "Cannot invoke \"String.hashCode()\" because \"<local7>\" is null",
        ));
    };
    let in_defaults = expected.iter().any(|s| client.default_scopes.contains(s));
    let in_optionals = explicit
        .iter()
        .any(|s| expected.iter().any(|e| e == s) && client.optional_scopes.iter().any(|o| o == s));
    Ok(match kind.as_str() {
        "Default" => in_defaults,
        "Optional" => in_optionals,
        "Any" => in_defaults || in_optionals,
        _ => false,
    })
}

/// `GrantTypeCondition.isGrantMatching(AuthorizationRequestContext)`: the grant an authorization request's response type
/// counts as, `None` for a response type `OIDCResponseType.parse` refuses or that is neither a code nor an implicit flow.
fn authorization_grant(response_type: &str) -> Option<&'static str> {
    let types: Vec<&str> = response_type.trim().split(' ').collect();
    if !types
        .iter()
        .all(|t| matches!(*t, "code" | "token" | "id_token" | "none"))
        || (types.contains(&"none") && types.len() > 1)
    {
        return None;
    }
    if types.contains(&"code") {
        Some("authorization_code")
    } else if types.contains(&"token") || types.contains(&"id_token") {
        Some("implicit")
    } else {
        None
    }
}

/// `ClientAccessTypeCondition.isClientAccessTypeMatched`.
fn access_type_matched(c: &Model, access_type: Option<&str>) -> bool {
    let Some(access_type) = access_type else {
        return false;
    };
    c.string_list("type")
        .unwrap_or_default()
        .iter()
        .any(|t| t == access_type)
}

/// `ClientProtocolCondition`: the protocol equals the configured one.
fn protocol_matched(c: &Model, protocol: Option<&str>) -> bool {
    protocol.is_some_and(|p| c.string("protocol").as_deref() == Some(p))
}

impl Model {
    /// `applyPolicy`.
    fn vote(&self, t: &Trigger) -> Result<Vote, Refusal> {
        let event = t.event;
        let proposed = t.proposed.as_deref();
        Ok(match self.id.as_str() {
            "any-client" => Vote::Yes,
            // `TestRaiseExceptionCondition` (the old suite's testsuite providers JAR).
            "test-raise-exception" => {
                return Err(refuse("server_error", "intentional exception for test"));
            }
            // `GrantTypeCondition`: `getGrantTypes() != null && contains(<the event's grant type>)`.
            "grant-type" => {
                let grant = match event {
                    Event::AuthorizationRequest => {
                        let Some(grant) = t.auth.and_then(|a| authorization_grant(a.response_type))
                        else {
                            return Ok(Vote::No);
                        };
                        grant
                    }
                    Event::TokenRefresh => "refresh_token",
                    Event::JwtAuthorizationGrant => "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    Event::ServiceAccountTokenRequest => "client_credentials",
                    Event::ResourceOwnerPasswordCredentialsRequest => "password",
                    Event::DeviceTokenRequest => "urn:ietf:params:oauth:grant-type:device_code",
                    Event::TokenExchangeRequest => {
                        "urn:ietf:params:oauth:grant-type:token-exchange"
                    }
                    _ => return Ok(Vote::Abstain),
                };
                yes(self
                    .string_list("grant_types")
                    .is_some_and(|g| g.iter().any(|t| t == grant)))
            }
            "identity-provider-alias" => {
                let Some(jwt) = t.jwt.filter(|_| event == Event::JwtAuthorizationGrant) else {
                    return Ok(Vote::Abstain);
                };
                let Some(aliases) = self.string_list("identity_provider_aliases") else {
                    return Err(npe(
                        "Cannot invoke \"java.util.List.contains(Object)\" because \"this.configuration.identityProviderAliases\" is null",
                    ));
                };
                yes(jwt
                    .identity_provider
                    .is_some_and(|a| aliases.iter().any(|x| x == a)))
            }
            // `PRE_AUTHORIZATION_REQUEST`: the client looked up by the context's client id (`t.client`, none when unknown).
            "client-roles" if event.reads_client() || event == Event::PreAuthorizationRequest => {
                yes(roles_matched(self, t.client))
            }
            "client-attributes"
                if event.reads_client() || event == Event::PreAuthorizationRequest =>
            {
                yes(attributes_matched(self, t.client)?)
            }
            "client-scopes" => match event {
                Event::AuthorizationRequest => yes(scopes_matched(
                    self,
                    t.auth.and_then(|a| a.scope),
                    t.client,
                )?),
                Event::TokenRequest | Event::TokenResponse => {
                    yes(scopes_matched(self, t.scope_param, t.client)?)
                }
                Event::ServiceAccountTokenRequest
                | Event::ServiceAccountTokenResponse
                | Event::TokenExchangeRequest
                | Event::JwtAuthorizationGrant => {
                    yes(scopes_matched(self, t.scope_param, t.client)?)
                }
                // `isScopeMatched(CIBAAuthenticationRequest)`: no request or no client is no match.
                Event::BackchannelTokenResponse => {
                    yes(scopes_matched(self, t.scope_param, t.client)?)
                }
                Event::BackchannelAuthenticationRequest | Event::BackchannelTokenRequest => {
                    match t.ciba {
                        Some(c) if t.client.is_some() => {
                            yes(scopes_matched(self, Some(c.scope), t.client)?)
                        }
                        _ => yes(false),
                    }
                }
                _ => Vote::Abstain,
            },
            "client-access-type" | "client-type" => {
                let access = self.id == "client-access-type";
                match event {
                    Event::Register => {
                        // `rep.isPublicClient()` / `rep.getProtocol()` on a null representation (`POST clients` with
                        // a `null` body).
                        if proposed.is_some_and(Value::is_null) {
                            return Err(npe(
                                "Cannot invoke \"org.keycloak.representations.idm.ClientRepresentation.getProtocol()\" because \"rep\" is null",
                            ));
                        }
                        let matched = proposed.is_some_and(|rep| {
                            if access {
                                let kind = access_type(
                                    rep_bool(rep, "publicClient").unwrap_or(false),
                                    rep_bool(rep, "bearerOnly").unwrap_or(false),
                                );
                                access_type_matched(self, Some(kind))
                            } else {
                                protocol_matched(self, rep_text(rep, "protocol").as_deref())
                            }
                        });
                        yes(matched)
                    }
                    e if e.reads_client() && !e.is_backchannel() && !(access && e.is_saml()) => {
                        yes(if access {
                            access_type_matched(
                                self,
                                t.client
                                    .map(|c| access_type(c.public_client, c.bearer_only)),
                            )
                        } else {
                            protocol_matched(self, t.client.and_then(|c| c.protocol.as_deref()))
                        })
                    }
                    _ => Vote::Abstain,
                }
            }
            "client-updater-context" if event.is_crud() => {
                let source = t.updater.map(Updater::source);
                yes(source.is_some_and(|s| {
                    self.string_list("update-client-source")
                        .unwrap_or_default()
                        .iter()
                        .any(|x| x == s)
                }))
            }
            // `isGroupsMatched(token's user)`: any configured group name among the user's direct groups.
            "client-updater-source-groups" if event.is_crud() => {
                yes(t.updater_user.is_some_and(|u| {
                    self.string_list("groups")
                        .is_some_and(|g| g.iter().any(|name| u.groups.contains(name)))
                }))
            }
            // `isRolesMatched(token's user)`: a configured role (`getRoleFromString`) the user has.
            "client-updater-source-roles" if event.is_crud() => {
                yes(match (t.updater_user, t.realm) {
                    (Some(u), Some(realm)) => self.string_list("roles").is_some_and(|roles| {
                        roles
                            .iter()
                            .filter_map(|r| role_from_string(realm, r))
                            .any(|id| u.roles.contains(&id))
                    }),
                    _ => false,
                })
            }
            // `isHostMatched`: the request's address against the trusted hosts and domains, which the caller resolved
            // ([`Trigger::source_hosts`]).
            "client-updater-source-host" if event.is_crud() => {
                let Some(hosts) = self.string_list("trusted-hosts") else {
                    return Err(npe(
                        "Cannot invoke \"java.util.List.stream()\" because \"trustedHostsConfig\" is null",
                    ));
                };
                yes(t
                    .source_hosts
                    .iter()
                    .any(|(h, matched)| *h == hosts && *matched))
            }
            // `AcrCondition`: the authorization request's acr values (claims, `acr_values`, the client's default)
            // contain the configured `acr-property`.
            "acr-condition" if event == Event::AuthorizationRequest => {
                let property = self.string("acr-property");
                yes(t.auth.is_some_and(|a| {
                    property
                        .as_deref()
                        .is_some_and(|p| a.acr_values.iter().any(|v| v == p))
                }))
            }
            // The rest abstain on events they do not list.
            _ => Vote::Abstain,
        })
    }
}

/// `KeycloakModelUtils.getRoleFromString`: a client role for the first split at a dot (from the last one, at most 25
/// tries) whose prefix names a client, else a realm role; the role's id.
fn role_from_string(realm: &Realm, name: &str) -> Option<String> {
    let mut end = name.len();
    let mut tries = 0;
    while let Some(i) = name[..end].rfind('.') {
        tries += 1;
        if tries > 25 {
            return None;
        }
        if let Some(client) = realm.client_by_client_id(&name[..i]) {
            let role = &name[i + 1..];
            return realm
                .roles
                .values()
                .find(|r| r.client.as_deref() == Some(client.id.as_str()) && r.name == role)
                .map(|r| r.id.clone());
        }
        if i == 0 {
            break;
        }
        end = i;
    }
    realm
        .roles
        .values()
        .find(|r| r.client.is_none() && r.name == name)
        .map(|r| r.id.clone())
}

/// Role ids with their composites, transitively.
pub fn expand_role_ids(realm: &Realm, ids: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut stack: Vec<String> = ids.into_iter().collect();
    while let Some(id) = stack.pop() {
        if out.contains(&id) {
            continue;
        }
        if let Some(role) = realm.roles.get(&id) {
            stack.extend(role.composites.iter().cloned());
        }
        out.push(id);
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// Executors

/// `Character.isWhitespace`.
fn java_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | '\u{1C}'..='\u{1F}'
    ) || (c.is_whitespace() && !matches!(c, '\u{85}' | '\u{A0}' | '\u{2007}' | '\u{202F}'))
}

/// `String.matches(regex)` through `java.util.regex` ([`java_compat::regex::Pattern`]); a pattern that does not compile
/// fails with the `PatternSyntaxException` message.
pub(super) fn java_matches(value: &str, pattern: &str) -> Result<bool, Refusal> {
    let pattern =
        java_compat::regex::Pattern::get(pattern, 0).map_err(|e| Refusal::Runtime(e.message()))?;
    let found = pattern
        .matches(value)
        .map_err(|e| Refusal::Runtime(e.to_string()))?;
    Ok(found.is_some())
}

/// The assertion's payload as `readJsonContent(Map)` binds it, or `None` when it does not parse to an object.
fn payload_map(payload: &[u8]) -> Option<Vec<(String, Json)>> {
    let v = node(&json::parse(std::str::from_utf8(payload).ok()?)?);
    match v {
        Json::Object(m) => Some(m),
        _ => None,
    }
}

/// The executors over a token exchange's subject token read an access token only.
fn check_subject_type(event: Event, subject_token_type: Option<&str>) -> Result<(), Refusal> {
    if event == Event::TokenExchangeRequest
        && subject_token_type != Some("urn:ietf:params:oauth:token-type:access_token")
    {
        return Err(refuse(
            "invalid_request",
            "Parameter 'subject_token' should be access_token for the executor",
        ));
    }
    Ok(())
}

/// `JWTClaimEnforcerExecutor.checkClaims`.
fn check_claims(e: &Model, payload: &[u8]) -> Result<(), Refusal> {
    const INVALID: &str = "invalid_request";
    let claims = payload_map(payload).ok_or_else(|| refuse(INVALID, "JWT is not valid"))?;
    let Some(claim) = e.string("claim-name") else {
        return Err(refuse(INVALID, "Invalid configuration"));
    };
    let value = match claims.iter().find(|(k, _)| *k == claim).map(|(_, v)| v) {
        None | Some(Json::Null) => {
            return Err(refuse(
                INVALID,
                format!("Required claim '{claim}' is missing from the token"),
            ));
        }
        Some(v) => v,
    };
    let Some(allowed) = e
        .string("allowed-value")
        .filter(|a| !a.chars().all(java_whitespace))
    else {
        return Ok(());
    };
    // Only `String` and `Number` values; `String.valueOf` writes numbers as their `JsonNode` classes do.
    let text = match value {
        Json::String(s) => s.clone(),
        Json::Number(n) => number(n),
        _ => {
            return Err(refuse(
                INVALID,
                format!("Value type for claim '{claim}' not allowed"),
            ));
        }
    };
    if !java_matches(&text, &allowed)? {
        return Err(refuse(
            INVALID,
            format!("Value for claim '{claim}' not allowed"),
        ));
    }
    Ok(())
}

/// `DownscopeAssertionGrantEnforcerExecutor.checkDownscope`: the restricted scopes, or `invalid_scope` when the request
/// asks for a scope the assertion does not carry.
fn check_downscope(jwt: &JwtGrant, scope_param: Option<&str>) -> Result<Vec<String>, Refusal> {
    let claims = payload_map(jwt.payload).ok_or_else(|| {
        refuse(
            "invalid_request",
            "Assertion contains an invalid access token",
        )
    })?;
    let scope = match claims.iter().find(|(k, _)| k == "scope").map(|(_, v)| v) {
        None | Some(Json::Null) => None,
        Some(Json::Object(_) | Json::Array(_)) => {
            return Err(refuse(
                "invalid_request",
                "Assertion contains an invalid access token",
            ));
        }
        Some(v) => text(v),
    };
    let token_scopes: Vec<&str> = scope
        .as_deref()
        .map(crate::oidc::tokens::parse_scope_parameter)
        .unwrap_or_default();
    if let Some(param) = scope_param {
        let requested: Vec<&str> = crate::oidc::tokens::parse_scope_parameter(param);
        let missing = |s: &str| !token_scopes.contains(&s);
        if requested.iter().any(|s| missing(s)) {
            // Both sets print in Java `HashSet` order: `JWTAuthorizationGrantDownscopeClientPoliciesTest.java:52,57`
            // compares this text whole. `requestedScopes` keeps the table it had
            // before `removeAll(tokenScopes)`.
            return Err(refuse(
                "invalid_scope",
                format!(
                    "Scopes {} not present in the initial access token {}",
                    crate::java::hash_set_to_string(&requested, missing),
                    crate::java::hash_set_to_string(&token_scopes, |_| true)
                ),
            ));
        }
    }
    let mut restricted: Vec<String> = jwt.default_scopes_outside_token.clone();
    for s in token_scopes {
        if !restricted.iter().any(|r| r == s) {
            restricted.push(s.to_owned());
        }
    }
    Ok(restricted)
}

/// `FapiConstant.ALLOWED_ALGORITHMS`.
const FAPI_ALGORITHMS: [&str; 6] = ["PS256", "PS384", "PS512", "ES256", "ES384", "ES512"];

/// `org.keycloak.jose.jws.Algorithm` constants (a header naming another fails to bind).
const JWS_ALGORITHMS: [&str; 18] = [
    "none",
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "PS384",
    "PS512",
    "EdDSA",
    "RSA1_5",
    "RSA_OAEP",
    "RSA_OAEP_256",
    "AES",
];

/// `SecureSigningAlgorithmForSignedJwtExecutor` on a client request: the client assertion's algorithm.
fn check_assertion_algorithm(e: &Model, assertion: Option<&str>) -> Result<(), Refusal> {
    let required = e.boolean("require-client-assertion").unwrap_or(false);
    if !required && assertion.is_none_or(|a| a.trim().is_empty()) {
        return Ok(());
    }
    // `new JWSInput(null)` fails as malformed input too.
    let bad_input = || refuse("invalid_request", "not allowed input format.");
    let Some(assertion) = assertion else {
        return Err(bad_input());
    };
    let parts: Vec<&str> = assertion.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return Err(bad_input());
    }
    let header = crate::crypto::b64url_decode(parts[0])
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| json::parse(&s))
        .ok_or_else(bad_input)?;
    let alg = match header.members().and_then(|m| {
        m.iter()
            .rev()
            .find(|(k, _)| k == "alg")
            .map(|(_, v)| v.clone())
    }) {
        None | Some(Json::Null) => {
            return Err(npe(
                "Cannot invoke \"org.keycloak.jose.jws.Algorithm.name()\"",
            ));
        }
        Some(Json::String(s)) if JWS_ALGORITHMS.contains(&s.as_str()) => s,
        Some(_) => return Err(bad_input()),
    };
    if FAPI_ALGORITHMS.contains(&alg.as_str()) {
        Ok(())
    } else {
        Err(refuse(
            "invalid_request",
            "not allowed signature algorithm.",
        ))
    }
}

/// `SecureClientAuthenticatorExecutor.isValidClientAuthenticator`.
fn valid_authenticator(e: &Model, authenticator: Option<&str>) -> bool {
    e.string_list("allowed-client-authenticators")
        .is_some_and(|allowed| authenticator.is_some_and(|a| allowed.iter().any(|x| x == a)))
}

/// The proposed representation of a `ClientCRUDContext` event.
/// A null one (`POST clients` with a `null` body) is the executors' NullPointerException.
fn proposed<'t>(t: &'t mut Trigger) -> Result<&'t mut Value, Refusal> {
    match t.proposed.as_deref_mut() {
        None => Err(npe(
            "Cannot invoke \"getProposedClientRepresentation()\" on a context without one",
        )),
        Some(Value::Null) => Err(npe(
            "Cannot invoke a method of \"ClientRepresentation\" because \"rep\" is null",
        )),
        Some(rep) => Ok(rep),
    }
}

/// A `Boolean` of the representation unboxed (`rep.isXxx().booleanValue()`): a null one throws.
fn unboxed(rep: &Value, name: &str, getter: &str) -> Result<bool, Refusal> {
    rep_bool(rep, name).ok_or_else(|| {
        Refusal::Runtime(format!(
            "Cannot invoke \"java.lang.Boolean.booleanValue()\" because the return value of \"org.keycloak.representations.idm.ClientRepresentation.{getter}()\" is null"
        ))
    })
}

/// One executor's `executeOnEvent`.
fn execute(e: &Model, t: &mut Trigger, outcome: &mut Outcome) -> Result<(), Refusal> {
    let event = t.event;
    let crud = matches!(event, Event::Register | Event::Update);
    match e.id.as_str() {
        "reject-request" => return Err(refuse("invalid_request", "Request not allowed")),
        // `TestRaiseExceptionExecutor` (the old suite's testsuite providers JAR): throws on the configured events.
        "test-raise-exception" => {
            if e.string_list("events")
                .is_some_and(|events| events.iter().any(|x| x == event.name()))
            {
                return Err(refuse(event.name(), "Exception thrown intentionally"));
            }
        }
        "jwt-claim-enforcer"
            if matches!(
                event,
                Event::JwtAuthorizationGrant | Event::TokenExchangeRequest
            ) =>
        {
            if let Some(jwt) = t.jwt {
                check_subject_type(event, t.subject_token_type)?;
                check_claims(e, jwt.payload)?;
            }
        }
        "downscope-assertion-grant-enforcer"
            if matches!(
                event,
                Event::JwtAuthorizationGrant | Event::TokenExchangeRequest
            ) =>
        {
            if let Some(jwt) = t.jwt {
                check_subject_type(event, t.subject_token_type)?;
                outcome.restricted_scopes = Some(check_downscope(jwt, t.scope_param)?);
            }
        }
        "confidential-client"
            if matches!(
                event,
                Event::ServiceAccountTokenRequest
                    | Event::AuthorizationRequest
                    | Event::TokenRequest
                    | Event::BackchannelAuthenticationRequest
                    | Event::BackchannelTokenRequest
            ) =>
        {
            if t.client.is_none_or(|c| c.public_client || c.bearer_only) {
                return Err(refuse("invalid_client", "invalid client access type"));
            }
        }
        "use-lightweight-access-token"
            if matches!(
                event,
                Event::ServiceAccountTokenRequest
                    | Event::ResourceOwnerPasswordCredentialsRequest
                    | Event::TokenRequest
                    | Event::TokenRefresh
                    | Event::DeviceTokenRequest
            ) =>
        {
            outcome.lightweight = true;
        }
        "registration-access-token-rotation-disabled" => outcome.rotation_disabled = true,
        "test-enhanced-token-mgr" if event == Event::TokenResponse => outcome.drop_subject = true,
        "suppress-refresh-token-rotation" if event == Event::TokenRefreshResponse => {
            outcome.suppress_refresh_token = true;
        }
        "secure-signature-algorithm-signed-jwt"
            if matches!(
                event,
                Event::ServiceAccountTokenRequest
                    | Event::TokenRequest
                    | Event::TokenRefresh
                    | Event::TokenRevoke
                    | Event::TokenIntrospect
                    | Event::LogoutRequest
            ) =>
        {
            check_assertion_algorithm(e, t.client_assertion)?;
        }
        "secure-client-authenticator"
            if matches!(
                event,
                Event::ServiceAccountTokenRequest
                    | Event::TokenRequest
                    | Event::TokenRefresh
                    | Event::TokenRevoke
                    | Event::TokenIntrospect
                    | Event::LogoutRequest
            ) =>
        {
            let client = t.client.ok_or_else(|| {
                npe("Cannot invoke \"org.keycloak.models.ClientModel.isPublicClient()\"")
            })?;
            if !client.public_client
                && !valid_authenticator(e, client.client_authenticator_type.as_deref())
            {
                crate::admin::warn(&format!(
                    "Client authentication method not allowed for client: {}",
                    client.client_id
                ));
                return Err(refuse(
                    "invalid_request",
                    "Configured client authentication method not allowed for client",
                ));
            }
        }
        "secure-ciba-session" if event == Event::BackchannelAuthenticationRequest => {
            // `SecureCibaSessionEnforceExecutor`.
            if t.ciba.is_some_and(|c| c.binding_message.is_none()) {
                return Err(refuse(
                    "invalid_request",
                    "Missing parameter: binding_message",
                ));
            }
        }
        "secure-ciba-signed-authn-req" if event == Event::BackchannelAuthenticationRequest => {
            request_executors::secure_ciba_signed(e, t)?
        }
        "secure-client-authenticator" if crud => {
            let default = e.string("default-client-authenticator");
            let rep = proposed(t)?;
            if let Some(default) = default
                && rep_text(rep, "clientAuthenticatorType").is_none()
            {
                rep["clientAuthenticatorType"] = Value::String(default);
            }
            if rep_bool(rep, "publicClient") != Some(true)
                && !valid_authenticator(e, rep_text(rep, "clientAuthenticatorType").as_deref())
            {
                return Err(refuse(
                    "invalid_client_metadata",
                    "Invalid client metadata: token_endpoint_auth_method",
                ));
            }
        }
        // `executeOnEvent`: the request must present a client certificate.
        "holder-of-key-enforcer"
            if matches!(
                event,
                Event::ServiceAccountTokenRequest
                    | Event::TokenRequest
                    | Event::BackchannelTokenRequest
            ) =>
        {
            if crate::oidc::mtls::thumbprint().is_none() {
                return Err(refuse(
                    "invalid_request",
                    crate::oidc::mtls::BIND_MISSING_DESC,
                ));
            }
        }
        // `checkTokenRefresh`, `checkTokenRevoke`, `checkUserInfo`: a token that does not decode is not this
        // executor's error; one whose confirmation does not match the request's certificate is.
        "holder-of-key-enforcer"
            if matches!(
                event,
                Event::TokenRefresh
                    | Event::TokenRevoke
                    | Event::UserinfoRequest
                    | Event::LogoutRequest
            ) =>
        {
            let (Some(realm), Some(encoded)) = (
                t.realm,
                if event == Event::TokenRevoke {
                    t.revoke_token
                } else {
                    t.presented_token
                },
            ) else {
                return Ok(());
            };
            let Some(token) = crate::oidc::verify::decode(realm, encoded) else {
                return Ok(());
            };
            let has_cnf = token.claims.get("cnf").is_some_and(|c| !c.is_null());
            let x5t = crate::oidc::mtls::confirmation_of(&token.claims);
            if !crate::oidc::mtls::verify_binding(x5t.as_deref(), has_cnf) {
                let error = if event == Event::TokenRefresh {
                    "invalid_grant"
                } else {
                    "not_allowed"
                };
                return Err(refuse(error, crate::oidc::mtls::CERT_VERIFY_ERROR_DESC));
            }
        }
        "holder-of-key-enforcer" if crud => {
            let auto = e.auto_configure("HolderOfKeyEnforcerExecutor")?;
            let rep = proposed(t)?;
            if auto {
                set_rep_attribute(rep, "tls.client.certificate.bound.access.tokens", "true");
            }
            if !rep_attribute(rep, "tls.client.certificate.bound.access.tokens")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                return Err(refuse(
                    "invalid_client_metadata",
                    "Invalid client metadata: MTLS token in disabled",
                ));
            }
        }
        "dpop-bind-enforcer" if crud && crate::realm::features::default_enabled("dpop") => {
            let auto = e.auto_configure("DPoPBindEnforcerExecutor")?;
            let rep = proposed(t)?;
            if auto {
                set_rep_attribute(rep, "dpop.bound.access.tokens", "true");
            }
            if !rep_attribute(rep, "dpop.bound.access.tokens")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                return Err(refuse(
                    "invalid_client_metadata",
                    "Invalid client metadata: DPoP token in disabled",
                ));
            }
        }
        "dpop-bind-enforcer"
            if matches!(
                event,
                Event::AuthorizationRequest
                    | Event::TokenRequest
                    | Event::TokenRefresh
                    | Event::UserinfoRequest
                    | Event::BackchannelTokenRequest
                    | Event::TokenRevoke
            ) =>
        {
            dpop_bind_enforcer(e, t, outcome)?;
        }
        "reject-ropc-grant" if event == Event::ResourceOwnerPasswordCredentialsRequest => {
            return Err(refuse(
                "invalid_grant",
                "resource owner password credentials grant is prohibited.",
            ));
        }
        "reject-ropc-grant" if crud => {
            let auto = e.auto_configure("RejectResourceOwnerPasswordCredentialsGrantExecutor")?;
            let rep = proposed(t)?;
            if auto {
                rep["directAccessGrantsEnabled"] = Value::Bool(false);
            }
            if unboxed(
                rep,
                "directAccessGrantsEnabled",
                "isDirectAccessGrantsEnabled",
            )? {
                return Err(refuse(
                    "invalid_client_metadata",
                    "Invalid client metadata: resource owner password credentials grant enabled",
                ));
            }
        }
        "reject-implicit-grant" if crud => {
            let auto = e.auto_configure("RejectImplicitGrantExecutor")?;
            let rep = proposed(t)?;
            if auto {
                rep["implicitFlowEnabled"] = Value::Bool(false);
            }
            if unboxed(rep, "implicitFlowEnabled", "isImplicitFlowEnabled")? {
                return Err(refuse(
                    "invalid_client_metadata",
                    "Invalid client metadata: implicit flow enabled",
                ));
            }
        }
        // `executeOnPushedAuthorizationRequest`: the pushed request's `response_type` must be exactly `code`.
        "reject-implicit-grant" if event == Event::PushedAuthorizationRequest => {
            match t.auth.unwrap_or_default().response_type {
                "" => return Err(refuse("invalid_request", "No response type.")),
                "code" => {}
                _ => {
                    return Err(refuse(
                        "invalid_request",
                        "Implicit/Hybrid flow is prohibited.",
                    ));
                }
            }
        }
        "secure-redirect-uris-enforcer" if event == Event::PreAuthorizationRequest => {
            request_executors::pre_auth_redirect(e, t)?;
        }
        "secure-par-content" if event == Event::PreAuthorizationRequest => {
            request_executors::par_contents(t)?
        }
        "secure-request-object" if event == Event::AuthorizationRequest => {
            request_executors::secure_request_object(e, t)?
        }
        "intent-client-bind-checker" if event == Event::AuthorizationRequest => {
            request_executors::intent_client_bind(e, t)?
        }
        "secure-client-authentication-assertion"
            if matches!(
                event,
                Event::PushedAuthorizationRequest
                    | Event::TokenRequest
                    | Event::TokenRefresh
                    | Event::TokenRevoke
                    | Event::TokenIntrospect
            ) =>
        {
            request_executors::client_assertion(t)?;
        }
        "reject-implicit-grant" if event == Event::AuthorizationRequest => {
            let types = t.auth.unwrap_or_default().response_type;
            if types.split(' ').any(|w| w == "token" || w == "id_token") {
                return Err(refuse(
                    "invalid_request",
                    "Implicit/Hybrid flow is prohibited.",
                ));
            }
        }
        "secure-response-type" if event == Event::AuthorizationRequest => {
            let a = t.auth.unwrap_or_default();
            let types: Vec<&str> = a.response_type.split(' ').collect();
            let has = |w: &str| types.contains(&w);
            if has("code")
                && has("id_token")
                && (!has("token") || e.boolean("allow-token-response-type").unwrap_or(false))
            {
                return Ok(());
            }
            if a.response_mode
                .is_some_and(|m| m.eq_ignore_ascii_case("jwt"))
                && types == ["code"]
            {
                return Ok(());
            }
            return Err(refuse("invalid_request", "invalid response_type"));
        }
        "secure-client-uris" if event == Event::AuthorizationRequest => {
            let Some(uri) = t
                .auth
                .and_then(|a| a.redirect_uri)
                .filter(|u| !u.is_empty())
            else {
                return Err(refuse("invalid_request", "no redirect_uri specified."));
            };
            if !uri.starts_with("https://") || uri.contains('*') {
                return Err(refuse("invalid_request", "Invalid redirect_uri"));
            }
        }
        "secure-session" if event == Event::AuthorizationRequest => {
            let a = t.auth.unwrap_or_default();
            if a.scope.is_some_and(|s| s.split(' ').any(|w| w == "openid")) {
                if a.nonce.is_none() {
                    return Err(refuse("invalid_request", "Missing parameter: nonce"));
                }
            } else if a.state.is_none() {
                return Err(refuse("invalid_request", "Missing parameter: state"));
            }
        }
        // `AuthenticationFlowSelectorExecutor.executeOnAuthorizationRequest`.
        "auth-flow-enforcer" if event == Event::AuthorizationRequest => {
            if let Some(alias) = e.string("auth-flow-alias") {
                let loa = e
                    .get("auth-flow-loa")
                    .and_then(crate::admin::realm_input::json_int);
                outcome.auth_flow = Some((alias, loa));
            }
        }
        "pkce-enforcer" if event == Event::AuthorizationRequest => {
            let a = t.auth.unwrap_or_default();
            let configured = t
                .client
                .and_then(|c| c.attribute("pkce.code.challenge.method"));
            let Some(method) = a.code_challenge_method else {
                return Err(refuse(
                    "invalid_request",
                    "Missing parameter: code_challenge_method",
                ));
            };
            if method != "S256" {
                return Err(refuse(
                    "invalid_request",
                    "Invalid parameter: invalid code_challenge_method",
                ));
            }
            if configured.is_some_and(|c| c != method) {
                return Err(refuse(
                    "invalid_request",
                    "Invalid parameter: code challenge method is not matching the configured one",
                ));
            }
            let Some(challenge) = a.code_challenge else {
                return Err(refuse(
                    "invalid_request",
                    "Missing parameter: code_challenge",
                ));
            };
            if !pkce_formatted(challenge) {
                return Err(refuse(
                    "invalid_request",
                    "Invalid parameter: code_challenge",
                ));
            }
        }
        "pkce-enforcer" if event == Event::TokenRequest => {
            let k = t.token.unwrap_or_default();
            let Some(verifier) = k.code_verifier else {
                return Err(refuse(
                    "code_verifier_missing",
                    "PKCE code verifier not specified",
                ));
            };
            if !pkce_formatted(verifier) {
                return Err(refuse(
                    "invalid_code_verifier",
                    "PKCE invalid code verifier",
                ));
            }
            let encoded = if k.code_challenge_method == Some("S256") {
                crate::crypto::b64url(&crate::crypto::sha256(verifier.as_bytes()))
            } else {
                verifier.to_owned()
            };
            let Some(challenge) = k.code_challenge else {
                return Err(npe(
                    "Cannot invoke \"String.equals(Object)\" because \"codeChallenge\" is null",
                ));
            };
            if challenge != encoded {
                return Err(refuse(
                    "pkce_verification_failed",
                    "PKCE verification failed",
                ));
            }
        }
        "pkce-enforcer" if crud => {
            let auto = e.auto_configure("PKCEEnforcerExecutor")?;
            let rep = proposed(t)?;
            if auto {
                set_rep_attribute(rep, "pkce.code.challenge.method", "S256");
            }
            if rep_attribute(rep, "pkce.code.challenge.method").as_deref() != Some("S256") {
                return Err(refuse(
                    "invalid_client_metadata",
                    "Invalid client metadata: code_challenge_method",
                ));
            }
        }
        "full-scope-disabled" if crud => {
            let auto = e.auto_configure("FullScopeDisabledExecutor")?;
            let rep = proposed(t)?;
            if auto {
                rep["fullScopeAllowed"] = Value::Bool(false);
            }
            if rep_bool(rep, "fullScopeAllowed") == Some(true) {
                return Err(refuse(
                    "invalid_registration",
                    "Not permitted to enable fullScopeAllowed",
                ));
            }
        }
        "consent-required" if crud => {
            let auto = e.auto_configure("ConsentRequiredExecutor")?;
            let target = t.target_consent_required;
            let rep = proposed(t)?;
            if auto {
                rep["consentRequired"] = Value::Bool(true);
            }
            let consent = rep_bool(rep, "consentRequired");
            // `beforeUpdate`: no target client, or the consent left out of a client that already requires it, passes.
            let skip = event == Event::Update
                && (target.is_none() || (consent.is_none() && target == Some(true)));
            if !skip && consent != Some(true) {
                return Err(refuse(
                    "invalid_registration",
                    "Client is required to enable consentRequired",
                ));
            }
        }
        "secure-response-type" if crud => {
            // `isAutoConfigure()`: a null `Boolean` is false.
            let auto = e.boolean("auto-configure").unwrap_or(false);
            let rep = proposed(t)?;
            if auto {
                set_rep_attribute(rep, "id.token.as.detached.signature", "true");
            }
            if !rep_attribute(rep, "id.token.as.detached.signature")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                return Err(refuse(
                    "invalid_client_metadata",
                    "Invalid client metadata: ID Token as detached signature in disabled",
                ));
            }
        }
        // The signature targets of RFC 7591 metadata, then on the admin API only the access token's algorithm.
        "secure-signature-algorithm" if crud => {
            let default = secure_default_algorithm(e);
            let admin = t.admin;
            let rep = proposed(t)?;
            for target in [
                "user.info.response.signature.alg",
                "request.object.signature.alg",
                "id.token.signed.response.alg",
                "token.endpoint.auth.signing.alg",
            ] {
                enforce_algorithm(rep, target, &default)?;
            }
            if admin {
                enforce_algorithm(rep, "access.token.signed.response.alg", &default)?;
            }
        }
        "secure-ciba-req-sig-algorithm" if crud => {
            let default = secure_default_algorithm(e);
            enforce_algorithm(
                proposed(t)?,
                "ciba.backchannel.auth.request.signing.alg",
                &default,
            )?;
        }
        "secure-logout" if crud => {
            // `isAllowFrontChannelLogout()` defaults to false; an explicit null is unboxed.
            let allow = match e.get("allow-front-channel-logout") {
                None => false,
                Some(v) => crate::admin::realm_input::json_bool(v).ok_or_else(|| {
                    npe("Cannot invoke \"java.lang.Boolean.booleanValue()\" because the return value of \"org.keycloak.services.clientpolicy.executor.SecureLogoutExecutor$Configuration.isAllowFrontChannelLogout()\" is null")
                })?,
            };
            let rep = proposed(t)?;
            let front_channel = rep_bool(rep, "frontchannelLogout").unwrap_or(false)
                || rep_attribute(rep, "frontchannel.logout.url").is_some_and(|u| !java_blank(&u));
            if !allow && front_channel {
                return Err(refuse(
                    "invalid_registration",
                    "Front-channel logout is not allowed for this client",
                ));
            }
        }
        // `SecureLogoutExecutor` on `LOGOUT_REQUEST`: a GET (the front-channel logout) needs the front channel allowed.
        "secure-logout" if event == Event::LogoutRequest => {
            let allow = match e.get("allow-front-channel-logout") {
                None => false,
                Some(v) => crate::admin::realm_input::json_bool(v).ok_or_else(|| {
                    npe("Cannot invoke \"java.lang.Boolean.booleanValue()\" because the return value of \"org.keycloak.services.clientpolicy.executor.SecureLogoutExecutor$Configuration.isAllowFrontChannelLogout()\" is null")
                })?,
            };
            let get = t
                .request
                .is_some_and(|r| r.method.eq_ignore_ascii_case("GET"));
            if get && !allow {
                return Err(refuse(
                    "invalid_registration",
                    "Front-channel logout is not allowed for this client",
                ));
            }
        }
        "secure-client-uris" if crud => {
            let rep = proposed(t)?;
            confirm_secure_uris(rep)?;
            // On register the root URL is the default redirect URI.
            if event == Event::Register
                && let Some(root) = rep_text(rep, "rootUrl")
                && rep
                    .get("redirectUris")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
            {
                rep["redirectUris"] = Value::Array(vec![Value::String(root)]);
            }
        }
        "secure-redirect-uris-enforcer" if crud => {
            let config = super::redirect_uris::Config::of(|name| e.get(name).cloned());
            let base = t.base_urls;
            super::redirect_uris::verify(&config, proposed(t)?, base)?;
        }
        // The SAML executors on the admin context's target client.
        "saml-secure-client-uris" | "saml-avoid-redirect" | "saml-signature-enforcer"
            if t.admin && matches!(event, Event::Registered | Event::Updated) =>
        {
            let target = t.target.ok_or_else(|| {
                npe("Cannot invoke \"org.keycloak.models.ClientModel.getProtocol()\"")
            })?;
            if target.facts.protocol.as_deref() == Some("saml") {
                match e.id.as_str() {
                    "saml-secure-client-uris" => saml_secure_uris(e, target, t.base_urls)?,
                    "saml-avoid-redirect" => {
                        if target.attribute("saml.force.post.binding") != Some("true") {
                            return Err(refuse(
                                "invalid_client_metadata",
                                "Force POST binding is not enabled",
                            ));
                        }
                    }
                    _ => {
                        let on = |name: &str| target.attribute(name) == Some("true");
                        if !(on("saml.client.signature")
                            && (on("saml.server.signature") || on("saml.assertion.signature")))
                        {
                            return Err(refuse(
                                "invalid_client_metadata",
                                "Signatures not ensured for the client. Ensure Client signature required and Sign documents or Sign assertions are ON",
                            ));
                        }
                    }
                }
            }
        }
        // The SAML executors on the SAML endpoint's request.
        "saml-secure-client-uris" | "saml-avoid-redirect" | "saml-signature-enforcer"
            if event.is_saml() =>
        {
            let client = t.client.ok_or_else(|| {
                npe("Cannot invoke \"org.keycloak.models.ClientModel.getAttribute(String)\"")
            })?;
            let saml = t.saml.unwrap_or_default();
            saml_request(e, event, client, &saml)?;
        }
        // They cast the context to `AdminClientRegisteredContext` / `AdminClientUpdatedContext`, which a dynamic
        // registration's context is not.
        "saml-secure-client-uris" | "saml-avoid-redirect" | "saml-signature-enforcer"
            if matches!(event, Event::Registered | Event::Updated) =>
        {
            let (from, to) = if event == Event::Registered {
                (
                    "DynamicClientRegisteredContext",
                    "AdminClientRegisteredContext",
                )
            } else {
                ("DynamicClientUpdatedContext", "AdminClientUpdatedContext")
            };
            return Err(Refusal::Runtime(format!(
                "class org.keycloak.services.clientpolicy.context.{from} cannot be cast to class org.keycloak.services.clientpolicy.context.{to}"
            )));
        }
        // `isClientWithSecret(session.getContext().getClient())`, then the context's target client.
        "secret-rotation" if matches!(event, Event::Registered | Event::Updated) => {
            if let Some(client) = t.client.filter(|c| !c.public_client && !c.bearer_only) {
                let target = t.target.map_or(client, |t| &t.facts);
                outcome.secret_rotation = Some(match t.force_rotation {
                    Some(current) => force_rotate_secret(e, current),
                    None => rotate_secret(e, target, event == Event::Updated && !t.admin),
                });
            }
        }
        // Every other executor ignores the event.
        _ => {}
    }
    Ok(())
}

/// The SAML executors' `SAML_AUTHN_REQUEST` and `SAML_LOGOUT_REQUEST` branches.
fn saml_request(
    e: &Model,
    event: Event,
    client: &ClientFacts,
    saml: &SamlFacts,
) -> Result<(), Refusal> {
    let login = event == Event::SamlAuthnRequest;
    let on = |name: &str| client.attribute(name) == Some("true");
    match e.id.as_str() {
        "saml-avoid-redirect" => {
            if on("saml.force.post.binding") {
                return Ok(());
            }
            let denied = if !login {
                saml.redirect
            } else {
                match saml.requested_binding {
                    None => saml.redirect,
                    Some(b) => {
                        b == "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                            || (b == "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"
                                && saml.redirect)
                    }
                }
            };
            if denied {
                return Err(refuse(
                    "invalid_request",
                    format!(
                        "REDIRECT binding is used for the {} request and it is not allowed.",
                        if login { "login" } else { "logout" }
                    ),
                ));
            }
        }
        "saml-secure-client-uris" => {
            let secure = |uri: Option<&str>, kind: &str| -> Result<(), Refusal> {
                match uri {
                    Some(u) if !java_blank(u) && !u.starts_with("https:") => Err(refuse(
                        "invalid_request",
                        format!("Non secure scheme for {kind}"),
                    )),
                    _ => Ok(()),
                }
            };
            let list: &[(&str, &str)] = if login {
                &[
                    (
                        "saml_assertion_consumer_url_post",
                        "Assertion Consumer Service POST Binding URL",
                    ),
                    (
                        "saml_assertion_consumer_url_redirect",
                        "Assertion Consumer Service Redirect Binding URL",
                    ),
                    ("saml_artifact_binding_url", "Artifact Binding URL"),
                ]
            } else {
                &[
                    (
                        "saml_single_logout_service_url_post",
                        "Logout Service POST Binding URL",
                    ),
                    (
                        "saml_single_logout_service_url_artifact",
                        "Logout Service ARTIFACT Binding URL",
                    ),
                    (
                        "saml_single_logout_service_url_redirect",
                        "Logout Service Redirect Binding URL",
                    ),
                    (
                        "saml_single_logout_service_url_soap",
                        "Logout Service SOAP Binding URL",
                    ),
                ]
            };
            match saml.acs_url.filter(|_| login) {
                Some(uri) => secure(Some(uri), "AssertionConsumerServiceURL")?,
                None => {
                    secure(saml.management_url, "Master SAML Processing URL")?;
                    for (name, kind) in list {
                        secure(client.attribute(name), kind)?;
                    }
                }
            }
        }
        _ => {
            if !(on("saml.client.signature")
                && (on("saml.server.signature") || on("saml.assertion.signature")))
            {
                return Err(refuse(
                    "invalid_request",
                    "Signatures not ensured for the client. Ensure Client signature required and Sign documents or Sign assertions are ON",
                ));
            }
        }
    }
    Ok(())
}

/// `SamlSecureClientUrisExecutor.confirmSecureUris(client)` of a SAML client.
fn saml_secure_uris(
    e: &Model,
    client: &TargetClient,
    base: Option<&super::redirect_uris::BaseUrls>,
) -> Result<(), Refusal> {
    let secure = |uri: Option<&str>, kind: &str| -> Result<(), Refusal> {
        match uri {
            Some(u) if !java_blank(u) && !u.starts_with("https:") => Err(refuse(
                "invalid_client_metadata",
                format!("Non secure scheme for {kind}"),
            )),
            _ => Ok(()),
        }
    };
    secure(client.root_url.as_deref(), "Root URL")?;
    secure(
        client.management_url.as_deref(),
        "Master SAML Processing URL",
    )?;
    secure(client.base_url.as_deref(), "Home URL")?;
    let wildcards = e.boolean("allow-wildcard-redirects").unwrap_or(false);
    let resolved = match base {
        Some(b) => crate::admin::redirect_uri::resolve_valid_redirects(
            &b.frontend,
            &b.admin,
            client.root_url.as_deref(),
            &client.redirect_uris,
        ),
        None => client.redirect_uris.clone(),
    };
    for uri in &resolved {
        secure(Some(uri), "Valid redirect URIs")?;
        if !wildcards && uri.ends_with('*') && !uri.contains('?') && !uri.contains('#') {
            return Err(refuse(
                "invalid_client_metadata",
                format!("Unsecure wildcard redirect {uri} for Valid redirect URIs"),
            ));
        }
    }
    // `Map.of(...)`: its iteration order varies between JVM runs; this is the source order.
    for (name, kind) in [
        (
            "saml_assertion_consumer_url_post",
            "Assertion Consumer Service POST Binding URL",
        ),
        (
            "saml_assertion_consumer_url_redirect",
            "Assertion Consumer Service Redirect Binding URL",
        ),
        ("saml_artifact_binding_url", "Artifact Binding URL"),
        (
            "saml_single_logout_service_url_post",
            "Logout Service POST Binding URL",
        ),
        (
            "saml_single_logout_service_url_artifact",
            "Logout Service ARTIFACT Binding URL",
        ),
        (
            "saml_single_logout_service_url_redirect",
            "Logout Service Redirect Binding URL",
        ),
        (
            "saml_single_logout_service_url_soap",
            "Logout Service SOAP Binding URL",
        ),
        (
            "saml_artifact_resolution_service_url",
            "Artifact Resolution Service",
        ),
    ] {
        secure(client.attribute(name), kind)?;
    }
    Ok(())
}

/// `StringUtil.isBlank`: Java `trim()` leaves nothing.
/// `isValidPkceCodeChallenge` / `isValidFormattedCodeVerifier`: 43 to 128 characters of `[0-9a-zA-Z\-.~_]`.
fn pkce_formatted(value: &str) -> bool {
    let n = value.encode_utf16().count();
    (43..=128).contains(&n)
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '~' | '_'))
}

fn java_blank(s: &str) -> bool {
    s.chars().all(|c| c <= ' ')
}

/// The `default-algorithm` of `SecureSigningAlgorithmExecutor` / `SecureCibaAuthenticationRequestSigningAlgorithmExecutor`
/// after `setupConfiguration`: the configured one when FAPI allows it, else `PS256`.
fn secure_default_algorithm(e: &Model) -> String {
    e.string("default-algorithm")
        .filter(|a| FAPI_ALGORITHMS.contains(&a.as_str()))
        .unwrap_or_else(|| "PS256".into())
}

/// `verifyAndEnforceSecureSigningAlgorithm(sigTarget, clientRep)`: an absent algorithm becomes the default, a present
/// one must be allowed by FAPI.
fn enforce_algorithm(rep: &mut Value, target: &str, default: &str) -> Result<(), Refusal> {
    match rep_attribute(rep, target) {
        None => {
            set_rep_attribute(rep, target, default);
            Ok(())
        }
        Some(alg) if FAPI_ALGORITHMS.contains(&alg.as_str()) => Ok(()),
        Some(_) => Err(refuse(
            "invalid_request",
            "not allowed signature algorithm.",
        )),
    }
}

/// A `List<String>` of the representation, `None` when absent or null.
fn rep_list(rep: &Value, name: &str) -> Option<Vec<Option<String>>> {
    match rep.get(name) {
        Some(Value::Array(items)) => Some(
            items
                .iter()
                .map(|v| match v {
                    Value::Null => None,
                    Value::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                })
                .collect(),
        ),
        _ => None,
    }
}

/// `SecureClientUrisExecutor.confirmSecureUris(clientRep)`: every URI the client declares is `https://` without a
/// wildcard.
fn confirm_secure_uris(rep: &Value) -> Result<(), Refusal> {
    let check = |uris: Vec<Option<String>>, kind: &str| -> Result<(), Refusal> {
        for uri in uris {
            let Some(uri) = uri else {
                return Err(npe(
                    "Cannot invoke \"String.startsWith(String)\" because \"uri\" is null",
                ));
            };
            if !uri.starts_with("https://") || uri.contains('*') {
                return Err(refuse("invalid_client_metadata", format!("Invalid {kind}")));
            }
        }
        Ok(())
    };
    let one = |v: Option<String>| v.map(|v| vec![Some(v)]).unwrap_or_default();
    check(one(rep_text(rep, "rootUrl")), "rootUrl")?;
    check(one(rep_text(rep, "adminUrl")), "adminUrl")?;
    check(one(rep_text(rep, "baseUrl")), "baseUrl")?;
    check(
        rep_list(rep, "webOrigins").unwrap_or_default(),
        "webOrigins",
    )?;
    check(
        one(rep_attribute(rep, "backchannel.logout.url")),
        "logoutUrl",
    )?;
    check(
        rep_list(rep, "redirectUris").unwrap_or_default(),
        "redirectUris",
    )?;
    check(one(rep_attribute(rep, "jwks.url")), "jwksUri")?;
    // `getAttributeMultivalued`: split at `\s*##\s*` (Java `split`, trailing empty strings dropped).
    let request_uris = rep_attribute(rep, "request.uris")
        .map(|v| java_split_cfg(&v))
        .unwrap_or_default();
    check(request_uris.into_iter().map(Some).collect(), "requestUris")?;
    check(
        one(rep_attribute(
            rep,
            "ciba.backchannel.client.notification.endpoint",
        )),
        "cibaClientNotificationEndpoint",
    )
}

/// `Constants.CFG_DELIMITER_PATTERN.split(value)`: `\s*##\s*`, trailing empty strings removed (an empty input stays
/// one empty string).
pub(super) fn java_split_cfg(value: &str) -> Vec<String> {
    if value.is_empty() {
        return vec![String::new()];
    }
    let re = regex::Regex::new(r"\s*##\s*").expect("pattern");
    let mut parts: Vec<String> = Vec::new();
    let mut last = 0;
    for m in re.find_iter(value) {
        // A zero-length leading match never happens (the delimiter has `##`); Java drops a leading empty string only
        // for a zero-width match, so a leading delimiter keeps it.
        parts.push(value[last..m.start()].to_owned());
        last = m.end();
    }
    parts.push(value[last..].to_owned());
    while parts.len() > 1 && parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    if parts.len() == 1 && parts[0].is_empty() && !value.is_empty() {
        // Java: a non-empty input that splits into nothing but empty strings gives an empty array.
        return Vec::new();
    }
    parts
}

/// `ClientSecretRotationExecutor.rotateSecret` for a `ClientSecretRotationContext`: with a non-blank current secret the
/// new secret (made by the caller) replaces it, which becomes the rotated one (or no rotation at all for a rotated
/// expiration period of 0), with fresh creation and expiration times; a blank one changes nothing.
fn force_rotate_secret(e: &Model, current: &str) -> SecretRotation {
    let mut out = SecretRotation::default();
    if current.trim_matches(|c: char| c <= ' ').is_empty() {
        return out;
    }
    let period = |name: &str, default: i64| {
        e.get(name)
            .and_then(crate::admin::realm_input::json_int)
            .unwrap_or(default)
    };
    let expiration_period = period("expiration-period", 29 * 86400);
    let rotated_period = period("rotated-expiration-period", 2 * 86400);
    let now = crate::clock::current_time();
    let mut set = |name: &str, value: Option<String>| out.attributes.push((name.into(), value));
    if rotated_period > 0 {
        set("client.secret.rotated", Some(current.to_owned()));
        set("client.secret.rotated.creation.time", Some(now.to_string()));
        set(
            "client.secret.rotated.expiration.time",
            Some((now + rotated_period).to_string()),
        );
    } else {
        set("client.secret.rotated", None);
        set("client.secret.rotated.creation.time", None);
        set("client.secret.rotated.expiration.time", None);
    }
    set("client.secret.creation.time", Some(now.to_string()));
    set(
        "client.secret.expiration.time",
        Some((now + expiration_period).to_string()),
    );
    out
}

/// `ClientSecretRotationExecutor.executeOnClientCreateOrUpdate` on the context's target client; `dynamic_update` for a
/// `DynamicClientUpdatedContext`.
fn rotate_secret(e: &Model, client: &ClientFacts, dynamic_update: bool) -> SecretRotation {
    // `parseWithDefaultValues`: 29 days, 10 days, 2 days.
    let period = |name: &str, default: i64| {
        e.get(name)
            .and_then(crate::admin::realm_input::json_int)
            .unwrap_or(default)
    };
    let expiration_period = period("expiration-period", 29 * 86400);
    let remaining_period = period("remaining-rotation-period", 10 * 86400);
    let rotated_period = period("rotated-expiration-period", 2 * 86400);
    let now = crate::clock::current_time();
    // `getClientSecretExpirationTime()`: `Integer.parseInt` of the attribute, 0 when absent.
    let expiration: i64 = client
        .attribute("client.secret.expiration.time")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let has_expiration = expiration > 0;
    let expired = has_expiration && expiration < now;
    let mut out = SecretRotation::default();
    let rotate = if expired || !has_expiration {
        true
    } else {
        // `DynamicClientUpdatedContext`: rotated once the remaining window has started.
        dynamic_update && now >= expiration - remaining_period
    };
    if !rotate {
        return out;
    }
    let set = |out: &mut SecretRotation, name: &str, value: Option<String>| {
        out.attributes.push((name.into(), value))
    };
    if !has_expiration {
        set(
            &mut out,
            "client.secret.expiration.time",
            Some((now + expiration_period).to_string()),
        );
        return out;
    }
    if rotated_period > 0 {
        set(&mut out, "client.secret.rotated", client.secret.clone());
        set(
            &mut out,
            "client.secret.rotated.creation.time",
            Some(now.to_string()),
        );
        set(
            &mut out,
            "client.secret.rotated.expiration.time",
            Some((now + rotated_period).to_string()),
        );
    } else {
        set(&mut out, "client.secret.rotated", None);
        set(&mut out, "client.secret.rotated.creation.time", None);
        set(&mut out, "client.secret.rotated.expiration.time", None);
    }
    out.regenerate = true;
    set(
        &mut out,
        "client.secret.creation.time",
        Some(now.to_string()),
    );
    set(
        &mut out,
        "client.secret.expiration.time",
        Some((now + expiration_period).to_string()),
    );
    out
}

/// `triggerOnEvent(context)` over the realm's stored `client-policies.profiles` / `client-policies.policies`
/// attributes. Nothing runs when the `client-policies` feature is disabled.
pub fn trigger(
    profiles: Option<&str>,
    policies: Option<&str>,
    t: &mut Trigger,
) -> Result<Outcome, Refusal> {
    let mut outcome = Outcome::default();
    if !crate::realm::features::default_enabled("client-policies") {
        return Ok(outcome);
    }
    let policies = enabled_policies(policies)?;
    if policies.is_empty() {
        return Ok(outcome);
    }
    let realm_profiles = stored_profiles(profiles);
    'policies: for (policy, conditions) in &policies {
        // `isSatisfied`: no condition is unsatisfied; any NO stops; ABSTAIN is skipped; at least one YES.
        let mut satisfied = false;
        for c in conditions {
            let vote = c.vote(t)?;
            let vote = match (vote, c.negative_logic()) {
                (Vote::Yes, true) => Vote::No,
                (Vote::No, true) => Vote::Yes,
                (v, _) => v,
            };
            match vote {
                Vote::Abstain => {}
                Vote::No => continue 'policies,
                Vote::Yes => satisfied = true,
            }
        }
        if !satisfied {
            continue;
        }
        for name in policy.profiles.iter().flatten().flatten() {
            let Some(executors) = profile_executors(name, &realm_profiles)? else {
                continue;
            };
            for e in &executors {
                execute(e, t, &mut outcome)?;
            }
        }
    }
    Ok(outcome)
}

/// `DPoPBindEnforcerExecutor.executeOnEvent` for the request events (the registration ones are in [`execute`]).
fn dpop_bind_enforcer(e: &Model, t: &Trigger, outcome: &mut Outcome) -> Result<(), Refusal> {
    use crate::oidc::dpop;
    if !crate::realm::features::default_enabled("dpop") {
        crate::admin::warn(
            "DPoP executor is used, but DPOP feature is disabled. So DPOP is not enforced for the clients. Please enable DPOP feature in order to be able to have DPOP checks applied.",
        );
        return Ok(());
    }
    let proof_missing = || refuse("invalid_dpop_proof", "DPoP proof is missing");
    match t.event {
        Event::AuthorizationRequest => {
            // Only the presence of the parameter; the token request checks the proof against it.
            if e.boolean("enforce-authorization-code-binding-to-dpop") == Some(true)
                && t.dpop_jkt.is_none()
            {
                return Err(refuse("invalid_request", "Missing parameter: dpop_jkt"));
            }
        }
        Event::TokenRequest | Event::TokenRefresh => {
            let client = t.client.ok_or_else(|| {
                npe("Cannot invoke \"org.keycloak.models.ClientModel.getAttribute(String)\" because \"client\" is null")
            })?;
            let use_dpop = client
                .attribute("dpop.bound.access.tokens")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if use_dpop
                || e.boolean("allow-only-refresh-token-binding") != Some(true)
                || !client.public_client
            {
                return Ok(());
            }
            if dpop::current_proof().is_none() {
                return Err(proof_missing());
            }
            outcome.bind_only_refresh = true;
        }
        Event::UserinfoRequest | Event::BackchannelTokenRequest => {
            // The endpoint verifies the proof itself (a second validation would fail the replay check): only its presence.
            if t.request.is_none_or(|r| r.header("DPoP").is_none()) {
                return Err(proof_missing());
            }
        }
        Event::TokenRevoke => {
            let (Some(request), Some(realm)) = (t.request, t.realm) else {
                return Ok(());
            };
            let uri = format!(
                "{}{}",
                crate::hostname::frontend(request, Some(realm)),
                request.path()
            );
            let proof = dpop::validate(
                request.header("DPoP"),
                &uri,
                &request.method,
                crate::clock::current_time(),
                None,
            )
            .map_err(|r| match r {
                dpop::Refusal::Invalid(message) => refuse("invalid_dpop_proof", message),
                dpop::Refusal::Uncaught(e) => Refusal::Runtime(e),
            })?;
            // `session.tokens().decode(token, AccessToken.class)`: null is not this executor's error.
            let Some(token) = t
                .revoke_token
                .and_then(|encoded| crate::oidc::verify::decode(realm, encoded))
            else {
                return Ok(());
            };
            if dpop::validate_binding(dpop::confirmation_of(&token.claims).as_deref(), &proof)
                .is_err()
            {
                return Err(refuse(
                    "invalid_token",
                    "DPoP proof and token binding verification failed",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// The `trusted-hosts` lists of the `client-updater-source-host` conditions of the realm's enabled policies, each
/// once: what the caller resolves into [`Trigger::source_hosts`] before a registration trigger.
pub fn source_host_lists(realm: &Realm) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let Ok(policies) = enabled_policies(realm.attribute(super::POLICIES_ATTRIBUTE)) else {
        return out;
    };
    for (_, conditions) in &policies {
        for c in conditions
            .iter()
            .filter(|c| c.id == "client-updater-source-host")
        {
            if let Some(hosts) = c.string_list("trusted-hosts")
                && !out.contains(&hosts)
            {
                out.push(hosts);
            }
        }
    }
    out
}

/// Whether a trigger in the realm can do anything: an enabled policy, or a stored document that fails to set up (which
/// the trigger reports).
pub fn has_enabled_policies(realm: &Realm) -> bool {
    crate::realm::features::default_enabled("client-policies")
        && enabled_policies(realm.attribute(super::POLICIES_ATTRIBUTE))
            .map_or(true, |p| !p.is_empty())
}

/// [`trigger`] over the realm's stored documents.
pub fn run(realm: &Realm, t: &mut Trigger) -> Result<Outcome, Refusal> {
    trigger(
        realm.attribute(super::PROFILES_ATTRIBUTE),
        realm.attribute(super::POLICIES_ATTRIBUTE),
        t,
    )
}

#[cfg(test)]
mod tests;
