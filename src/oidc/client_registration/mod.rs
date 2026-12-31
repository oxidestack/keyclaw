//! Client registration (`RealmsResource.getClientsService` -> `ClientRegistrationService`): the providers under
//! `/realms/{realm}/clients-registrations/{provider}` (`openid-connect`, [`oidc`]; `default`, [`default`];
//! `saml2-entity-descriptor`, [`saml`]; `install`, [`install`]), with what
//! they share (`AbstractClientRegistrationProvider`): the request's authentication (`ClientRegistrationAuth`), the
//! initial access and registration access tokens (`ClientRegistrationTokenUtils`), the registration policies
//! ([`policies`]), the `Cors` of the answers, and the `CLIENT_REGISTER` / `CLIENT_INFO` / `CLIENT_UPDATE` /
//! `CLIENT_DELETE` events.
//!
//! An operation stages its rows and commits them only once nothing can fail any more: a failure after Keycloak's
//! writes (an origin the `Cors` refuses) rolls them back there, and is not written here.

pub mod default;
pub mod install;
pub mod oidc;
pub mod policies;
pub mod saml;

use serde_json::{Value, json};

use super::event::EventBuilder;
use crate::admin::client_initial_access::{self as initial_access, InitialAccess};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::Realm;
use crate::realm::client_policies as cp;
use crate::realm::http::security_headers;
use crate::realm::model::Client;
use crate::store::Write;
use policies::{Before, Policy, Refusal, RegistrationAuth};

pub const TYPE_INITIAL_ACCESS_TOKEN: &str = "InitialAccessToken";
pub const TYPE_REGISTRATION_ACCESS_TOKEN: &str = "RegistrationAccessToken";
const TYPE_BEARER: &str = "Bearer";

const INVALID_CLIENT_METADATA: &str = "invalid_client_metadata";

// ---------------------------------------------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------------------------------------------

/// A `JsonWebToken` of this service as Jackson writes it (`exp`, `iat`, `jti`, `iss`, `aud`, `typ`, then the subclass's
/// `registration_auth` and `allowed-origins`; nulls left out).
fn token_json(
    exp: Option<i64>,
    iat: i64,
    jti: &str,
    issuer: &str,
    typ: &str,
    registration_auth: Option<&str>,
    origins: Option<&[String]>,
) -> String {
    let mut parts = Vec::new();
    if let Some(exp) = exp {
        parts.push(format!(r#""exp":{exp}"#));
    }
    parts.push(format!(r#""iat":{iat}"#));
    parts.push(format!(r#""jti":{}"#, json_string(jti)));
    parts.push(format!(r#""iss":{}"#, json_string(issuer)));
    parts.push(format!(r#""aud":{}"#, json_string(issuer)));
    parts.push(format!(r#""typ":{}"#, json_string(typ)));
    if let Some(auth) = registration_auth {
        parts.push(format!(r#""registration_auth":{}"#, json_string(auth)));
    }
    if let Some(origins) = origins {
        // A `HashSet`: duplicates collapse; its iteration order is not contract.
        let mut unique: Vec<&String> = Vec::new();
        for o in origins {
            if !unique.contains(&o) {
                unique.push(o);
            }
        }
        let items: Vec<String> = unique.iter().map(|o| json_string(o)).collect();
        parts.push(format!(r#""allowed-origins":[{}]"#, items.join(",")));
    }
    format!("{{{}}}", parts.join(","))
}

/// `session.tokens().encode(token)` for the `INTERNAL` category: HS512 with the realm's active HMAC key.
fn encode_internal(realm: &Realm, payload: &str) -> Result<String, String> {
    super::password::sign(realm, "HS512", "JWT", payload)
}

/// `ClientRegistrationTokenUtils.createInitialAccessToken`: `exp` is the model's timestamp plus expiration, or 0.
pub fn initial_access_token(
    request: &Request,
    realm: &Realm,
    id: &str,
    exp: i64,
    origins: Option<&[String]>,
) -> Result<String, String> {
    // `session.getContext().getUri()` may throw (a realm `frontendUrl` that does not build).
    let issuer = crate::hostname::try_realm_issuer(request, realm)
        .map_err(|e| e.exception())?
        .to_string();
    let payload = token_json(
        Some(exp),
        crate::clock::current_time(),
        id,
        &issuer,
        TYPE_INITIAL_ACCESS_TOKEN,
        None,
        origins,
    );
    encode_internal(realm, &payload)
}

/// `ClientRegistrationTokenUtils.updateRegistrationAccessToken` without the model write: a new registration access
/// token for the id the caller stores as the client's `registrationToken`.
fn registration_access_token(
    request: &Request,
    realm: &Realm,
    id: &str,
    auth: RegistrationAuth,
    origins: &[String],
) -> Result<String, String> {
    let issuer = super::verify::realm_url(request, realm);
    let payload = token_json(
        Some(0),
        crate::clock::current_time(),
        id,
        &issuer,
        TYPE_REGISTRATION_ACCESS_TOKEN,
        Some(auth.key()),
        Some(origins),
    );
    encode_internal(realm, &payload)
}

/// `SecretGenerator.generateSecureID`: the registration token id.
fn secure_id() -> String {
    crate::crypto::secure_uuid()
}

// ---------------------------------------------------------------------------------------------------------------
// Failures
// ---------------------------------------------------------------------------------------------------------------

/// Why an operation answers with an error.
pub(crate) enum Fail {
    /// `ErrorResponseException(error, description, status)`: `{"error","error_description"}`.
    Error {
        status: u16,
        error: String,
        description: String,
    },
    /// A `WebApplicationException` with a message (`ForbiddenException("Invalid origin")`): `{"error": message}`.
    Plain { status: u16, message: String },
    /// An unexpected exception: logged, 500 `unknown_error`.
    Server(String),
    /// A ready answer (a body that does not bind).
    Answer(Response),
}

impl Fail {
    fn error(status: u16, error: &str, description: &str) -> Fail {
        Fail::Error {
            status,
            error: error.to_owned(),
            description: description.to_owned(),
        }
    }

    fn response(self, realm: &Realm) -> Response {
        match self {
            Fail::Error {
                status,
                error,
                description,
            } => crate::admin::error(
                Some(realm),
                status,
                format!(
                    r#"{{"error":{},"error_description":{}}}"#,
                    json_string(&error),
                    json_string(&description)
                ),
            ),
            Fail::Plain { status, message } => crate::admin::error(
                Some(realm),
                status,
                format!(r#"{{"error":{}}}"#, json_string(&message)),
            ),
            Fail::Server(message) => {
                crate::logging::log(&crate::logging::Record {
                    level: crate::logging::Level::Error,
                    category: "org.keycloak.services.error.KeycloakErrorHandler",
                    logger_class: "org.jboss.logging.Logger",
                    thread: "executor-thread-1",
                    thread_id: 1,
                    message: &format!("Uncaught server error: {message}"),
                });
                crate::admin::error(Some(realm), 500, crate::admin::SERVER_ERROR)
            }
            Fail::Answer(r) => r,
        }
    }
}

fn not_found(realm: &Realm) -> Response {
    crate::admin::error(Some(realm), 404, crate::admin::NOT_FOUND)
}

fn not_allowed(realm: &Realm) -> Response {
    crate::admin::error(Some(realm), 405, crate::admin::METHOD_NOT_ALLOWED)
}

// ---------------------------------------------------------------------------------------------------------------
// Request context and authentication
// ---------------------------------------------------------------------------------------------------------------

/// One request to a registration provider: the realm, the event, the verified token and the `Cors` origins.
pub(crate) struct Cx<'a> {
    pub realm: &'a Realm,
    pub request: &'a Request,
    pub event: EventBuilder,
    /// The provider id (`ClientRegistrationAuth.endpoint`).
    endpoint: &'static str,
    /// The bearer token as sent, its `kid`, and its claims (`init`).
    token: Option<String>,
    kid: Option<String>,
    jwt: Option<Value>,
    initial_access: Option<InitialAccess>,
    /// The bearer token's roles (`resolveLightweightAccessTokenRoles`), resolved once.
    identity: Option<crate::admin::auth::Identity>,
    initialised: bool,
    /// Origins the registration policies added to the request's `Cors`.
    policy_origins: Vec<String>,
    policies: Option<Vec<Policy>>,
}

impl<'a> Cx<'a> {
    fn new(realm: &'a Realm, request: &'a Request, endpoint: &'static str) -> Cx<'a> {
        Cx {
            realm,
            request,
            event: EventBuilder::new(realm, request),
            endpoint,
            token: None,
            kid: None,
            jwt: None,
            initial_access: None,
            identity: None,
            initialised: false,
            policy_origins: Vec::new(),
            policies: None,
        }
    }

    fn typ(&self) -> Option<&str> {
        self.jwt.as_ref().and_then(|j| j["typ"].as_str())
    }

    fn is_bearer(&self) -> bool {
        self.typ() == Some(TYPE_BEARER)
    }

    fn is_initial_access(&self) -> bool {
        self.typ() == Some(TYPE_INITIAL_ACCESS_TOKEN)
    }

    fn is_registration_access(&self) -> bool {
        self.typ() == Some(TYPE_REGISTRATION_ACCESS_TOKEN)
    }

    /// `unauthorized(description)`: the event fails with `invalid_token` and the reason; 401 `invalid_token`.
    fn unauthorized(&mut self, description: &str) -> Fail {
        self.event
            .detail("reason", Some(description))
            .error("invalid_token");
        Fail::error(401, "invalid_token", description)
    }

    /// `forbidden(description)`: the event fails with `not_allowed`; 403 `insufficient_scope`.
    fn forbidden(&mut self, description: &str) -> Fail {
        self.event.error("not_allowed");
        Fail::error(403, "insufficient_scope", description)
    }

    /// `notFound()`: the event fails with `client_not_found`; 404 `invalid_request`.
    fn not_found(&mut self) -> Fail {
        self.event.error("client_not_found");
        Fail::error(404, "invalid_request", "Client not found")
    }

    /// `ClientRegistrationAuth.init`: the `Authorization` header's bearer token, verified; the initial access model of
    /// an initial access token.
    async fn init(&mut self) -> Result<(), Fail> {
        if self.initialised {
            return Ok(());
        }
        self.initialised = true;
        let Some(header) = self.request.header("Authorization") else {
            return Ok(());
        };
        let split: Vec<&str> = header.split(' ').collect();
        if !split[0].eq_ignore_ascii_case("bearer") {
            return Ok(());
        }
        let Some(token) = split.get(1) else {
            return Err(Fail::Server(
                "java.lang.ArrayIndexOutOfBoundsException: Index 1 out of bounds for length 1"
                    .into(),
            ));
        };
        let token = (*token).to_owned();
        let (kid, jwt) = match verify_token(self.request, self.realm, &token) {
            Ok(v) => v,
            Err(message) => return Err(self.unauthorized(message)),
        };
        self.token = Some(token);
        self.kid = Some(kid);
        self.jwt = Some(jwt);
        if self.is_initial_access() {
            let id = self
                .jwt
                .as_ref()
                .and_then(|j| j["jti"].as_str())
                .unwrap_or_default()
                .to_owned();
            match crate::stack::debug_boxed(|| initial_access::find_model(&self.realm.id, &id))
                .await
            {
                Ok(Some(m)) => self.initial_access = Some(m),
                Ok(None) => return Err(self.unauthorized("Initial Access Token not found")),
                Err(e) => return Err(Fail::Server(e)),
            }
        }
        Ok(())
    }

    /// `hasRole(roles...)`: after `resolveLightweightAccessTokenRoles`, the token's roles of the realm's management
    /// client (`master-realm` in the admin realm); any failure is no role.
    async fn has_role(&mut self, roles: &[&str]) -> bool {
        let client = if self.realm.name == crate::realm::seed::ADMIN_REALM {
            format!("{}-realm", crate::realm::seed::ADMIN_REALM)
        } else {
            "realm-management".to_owned()
        };
        let Some(jwt) = &self.jwt else {
            return false;
        };
        if self.identity.is_none() {
            match crate::stack::debug_boxed(|| crate::admin::auth::token_identity(self.realm, jwt))
                .await
            {
                Ok(i) => self.identity = Some(i),
                Err(_) => return false,
            }
            // `resolveLightweightAccessTokenRoles` also sets the token's subject to its session's user.
            let lightweight = jwt["jti"].as_str().unwrap_or_default().get(2..4) == Some("lt");
            let without_claims = jwt.get("sid").is_none_or(Value::is_null)
                && jwt["resource_access"]
                    .as_object()
                    .is_none_or(|m| m.is_empty())
                && jwt["realm_access"].is_null();
            if (lightweight || jwt.get("sub").is_none_or(Value::is_null) || without_claims)
                && let Ok(Some((user, client))) = crate::stack::debug_boxed(|| {
                    crate::admin::auth::session_and_user(self.realm, jwt)
                })
                .await
                && let Some(j) = self.jwt.as_mut()
            {
                // `findValidSessionForAccessToken` sets the user session, `DefaultClientSessionContext` the token's
                // client (`UserSessionUtil.java:267`, `DefaultClientSessionContext.java:99`).
                if let Some(sid) = j["sid"].as_str() {
                    crate::tracing_provider::trace_attribute(
                        crate::tracing_provider::attributes::SESSION_ID,
                        sid,
                    );
                }
                crate::tracing_provider::trace_attribute(
                    crate::tracing_provider::attributes::CLIENT_ID,
                    &client.client_id,
                );
                j["sub"] = json!(user.id);
            }
        }
        self.identity
            .as_ref()
            .is_some_and(|i| i.has_one_client_role(&client, roles))
    }

    /// `getRegistrationAuth`: the registration access token's `registration_auth`.
    fn registration_auth(&self) -> Result<RegistrationAuth, Fail> {
        let claim = self
            .jwt
            .as_ref()
            .and_then(|j| j["registration_auth"].as_str());
        match claim {
            Some(s) => RegistrationAuth::parse(s).ok_or_else(|| {
                Fail::Server(format!(
                    "No enum constant RegistrationAuth.{}",
                    s.to_uppercase()
                ))
            }),
            None => Err(Fail::Server(
                "Cannot invoke \"String.toUpperCase()\" because \"regAuth\" is null".into(),
            )),
        }
    }

    /// `checkClientProtocol(client)`.
    fn check_protocol(&self, client: Option<&Client>) -> Result<(), Fail> {
        if matches!(self.endpoint, "openid-connect" | "saml2-entity-descriptor")
            && let Some(c) = client
        {
            let protocol = c.protocol.as_deref().unwrap_or("openid-connect");
            if !self.endpoint.contains(protocol) {
                return Err(Fail::error(400, "invalid_client", "Wrong client protocol."));
            }
        }
        Ok(())
    }

    /// `checkClientProtocol()`: the client the bearer token was issued for.
    fn check_issued_for_protocol(&self) -> Result<(), Fail> {
        let azp = self
            .jwt
            .as_ref()
            .and_then(|j| j["azp"].as_str())
            .unwrap_or_default();
        self.check_protocol(self.realm.client_by_client_id(azp))
    }

    async fn policies(&mut self) -> Result<Vec<Policy>, Fail> {
        if self.policies.is_none() {
            self.policies = Some(
                crate::stack::debug_boxed(|| policies::load(self.realm))
                    .await
                    .map_err(Fail::Server)?,
            );
        }
        Ok(self.policies.clone().unwrap_or_default())
    }

    /// `ClientCRUDContext.getToken()` as `ClientUpdaterContextCondition` reads it: a bearer token counts as
    /// authenticated when its `azp` client or its `sub` user exists in the realm (`AbstractDynamicClientCRUDContext`).
    async fn updater(&self) -> Result<cp::Updater, Fail> {
        let Some(jwt) = &self.jwt else {
            return Ok(cp::Updater::Anonymous);
        };
        if self.is_initial_access() {
            return Ok(cp::Updater::InitialAccessToken);
        }
        if self.is_registration_access() {
            return Ok(cp::Updater::RegistrationAccessToken);
        }
        let client = jwt["azp"]
            .as_str()
            .is_some_and(|a| self.realm.client_by_client_id(a).is_some());
        let user = match jwt["sub"].as_str() {
            Some(sub) if !client => {
                crate::stack::debug_boxed(|| crate::users::by_id_in(&self.realm.id, sub))
                    .await
                    .map_err(Fail::Server)?
                    .is_some()
            }
            _ => false,
        };
        Ok(if client || user {
            cp::Updater::AuthenticatedUser
        } else {
            cp::Updater::Anonymous
        })
    }

    /// The token subject's user of the realm (`session.users().getUserById(realm, token.getSubject())`), as the updater
    /// source conditions read it.
    async fn updater_user(&self) -> Result<Option<cp::UpdaterUser>, Fail> {
        let Some(sub) = self.jwt.as_ref().and_then(|j| j["sub"].as_str()) else {
            return Ok(None);
        };
        let Some(user) = crate::stack::debug_boxed(|| crate::users::by_id_in(&self.realm.id, sub))
            .await
            .map_err(Fail::Server)?
        else {
            return Ok(None);
        };
        let mut role_ids = user.role_ids.clone();
        for g in &user.groups {
            role_ids.extend(
                crate::stack::debug_boxed(|| crate::users::group_role_ids_with_parents(g))
                    .await
                    .map_err(Fail::Server)?,
            );
        }
        Ok(Some(cp::UpdaterUser {
            groups: user.groups.iter().map(|g| g.name.clone()).collect(),
            roles: cp::expand_role_ids(self.realm, role_ids),
        }))
    }

    /// `triggerOnEvent(new DynamicClient*Context(...))`. A `ClientPolicyException` puts the `client_policy_error`
    /// details and error on the event; before the operation it is then `forbidden(error)`, after it (`REGISTERED`,
    /// `UPDATED`) a 400 with the error and its detail. Any other exception is a server error.
    async fn client_policies(&mut self, mut trigger: cp::Trigger<'_>) -> Result<cp::Outcome, Fail> {
        trigger.updater = Some(crate::stack::debug_boxed(|| self.updater()).await?);
        let user = crate::stack::debug_boxed(|| self.updater_user()).await?;
        trigger.updater_user = user.as_ref();
        trigger.realm = Some(self.realm);
        let base = cp::BaseUrls {
            frontend: crate::hostname::frontend(self.request, Some(self.realm)),
            admin: crate::hostname::base_url(
                self.request,
                Some(self.realm),
                crate::hostname::UrlType::Admin,
            ),
        };
        trigger.base_urls = Some(&base);
        for hosts in cp::source_host_lists(self.realm) {
            let matched = crate::stack::debug_boxed(|| {
                policies::source_host_matched(self.request.peer, &hosts)
            })
            .await;
            trigger.source_hosts.push((hosts, matched));
        }
        let after = matches!(trigger.event, cp::Event::Registered | cp::Event::Updated);
        match cp::run(self.realm, &mut trigger) {
            Ok(outcome) => Ok(outcome),
            Err(cp::Refusal::Runtime(message)) => Err(Fail::Server(message)),
            Err(cp::Refusal::Policy { error, detail }) => {
                self.event
                    .detail("reason", Some("client_policy_error"))
                    .detail("client_policy_error", Some(&error))
                    .detail("client_policy_error_detail", Some(&detail));
                self.event.error(&error);
                if after {
                    Err(Fail::error(400, &error, &detail))
                } else {
                    Err(self.forbidden(&error))
                }
            }
        }
    }

    /// Runs the policies before an operation; a refusal is `forbidden` with the policy named on the event.
    async fn run_policies(&mut self, auth: RegistrationAuth, op: Before<'_>) -> Result<(), Fail> {
        let policies = crate::stack::debug_boxed(|| self.policies()).await?;
        match crate::stack::debug_boxed(|| {
            policies::before(&policies, auth, &op, self.realm, self.request)
        })
        .await
        {
            Ok(origins) => {
                self.policy_origins.extend(origins);
                Ok(())
            }
            Err(Refusal::Policy { message, policy }) => {
                self.event
                    .detail("client_registration_policy", policy.as_deref());
                Err(self.forbidden(&message))
            }
            Err(Refusal::Server(m)) => Err(Fail::Server(m)),
        }
    }

    /// `requireCreate`: anonymous, or authenticated by a bearer token with `manage-clients`/`create-client` or an
    /// initial access token with a remaining count and not expired; then the policies before register.
    async fn require_create(&mut self, rep: &mut Value) -> Result<RegistrationAuth, Fail> {
        crate::stack::debug_boxed(|| self.init()).await?;
        let mut auth = RegistrationAuth::Anonymous;
        if self.is_bearer() {
            if crate::stack::debug_boxed(|| self.has_role(&["manage-clients", "create-client"]))
                .await
            {
                auth = RegistrationAuth::Authenticated;
            } else {
                return Err(self.forbidden("Forbidden"));
            }
        } else if self.is_initial_access() {
            let m = self.initial_access.clone().unwrap_or(InitialAccess {
                id: String::new(),
                timestamp: 0,
                expiration: 0,
                count: 0,
                remaining_count: 0,
            });
            if m.remaining_count > 0 {
                if m.expiration == 0 || m.timestamp + m.expiration > crate::clock::current_time() {
                    auth = RegistrationAuth::Authenticated;
                } else {
                    return Err(self.unauthorized("Expired initial access token"));
                }
            } else {
                return Err(self.unauthorized("No remaining count on initial access token"));
            }
        }
        let mut trigger = cp::Trigger::new(cp::Event::Register);
        trigger.proposed = Some(rep);
        crate::stack::debug_boxed(|| self.client_policies(trigger)).await?;
        crate::stack::debug_boxed(|| self.run_policies(auth, Before::Register(rep))).await?;
        Ok(auth)
    }

    /// `requireView(client)`.
    async fn require_view(&mut self, client: Option<&Client>) -> Result<(), Fail> {
        crate::stack::debug_boxed(|| self.require_view_with(client, false)).await
    }

    /// `requireView(client, allowPublicClient)`: with `allowPublicClient`, a request without a token may also
    /// authenticate as the client itself (`authenticatePublicClient`).
    async fn require_view_with(
        &mut self,
        client: Option<&Client>,
        allow_public_client: bool,
    ) -> Result<(), Fail> {
        crate::stack::debug_boxed(|| self.init()).await?;
        let mut auth = None;
        if self.is_bearer() {
            self.check_issued_for_protocol()?;
            if crate::stack::debug_boxed(|| self.has_role(&["manage-clients", "view-clients"]))
                .await
            {
                if client.is_none() {
                    return Err(self.not_found());
                }
                auth = Some(RegistrationAuth::Authenticated);
            } else {
                return Err(self.forbidden("Forbidden"));
            }
        } else if self.is_registration_access() {
            if let Some(c) = client
                && self.registration_token_matches(c)
            {
                self.check_protocol(Some(c))?;
                auth = Some(self.registration_auth()?);
            }
        } else if self.is_initial_access() {
            return Err(self.unauthorized("Not initial access token allowed"));
        } else if allow_public_client && self.authenticate_public_client(client)? {
            auth = Some(RegistrationAuth::Authenticated);
        }
        match (auth, client) {
            (Some(auth), Some(c)) => {
                crate::stack::debug_boxed(|| {
                    self.client_policies(cp::Trigger::new(cp::Event::View))
                })
                .await?;
                crate::stack::debug_boxed(|| self.run_policies(auth, Before::View(c))).await
            }
            _ => Err(self.unauthorized(
                "Not authorized to view client. Not valid token or client credentials provided.",
            )),
        }
    }

    /// `authenticatePublicClient(client)`: a public client needs nothing; any other must authenticate as itself with
    /// the realm's client authentication flow.
    fn authenticate_public_client(&mut self, client: Option<&Client>) -> Result<bool, Fail> {
        let Some(client) = client else {
            return Ok(false);
        };
        if client.public_client {
            return Ok(true);
        }
        let params = super::Params(Vec::new());
        let authenticated = super::client_auth::authenticate_client(
            self.request,
            self.realm,
            &params,
            &mut self.event,
        )
        .map(|c| c.client_id.clone());
        let description = match authenticated {
            Err(_) => "Failed to authenticate client",
            Ok(id) if id != client.client_id => "Different client authenticated",
            Ok(_) => {
                self.check_protocol(Some(client))?;
                return Ok(true);
            }
        };
        self.event
            .client(Some(&client.client_id))
            .error("not_allowed");
        Err(self.unauthorized(description))
    }

    fn registration_token_matches(&self, client: &Client) -> bool {
        let jti = self.jwt.as_ref().and_then(|j| j["jti"].as_str());
        let stored = client
            .columns
            .get("registration_token")
            .and_then(Value::as_str);
        stored.is_some() && stored == jti
    }

    /// `requireUpdateAuth(client)`.
    async fn require_update_auth(
        &mut self,
        client: Option<&Client>,
    ) -> Result<RegistrationAuth, Fail> {
        crate::stack::debug_boxed(|| self.init()).await?;
        if self.is_bearer() {
            self.check_issued_for_protocol()?;
            if crate::stack::debug_boxed(|| self.has_role(&["manage-clients"])).await {
                if client.is_none() {
                    return Err(self.not_found());
                }
                return Ok(RegistrationAuth::Authenticated);
            }
            return Err(self.forbidden("Forbidden"));
        }
        if self.is_registration_access()
            && let Some(c) = client
            && self.registration_token_matches(c)
        {
            return self.registration_auth();
        }
        Err(self.unauthorized(
            "Not authorized to update client. Maybe missing token or bad token type.",
        ))
    }

    /// `requireUpdate(context, client)`, with whether a client-policy executor turned the registration access token's
    /// rotation off (`ROTATION_ENABLED`).
    async fn require_update(
        &mut self,
        rep: &mut Value,
        client: Option<&Client>,
    ) -> Result<(RegistrationAuth, bool), Fail> {
        let auth = crate::stack::debug_boxed(|| self.require_update_auth(client)).await?;
        let mut trigger = cp::Trigger::new(cp::Event::Update);
        trigger.target_consent_required = client.map(|c| c.consent_required);
        trigger.proposed = Some(rep);
        let outcome = crate::stack::debug_boxed(|| self.client_policies(trigger)).await?;
        let Some(client) = client else {
            return Err(Fail::Server("Cannot invoke \"org.keycloak.models.ClientModel.getClientId()\" because \"client\" is null".into()));
        };
        crate::stack::debug_boxed(|| self.run_policies(auth, Before::Update(rep, client))).await?;
        Ok((auth, outcome.rotation_disabled))
    }

    /// `requireDelete(client)`.
    async fn require_delete(&mut self, client: Option<&Client>) -> Result<(), Fail> {
        let auth = crate::stack::debug_boxed(|| self.require_update_auth(client)).await?;
        crate::stack::debug_boxed(|| self.client_policies(cp::Trigger::new(cp::Event::Unregister)))
            .await?;
        let Some(client) = client else {
            return Err(Fail::Server("Cannot invoke \"org.keycloak.models.ClientModel.getClientId()\" because \"client\" is null".into()));
        };
        crate::stack::debug_boxed(|| self.run_policies(auth, Before::Delete(client))).await
    }

    /// `getAllowedOrigins()`: the token's `allowed-origins`.
    fn token_origins(&self) -> Vec<String> {
        self.jwt
            .as_ref()
            .and_then(|j| j["allowed-origins"].as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|o| o.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `Cors.builder().failOnInvalidOrigin().auth().addAllowedOrigins(getAllowedOrigins())`, with what the policies
    /// added: `Ok(Some(origin))` to echo, `Ok(None)` without an `Origin` header, `Err` for an origin not allowed.
    fn cors_origin(&self) -> Result<Option<String>, Fail> {
        let Some(origin) = self.request.header("Origin") else {
            return Ok(None);
        };
        let allowed = self
            .token_origins()
            .iter()
            .chain(self.policy_origins.iter())
            .any(|o| o == origin || o == "*");
        if allowed {
            Ok(Some(origin.to_owned()))
        } else {
            Err(Fail::Plain {
                status: 403,
                message: "Invalid origin".into(),
            })
        }
    }

    /// The registration access token of an authenticated view: the same token while it is signed with the active key
    /// (`updateTokenSignature`), else re-signed without expiry and origins.
    fn view_token(&self) -> Result<Option<String>, Fail> {
        if !self.is_registration_access() {
            return Ok(None);
        }
        let active = self.realm.active_key("SIG", "HS512").map(|k| k.kid.clone());
        if active.is_some() && active == self.kid {
            return Ok(self.token.clone());
        }
        let jwt = self.jwt.clone().unwrap_or(Value::Null);
        let auth = self.registration_auth()?;
        let issuer = jwt["iss"].as_str().unwrap_or_default().to_owned();
        let payload = token_json(
            None,
            crate::clock::current_time(),
            jwt["jti"].as_str().unwrap_or_default(),
            &issuer,
            jwt["typ"].as_str().unwrap_or_default(),
            Some(auth.key()),
            None,
        );
        encode_internal(self.realm, &payload)
            .map(Some)
            .map_err(Fail::Server)
    }
}

/// `ClientRegistrationTokenUtils.verifyToken`: signature (the key by the header's `kid` alone,
/// `SignatureProvider.verifier(kid)`; scenario `oidc_token_without_kid_grants`), realm URL, active, not revoked; then
/// the type.
fn verify_token(
    request: &Request,
    realm: &Realm,
    token: &str,
) -> Result<(String, Value), &'static str> {
    const FAILED: &str = "Failed decode token";
    let decoded = super::verify::decode_by_kid(realm, token).ok_or(FAILED)?;
    if decoded.text("iss") != Some(super::verify::realm_url(request, realm).as_str()) {
        return Err(FAILED);
    }
    let now = crate::clock::current_time();
    if !decoded.is_active(now) || super::verify::is_revoked(decoded.jti(), now) {
        return Err(FAILED);
    }
    if !matches!(
        decoded.typ(),
        Some(TYPE_BEARER | TYPE_INITIAL_ACCESS_TOKEN | TYPE_REGISTRATION_ACCESS_TOKEN)
    ) {
        return Err("Invalid type of token");
    }
    let kid = decoded.header["kid"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    Ok((kid, decoded.claims))
}

// ---------------------------------------------------------------------------------------------------------------
// Shared operations (`AbstractClientRegistrationProvider`)
// ---------------------------------------------------------------------------------------------------------------

/// What a successful registration staged: the writes, the new client's ids and its registration access token.
pub(crate) struct Registered {
    pub writes: Vec<Write>,
    pub client_id: String,
    pub registration_access_token: String,
}

/// What a provider does to the staged client once the shared operation is done, before anything is written (the
/// `openid-connect` provider's pairwise mappers and their validation): the staging, writes to run ahead of the staged
/// ones, the client's internal id.
pub(crate) type After<'h> = &'h mut (
            dyn FnMut(&mut crate::realm::rows::Staging, &mut Vec<Write>, &str) -> Result<(), Fail>
                + Send
        );

/// `ResourceServerStore.findByClient(client) != null`, with the `authorization` feature on.
pub(crate) async fn has_authorization(client: &Client) -> Result<bool, Fail> {
    if !crate::authz::enabled() {
        return Ok(false);
    }
    crate::stack::debug_boxed(|| crate::authz::stored::has_resource_server(&client.id))
        .await
        .map_err(Fail::Server)
}

/// A resource server error as the provider's unhandled `RuntimeException` (500).
pub(crate) fn authz_failure(e: crate::authz::resource_server::Error) -> Fail {
    Fail::Server(e.message().to_owned())
}

/// The representation's `defaultRoles`, when it has them (`client.getDefaultRoles() != null`).
fn default_role_names(rep: &Value) -> Option<Vec<String>> {
    use crate::realm::import::{field, strings};
    field(rep, "defaultRoles").map(|v| strings(Some(v)))
}

/// `realm.getDefaultRole()`: the id of the realm's `default-roles-{realm}` role.
fn realm_default_role(realm: &Realm) -> Result<String, Fail> {
    realm
        .columns
        .get("default_role")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Fail::Server("Cannot invoke \"org.keycloak.models.RoleModel.addCompositeRole\" because the realm has no default role".into()))
}

/// `updateDefaultRoles`. Upstream compares the stored names with `Arrays.asList(String.valueOf(defaultRoles))`, a
/// one-element list holding the array's identity string, so every stored default role of the client is removed and
/// each requested name added again: the set ends up exactly the requested one. Roles that stay are left in place.
fn update_default_roles(
    realm: &Realm,
    client: &Client,
    names: &[String],
    st: &mut crate::realm::rows::Staging,
    writes: &mut Vec<Write>,
) -> Result<(), Fail> {
    let default_role = realm_default_role(realm)?;
    let current: Vec<&crate::realm::model::Role> = realm
        .roles
        .get(&default_role)
        .map(|r| {
            r.composites
                .iter()
                .filter_map(|id| realm.roles.get(id))
                .collect()
        })
        .unwrap_or_default();
    let current: Vec<&crate::realm::model::Role> = current
        .into_iter()
        .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
        .collect();
    for role in &current {
        if !names.contains(&role.name) {
            writes.push(Write::Delete {
                table: "composite_role",
                key: vec![
                    ("composite", json!(default_role)),
                    ("child_role", json!(role.id)),
                ],
            });
        }
    }
    let mut added: Vec<&str> = Vec::new();
    for name in names {
        if current.iter().any(|r| &r.name == name) || added.contains(&name.as_str()) {
            continue;
        }
        added.push(name);
        let existing = realm
            .roles
            .values()
            .find(|r| r.client.as_deref() == Some(client.id.as_str()) && &r.name == name)
            .map(|r| r.id.clone());
        let role = match existing {
            Some(id) => id,
            None => {
                crate::realm::import::roles::client_role_or_add(st, &realm.id, &client.id, name)
                    .map_err(|_| Fail::Server(format!("role {name}")))?
            }
        };
        crate::realm::import::roles::add_composite(st, &default_role, &role);
    }
    Ok(())
}

/// `AbstractClientRegistrationProvider.create` up to the representation: the event, `requireCreate`, the client
/// (`ClientManager.createClient`, service account), the policies after register, the registration access token and
/// the initial access count.
pub(crate) async fn create(
    cx: &mut Cx<'_>,
    rep: &mut Value,
    after: Option<After<'_>>,
    oidc: Option<&Value>,
) -> Result<Registered, Fail> {
    use crate::realm::import::field;
    if field(rep, "optionalClientScopes").is_some() && field(rep, "defaultClientScopes").is_none() {
        rep["defaultClientScopes"] = json!(["basic"]);
    }
    cx.event.event("CLIENT_REGISTER");
    let auth = crate::stack::debug_boxed(|| cx.require_create(rep)).await?;
    let (mut st, created) = match crate::stack::debug_boxed(|| {
        crate::admin::clients::stage_create(cx.realm, rep)
    })
    .await
    {
        Ok(c) => c,
        Err(crate::realm::import::Failure::Conflict(_)) => {
            return Err(Fail::error(
                400,
                INVALID_CLIENT_METADATA,
                "Client Identifier in use",
            ));
        }
        Err(
            crate::realm::import::Failure::Server(m)
            | crate::realm::import::Failure::BadRequest(m)
            | crate::realm::import::Failure::Validation(m)
            | crate::realm::import::Failure::PasswordPolicy { user: m, .. },
        ) => return Err(Fail::Server(m)),
    };
    // `addDefaultRole` for each name: the client role (added when missing) becomes a composite of the realm's
    // default role.
    if let Some(names) = default_role_names(rep) {
        let default_role = realm_default_role(cx.realm)?;
        for name in names {
            let role = crate::realm::import::roles::client_role_or_add(
                &mut st,
                &cx.realm.id,
                &created.id,
                &name,
            )
            .map_err(|_| Fail::Server(format!("role {name}")))?;
            crate::realm::import::roles::add_composite(&mut st, &default_role, &role);
        }
    }
    // `RepresentationToModel.createResourceServer(clientModel, session, true)` (after `enableServiceAccount`, which
    // `stage_create` did): the representation's `authorizationSettings` are not imported here.
    if crate::authz::resource_server::authorization_services_enabled(rep) {
        if !crate::authz::enabled() {
            return Err(Fail::Server("authorization is disabled".into()));
        }
        crate::authz::resource_server::create_resource_server(
            &mut st,
            &cx.realm.id,
            &created.id,
            true,
        )
        .map_err(authz_failure)?;
    }
    // `session.getContext().setClient(clientModel)`, then `DynamicClientRegisteredContext`.
    crate::logging::mdc_request_put("clientId", Some(&created.client_id));
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::CLIENT_ID,
        &created.client_id,
    );
    let facts = staged_facts(cx.realm, &st, &created.id, true);
    let mut trigger = cp::Trigger::new(cp::Event::Registered);
    trigger.client = Some(&facts);
    let outcome = crate::stack::debug_boxed(|| cx.client_policies(trigger)).await?;
    apply_secret_rotation(&mut st, &created.id, outcome.secret_rotation);
    let policies = crate::stack::debug_boxed(|| cx.policies()).await?;
    policies::after_register(&policies, auth, &mut st, &created.id);
    let token_id = secure_id();
    if let Some(i) = st.position("client", |r| r.str("id") == created.id) {
        st.set("client", i, "registration_token", json!(token_id));
    }
    let token =
        registration_access_token(cx.request, cx.realm, &token_id, auth, &cx.token_origins())
            .map_err(Fail::Server)?;
    let mut writes = Vec::new();
    if let Some(after) = after {
        after(&mut st, &mut writes, &created.id)?;
    }
    crate::stack::debug_boxed(|| validate(cx, &st, &created.id, rep, None, oidc)).await?;
    let (_, staged) = st.finish();
    writes.extend(staged);
    if let Some(m) = &cx.initial_access {
        writes.push(initial_access::decrease_remaining_count(m));
    }
    Ok(Registered {
        writes,
        client_id: created.client_id,
        registration_access_token: token,
    })
}

/// `AbstractClientRegistrationProvider.update` up to the representation: `requireUpdate`, the client id check,
/// `updateClientServiceAccount`, `updateClient`, `updateClientProtocolMappers`, `updateClientScopes`, and the rotated
/// registration access token of a registration access token request.
pub(crate) async fn update(
    cx: &mut Cx<'_>,
    client_id: &str,
    rep: &mut Value,
    after: Option<After<'_>>,
    oidc: Option<&Value>,
) -> Result<(Vec<Write>, Option<String>, Shown), Fail> {
    use crate::realm::import::{field, text};
    cx.event.event("CLIENT_UPDATE").client(Some(client_id));
    let client = cx.realm.client_by_client_id(client_id).cloned();
    let (_, rotation_disabled) =
        crate::stack::debug_boxed(|| cx.require_update(rep, client.as_ref())).await?;
    let Some(client) = client else {
        return Err(Fail::Server("client is null".into()));
    };
    if text(field(rep, "clientId")).as_deref() != Some(client.client_id.as_str()) {
        return Err(Fail::error(
            400,
            INVALID_CLIENT_METADATA,
            "Client Identifier modified",
        ));
    }
    let (mut st, mut writes) =
        crate::stack::debug_boxed(|| crate::admin::clients::stage_update(cx.realm, &client, rep))
            .await
            .map_err(Fail::Answer)?;
    let protocol = client
        .protocol
        .clone()
        .unwrap_or_else(|| "openid-connect".into());
    crate::realm::import::clients::update_client_scopes(
        &mut st,
        &cx.realm.id,
        &client.id,
        &protocol,
        rep,
    );
    if let Some(names) = default_role_names(rep) {
        update_default_roles(cx.realm, &client, &names, &mut st, &mut writes)?;
    }
    let mut token = None;
    if cx.is_registration_access() && rotation_disabled {
        // `updateTokenSignature`: the same token while it is signed with the active key.
        token = cx.view_token()?;
    } else if cx.is_registration_access() {
        let auth = cx.registration_auth()?;
        let token_id = secure_id();
        if let Some(i) = st.position("client", |r| r.str("id") == client.id) {
            st.set("client", i, "registration_token", json!(token_id));
        }
        token = Some(
            registration_access_token(cx.request, cx.realm, &token_id, auth, &cx.token_origins())
                .map_err(Fail::Server)?,
        );
    }
    // `session.getContext().setClient(client)`, then `DynamicClientUpdatedContext`.
    crate::logging::mdc_request_put("clientId", Some(&client.client_id));
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::CLIENT_ID,
        &client.client_id,
    );
    let facts = staged_facts(cx.realm, &st, &client.id, false);
    let mut trigger = cp::Trigger::new(cp::Event::Updated);
    trigger.client = Some(&facts);
    let outcome = crate::stack::debug_boxed(|| cx.client_policies(trigger)).await?;
    let shown = Shown::before(&facts, outcome.secret_rotation.as_ref());
    apply_secret_rotation(&mut st, &client.id, outcome.secret_rotation);
    if let Some(after) = after {
        after(&mut st, &mut writes, &client.id)?;
    }
    crate::stack::debug_boxed(|| validate(cx, &st, &client.id, rep, Some(&client), oidc)).await?;
    let (_, staged) = st.finish();
    writes.extend(staged);
    Ok((writes, token, shown))
}

/// `AbstractClientRegistrationProvider.validateClient(clientModel, oidcClient, create)` on the staged client
/// ([`crate::validation`]): with the OpenID Connect metadata `oidc` the pairwise check reads it
/// (`validatePairwiseInOIDCClient`, no jwks or client session checks), else the client's pairwise mappers. A refusal
/// rolls the operation back: 400 `invalid_redirect_uri` when a redirect URI is refused, else `invalid_client_metadata`,
/// with the unlocalized messages.
async fn validate(
    cx: &Cx<'_>,
    st: &crate::realm::rows::Staging,
    id: &str,
    rep: &Value,
    existing: Option<&Client>,
    oidc: Option<&Value>,
) -> Result<(), Fail> {
    use crate::realm::import::{field, text};
    use crate::validation::{self, ClientView, Pairwise};
    let pairwise = match oidc {
        // `SubjectType.parse` (an unknown type has already failed in the pairwise mapper update).
        Some(metadata) => Pairwise::Oidc {
            pairwise: text(field(metadata, "subject_type"))
                .is_some_and(|t| t.eq_ignore_ascii_case("pairwise")),
            sector: text(field(metadata, "sector_identifier_uri")),
        },
        None => Pairwise::Model(validation::pairwise_sectors(st, id, rep, existing)),
    };
    let errors = validation::validate(cx.realm, &ClientView::from_staging(st, id), &pairwise)
        .await
        .map_err(Fail::Server)?;
    if errors.is_empty() {
        return Ok(());
    }
    let code = if errors.iter().any(|e| e.field == "redirectUris") {
        "invalid_redirect_uri"
    } else {
        INVALID_CLIENT_METADATA
    };
    let description = errors
        .iter()
        .map(|e| e.message.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    Err(Fail::error(400, code, &description))
}

/// `AbstractClientRegistrationProvider.delete`: `requireDelete`, then `ClientManager.removeClient` (a realm's internal
/// client is not removed: 403).
pub(crate) async fn delete(cx: &mut Cx<'_>, client_id: &str) -> Result<Vec<Write>, Fail> {
    cx.event.event("CLIENT_DELETE").client(Some(client_id));
    let client = cx.realm.client_by_client_id(client_id).cloned();
    crate::stack::debug_boxed(|| cx.require_delete(client.as_ref())).await?;
    let Some(client) = client else {
        return Err(Fail::Server("client is null".into()));
    };
    let mut authz = crate::authz::stored::ObjectRemovals::new(cx.realm);
    match crate::stack::debug_boxed(|| {
        crate::admin::clients::removal_writes(cx.realm, &client, &mut authz)
    })
    .await
    {
        Ok(Some(mut w)) => {
            w.extend(authz.finish());
            Ok(w)
        }
        Ok(None) => Err(Fail::Plain {
            status: 403,
            message: "HTTP 403 Forbidden".into(),
        }),
        Err(r) => Err(Fail::Answer(r)),
    }
}

/// The registered or updated client as the conditions read it, from the staged rows: its roles from the staged
/// `keycloak_role` rows of a new client, else from the realm.
fn staged_facts(
    realm: &Realm,
    st: &crate::realm::rows::Staging,
    id: &str,
    new: bool,
) -> cp::ClientFacts {
    let rows = st.rows("client");
    let row = rows.iter().find(|r| r.value("id").as_str() == Some(id));
    let flag = |c: &str| row.and_then(|r| r.value(c).as_bool()).unwrap_or(false);
    let text = |c: &str| row.and_then(|r| r.value(c).as_str()).map(str::to_owned);
    let mut attributes: Vec<(String, String)> = st
        .rows("client_attributes")
        .iter()
        .filter(|r| r.value("client_id").as_str() == Some(id))
        .filter_map(|r| {
            Some((
                r.value("name").as_str()?.to_owned(),
                r.value("value").as_str()?.to_owned(),
            ))
        })
        .collect();
    attributes.sort();
    let mut roles: Vec<String> = if new {
        st.rows("keycloak_role")
            .iter()
            .filter(|r| r.value("client").as_str() == Some(id))
            .filter_map(|r| r.value("name").as_str().map(str::to_owned))
            .collect()
    } else {
        realm
            .roles
            .values()
            .filter(|r| r.client.as_deref() == Some(id))
            .map(|r| r.name.clone())
            .collect()
    };
    roles.sort();
    cp::ClientFacts {
        client_id: text("client_id").unwrap_or_default(),
        protocol: text("protocol"),
        public_client: flag("public_client"),
        bearer_only: flag("bearer_only"),
        client_authenticator_type: text("client_authenticator_type"),
        roles,
        attributes,
        default_scopes: Vec::new(),
        optional_scopes: Vec::new(),
        secret: text("secret"),
    }
}

/// What an update's answer shows of the client where `DynamicClientUpdatedContext` changed it afterwards: `update`
/// builds the representation (and sets its secret) before triggering the policies, so a `secret-rotation` on `UPDATED`
/// is stored but not answered.
#[derive(Debug, Default)]
pub(crate) struct Shown {
    secret: Option<Option<String>>,
    attributes: Vec<(String, Option<String>)>,
}

impl Shown {
    fn before(facts: &cp::ClientFacts, rotation: Option<&cp::SecretRotation>) -> Shown {
        let Some(rotation) = rotation else {
            return Shown::default();
        };
        let old = |name: &str| {
            facts
                .attributes
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        let mut attributes: Vec<(String, Option<String>)> = Vec::new();
        let names = rotation
            .attributes
            .iter()
            .map(|(n, _)| n.as_str())
            .chain(rotation.regenerate.then_some("client.secret.creation.time"));
        for name in names {
            if !attributes.iter().any(|(n, _)| n == name) {
                attributes.push((name.to_owned(), old(name)));
            }
        }
        Shown {
            secret: rotation.regenerate.then(|| facts.secret.clone()),
            attributes,
        }
    }

    /// The reloaded client as the answer shows it.
    pub(crate) fn apply(&self, client: &mut Client) {
        if let Some(secret) = &self.secret {
            client.secret = secret.clone();
            client.columns.insert(
                "secret".into(),
                secret.clone().map_or(Value::Null, Value::String),
            );
        }
        for (name, value) in &self.attributes {
            match value {
                Some(v) => {
                    client.attributes.insert(name.clone(), v.clone());
                }
                None => {
                    client.attributes.remove(name);
                }
            }
        }
    }
}

/// `secret-rotation`'s changes to the target client: a new secret (`KeycloakModelUtils.generateSecret`), then its
/// attributes.
fn apply_secret_rotation(
    st: &mut crate::realm::rows::Staging,
    id: &str,
    rotation: Option<cp::SecretRotation>,
) {
    use crate::realm::import::clients as model_clients;
    let Some(rotation) = rotation else {
        return;
    };
    if rotation.regenerate
        && let Some(i) = st.position("client", |r| r.str("id") == id)
    {
        let authenticator = st.rows("client")[i]
            .str("client_authenticator_type")
            .to_owned();
        let authenticator = if authenticator.is_empty() {
            "client-secret".to_owned()
        } else {
            authenticator
        };
        let secret = model_clients::random_string(model_clients::secret_length(&authenticator));
        st.set("client", i, "secret", json!(secret));
        model_clients::set_attribute(
            st,
            id,
            "client.secret.creation.time",
            Some(&model_clients::now_secs().to_string()),
        );
    }
    for (name, value) in &rotation.attributes {
        model_clients::set_attribute(st, id, name, value.as_deref());
    }
}

/// Commits staged writes and reloads the realm's read model.
async fn commit(writes: Vec<Write>) -> Result<(), Fail> {
    crate::stack::debug_boxed(|| crate::store::backend().execute(&writes))
        .await
        .map_err(Fail::Server)?;
    crate::stack::debug_boxed(|| crate::realm::reload())
        .await
        .map_err(Fail::Server)
}

/// [`commit`] for an update: `updateClientServiceAccount` removes a disabled service account through
/// `UserManager.removeUser`, whose `UserRemovedEvent` drops the user's login failures once the writes are in.
async fn commit_update(realm: &Realm, writes: Vec<Write>) -> Result<(), Fail> {
    let removed_users = crate::admin::attack_detection::removed_users(&writes);
    crate::stack::debug_boxed(|| commit(writes)).await?;
    for user in &removed_users {
        crate::admin::attack_detection::user_removed(realm, user);
    }
    Ok(())
}

/// The reloaded realm and the client registered or updated in it.
fn reloaded(realm: &Realm, client_id: &str) -> Result<(std::sync::Arc<Realm>, Client), Fail> {
    let fresh =
        crate::realm::realm(&realm.name).ok_or_else(|| Fail::Server("realm vanished".into()))?;
    let client = fresh
        .client_by_client_id(client_id)
        .cloned()
        .ok_or_else(|| Fail::Server(format!("client {client_id} vanished")))?;
    Ok((fresh, client))
}

/// A JSON answer with the `Cors` headers first (`DefaultCors.add`: the origin, `Access-Control-Allow-Credentials`),
/// then `content-length` and the remaining headers sorted by name.
fn json_answer(
    realm: &Realm,
    status: u16,
    origin: Option<&str>,
    body: String,
    extra: &[(&'static str, String)],
) -> Response {
    let mut r = Response::new(status);
    if let Some(o) = origin {
        r = r
            .header("Access-Control-Allow-Origin", o)
            .header("Access-Control-Allow-Credentials", "true");
    }
    let chunked = body.len() > crate::admin::OUTPUT_BUFFER_SIZE;
    r = if chunked {
        r.header("transfer-encoding", "chunked")
    } else {
        r.header("content-length", body.len().to_string())
    };
    let mut headers: Vec<(&'static str, String)> = extra.to_vec();
    headers.push(("Content-Type", "application/json;charset=UTF-8".into()));
    headers.extend(security_headers(Response::new(status), Some(realm), true).headers);
    let r = super::reply::sorted(r, headers);
    if chunked {
        r.body(crate::admin::chunk(&body))
    } else {
        r.body(body)
    }
}

/// `204 No Content` with the `Cors` headers and the security headers the request's media type selects.
fn no_content(request: &Request, realm: &Realm, origin: Option<&str>) -> Response {
    let mut r = Response::new(204);
    if let Some(o) = origin {
        r = r
            .header("Access-Control-Allow-Origin", o)
            .header("Access-Control-Allow-Credentials", "true");
    }
    crate::admin::security_headers_by_media_type(r, request, Some(realm))
}

// ---------------------------------------------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------------------------------------------

/// Everything under `/realms/{realm}/clients-registrations` (`rest` starts after it).
pub async fn handle(request: &Request, realm: &Realm, rest: &str) -> Response {
    head(
        request,
        crate::stack::debug_boxed(|| route(request, realm, rest)).await,
    )
}

/// RESTEasy answers `HEAD` with the `GET` method's headers but no entity and no `content-length`, for every answer
/// under `/clients-registrations`: the providers' own, an unknown provider's and an unknown realm's alike.
pub fn head(request: &Request, mut r: Response) -> Response {
    if request.method == "HEAD" {
        r.headers
            .retain(|(n, _)| !n.eq_ignore_ascii_case("content-length"));
        r.body.clear();
    }
    r
}

async fn route(request: &Request, realm: &Realm, rest: &str) -> Response {
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    if rest.is_empty() {
        return not_allowed(realm);
    }
    let (provider, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let provider = crate::realm::http::percent_decode(provider);
    // `checkSsl`, which reads the realm's URI first ([`super::uri_failure`]).
    if let Some(e) = super::uri_failure(request, realm) {
        return Fail::Server(e).response(realm);
    }
    if super::ssl_required(realm, request) {
        return Fail::error(403, "invalid_request", "HTTPS required").response(realm);
    }
    let endpoint: &'static str = match provider.as_str() {
        "openid-connect" => "openid-connect",
        "default" => "default",
        "install" => "install",
        "saml2-entity-descriptor" => "saml2-entity-descriptor",
        _ => {
            return crate::admin::error(
                Some(realm),
                404,
                r#"{"error":"Client registration provider not found"}"#,
            );
        }
    };
    let segments: Vec<String> = if tail.is_empty() {
        Vec::new()
    } else {
        tail.split('/')
            .map(crate::realm::http::percent_decode)
            .collect()
    };
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    // A registration reads an initial access token's remaining count, creates the client and lowers the count. Keycloak's
    // concurrent registrations on one token end with exactly `count` clients (`ClientRegistrationTest.registerMultipleClients`);
    // creating one at a time, each reading the count the last one wrote, gives the same.
    static CREATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one_at_a_time = if method == "POST" {
        Some(crate::stack::debug_boxed(|| CREATE.lock()).await)
    } else {
        None
    };
    let mut cx = Cx::new(realm, request, endpoint);
    let answer = match endpoint {
        "openid-connect" => {
            crate::stack::debug_boxed(|| oidc::route(&mut cx, &segments, method)).await
        }
        "default" => crate::stack::debug_boxed(|| default::route(&mut cx, &segments, method)).await,
        "install" => crate::stack::debug_boxed(|| install::route(&mut cx, &segments, method)).await,
        _ => crate::stack::debug_boxed(|| saml::route(&mut cx, &segments, method)).await,
    };
    crate::stack::debug_boxed(|| cx.event.flush()).await;
    answer.unwrap_or_else(|f| f.response(realm))
}

/// The answer for a path no method of a provider serves: 404 for methods JAX-RS has resources for, 405 otherwise.
fn mismatch(realm: &Realm, method: &str) -> Response {
    if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
        not_found(realm)
    } else {
        not_allowed(realm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_written_in_jackson_order() {
        assert_eq!(
            token_json(
                Some(0),
                5,
                "j",
                "http://h/realms/r",
                TYPE_INITIAL_ACCESS_TOKEN,
                None,
                Some(&["a".into(), "a".into(), "b".into()])
            ),
            r#"{"exp":0,"iat":5,"jti":"j","iss":"http://h/realms/r","aud":"http://h/realms/r","typ":"InitialAccessToken","allowed-origins":["a","b"]}"#
        );
        assert_eq!(
            token_json(
                None,
                5,
                "j",
                "i",
                TYPE_REGISTRATION_ACCESS_TOKEN,
                Some("anonymous"),
                None
            ),
            r#"{"iat":5,"jti":"j","iss":"i","aud":"i","typ":"RegistrationAccessToken","registration_auth":"anonymous"}"#
        );
    }
}
