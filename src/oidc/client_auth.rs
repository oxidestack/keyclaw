//! Client authentication: `AuthorizeClientUtil.authorizeClient` running the flow bound as the realm's
//! `clientAuthenticationFlow` (`ClientAuthenticationFlow`): its first `REQUIRED` execution alone, else its
//! `ALTERNATIVE` executions in priority order, among `client-secret` (`ClientIdAndSecretAuthenticator`), `client-jwt`
//! (`JWTClientAuthenticator`), `client-secret-jwt` (`JWTClientSecretAuthenticator`), `client-x509`
//! (`X509ClientAuthenticator`, over the TLS client certificate chain of the request's connection, `x509cert-lookup`
//! `default`) and `federated-jwt`. Each authenticator runs in turn; its outcome counts only when the client identified
//! so far expects it.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::client_jws::{self, Claims, Jws};
use super::event::{EventBuilder, details};
use super::password::now_millis;
use super::{Answer, CorsMode, Params};
use crate::crypto;
use crate::http1::Request;
use crate::realm::Realm;
use crate::realm::idps::{IdentityProvider, Kind};
use crate::realm::model::Client;

pub(crate) mod x509;

const INVALID_CLIENT: &str = "Invalid client or Invalid client credentials";

/// The test providers' `PassThroughClientAuthenticator.PROVIDER_ID`.
const PASSTHROUGH: &str = "testsuite-client-passthrough";
/// The test providers' `ClientIdRequiredJWTClientAuthenticator.PROVIDER_ID`: `client-jwt` that first wants the
/// optional `client_id` form parameter.
const JWT_CLIENT_ID_REQUIRED: &str = "testsuite-client-id-required";
/// `PassThroughClientAuthenticator.TEST_ERROR_PARAM`: present in the request's form, the authenticator throws a
/// `RuntimeException` with its value.
const PASSTHROUGH_TEST_ERROR_PARAM: &str = "test_error_param";
/// The static `PassThroughClientAuthenticator.clientId`: the process's, shared by every realm; `None` is its initial
/// value `test-app`. `/testing/update-pass-through-auth-state` sets it (`crate::providers::testsuite`).
/// `OIDCProviderConfig.isAllowMultipleAudiencesForJwtClientAuthentication`: the deprecated provider option, flipped at
/// runtime only by the testsuite's `reinitialize-provider-factory-with-system-properties-scope`.
static MULTIPLE_AUDIENCES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_multiple_audiences_allowed(allowed: bool) {
    MULTIPLE_AUDIENCES.store(allowed, std::sync::atomic::Ordering::Relaxed);
}

fn multiple_audiences_allowed() -> bool {
    MULTIPLE_AUDIENCES.load(std::sync::atomic::Ordering::Relaxed)
}

static PASSTHROUGH_CLIENT_ID: Mutex<Option<String>> = Mutex::new(None);

/// `PassThroughClientAuthenticator.clientId`.
pub fn passthrough_client_id() -> String {
    let id = PASSTHROUGH_CLIENT_ID
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    id.as_deref().unwrap_or("test-app").to_owned()
}

/// `PassThroughClientAuthenticator.clientId = client_id`.
pub fn set_passthrough_client_id(client_id: String) {
    *PASSTHROUGH_CLIENT_ID
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(client_id);
}

const ASSERTION_TYPE_JWT: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// `SpiffeConstants.CLIENT_ASSERTION_TYPE`.
const SPIFFE_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
/// `FederatedJWTClientAuthenticator.JWT_CREDENTIAL_ISSUER_KEY` / `JWT_CREDENTIAL_SUBJECT_KEY`.
const JWT_CREDENTIAL_ISSUER: &str = "jwt.credential.issuer";
const JWT_CREDENTIAL_SUBJECT: &str = "jwt.credential.sub";

/// `AuthenticationFlowError`s a failure can carry.
#[derive(Debug, Clone, Copy, PartialEq)]
enum FlowError {
    ClientNotFound,
    ClientDisabled,
    InvalidClientCredentials,
    CredentialsSetupRequired,
}

impl FlowError {
    /// `AuthenticationFlowError.toString().toLowerCase()`, the event error `sendChallenge` records.
    fn event_error(self) -> &'static str {
        match self {
            FlowError::ClientNotFound => "client_not_found",
            FlowError::ClientDisabled => "client_disabled",
            FlowError::InvalidClientCredentials => "invalid_client_credentials",
            FlowError::CredentialsSetupRequired => "client_credentials_setup_required",
        }
    }

    /// `AuthenticationProcessor.handleClientAuthException`'s event error for an `AuthenticationFlowException`.
    fn exception_event_error(error: Option<FlowError>) -> &'static str {
        match error {
            Some(FlowError::ClientNotFound) => "client_not_found",
            Some(FlowError::ClientDisabled) => "client_disabled",
            _ => "invalid_client_credentials",
        }
    }
}

/// `FlowStatus` of one authenticator, with its challenge response.
enum Status<'a> {
    Success,
    Failed(FlowError, Option<Answer<'a>>),
    Challenge(Answer<'a>),
    Attempted,
}

/// `ClientAuthUtil.errorResponse`: thrown as is, with CORS for all origins.
fn error_response<'a>(status: u16, error: &str, description: &str) -> Answer<'a> {
    Answer::error(status, error, description, CorsMode::All)
}

/// `AuthenticationProcessor.handleClientAuthException` for an `AuthenticationFlowException`.
fn flow_exception<'a>(error: Option<FlowError>) -> Answer<'a> {
    match error {
        Some(FlowError::CredentialsSetupRequired) => error_response(
            400,
            "unauthorized_client",
            "Client credentials setup required",
        ),
        _ => error_response(401, "invalid_client", INVALID_CLIENT),
    }
}

/// `AuthorizeClientUtil.authorizeClient` with the default `clients` flow; the authenticators and the flow record on
/// `event` what Keycloak's record (`client`, `client_auth_method`, the client assertion's ids, the error).
pub fn authenticate_client<'a>(
    request: &Request,
    realm: &'a Realm,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<&'a Client, Answer<'a>> {
    let mut flow = Flow {
        request,
        realm,
        params,
        client: None,
        assertion: None,
        event,
    };
    let client = flow.run()?;
    if !client.enabled {
        flow.event.error("client_disabled");
        return Err(error_response(401, "invalid_client", INVALID_CLIENT));
    }
    if client
        .protocol
        .as_deref()
        .is_some_and(|p| p != "openid-connect")
    {
        flow.event.error("invalid_client");
        return Err(error_response(
            400,
            "invalid_client",
            "Wrong client protocol.",
        ));
    }
    // `session.getContext().setClient(client)`: the MDC's `clientId`.
    crate::logging::mdc_request_put("clientId", Some(&client.client_id));
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::CLIENT_ID,
        &client.client_id,
    );
    Ok(client)
}

/// `ClientAssertionState`: the request's assertion parameters and the parsed assertion, read once per flow; the
/// client its subject names is remembered once an authenticator looked it up.
struct AssertionState<'a> {
    assertion_type: Option<String>,
    assertion: Option<String>,
    parsed: Option<(Jws, Claims)>,
    client: Option<&'a Client>,
}

struct Flow<'r, 'a> {
    request: &'r Request,
    realm: &'a Realm,
    params: &'r Params,
    /// `AuthenticationProcessor.getClient()`: the client the authenticators identified so far.
    client: Option<&'a Client>,
    assertion: Option<Result<AssertionState<'a>, String>>,
    event: &'r mut EventBuilder,
}

/// `findExecutionsToRun`: the first `REQUIRED` execution alone, else every `ALTERNATIVE` one, by priority
/// (`DISABLED` and `CONDITIONAL` executions never run); each as its authenticator id (`None` for a sub-flow).
fn executions_to_run(flow: &crate::realm::model::ClientAuthFlow) -> Vec<Option<&str>> {
    const REQUIRED: i64 = 0;
    const ALTERNATIVE: i64 = 2;
    fn pick(e: &crate::realm::model::Execution) -> Option<&str> {
        e.authenticator.as_deref()
    }
    match flow.executions.iter().find(|e| e.requirement == REQUIRED) {
        Some(required) => vec![pick(required)],
        None => flow
            .executions
            .iter()
            .filter(|e| e.requirement == ALTERNATIVE)
            .map(pick)
            .collect(),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Authenticator {
    Secret,
    Jwt,
    SecretJwt,
    X509,
    Federated,
    /// The test providers' `PassThroughClientAuthenticator`.
    PassThrough,
    /// The test providers' `ClientIdRequiredJWTClientAuthenticator`.
    JwtClientIdRequired,
}

impl Authenticator {
    fn id(self) -> &'static str {
        match self {
            Authenticator::Secret => "client-secret",
            Authenticator::Jwt => "client-jwt",
            Authenticator::SecretJwt => "client-secret-jwt",
            Authenticator::X509 => "client-x509",
            Authenticator::Federated => "federated-jwt",
            Authenticator::PassThrough => PASSTHROUGH,
            Authenticator::JwtClientIdRequired => JWT_CLIENT_ID_REQUIRED,
        }
    }

    /// `getProviderFactory(ClientAuthenticator.class, id)`: `None` for an id no client authenticator factory has
    /// (`federated-jwt` only while its feature is on).
    fn of(id: &str) -> Option<Authenticator> {
        match id {
            "client-secret" => Some(Authenticator::Secret),
            "client-jwt" => Some(Authenticator::Jwt),
            "client-secret-jwt" => Some(Authenticator::SecretJwt),
            "client-x509" => Some(Authenticator::X509),
            "federated-jwt" if crate::realm::features::enabled("client-auth-federated") => {
                Some(Authenticator::Federated)
            }
            PASSTHROUGH if super::password::test_providers_deployed() => {
                Some(Authenticator::PassThrough)
            }
            JWT_CLIENT_ID_REQUIRED if super::password::test_providers_deployed() => {
                Some(Authenticator::JwtClientIdRequired)
            }
            _ => None,
        }
    }
}

impl<'r, 'a> Flow<'r, 'a> {
    /// `ClientAuthenticationFlow.processFlow` and `AuthenticationProcessor.authenticateClient`.
    fn run(&mut self) -> Result<&'a Client, Answer<'a>> {
        let realm = self.realm;
        let ids: Vec<Option<&str>> = match &realm.client_auth_flow {
            // A basic or form flow bound as the client flow: `createFlowExecution` gives a `DefaultAuthenticationFlow`
            // (or a `FormAuthenticationFlow`) that fails on the client request before any authenticator runs; the
            // oracle answers it as a generic exception (`handleClientAuthException`).
            Some(flow) if flow.provider_id.as_deref() != Some("client-flow") => {
                self.event.error("invalid_client_credentials");
                return Err(error_response(
                    400,
                    "unauthorized_client",
                    "Unexpected error when authenticating client",
                ));
            }
            Some(flow) => executions_to_run(flow),
            // No stored flow under the realm's column: the default `clients` flow
            // (`DefaultAuthenticationFlows.clientAuthFlow`, `federated-jwt` when its feature is on).
            None => [
                "client-secret",
                "client-jwt",
                "client-secret-jwt",
                "client-x509",
                "federated-jwt",
            ]
            .into_iter()
            .filter(|id| *id != "federated-jwt" || Authenticator::of(id).is_some())
            .map(Some)
            .collect(),
        };
        for id in ids {
            // "Could not find ClientAuthenticatorFactory": `INTERNAL_ERROR`, out of the flow.
            let Some(authenticator) = id.and_then(Authenticator::of) else {
                self.event.error(FlowError::exception_event_error(None));
                return Err(flow_exception(None));
            };
            let status = match authenticator {
                Authenticator::Secret => self.client_secret(),
                Authenticator::Jwt | Authenticator::SecretJwt => Ok(self.signed_jwt(authenticator)),
                Authenticator::X509 => self.x509(),
                Authenticator::Federated => Ok(self.federated()),
                Authenticator::PassThrough => self.pass_through(),
                Authenticator::JwtClientIdRequired => Ok(self.jwt_client_id_required()),
            };
            let status = match status {
                Ok(s) => s,
                Err(answer) => {
                    // An exception out of the flow: `handleClientAuthException` for a generic exception.
                    self.event.error("invalid_client_credentials");
                    return Err(answer);
                }
            };
            let Some(client) = self.client else {
                continue;
            };
            let expected = match client.client_authenticator_type.as_deref() {
                Some(t) if !client.public_client => t,
                _ => "client-secret",
            };
            if authenticator.id() != expected {
                continue;
            }
            return match status {
                Status::Success => {
                    self.event
                        .detail(details::CLIENT_AUTH_METHOD, Some(authenticator.id()));
                    Ok(client)
                }
                // `sendChallenge`: the flow error, else `INVALID_CLIENT_CREDENTIALS` (the client is known here).
                Status::Failed(error, Some(challenge)) => {
                    self.event.error(error.event_error());
                    Err(challenge)
                }
                Status::Challenge(challenge) => {
                    self.event.error("invalid_client_credentials");
                    Err(challenge)
                }
                Status::Failed(error, None) => {
                    self.event
                        .error(FlowError::exception_event_error(Some(error)));
                    Err(flow_exception(Some(error)))
                }
                // `GENERIC_AUTHENTICATION_ERROR`.
                Status::Attempted => {
                    self.event.error(FlowError::exception_event_error(None));
                    Err(flow_exception(None))
                }
            };
        }
        self.event.error(FlowError::exception_event_error(Some(
            FlowError::ClientNotFound,
        )));
        Err(flow_exception(Some(FlowError::ClientNotFound)))
    }

    /// `PassThroughClientAuthenticator.authenticateClient`: the client [`passthrough_client_id`] names, whatever the
    /// request says; [`PASSTHROUGH_TEST_ERROR_PARAM`] in the form throws (`Err`, a generic exception).
    fn pass_through(&mut self) -> Result<Status<'a>, Answer<'a>> {
        if is_form(self.request) && self.params.first(PASSTHROUGH_TEST_ERROR_PARAM).is_some() {
            return Err(error_response(
                400,
                "unauthorized_client",
                "Unexpected error when authenticating client",
            ));
        }
        let Some(client) = self.realm.any_client_by_client_id(&passthrough_client_id()) else {
            return Ok(Status::Failed(FlowError::ClientNotFound, None));
        };
        self.event.client(Some(&client.client_id));
        self.client = Some(client);
        Ok(Status::Success)
    }

    /// `ClientIdRequiredJWTClientAuthenticator.authenticateClient`: without a `client_id` form parameter a 400
    /// `invalid_client` challenge (no client is identified, so the flow moves on); else `JWTClientAuthenticator`.
    fn jwt_client_id_required(&mut self) -> Status<'a> {
        if self.form_client_id().is_none() {
            return Status::Challenge(error_response(
                400,
                "invalid_client",
                "Missing client_id parameter",
            ));
        }
        self.signed_jwt(Authenticator::JwtClientIdRequired)
    }

    fn form_client_id(&self) -> Option<&'r str> {
        self.params.first("client_id")
    }

    /// `ClientIdAndSecretAuthenticator.authenticateClient`; `Err` for an exception thrown out of the flow.
    fn client_secret(&mut self) -> Result<Status<'a>, Answer<'a>> {
        let mut client_id: Option<String> = None;
        let mut client_secret: Option<String> = None;
        let has_form = is_form(self.request);
        if let Some(header) = self.request.header("Authorization") {
            match parse_basic(header) {
                Some(Ok((id, secret))) => {
                    client_id = Some(id);
                    client_secret = Some(secret);
                }
                // `URLDecoder` throws: `handleClientAuthException` for a generic exception.
                Some(Err(())) => {
                    return Err(error_response(
                        400,
                        "unauthorized_client",
                        "Unexpected error when authenticating client",
                    ));
                }
                None => {
                    if has_form && self.form_client_id().is_none() {
                        // `WWW-Authenticate: Basic` challenge; no client is identified, so it never counts.
                        return Ok(Status::Challenge(error_response(401, "", "")));
                    }
                }
            }
        }
        if has_form {
            if let Some(id) = self.form_client_id() {
                client_id = Some(id.to_owned());
            }
            if let Some(secret) = self.params.first("client_secret") {
                client_secret = Some(secret.to_owned());
            }
        }
        let Some(client_id) = client_id else {
            return Ok(Status::Challenge(error_response(
                400,
                "invalid_client",
                "Missing client_id parameter",
            )));
        };
        self.event.client(Some(&client_id));
        let Some(client) = self.realm.any_client_by_client_id(&client_id) else {
            return Ok(Status::Failed(FlowError::ClientNotFound, None));
        };
        self.client = Some(client);
        if !client.enabled {
            return Ok(Status::Failed(FlowError::ClientDisabled, None));
        }
        if client.public_client {
            return Ok(Status::Success);
        }
        let failed = || {
            Status::Failed(
                FlowError::InvalidClientCredentials,
                Some(error_response(401, "unauthorized_client", INVALID_CLIENT)),
            )
        };
        let Some(given) = client_secret else {
            return Ok(Status::Challenge(error_response(
                401,
                "unauthorized_client",
                INVALID_CLIENT,
            )));
        };
        let Some(secret) = client.secret.as_deref() else {
            return Ok(failed());
        };
        let current = constant_eq(secret, &given);
        if !current && !rotated_secret_matches(client, &given) {
            return Ok(failed());
        }
        if secret_expired(client) {
            return Ok(failed());
        }
        Ok(Status::Success)
    }

    /// `ClientAssertionState.supplier()`, evaluated once.
    fn assertion_state(&mut self) -> Result<&mut AssertionState<'a>, String> {
        if self.assertion.is_none() {
            let assertion_type = self
                .params
                .first("client_assertion_type")
                .map(str::to_owned);
            let assertion = self.params.first("client_assertion").map(str::to_owned);
            let state = match &assertion {
                Some(a) => Jws::parse(a)
                    .and_then(|jws| jws.claims().map(|claims| (jws, claims)))
                    .inspect(|(_, claims)| {
                        // `ClientAssertionState.supplier()`: the parsed assertion's ids go on the event.
                        self.event
                            .detail(details::CLIENT_ASSERTION_ID, claims.jti.as_deref())
                            .detail(details::CLIENT_ASSERTION_ISSUER, claims.iss.as_deref())
                            .detail(details::CLIENT_ASSERTION_SUB, claims.sub.as_deref());
                    })
                    .map(|parsed| AssertionState {
                        assertion_type,
                        assertion,
                        parsed: Some(parsed),
                        client: None,
                    }),
                None => Ok(AssertionState {
                    assertion_type,
                    assertion,
                    parsed: None,
                    client: None,
                }),
            };
            self.assertion = Some(state);
        }
        match self.assertion.as_mut().expect("state") {
            Ok(state) => Ok(state),
            Err(message) => Err(message.clone()),
        }
    }

    /// `JWTClientAuthenticator` and `JWTClientSecretAuthenticator.authenticateClient`.
    fn signed_jwt(&mut self, which: Authenticator) -> Status<'a> {
        let (error, prefix) = match which {
            Authenticator::Jwt | Authenticator::JwtClientIdRequired => (
                "invalid_client",
                "Client authentication with signed JWT failed: ",
            ),
            _ => (
                "unauthorized_client",
                "Client authentication with client secret signed JWT failed: ",
            ),
        };
        let realm = self.realm;
        let state = match self.assertion_state() {
            Ok(s) => s,
            Err(message) => {
                return Status::Failed(
                    FlowError::InvalidClientCredentials,
                    Some(error_response(400, error, &format!("{prefix}{message}"))),
                );
            }
        };
        if let Some((_, claims)) = &state.parsed {
            // Assertions signed by third parties belong to the federated authenticator.
            if claims.iss != claims.sub {
                return Status::Attempted;
            }
            if state.client.is_none() {
                state.client = claims
                    .sub
                    .as_deref()
                    .and_then(|s| realm.any_client_by_client_id(s));
            }
        }
        match self.validate(which) {
            Ok(()) => Status::Success,
            Err(Some(status)) => status,
            Err(None) => Status::Attempted,
        }
    }

    /// `AbstractJWTClientValidator.validate`: `Err(None)` when it returns false without a failure.
    fn validate(&mut self, which: Authenticator) -> Result<(), Option<Status<'a>>> {
        let fail = |description: &str| {
            Some(Status::Failed(
                FlowError::InvalidClientCredentials,
                Some(error_response(400, "invalid_client", description)),
            ))
        };
        let client_id_param = self.form_client_id().map(str::to_owned);
        let request = self.request;
        let realm = self.realm;
        let state = self.assertion_state().map_err(|_| None)?;
        // validateClientAssertionParameters
        let Some(assertion_type) = state.assertion_type.clone() else {
            return Err(fail("Parameter client_assertion_type is missing"));
        };
        if assertion_type != ASSERTION_TYPE_JWT {
            return Err(fail(&format!(
                "Parameter client_assertion_type has value '{assertion_type}' but expected is '{ASSERTION_TYPE_JWT}'"
            )));
        }
        if state.assertion.is_none() {
            return Err(fail("client_assertion parameter missing"));
        }
        let (jws, claims) = state.parsed.clone().expect("parsed assertion");
        let found = state.client;
        // validateClient
        let Some(subject) = claims.sub.clone() else {
            return Err(fail("Token sub claim is required"));
        };
        if client_id_param.is_some_and(|c| c != subject) {
            return Err(fail("client_id parameter does not match sub claim"));
        }
        if claims.iss.as_deref() != Some(subject.as_str()) {
            return Err(None);
        }
        let Some(client) = found else {
            return Err(Some(Status::Failed(FlowError::ClientNotFound, None)));
        };
        self.event.client(Some(&client.client_id));
        self.client = Some(client);
        if !client.enabled {
            return Err(Some(Status::Failed(FlowError::ClientDisabled, None)));
        }
        if client.client_authenticator_type.as_deref() != Some(which.id()) {
            return Err(None);
        }
        // validateSignatureAlgorithm
        if jws.header_null {
            // A JSON `null` header: `jws.getHeader().getAlgorithm()` throws, and the authenticator reports the message.
            let prefix = match which {
                Authenticator::Jwt | Authenticator::JwtClientIdRequired => {
                    "Client authentication with signed JWT failed: "
                }
                _ => "Client authentication with client secret signed JWT failed: ",
            };
            return Err(fail(&format!(
                "{prefix}Cannot invoke \"org.keycloak.jose.jws.JWSHeader.getAlgorithm()\" because the return value of \"org.keycloak.jose.jws.JWSInput.getHeader()\" is null"
            )));
        }
        let Some(alg) = jws.alg.clone() else {
            return Err(fail("Invalid signature algorithm"));
        };
        if client
            .attribute("token.endpoint.auth.signing.alg")
            .is_some_and(|expected| expected != alg)
        {
            return Err(fail("Invalid signature algorithm"));
        }
        // validateSignature
        match which {
            Authenticator::Jwt | Authenticator::JwtClientIdRequired => {
                verify_client_jwt(&realm.id, client, &jws, &alg)?
            }
            _ => verify_client_secret_jwt(client, &jws, &alg)?,
        }
        // validateTokenAudience
        let issuer = super::verify::realm_base(request, realm);
        let expected = [
            issuer.to_string(),
            issuer.join("/protocol/openid-connect/token"),
            issuer.join("/protocol/openid-connect/token/introspect"),
            issuer.join("/protocol/openid-connect/ext/par/request"),
            issuer.join("/protocol/openid-connect/ext/ciba/auth"),
        ];
        let audience = claims.aud.clone().unwrap_or_default();
        if !audience
            .iter()
            .any(|a| a.as_ref().is_some_and(|a| expected.contains(a)))
        {
            return Err(fail("Invalid token audience"));
        }
        if audience.len() > 1 && !multiple_audiences_allowed() {
            return Err(fail("Multiple audiences not allowed"));
        }
        // validateTokenActive(15, maxExp, reuse not permitted)
        let max_exp = client
            .attribute("token.endpoint.auth.signing.max.exp")
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(60);
        token_active(&claims, 15, max_exp, false).map_err(|m| fail(&m))
    }

    /// `FederatedJWTClientAuthenticator.authenticateClient`: the assertion's strategy finds the identity provider and
    /// the client (`DefaultClientAssertionStrategy` by issuer, `SpiffeClientAssertionStrategy` by subject), then the
    /// provider's `verifyClientAssertion` (`FederatedJWTClientValidator`). Exceptions are failures without a client.
    fn federated(&mut self) -> Status<'a> {
        let realm = self.realm;
        let Ok(state) = self.assertion_state() else {
            return Status::Attempted;
        };
        let Some(assertion_type) = state.assertion_type.clone() else {
            return Status::Attempted;
        };
        let claims = state.parsed.as_ref().map(|(_, c)| c.clone());
        // Self-signed assertions belong to `client-jwt`.
        if claims.as_ref().is_none_or(|c| c.iss == c.sub) && claims.is_some() {
            return Status::Attempted;
        }
        let spiffe =
            assertion_type == SPIFFE_ASSERTION_TYPE && crate::realm::features::enabled("spiffe");
        if assertion_type != ASSERTION_TYPE_JWT && !spiffe {
            return Status::Attempted;
        }
        let Some(claims) = claims else {
            warn_federated("no client assertion");
            return Status::Attempted;
        };
        let by_attributes = |attributes: &[(&str, &str)]| -> Result<Option<&'a Client>, String> {
            let found: Vec<&'a Client> = realm
                .clients
                .iter()
                .filter(|c| attributes.iter().all(|(k, v)| c.attribute(k) == Some(*v)))
                .take(2)
                .collect();
            match found.as_slice() {
                [] => Ok(None),
                [c] => Ok(Some(*c)),
                _ => Err("Multiple clients matches attributes".into()),
            }
        };
        let lookup: Result<(Option<&'a Client>, Option<&'a IdentityProvider>), String> = if spiffe {
            claims
                .sub
                .as_deref()
                .ok_or_else(|| "null subject".to_owned())
                .and_then(|sub| by_attributes(&[(JWT_CREDENTIAL_SUBJECT, sub)]))
                .and_then(|client| {
                    let client = client.ok_or("no client")?;
                    let idp = client
                        .attribute(JWT_CREDENTIAL_ISSUER)
                        .and_then(|a| realm.identity_provider(a));
                    Ok((Some(client), idp))
                })
        } else {
            match claims.iss.as_deref() {
                None => Err("null issuer".into()),
                Some(iss) => match realm
                    .identity_providers
                    .iter()
                    .find(|i| i.issuer() == Some(iss))
                {
                    None => Ok((None, None)),
                    Some(idp) => match (claims.sub.as_deref(), idp.alias.as_deref()) {
                        (Some(sub), Some(alias)) => by_attributes(&[
                            (JWT_CREDENTIAL_SUBJECT, sub),
                            (JWT_CREDENTIAL_ISSUER, alias),
                        ])
                        .map(|c| (c, Some(idp))),
                        _ => Err("null subject or alias".into()),
                    },
                },
            }
        };
        let (client, idp) = match lookup {
            Ok((Some(client), Some(idp))) if idp.enabled => (client, idp),
            Ok(_) => return Status::Attempted,
            Err(m) => {
                warn_federated(&m);
                return Status::Attempted;
            }
        };
        if let Ok(state) = self.assertion_state() {
            state.client = Some(client);
        }
        if client.client_authenticator_type.as_deref() != Some(Authenticator::Federated.id()) {
            return Status::Attempted;
        }
        let (expected_issuer, max_exp, reuse, expected_type) =
            match crate::realm::idps::kind(&idp.provider_id) {
                Some(Kind::Oidc) => {
                    if !idp.supports_client_assertions() {
                        warn_federated("Issuer does not support client assertions");
                        return Status::Failed(FlowError::InvalidClientCredentials, None);
                    }
                    (
                        idp.issuer().map(str::to_owned),
                        300,
                        idp.supports_client_assertion_reuse(),
                        ASSERTION_TYPE_JWT,
                    )
                }
                Some(Kind::Spiffe) => {
                    let domain = idp.config("trustDomain").unwrap_or("null");
                    if !claims
                        .sub
                        .as_deref()
                        .is_some_and(|s| s.starts_with(&format!("{domain}/")))
                    {
                        warn_federated("Invalid trust-domain");
                        return Status::Failed(FlowError::InvalidClientCredentials, None);
                    }
                    (None, 300, true, SPIFFE_ASSERTION_TYPE)
                }
                Some(Kind::Kubernetes) => (
                    idp.issuer().map(str::to_owned),
                    3600,
                    true,
                    ASSERTION_TYPE_JWT,
                ),
                _ => {
                    warn_federated(&format!(
                        "{} is not a client assertion identity provider",
                        idp.provider_id
                    ));
                    return Status::Failed(FlowError::InvalidClientCredentials, None);
                }
            };
        match self.validate_federated(
            idp,
            expected_issuer.as_deref(),
            expected_type,
            max_exp,
            reuse,
        ) {
            Ok(()) => Status::Success,
            Err(status) => {
                status.unwrap_or(Status::Failed(FlowError::InvalidClientCredentials, None))
            }
        }
    }

    /// `FederatedJWTClientValidator.validate`: `Err(None)` when it returns false without a failure of its own.
    fn validate_federated(
        &mut self,
        idp: &IdentityProvider,
        expected_issuer: Option<&str>,
        expected_type: &str,
        max_exp: i64,
        reuse_permitted: bool,
    ) -> Result<(), Option<Status<'a>>> {
        let fail = |description: &str| {
            Some(Status::Failed(
                FlowError::InvalidClientCredentials,
                Some(error_response(400, "invalid_client", description)),
            ))
        };
        let client_id_param = self.form_client_id().map(str::to_owned);
        let request = self.request;
        let realm = self.realm;
        let state = self.assertion_state().map_err(|_| None)?;
        // validateClientAssertionParameters
        let Some(assertion_type) = state.assertion_type.clone() else {
            return Err(fail("Parameter client_assertion_type is missing"));
        };
        if assertion_type != expected_type {
            return Err(fail(&format!(
                "Parameter client_assertion_type has value '{assertion_type}' but expected is '{expected_type}'"
            )));
        }
        if state.assertion.is_none() {
            return Err(fail("client_assertion parameter missing"));
        }
        let (jws, claims) = state.parsed.clone().expect("parsed assertion");
        let found = state.client;
        // validateClient
        let Some(subject) = claims.sub.clone() else {
            return Err(fail("Token sub claim is required"));
        };
        if client_id_param.is_some_and(|c| c != subject) {
            return Err(fail("client_id parameter does not match sub claim"));
        }
        if expected_issuer.is_some_and(|e| claims.iss.as_deref() != Some(e)) {
            return Err(None);
        }
        let Some(client) = found else {
            return Err(Some(Status::Failed(FlowError::ClientNotFound, None)));
        };
        self.event.client(Some(&client.client_id));
        self.client = Some(client);
        if !client.enabled {
            return Err(Some(Status::Failed(FlowError::ClientDisabled, None)));
        }
        // validateSignatureAlgorithm(null)
        if jws.alg.is_none() {
            return Err(fail("Invalid signature algorithm"));
        }
        // validateSignature
        if !super::federated::verify_signature(&realm.id, idp, &jws) {
            return Err(None);
        }
        // validateTokenAudience([realm issuer], multiple not allowed)
        let issuer = super::verify::realm_url(request, realm);
        let audience = claims.aud.clone().unwrap_or_default();
        if !audience
            .iter()
            .any(|a| a.as_deref() == Some(issuer.as_str()))
        {
            return Err(fail("Invalid token audience"));
        }
        if audience.len() > 1 {
            return Err(fail("Multiple audiences not allowed"));
        }
        token_active(&claims, idp.allowed_clock_skew(), max_exp, reuse_permitted)
            .map_err(|m| fail(&m))
    }

    /// `X509ClientAuthenticator.authenticateClient` over the request's TLS client certificate chain
    /// (`DefaultClientCertificateLookup`). `Err` is a runtime exception out of it (a configured subject DN the JDK cannot
    /// read, or a pattern it cannot compile): `handleClientAuthException`'s generic answer.
    fn x509(&mut self) -> Result<Status<'a>, Answer<'a>> {
        // A header provider (`--spi-x509cert-lookup--provider`): a `GeneralSecurityException` out of the lookup is
        // `attempted` before anything else is read; any other exception is the generic answer.
        let certificates = match crate::x509_lookup::current() {
            Some(Ok(chain)) => chain,
            Some(Err(crate::x509_lookup::Failure::Security(_))) => return Ok(Status::Attempted),
            Some(Err(crate::x509_lookup::Failure::Runtime(_))) => {
                return Err(error_response(
                    400,
                    "unauthorized_client",
                    "Unexpected error when authenticating client",
                ));
            }
            None => crate::tls::client_certificates(),
        };
        // The form's `client_id`, then the query's.
        let query_client_id = query_param(self.request, "client_id");
        let client_id = if is_form(self.request) {
            self.form_client_id().map(str::to_owned)
        } else {
            None
        }
        .or(query_client_id);
        let Some(client_id) = client_id else {
            return Ok(Status::Challenge(error_response(
                400,
                "invalid_client",
                "Missing client_id parameter",
            )));
        };
        let Some(client) = self.realm.any_client_by_client_id(&client_id) else {
            return Ok(Status::Failed(FlowError::ClientNotFound, None));
        };
        self.event.client(Some(&client_id));
        self.client = Some(client);
        if !client.enabled {
            return Ok(Status::Failed(FlowError::ClientDisabled, None));
        }
        // No client certificate: fall through to the rest of the flow.
        let Some(certificate) = certificates.first() else {
            return Ok(Status::Attempted);
        };
        let Some(expected) = client
            .attributes
            .get("x509.subjectdn")
            .filter(|dn| !dn.is_empty())
        else {
            warn_x509("x509.subjectdn is null or empty");
            return Ok(Status::Attempted);
        };
        let unexpected = || {
            error_response(
                400,
                "unauthorized_client",
                "Unexpected error when authenticating client",
            )
        };
        // Only the first certificate of the chain is matched. A subject the certificate parser rejects would have
        // failed the handshake on Keycloak.
        let subject = x509::subject(certificate).ok_or_else(unexpected)?;
        // `OIDCAdvancedConfigWrapper.getAllowRegexPatternComparison`: on unless the attribute says otherwise.
        let regex = client
            .attributes
            .get("x509.allow.regex.pattern.comparison")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"));
        let matched = if regex {
            // `Pattern.compile(dn).matcher(getSubjectDN().getName()).matches()`.
            let pattern = fancy_regex::Regex::new(&format!("\\A(?:{expected})\\z"))
                .map_err(|_| unexpected())?;
            // A certificate out of a header provider is BouncyCastle's (its `getSubjectDN().getName()`), the TLS chain's
            // the JDK's.
            let shown = if crate::x509_lookup::active() {
                x509::bc_display(&subject)
            } else {
                x509::display(&subject)
            };
            pattern.is_match(&shown).unwrap_or(false)
        } else {
            // RFC 8705 exact comparison of the RFC 2253 forms, with Keycloak's custom OID keywords on both sides.
            let expected = x509::parse(expected).ok_or_else(unexpected)?;
            x509::rfc2253(&expected) == x509::rfc2253(&subject)
        };
        Ok(if matched {
            Status::Success
        } else {
            Status::Attempted
        })
    }
}

/// `X509ClientAuthenticator`'s error log line.
fn warn_x509(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Error,
        category: "org.keycloak.authentication.authenticators.client.X509ClientAuthenticator",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!("[X509ClientCertificateAuthenticator:authenticate] {message}"),
    });
}

/// `AbstractBaseJWTValidator.validateTokenActive(allowedClockSkew, maxExp, reusePermitted)`: the failure's description.
pub(crate) fn token_active(
    claims: &Claims,
    skew: i64,
    max_exp: i64,
    reuse_permitted: bool,
) -> Result<(), String> {
    let now = crate::clock::seconds(now_millis());
    let Some(exp) = claims.exp else {
        return Err("Token exp claim is required".into());
    };
    let expired = exp != 0 && now > exp;
    let not_before = claims.nbf.is_none_or(|nbf| now + skew >= nbf);
    if expired || !not_before {
        return Err("Token is not active".into());
    }
    let mut lifespan = exp - now;
    match claims.iat {
        None => {
            if lifespan > max_exp {
                return Err(
                    "Token expiration is too far in the future and iat claim not present in token"
                        .into(),
                );
            }
        }
        Some(iat) => {
            if iat - skew > now {
                return Err("Token was issued in the future".into());
            }
            lifespan = lifespan.min(max_exp);
            if lifespan <= 0 {
                return Err("Token is not active".into());
            }
            if now > iat + max_exp {
                return Err("Token was issued too far in the past to be used now".into());
            }
        }
    }
    if !reuse_permitted {
        let Some(jti) = claims.jti.as_deref() else {
            return Err("Token jti claim is required".into());
        };
        if !single_use_put_if_absent(jti, now, lifespan) {
            warn_token_reuse(jti, claims.azp.as_deref());
            return Err("Token reuse detected".into());
        }
    }
    Ok(())
}

/// `validateTokenReuse`'s WARN: the token's `issuedFor` (`azp`), `null` when absent.
fn warn_token_reuse(jti: &str, issued_for: Option<&str>) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.authentication.authenticators.client.AbstractBaseJWTValidator",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!(
            "Token '{jti}' already used when for issuedFor '{}'.",
            issued_for.unwrap_or("null")
        ),
    });
}

/// `FederatedJWTClientAuthenticator`'s WARN for an exception out of the lookup or the provider.
fn warn_federated(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.authentication.authenticators.client.FederatedJWTClientAuthenticator",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!("Authentication failed: {message}"),
    });
}

/// `JWTClientAuthenticator.verifySignature`.
fn verify_client_jwt<'a>(
    realm_id: &str,
    client: &Client,
    jws: &Jws,
    alg: &str,
) -> Result<(), Option<Status<'a>>> {
    // A loader failure is an exception out of `getSignatureValidationKey`, caught as any other in `authenticateClient`.
    let key = client_jws::client_public_key(realm_id, client, jws.kid.as_deref(), Some(alg))
        .map_err(|message| {
            Some(Status::Failed(
                FlowError::InvalidClientCredentials,
                Some(error_response(
                    400,
                    "invalid_client",
                    &format!("Client authentication with signed JWT failed: {message}"),
                )),
            ))
        })?;
    let Some(key) = key else {
        return Err(Some(Status::Failed(
            FlowError::CredentialsSetupRequired,
            Some(error_response(
                400,
                "invalid_client",
                "Unable to load public key",
            )),
        )));
    };
    // `DEFAULT_VALIDATOR`, the provider lookup and the asymmetric check throw; a failed verification decodes to null.
    // Either way: "Signature on JWT token failed validation".
    let valid = !alg.eq_ignore_ascii_case("none")
        && client_jws::verifier_kind(alg) == Some(true)
        && client_jws::verify_asymmetric(&key, alg, jws);
    if !valid {
        return Err(Some(Status::Failed(
            FlowError::InvalidClientCredentials,
            Some(error_response(
                400,
                "invalid_client",
                "Client authentication with signed JWT failed: Signature on JWT token failed validation",
            )),
        )));
    }
    Ok(())
}

/// `JWTClientSecretAuthenticator.verifySignature`.
fn verify_client_secret_jwt<'a>(
    client: &Client,
    jws: &Jws,
    alg: &str,
) -> Result<(), Option<Status<'a>>> {
    let Some(secret) = client.secret.as_deref() else {
        return Err(Some(Status::Failed(
            FlowError::InvalidClientCredentials,
            None,
        )));
    };
    if secret_expired(client) {
        return Err(Some(Status::Failed(
            FlowError::InvalidClientCredentials,
            None,
        )));
    }
    let thrown = |message: &str| {
        Err(Some(Status::Failed(
            FlowError::InvalidClientCredentials,
            Some(error_response(
                400,
                "unauthorized_client",
                &format!("Client authentication with client secret signed JWT failed: {message}"),
            )),
        )))
    };
    if alg.eq_ignore_ascii_case("none") || client_jws::verifier_kind(alg) != Some(false) {
        return thrown("Signature on JWT token by client secret failed validation");
    }
    if client_jws::verify_hmac(secret, alg, jws) {
        return Ok(());
    }
    if rotated_secret(client).is_some_and(|r| client_jws::verify_hmac(r, alg, jws)) {
        return Ok(());
    }
    thrown("Signature on JWT token by client secret  failed validation")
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

/// `SingleUseObjectProvider.putIfAbsent(tokenId, lifespan)`: a node-local cache in Keycloak, a process-local map here.
fn single_use_put_if_absent(key: &str, now: i64, lifespan: i64) -> bool {
    static USED: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    let mut used = USED
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("single-use store");
    used.retain(|_, until| *until >= now);
    if used.contains_key(key) {
        return false;
    }
    used.insert(key.to_owned(), now + lifespan);
    true
}

/// `OIDCClientSecretConfigWrapper.isClientSecretExpired`: a positive expiration time that has passed.
fn secret_expired(client: &Client) -> bool {
    let now = crate::clock::seconds(now_millis());
    client
        .attribute("client.secret.expiration.time")
        .and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|t| t > 0 && t < now)
}

/// The rotated secret while it is usable: `hasRotatedSecret()` (secret and creation time set) and not
/// `isClientRotatedSecretExpired()` (which holds when no expiration time is set).
fn rotated_secret(client: &Client) -> Option<&str> {
    let blank = |name: &str| client.attribute(name).is_none_or(|v| v.trim().is_empty());
    if blank("client.secret.rotated") || blank("client.secret.rotated.creation.time") {
        return None;
    }
    let now = crate::clock::seconds(now_millis());
    let expiration = client
        .attribute("client.secret.rotated.expiration.time")
        .filter(|v| !v.trim().is_empty())?
        .parse::<i64>()
        .ok()?;
    if expiration < now {
        return None;
    }
    client.attribute("client.secret.rotated")
}

/// `OIDCClientSecretConfigWrapper.validateRotatedSecret`.
fn rotated_secret_matches(client: &Client, given: &str) -> bool {
    rotated_secret(client).is_some_and(|s| constant_eq(s, given))
}

/// The first value of a query parameter, decoded.
fn query_param(request: &Request, name: &str) -> Option<String> {
    let query = request.target.split_once('?')?.1;
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .find_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let decode = |s: &str| crate::realm::http::percent_decode(&s.replace('+', " "));
            (decode(k) == name).then(|| decode(v))
        })
}

fn constant_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// `BasicAuthHelper.RFC6749.parseHeader`: `None` when the header is not Basic; `Err` when URL decoding throws.
pub(super) fn parse_basic(header: &str) -> Option<Result<(String, String), ()>> {
    if header.len() < 5 || !header[..5].eq_ignore_ascii_case("basic") {
        return None;
    }
    let encoded: String = header
        .get(6..)
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
        .collect();
    let padded = format!("{encoded}{}", "=".repeat((4 - encoded.len() % 4) % 4));
    let decoded = String::from_utf8(crypto::b64_decode(&padded)?).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some(url_decode(user).and_then(|u| url_decode(pass).map(|p| (u, p))))
}

/// `URLDecoder.decode(s, UTF-8)`: `+` is a space; a malformed `%` sequence throws.
fn url_decode(s: &str) -> Result<String, ()> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = b.get(i + 1..i + 3).ok_or(())?;
                let v = u8::from_str_radix(std::str::from_utf8(hex).map_err(|_| ())?, 16)
                    .map_err(|_| ())?;
                out.push(v);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_header_parsing_follows_rfc6749() {
        // base64("conf:wr+ng%21")
        let h = format!("Basic {}", crypto::b64(b"conf:wr+ng%21"));
        assert_eq!(parse_basic(&h), Some(Ok(("conf".into(), "wr ng!".into()))));
        // base64("cli%ZZ:secret"): URLDecoder throws.
        assert_eq!(parse_basic("Basic Y2xpJVpaOnNlY3JldA=="), Some(Err(())));
        assert_eq!(parse_basic("Bearer abc"), None);
    }

    #[test]
    fn the_single_use_store_refuses_a_second_use_until_expiry() {
        let key = crypto::uuid_v4();
        assert!(single_use_put_if_absent(&key, 100, 10));
        assert!(!single_use_put_if_absent(&key, 105, 10));
        assert!(single_use_put_if_absent(&key, 111, 10));
    }
}
