//! `grant_type=password`: `ResourceOwnerPasswordCredentialsGrantType.process` with the realm's direct
//! grant flow, required action triggers, sessions and the token response.

use std::collections::HashMap;

use serde_json::{Value, json};

use super::cookies::{self, Cookies};
use super::event::{EventBuilder, details};
use super::jose;
use super::login_actions::required_actions;
use super::session::{self, NewSession};
use super::tokens::{self, Claims, Context, Target};
use super::{Answer, CorsMode, Params};
use crate::admin::attack_detection;
use crate::credential::{self, PasswordPolicy, StoredPassword};
use crate::crypto;
use crate::http1::{Request, Response};
use crate::json::{JMap, JValue, ObjectWriter};
use crate::realm::Realm;
use crate::realm::client_policies;
use crate::realm::model::{Client, Execution};
use crate::store::{self, Write};
use crate::users::{self, User};

pub(crate) mod x509;

const INVALID_CREDENTIALS: &str = "Invalid user credentials";

/// `Time.currentTimeMillis()`.
pub(super) fn now_millis() -> i64 {
    crate::clock::current_time_millis()
}

/// The outcome of the direct grant flow.
enum Flow {
    /// `walk` carries what the authenticators left on the authentication session.
    Success {
        user: User,
        completed: Vec<String>,
        walk: Walk,
    },
    Challenge(u16, &'static str, std::borrow::Cow<'static, str>),
    /// `context.failure(GENERIC_AUTHENTICATION_ERROR, challenge)`: the HTML error page of `user-session-limits`'s
    /// `Deny new session`.
    Page(Response),
    Unsupported,
}

fn challenge(status: u16, error: &'static str, description: &'static str) -> Flow {
    Flow::Challenge(status, error, description.into())
}

/// `KeycloakModelUtils.findUserByNameOrEmail`; `Ok(Err(()))` for two local users with the email, and
/// [`crate::users::UserError::Duplicate`] for the `ModelDuplicateException` of an `ldap` import. A caller
/// that does not catch the duplicate answers it as any other failure (`?` into its `String`).
pub(super) async fn find_user(
    realm: &Realm,
    username: &str,
) -> Result<Result<Option<User>, ()>, crate::users::UserError> {
    if realm.column_bool("login_with_email_allowed") && username.contains('@') {
        match crate::users::boxed(|| users::lookup_email(&realm.id, username)).await? {
            Ok(Some(u)) => return Ok(Ok(Some(u))),
            Ok(None) => {}
            Err(()) => return Ok(Err(())),
        }
    }
    if let Some(user) = crate::users::boxed(|| users::lookup_username(&realm.id, username)).await? {
        return Ok(Ok(Some(user)));
    }
    // `UserStorageManager.getUserByUsername` on a local miss asks the enabled user storage providers; a Kerberos
    // provider asks the KDC (`isUserAvailable`), and keyclaw answers as Keycloak does without a reachable one.
    if !crate::stack::debug_boxed(|| crate::admin::components::enabled_kerberos(realm))
        .await?
        .is_empty()
    {
        return Err(crate::admin::components::kerberos_failure(Some(username)).into());
    }
    Ok(Ok(None))
}

/// `UserCredentialManager.isValid` asks the user's enabled user storage provider first: Kerberos with
/// `allowPasswordAuthentication` checks a password against the KDC (`KerberosFederationProvider.isValid`,
/// `validPassword` with `KERBEROS_PRINCIPAL`) when the user has no local password, which throws without a KDC.
pub(super) async fn kerberos_password_check(realm: &Realm, user: &User) -> Result<(), String> {
    let Some(link) = user.federation_link.as_deref() else {
        return Ok(());
    };
    if user.password().is_some() {
        return Ok(());
    }
    let providers =
        crate::stack::debug_boxed(|| crate::admin::components::enabled_kerberos(realm)).await?;
    if providers
        .iter()
        .any(|p| p.id == link && p.allow_password_authentication)
    {
        let principal = user.first_attribute("KERBEROS_PRINCIPAL");
        return Err(crate::admin::components::kerberos_failure(
            principal.as_deref(),
        ));
    }
    Ok(())
}

/// `TimeBasedOTP.validateTOTP` with the credential's digits, period and algorithm and the realm's look-around window.
fn valid_totp(realm: &Realm, credential: &users::Credential, otp: &str) -> bool {
    let Ok(data) = serde_json::from_str::<Value>(&credential.credential_data) else {
        return false;
    };
    let Ok(secret) = serde_json::from_str::<Value>(&credential.secret_data) else {
        return false;
    };
    if data["subType"].as_str().unwrap_or("totp") != "totp" {
        // HOTP counters are not handled yet.
        return false;
    }
    let Some(value) = secret["value"].as_str() else {
        return false;
    };
    let key = match data["secretEncoding"].as_str() {
        None => value.as_bytes().to_vec(),
        Some("BASE32") => match base32_decode(value) {
            Some(k) => k,
            None => return false,
        },
        Some(_) => return false,
    };
    let digits = data["digits"].as_u64().unwrap_or(6) as u32;
    let period = data["period"].as_i64().filter(|p| *p > 0).unwrap_or(30);
    let algorithm = data["algorithm"].as_str().unwrap_or("HmacSHA1");
    let window = realm.column_i64("otp_policy_window").max(0);
    let interval = now_millis() / 1000 / period;
    for i in 0..=(window * 2) {
        let delta = (i + 1) / 2 * (1 - (i % 2) * 2);
        let counter = (interval + delta) as u64;
        if hotp(&key, counter, digits, algorithm).as_deref() == Some(otp) {
            return true;
        }
    }
    false
}

fn hotp(key: &[u8], counter: u64, digits: u32, algorithm: &str) -> Option<String> {
    use hmac::{Hmac, Mac};
    let msg = counter.to_be_bytes();
    let hash = match algorithm {
        "HmacSHA1" => {
            let mut m = Hmac::<sha1::Sha1>::new_from_slice(key).ok()?;
            m.update(&msg);
            m.finalize().into_bytes().to_vec()
        }
        "HmacSHA256" => jose::hmac_sha256(key, &msg),
        "HmacSHA512" => jose::hmac_sha512(key, &msg),
        _ => return None,
    };
    let offset = (hash[hash.len() - 1] & 0xf) as usize;
    let binary = ((u32::from(hash[offset]) & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let otp = binary % 10u32.pow(digits);
    Some(format!("{otp:0width$}", width = digits as usize))
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = 0u64;
    let mut n = 0;
    let mut out = Vec::new();
    for c in s.bytes().filter(|c| *c != b'=' && *c != b' ') {
        let v = ALPHABET.iter().position(|a| *a == c.to_ascii_uppercase())? as u64;
        bits = (bits << 5) | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    Some(out)
}

/// The password check of `direct-grant-validate-password` (`PasswordCredentialProvider.isValid`); a successful check
/// whose stored hash fails the policy check yields the rehash write.
pub(super) fn check_password(
    realm: &Realm,
    user: &User,
    password: Option<&str>,
) -> (bool, Option<Write>) {
    // `UserCredentialManager.validate`: traced, ERROR when the password is not valid.
    crate::tracing_provider::trace_span(
        "PasswordCredentialProvider",
        "isValid",
        || password_is_valid(realm, user, password),
        |(valid, _)| !valid,
    )
}

fn password_is_valid(realm: &Realm, user: &User, password: Option<&str>) -> (bool, Option<Write>) {
    let (Some(password), Some(stored)) = (password, user.password()) else {
        return (false, None);
    };
    let Some(parsed) = StoredPassword::parse(&stored.secret_data, &stored.credential_data) else {
        return (false, None);
    };
    let valid = credential::verify(password, &parsed);
    // `publishMetricIfEnabled` (`keycloak_credentials_password_hashing_validations_total`).
    crate::metrics::password_validation(
        &realm.name,
        &parsed,
        if valid { "valid" } else { "invalid" },
    );
    if !valid {
        return (false, None);
    }
    let policy = PasswordPolicy::parse(realm.column_str("password_policy"));
    if credential::policy_check(&policy, &parsed) {
        return (true, None);
    }
    let (secret, data) = credential::encode(&policy, password);
    (
        true,
        Some(Write::Update {
            table: "credential",
            key: vec![("id", json!(stored.id)), ("version", json!(stored.version))],
            set: vec![
                ("secret_data", json!(secret)),
                ("credential_data", json!(data)),
                ("version", json!(stored.version + 1)),
            ],
        }),
    )
}

/// `AuthenticatorUtils.dummyHash`: hashes a fixed password with the realm policy's provider (else the default) and the
/// policy's iterations, and throws the result away, so a login for a user that does not exist or may not log in costs
/// what a wrong password costs and the answer's timing does not tell which usernames exist. No metric is published
/// (`encodedCredential` publishes none).
pub(super) fn dummy_hash(realm: &Realm) {
    let policy = PasswordPolicy::parse(realm.column_str("password_policy"));
    let _ = credential::encode(&policy, "SlightlyLongerDummyPassword");
}

/// `UserCredentialManager.isValid` for a password: the user's storage provider first (a `user-password-map-arq`
/// component's map, `custom_storage::map_validates`), then the stored credential ([`check_password`]). A federated
/// user's stored credential lives in `fed_user_credential`, which keyclaw does not rehash.
pub(super) async fn validate_password(
    realm: &Realm,
    user: &User,
    password: Option<&str>,
) -> Result<(bool, Option<Write>), String> {
    // `UserCredentialManager.isValid`: a service-account user's credentials never validate, and nothing is hashed.
    if user.service_account_client_link.is_some() {
        return Ok((false, None));
    }
    if crate::stack::debug_boxed(|| crate::providers::custom_storage::map_validates(user, password))
        .await?
    {
        return Ok((true, None));
    }
    // An `ldap` component binds as the user's entry (`LDAPStorageProvider.validPassword`).
    if crate::stack::debug_boxed(|| crate::ldap::valid_password(realm, user, password)).await?
        == Some(true)
    {
        return Ok((true, None));
    }
    let (valid, rehash) = check_password(realm, user, password);
    if crate::providers::custom_storage::storage_id(&user.id).is_some() {
        return Ok((valid, None));
    }
    Ok((valid, rehash))
}

/// What the direct grant flow's authenticators leave on the authentication session.
#[derive(Default)]
struct Walk {
    /// `authenticationSession.addRequiredAction`: an authenticator's `setRequiredActions` (SETUP_REQUIRED).
    session_actions: bool,
    /// `authenticationSession.setClientNote`, in order (`set-client-note-authenticator`).
    client_notes: Vec<(String, String)>,
    /// The grant's authentication session (root id, tab), for an authenticator's error page.
    root_id: String,
    tab: Option<super::auth_session::AuthSession>,
    /// `context.setAuthenticationSelections`: the number of options of the execution running now (a form's try
    /// another way link).
    selections: usize,
    /// `AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME`, which `attachSession` names as the event's username
    /// instead of the user's own.
    attempted_username: Option<String>,
    /// `AuthenticationManager.PASSWORD_VALIDATED`: `direct-grant-validate-password` accepted the password.
    password_validated: bool,
}

impl Walk {
    /// The `USER_SESSION_PERSISTENT_STATE` client note (`SessionPersistenceState.fromString`) names `TRANSIENT`.
    fn transient(&self) -> bool {
        self.client_notes
            .iter()
            .rev()
            .find(|(k, _)| k == "USER_SESSION_PERSISTENT_STATE")
            .is_some_and(|(_, v)| v == "TRANSIENT")
    }
}

/// `AuthenticationFlowResolver.resolveDirectGrantFlow`: the client's `direct_grant` binding override
/// (`getAuthenticationFlowBindingOverride(DIRECT_GRANT_BINDING)`) when it names an existing flow, else (with the WARN
/// for an override whose flow is gone) the realm's direct grant flow.
async fn direct_grant_flow_for<'r>(
    realm: &'r Realm,
    client: &Client,
) -> Result<std::borrow::Cow<'r, [Execution]>, String> {
    let Some((_, flow_id)) = client
        .flow_bindings
        .iter()
        .find(|(binding, id)| binding == "direct_grant" && !id.is_empty())
    else {
        return Ok(std::borrow::Cow::Borrowed(&realm.direct_grant_flow));
    };
    let exists = !store::backend()
        .select(
            "authentication_flow",
            &[("id", json!(flow_id)), ("realm_id", json!(realm.id))],
        )
        .await?
        .is_empty();
    if exists {
        return Ok(std::borrow::Cow::Owned(
            crate::stack::debug_boxed(|| super::browser::flow_of(flow_id)).await?,
        ));
    }
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.models.utils.AuthenticationFlowResolver",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message: &format!(
            "Client {} has direct grant flow override, but this flow '{flow_id}' does not exist, fallback to direct grant flow",
            client.client_id
        ),
    });
    Ok(std::borrow::Cow::Borrowed(&realm.direct_grant_flow))
}

/// Runs the client's direct grant flow ([`direct_grant_flow_for`]) as `AuthenticationProcessor.authenticateOnly` does:
/// `DefaultAuthenticationFlow.processFlow` from the top ([`process_flow`]), then, without a challenge, the
/// `AuthenticationFlowException` of a flow that set no user (`UNKNOWN_USER`) or did not succeed.
/// `failed` gets the user a failed authenticator leaves for `AuthenticationProcessor.logFailure`.
#[allow(clippy::too_many_arguments)]
async fn run_flow(
    request: &Request,
    realm: &Realm,
    client: &Client,
    params: &Params,
    writes: &mut Vec<Write>,
    event: &mut EventBuilder,
    failed: &mut Option<String>,
    root_id: &str,
    tab: &super::auth_session::AuthSession,
) -> Result<Flow, String> {
    // `authSession.setAction(AUTHENTICATE)`; the grant gives no redirect URI, response type, mode or state.
    let mut page_tab = tab.clone();
    page_tab.action = "AUTHENTICATE".to_owned();
    page_tab.client_data = super::auth_session::client_data(None, None, None, None);
    let walk = Walk {
        root_id: root_id.to_owned(),
        tab: Some(page_tab),
        ..Walk::default()
    };
    let executions = crate::stack::debug_boxed(|| direct_grant_flow_for(realm, client)).await?;
    let mut cx = Cx {
        root: &executions,
        request,
        realm,
        client,
        params,
        writes,
        event,
        failed,
        walk,
        user: None,
        completed: Vec::new(),
        statuses: HashMap::new(),
    };
    let level = crate::stack::debug_boxed(|| process_flow(&mut cx, &executions)).await?;
    match level.ran {
        Ran::Response(flow) => return Ok(flow),
        Ran::Thrown(error) => return Err(flow_exception(error)),
        Ran::Null => {}
    }
    let Some(user) = cx.user else {
        return Err(flow_exception("UNKNOWN_USER"));
    };
    if !level.successful {
        // `new AuthenticationFlowException(getFlowExceptions())`: the caught alternatives' errors.
        return Err(flow_exception(
            level.caught.first().copied().unwrap_or("INTERNAL_ERROR"),
        ));
    }
    Ok(Flow::Success {
        user,
        completed: cx.completed,
        walk: cx.walk,
    })
}

/// An `AuthenticationFlowException` the direct grant does not catch: `KeycloakErrorHandler`'s 500.
fn flow_exception(error: &str) -> String {
    format!("org.keycloak.authentication.AuthenticationFlowException: {error}")
}

/// The state of one [`run_flow`]: `AuthenticationProcessor` and the authentication session the authenticators
/// change.
struct Cx<'c> {
    /// The flow's top level, for `AuthenticationSelectionResolver.getFlowIdOfTheHighestUsefulFlow`.
    root: &'c [Execution],
    request: &'c Request,
    realm: &'c Realm,
    client: &'c Client,
    params: &'c Params,
    writes: &'c mut Vec<Write>,
    event: &'c mut EventBuilder,
    failed: &'c mut Option<String>,
    walk: Walk,
    /// `authSession.getAuthenticatedUser`.
    user: Option<User>,
    /// `AuthenticatorUtils.updateCompletedExecutions`, in order.
    completed: Vec<String>,
    /// `authSession.getExecutionStatus`.
    statuses: HashMap<String, Status>,
}

/// `AuthenticationSessionModel.ExecutionStatus` (the ones the direct grant sets).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Success,
    Failed,
    Challenged,
    Attempted,
    SetupRequired,
}

impl Cx<'_> {
    /// `isProcessed`: success, attempted or setup required (disabled executions never reach it).
    fn processed(&self, e: &Execution) -> bool {
        matches!(
            self.statuses.get(&e.id),
            Some(Status::Success | Status::Attempted | Status::SetupRequired)
        )
    }

    /// `processor.isSuccessful(e) || isSetupRequired(e)`.
    fn passed(&self, e: &Execution) -> bool {
        matches!(
            self.statuses.get(&e.id),
            Some(Status::Success | Status::SetupRequired)
        )
    }
}

/// What `processSingleFlowExecutionModel` / `processFlow` return: `null`, a response, or a thrown
/// `AuthenticationFlowException` (its `AuthenticationFlowError`).
enum Ran {
    Null,
    Response(Flow),
    Thrown(&'static str),
}

/// One level's [`process_flow`]: what it returned, `isSuccessful`, and `getFlowExceptions` (the alternatives' caught
/// errors).
struct Level {
    ran: Ran,
    successful: bool,
    caught: Vec<&'static str>,
}

/// An execution that runs a sub-flow (`isAuthenticatorFlow`): one without an authenticator, or with executions of
/// its own.
fn is_flow(e: &Execution) -> bool {
    e.authenticator.is_none() || !e.children.is_empty()
}

/// `DefaultAuthenticationFlow.processFlow` of one level: the `REQUIRED` and `CONDITIONAL` executions in order
/// (conditions left out, a conditional sub-flow whose conditions do not hold removed), stopping at the first that
/// does not pass; the `ALTERNATIVE` ones only when no required execution is left, the first that passes being enough
/// and a thrown one caught (`ATTEMPTED`).
async fn process_flow(cx: &mut Cx<'_>, executions: &[Execution]) -> Result<Level, String> {
    let (required, alternatives) = fill_lists(executions);
    let mut required_successful = true;
    let mut required_left = false;
    for e in required {
        if e.requirement == 1 && !cx.processed(e) && subflow_disabled(cx, e) {
            continue;
        }
        required_left = true;
        let ran = Box::pin(process_single(cx, e)).await?;
        required_successful &= cx.passed(e);
        match ran {
            Ran::Null => {}
            ran => {
                return Ok(Level {
                    ran,
                    successful: false,
                    caught: Vec::new(),
                });
            }
        }
        if !required_successful {
            break;
        }
    }
    let mut caught = Vec::new();
    if !required_left {
        if alternatives.iter().any(|e| cx.passed(e)) {
            return Ok(Level {
                ran: Ran::Null,
                successful: true,
                caught,
            });
        }
        for e in alternatives {
            match Box::pin(process_single(cx, e)).await? {
                Ran::Null if cx.passed(e) => {
                    return Ok(Level {
                        ran: Ran::Null,
                        successful: true,
                        caught,
                    });
                }
                Ran::Null => {}
                Ran::Thrown(error) => {
                    caught.push(error);
                    cx.statuses.insert(e.id.clone(), Status::Attempted);
                }
                ran => {
                    return Ok(Level {
                        ran,
                        successful: false,
                        caught,
                    });
                }
            }
        }
    } else if required_successful {
        return Ok(Level {
            ran: Ran::Null,
            successful: true,
            caught,
        });
    }
    Ok(Level {
        ran: Ran::Null,
        successful: false,
        caught,
    })
}

/// `fillListsOfExecutions`: the `REQUIRED` and `CONDITIONAL` executions and the `ALTERNATIVE` ones of a level (conditions
/// and disabled executions left out); alternatives beside required ones are ignored, with upstream's WARN.
fn fill_lists(executions: &[Execution]) -> (Vec<&Execution>, Vec<&Execution>) {
    let enabled = executions
        .iter()
        .filter(|e| e.requirement != 3 && !is_condition(e));
    let required: Vec<&Execution> = enabled
        .clone()
        .filter(|e| matches!(e.requirement, 0 | 1))
        .collect();
    let mut alternatives: Vec<&Execution> = enabled.filter(|e| e.requirement == 2).collect();
    if !required.is_empty() && !alternatives.is_empty() {
        let ids: Vec<&str> = alternatives
            .iter()
            .map(|e| e.authenticator.as_deref().unwrap_or("null"))
            .collect();
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Warn,
            category: "org.keycloak.authentication.DefaultAuthenticationFlow",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 0,
            message: &format!(
                "REQUIRED and ALTERNATIVE elements at same level! Those alternative executions will be ignored: [{}]",
                ids.join(", ")
            ),
        });
        alternatives.clear();
    }
    (required, alternatives)
}

/// `isConditionalSubflowDisabled` of a `CONDITIONAL` execution: a sub-flow without a user, without conditions or with
/// one that does not hold ([`conditions_hold`]). A conditional authenticator (not a flow) is never disabled.
fn subflow_disabled(cx: &Cx<'_>, e: &Execution) -> bool {
    if !is_flow(e) {
        return false;
    }
    match &cx.user {
        Some(u) => {
            !e.children
                .iter()
                .any(|c| c.requirement != 3 && is_condition(c))
                || !conditions_hold(&e.children, u)
        }
        None => true,
    }
}

/// `processSingleFlowExecutionModel`: a sub-flow's [`process_flow`], or one authenticator after the factory's
/// `requiresUser` / `configuredFor` / setup checks ([`Traits`]).
async fn process_single(cx: &mut Cx<'_>, e: &Execution) -> Result<Ran, String> {
    if cx.processed(e) {
        return Ok(Ran::Null);
    }
    if is_flow(e) {
        // A sub-flow's caught alternatives are dropped: its parent only sees it unsuccessful.
        let level = Box::pin(process_flow(cx, &e.children)).await?;
        let status = match &level.ran {
            Ran::Null if level.successful => Status::Success,
            Ran::Null => Status::Failed,
            Ran::Response(_) => Status::Challenged,
            Ran::Thrown(_) => return Ok(level.ran),
        };
        cx.statuses.insert(e.id.clone(), status);
        return Ok(level.ran);
    }
    // `createAuthenticationSelectionList(model)` (called from a flow): the first option that is an authenticator not yet
    // processed runs in the execution's place; none of them: the execution is passed over.
    let chosen;
    let options = selection_list(cx, e);
    cx.walk.selections = options.len();
    let e = match options {
        options if options.is_empty() => e,
        options => match options
            .into_iter()
            .find(|o| !is_flow(o) && !cx.processed(o))
        {
            Some(option) => {
                chosen = option.clone();
                &chosen
            }
            None => return Ok(Ran::Null),
        },
    };
    let id = e.authenticator.as_deref().unwrap_or_default();
    let Some(traits) = traits(cx.realm, id) else {
        return Ok(Ran::Response(Flow::Unsupported));
    };
    match &cx.user {
        None if traits.requires_user => return Ok(Ran::Thrown("UNKNOWN_USER")),
        Some(u) if !configured_for(id, u) => {
            if traits.requires_user {
                if traits.setup_allowed && e.requirement == 0 && traits.required_actions_enabled {
                    // `setRequiredActions`: the authenticator's required action on the authentication session.
                    cx.statuses.insert(e.id.clone(), Status::SetupRequired);
                    cx.walk.session_actions = true;
                    return Ok(Ran::Null);
                }
                return Ok(Ran::Thrown("CREDENTIAL_SETUP_REQUIRED"));
            }
            if !traits.setup_allowed && traits.credential_validator {
                return Ok(Ran::Thrown("CREDENTIAL_SETUP_REQUIRED"));
            }
        }
        _ => {}
    }
    let step = crate::stack::debug_boxed(|| {
        authenticate(
            cx.request,
            cx.realm,
            cx.client,
            e,
            cx.params,
            &mut cx.user,
            cx.writes,
            cx.event,
            cx.failed,
            &mut cx.walk,
        )
    })
    .await?;
    Ok(match step {
        Step::Success => {
            cx.statuses.insert(e.id.clone(), Status::Success);
            cx.completed.push(e.id.clone());
            Ran::Null
        }
        Step::End(flow) => {
            cx.statuses.insert(e.id.clone(), Status::Challenged);
            Ran::Response(flow)
        }
        Step::Thrown(error) => {
            cx.statuses.insert(e.id.clone(), Status::Failed);
            Ran::Thrown(error)
        }
    })
}

/// What `DefaultAuthenticationFlow` asks an authenticator's factory before `authenticate`.
struct Traits {
    requires_user: bool,
    /// `isUserSetupAllowed`.
    setup_allowed: bool,
    /// `areRequiredActionsEnabled`.
    required_actions_enabled: bool,
    /// `instanceof CredentialValidator`.
    credential_validator: bool,
}

/// [`Traits`] of the authenticators [`authenticate`] runs; `None` for the others.
fn traits(realm: &Realm, id: &str) -> Option<Traits> {
    let plain = Traits {
        requires_user: false,
        setup_allowed: false,
        required_actions_enabled: true,
        credential_validator: false,
    };
    Some(match id {
        "direct-grant-validate-username"
        | "direct-grant-auth-x509-username"
        | "user-session-limits"
        | "deny-access-authenticator"
        | "auth-username-password-form" => plain,
        "set-client-note-authenticator" | "testsuite-username" | "testsuite-dummy-passthrough"
            if crate::providers::enabled(crate::providers::Known::TestsuiteProviders) =>
        {
            plain
        }
        "direct-grant-validate-password" => Traits {
            requires_user: true,
            ..plain
        },
        "direct-grant-validate-otp" => Traits {
            requires_user: true,
            credential_validator: true,
            ..plain
        },
        // `PasswordForm`: the user's password is configured, no setup.
        "auth-password-form" => Traits {
            requires_user: true,
            credential_validator: true,
            ..plain
        },
        // `OTPFormAuthenticator`: `CONFIGURE_TOTP` set up when the realm has it enabled.
        "auth-otp-form" => Traits {
            requires_user: true,
            setup_allowed: true,
            required_actions_enabled: realm
                .required_actions
                .iter()
                .any(|a| a.alias == "CONFIGURE_TOTP" && a.enabled),
            credential_validator: true,
        },
        id if id.starts_with("script-") => plain,
        _ => return None,
    })
}

/// `Authenticator.configuredFor` of the authenticators [`traits`] knows.
fn configured_for(id: &str, user: &User) -> bool {
    match id {
        "direct-grant-validate-otp" | "auth-otp-form" => user.otp().is_some(),
        "auth-password-form" => user.password().is_some(),
        _ => true,
    }
}

/// `CredentialValidator.getType` of the credential based authenticators the direct grant runs ([`Traits`]'s
/// `credential_validator`).
fn credential_type(e: &Execution) -> Option<&'static str> {
    match e.authenticator.as_deref()? {
        "direct-grant-validate-otp" | "auth-otp-form" => Some("otp"),
        "auth-password-form" => Some("password"),
        _ => None,
    }
}

/// The sub-flow executions from the top of `flow` down to the one holding `id` (outermost first), and the execution.
fn path<'f>(flow: &'f [Execution], id: &str) -> Option<(Vec<&'f Execution>, &'f Execution)> {
    for e in flow {
        if e.id == id {
            return Some((Vec::new(), e));
        }
        if let Some((mut above, found)) = path(&e.children, id) {
            above.insert(0, e);
            return Some((above, found));
        }
    }
    None
}

/// `AuthenticationSelectionResolver.getFlowIdOfTheHighestUsefulFlow`: the executions of the flow whose options count,
/// `None` for the execution on its own. An alternative counts its parent flow; a required or conditional execution its
/// own sub-flow, and its parent when it is the parent's first execution; climbing stops at the top-level flow.
fn highest_useful_flow<'f>(flow: &'f [Execution], e: &Execution) -> Option<&'f [Execution]> {
    let (above, mut x) = path(flow, &e.id)?;
    let mut level = above.len();
    let mut found: Option<&'f [Execution]> = None;
    loop {
        let parent: &'f [Execution] = if level == 0 {
            flow
        } else {
            &above[level - 1].children
        };
        match x.requirement {
            2 => found = Some(parent),
            0 | 1 => {
                if is_flow(x) {
                    found = Some(&x.children);
                }
                if parent.iter().position(|p| p.id == x.id) != Some(0) {
                    return found;
                }
                found = Some(parent);
            }
            _ => return found,
        }
        if level == 0 {
            return found;
        }
        level -= 1;
        x = above[level];
    }
}

/// What `addSimpleAuthenticationExecution` / `addAllExecutionsFromSubflow` collect: `typeAuthExecMap` (a later
/// execution of a type replaces an earlier one) and `nonCredentialExecutions`.
#[derive(Default)]
struct Options<'f> {
    by_type: Vec<(&'static str, &'f Execution)>,
    other: Vec<&'f Execution>,
}

impl<'f> Options<'f> {
    /// `addSimpleAuthenticationExecution`.
    fn add_simple(&mut self, cx: &Cx<'_>, e: &'f Execution) {
        if cx.processed(e) {
            return;
        }
        match credential_type(e) {
            Some(kind) => match self.by_type.iter_mut().find(|(k, _)| *k == kind) {
                Some(slot) => slot.1 = e,
                None => self.by_type.push((kind, e)),
            },
            None => self.other.push(e),
        }
    }

    /// `addAllExecutionsFromSubflow`: the level's first required execution (a conditional one only when its sub-flow is
    /// enabled), sub-flows recursively, else every alternative not yet processed.
    fn add_all(&mut self, cx: &Cx<'_>, executions: &'f [Execution]) -> bool {
        let (required, alternatives) = fill_lists(executions);
        if !required.is_empty() {
            let Some(first) = required
                .into_iter()
                .find(|x| x.requirement == 0 || !subflow_disabled(cx, x))
            else {
                return false;
            };
            if cx.processed(first) {
                return false;
            }
            if is_flow(first) {
                return self.add_all(cx, &first.children);
            }
            self.add_simple(cx, first);
            return true;
        }
        let mut any = false;
        for x in alternatives {
            if cx.processed(x) {
                continue;
            }
            if is_flow(x) {
                any |= self.add_all(cx, &x.children);
            } else {
                self.add_simple(cx, x);
                any = true;
            }
        }
        any
    }
}

/// `AuthenticationSelectionResolver.createAuthenticationSelectionList(model)` over the direct grant's flow: with a user,
/// the credential based options in the order of the user's stored credentials (`getStoredCredentialsStream`, by
/// priority) before the others; without one the others (no credential based authenticator the direct grant runs
/// works without a user). User storage credential types (`getConfiguredUserStorageCredentialTypesStream`) are not
/// consulted.
fn selection_list<'f>(cx: &Cx<'f>, e: &Execution) -> Vec<&'f Execution> {
    let root = cx.root;
    let mut options = Options::default();
    match highest_useful_flow(root, e) {
        None => match path(root, &e.id) {
            Some((_, found)) => options.add_simple(cx, found),
            None => return Vec::new(),
        },
        Some(executions) => {
            options.add_all(cx, executions);
        }
    }
    let mut list: Vec<&'f Execution> = Vec::new();
    if let Some(user) = &cx.user {
        for credential in &user.credentials {
            if let Some((_, x)) = options.by_type.iter().find(|(k, _)| *k == credential.kind)
                && !list.iter().any(|l| l.id == x.id)
            {
                list.push(x);
            }
        }
    }
    list.extend(options.other);
    list
}

/// One execution's result in [`process_single`].
enum Step {
    /// `context.success()`: the execution counts as completed (`authenticators-completed`).
    Success,
    /// The flow ends with this outcome (a challenge or a failure with a challenge).
    End(Flow),
    /// `context.failure(error)` without a challenge: `AuthenticationFlowException(error)`.
    Thrown(&'static str),
}

fn is_condition(e: &Execution) -> bool {
    e.authenticator
        .as_deref()
        .is_some_and(|a| a.starts_with("conditional-"))
}

/// `conditional-user-configured`: every required or alternative authenticator of the sub-flow is configured for the
/// user.
fn conditions_hold(children: &[Execution], user: &User) -> bool {
    children
        .iter()
        .filter(|c| is_condition(c))
        .all(|c| match c.authenticator.as_deref() {
            Some("conditional-user-configured") => children
                .iter()
                .filter(|e| !is_condition(e) && matches!(e.requirement, 0 | 2))
                .all(|e| match e.authenticator.as_deref() {
                    Some("direct-grant-validate-password") => user.password().is_some(),
                    Some("direct-grant-validate-username") => true,
                    Some(
                        id @ ("direct-grant-validate-otp" | "auth-otp-form" | "auth-password-form"),
                    ) => configured_for(id, user),
                    _ => false,
                }),
            _ => false,
        })
}

/// `UserStorageManager.validateFederatedUser`: a user of a disabled user storage provider is
/// `ReadOnlyUserModelDelegate(user, false)`, never enabled.
async fn federated_disabled(realm: &Realm, user: &User) -> Result<bool, String> {
    crate::stack::debug_boxed(|| crate::admin::users::read_only(realm, user)).await
}

/// The test providers' static `PassThroughAuthenticator.username`: the process's, shared by every
/// realm; `None` is its initial value `test-user@localhost`. `/testing/update-pass-through-auth-state` sets it
/// (`crate::providers::testsuite`).
static PASSTHROUGH_USERNAME: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// `PassThroughAuthenticator.username`.
pub fn passthrough_username() -> String {
    let name = PASSTHROUGH_USERNAME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    name.as_deref().unwrap_or("test-user@localhost").to_owned()
}

/// The test providers' JAR is deployed (`crate::providers::Known::TestsuiteProviders`): their authenticators exist.
/// For the client flow's pass-through authenticator (`super::client_auth`), so the layering count stays put.
pub(crate) fn test_providers_deployed() -> bool {
    crate::providers::enabled(crate::providers::Known::TestsuiteProviders)
}

/// `PassThroughAuthenticator.username = username`.
pub fn set_passthrough_username(username: String) {
    *PASSTHROUGH_USERNAME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(username);
}

/// One authenticator ([`Step`]). The authenticators record on `event` what `ValidateUsername`,
/// `ValidatePassword` and `ValidateOTP` record.
#[allow(clippy::too_many_arguments)]
async fn authenticate(
    request: &Request,
    realm: &Realm,
    client: &Client,
    execution: &Execution,
    params: &Params,
    user: &mut Option<User>,
    writes: &mut Vec<Write>,
    event: &mut EventBuilder,
    failed: &mut Option<String>,
    walk: &mut Walk,
) -> Result<Step, String> {
    match execution.authenticator.as_deref() {
        Some("direct-grant-validate-username") => {
            let Some(username) = params.first("username") else {
                event.error("user_not_found");
                return Ok(Step::End(challenge(
                    401,
                    "invalid_request",
                    "Missing parameter: username",
                )));
            };
            event.detail(details::USERNAME, Some(username));
            walk.attempted_username = Some(username.to_owned());
            // `ValidateUsername`'s `catch (ModelDuplicateException)`: two local users with the email, or an `ldap`
            // import's duplicate (logged as `modelDuplicateException`).
            let found = match crate::stack::debug_boxed(|| find_user(realm, username)).await {
                Ok(Ok(u)) => u,
                Ok(Err(())) => {
                    return Ok(Step::End(challenge(
                        401,
                        "invalid_request",
                        INVALID_CREDENTIALS,
                    )));
                }
                Err(crate::users::UserError::Duplicate(d)) => {
                    crate::ldap::log_model_duplicate(&d);
                    return Ok(Step::End(challenge(
                        401,
                        "invalid_request",
                        INVALID_CREDENTIALS,
                    )));
                }
                Err(crate::users::UserError::Failed(e)) => return Err(e),
            };
            let Some(mut found) = found else {
                dummy_hash(realm);
                event.error("user_not_found");
                return Ok(Step::End(challenge(
                    401,
                    "invalid_grant",
                    INVALID_CREDENTIALS,
                )));
            };
            // `UserStorageManager.validateFederatedUser`: a user of a disabled user storage provider is
            // `ReadOnlyUserModelDelegate(user, false)`, never enabled.
            if crate::stack::debug_boxed(|| federated_disabled(realm, &found)).await? {
                found.enabled = false;
            }
            if found.service_account_client_link.is_some() {
                dummy_hash(realm);
                *failed = Some(found.id.clone());
                event.detail(details::REASON, Some("User is a service account"));
                event.error("invalid_user");
                return Ok(Step::End(challenge(
                    401,
                    "invalid_grant",
                    INVALID_CREDENTIALS,
                )));
            }
            if let Some(error) = attack_detection::disabled_error(realm, &found) {
                // `getDisabledByBruteForceEventError`, a forced challenge: no failure is counted.
                dummy_hash(realm);
                event.user(Some(&found.id));
                event.error(error);
                return Ok(Step::End(challenge(
                    401,
                    "invalid_grant",
                    INVALID_CREDENTIALS,
                )));
            }
            if !found.enabled {
                event.user(Some(&found.id));
                event.error("user_disabled");
                return Ok(Step::End(challenge(
                    400,
                    "invalid_grant",
                    "Account disabled",
                )));
            }
            *user = Some(found);
            Ok(Step::Success)
        }
        Some("direct-grant-validate-password") => {
            let Some(u) = user.as_ref() else {
                return Ok(Step::End(Flow::Unsupported));
            };
            crate::stack::debug_boxed(|| kerberos_password_check(realm, u)).await?;
            let (valid, rehash) =
                crate::stack::debug_boxed(|| validate_password(realm, u, params.first("password")))
                    .await?;
            if !valid {
                *failed = Some(u.id.clone());
                event.user(Some(&u.id));
                event.error("invalid_user_credentials");
                return Ok(Step::End(challenge(
                    401,
                    "invalid_grant",
                    INVALID_CREDENTIALS,
                )));
            }
            writes.extend(rehash);
            walk.password_validated = true;
            Ok(Step::Success)
        }
        Some("direct-grant-validate-otp") => {
            let Some(u) = user.as_ref() else {
                return Ok(Step::End(Flow::Unsupported));
            };
            // `requiresUser` and `configuredFor` were checked by [`process_single`].
            let Some(credential) = u.otp() else {
                return Ok(Step::Thrown("CREDENTIAL_SETUP_REQUIRED"));
            };
            let otp = params.first("otp").or(params.first("totp"));
            match otp {
                Some(otp) if valid_totp(realm, credential, otp) => Ok(Step::Success),
                _ => {
                    *failed = Some(u.id.clone());
                    event.user(Some(&u.id));
                    event.error("invalid_user_credentials");
                    Ok(Step::End(challenge(
                        401,
                        "invalid_grant",
                        INVALID_CREDENTIALS,
                    )))
                }
            }
        }
        // `UserSessionLimitsAuthenticator` (`requiresUser` is false: without a user it succeeds). The
        // authenticator is `login_actions::session_limits`, shared with the browser and reset-credentials flows.
        Some("user-session-limits") => {
            let Some(u) = user.as_ref() else {
                return Ok(Step::Success);
            };
            let configs =
                crate::stack::debug_boxed(|| super::browser::execution_configs(realm)).await?;
            let Some(config) = configs.get(&execution.id).filter(|c| !c.is_empty()) else {
                return Ok(Step::End(Flow::Unsupported));
            };
            // `authenticateIdentityCookie`: the request's SSO cookie, if it carries one.
            let mut cookies = Cookies::new(request, realm);
            let sso = crate::stack::debug_boxed(|| {
                super::identity::authenticate(request, realm, &mut cookies)
            })
            .await?;
            let (outcome, denials) = crate::stack::debug_boxed(|| {
                super::login_actions::session_limits::authenticate_counted(
                    request,
                    realm,
                    &client.id,
                    &u.id,
                    config,
                    sso.as_ref().map(|sso| sso.session.id.as_str()),
                    event,
                )
            })
            .await?;
            match outcome {
                super::login_actions::session_limits::Outcome::Passed => Ok(Step::Success),
                super::login_actions::session_limits::Outcome::Denied(message) => {
                    // One `context.getEvent().error(GENERIC_AUTHENTICATION_ERROR)` per `handleLimitExceeded` denial
                    // (2 for a realm limit, 1 for a client limit); the flow's failure adds none.
                    for _ in 0..denials {
                        event.error("generic_authentication_error");
                    }
                    *failed = Some(u.id.clone());
                    Ok(Step::End(Flow::Page(
                        crate::stack::debug_boxed(|| {
                            error_page(request, realm, client, walk, Some(u), 403, &message)
                        })
                        .await,
                    )))
                }
            }
        }
        // The form authenticators challenge with their page, which the grant answers as it is (`authenticateOnly`'s
        // challenge): `OTPFormAuthenticator` (a user without OTP was set up or refused by [`process_single`]),
        // `UsernamePasswordForm`, `PasswordForm`.
        Some(id @ ("auth-otp-form" | "auth-username-password-form" | "auth-password-form")) => {
            let form = match id {
                "auth-otp-form" => super::browser::Form::Otp,
                "auth-password-form" => super::browser::Form::Password,
                _ => super::browser::Form::UsernamePassword,
            };
            Ok(Step::End(Flow::Page(
                crate::stack::debug_boxed(|| {
                    form_challenge(
                        request,
                        realm,
                        client,
                        execution,
                        params,
                        walk,
                        user.as_ref(),
                        form,
                    )
                })
                .await,
            )))
        }
        // `DenyAccessAuthenticator`: `context.failure(ACCESS_DENIED, createErrorPage(UNAUTHORIZED))` with the configured
        // `denyErrorMessage` or `access-denied`.
        Some("deny-access-authenticator") => {
            event.error("access_denied");
            if let Some(u) = user.as_ref() {
                *failed = Some(u.id.clone());
            }
            let configs =
                crate::stack::debug_boxed(|| super::browser::execution_configs(realm)).await?;
            let message = configs
                .get(&execution.id)
                .and_then(|c| c.get("denyErrorMessage"))
                .filter(|m| !m.is_empty())
                .cloned()
                .unwrap_or_else(|| "access-denied".to_owned());
            Ok(Step::End(Flow::Page(
                crate::stack::debug_boxed(|| {
                    error_page(request, realm, client, walk, user.as_ref(), 401, &message)
                })
                .await,
            )))
        }
        // The test providers' `SetClientNoteAuthenticator` (`set-client-note-authenticator`): every `note-<key>` form
        // parameter becomes the authentication session's client note `<key>`.
        Some("set-client-note-authenticator")
            if crate::providers::enabled(crate::providers::Known::TestsuiteProviders) =>
        {
            for (name, value) in &params.0 {
                // `inputData.getFirst(paramName)` once per distinct name.
                if let Some(key) = name.strip_prefix("note-")
                    && !walk.client_notes.iter().any(|(k, _)| k == key)
                {
                    walk.client_notes.push((key.to_owned(), value.clone()));
                }
            }
            Ok(Step::Success)
        }
        // The test providers' `UsernameOnlyAuthenticator` (`testsuite-username`): the `username` form parameter's user
        // (`findUserByNameOrEmail`), else `context.failure(UNKNOWN_USER)`.
        Some("testsuite-username")
            if crate::providers::enabled(crate::providers::Known::TestsuiteProviders) =>
        {
            let found = match params.first("username") {
                Some(username) => crate::stack::debug_boxed(|| find_user(realm, username))
                    .await?
                    .ok()
                    .flatten(),
                None => None,
            };
            match found {
                Some(found) => {
                    *user = Some(found);
                    Ok(Step::Success)
                }
                // `context.failure(UNKNOWN_USER)` without a challenge: `AuthenticationFlowException`.
                None => Ok(Step::Thrown("UNKNOWN_USER")),
            }
        }
        Some("direct-grant-auth-x509-username") => {
            crate::stack::debug_boxed(|| {
                x509::authenticate(realm, execution, user, event, &mut walk.attempted_username)
            })
            .await
        }
        // The test providers' `PassThroughAuthenticator` (`testsuite-dummy-passthrough`): the user its static
        // `username` names ([`passthrough_username`], `findUserByNameOrEmail`)
        // whatever the request says, else `context.failure(UNKNOWN_USER)`.
        Some("testsuite-dummy-passthrough")
            if crate::providers::enabled(crate::providers::Known::TestsuiteProviders) =>
        {
            let username = passthrough_username();
            match crate::stack::debug_boxed(|| find_user(realm, &username))
                .await?
                .ok()
                .flatten()
            {
                Some(found) => {
                    *user = Some(found);
                    Ok(Step::Success)
                }
                None => Ok(Step::Thrown("UNKNOWN_USER")),
            }
        }
        // A deployed script authenticator (`DeployedScriptAuthenticatorFactory`, preview feature `scripts`): its
        // `authenticate(context)` runs on the script runtime.
        Some(id) if id.starts_with("script-") => {
            let Some(script) =
                crate::providers::scripts::find(crate::providers::scripts::Kind::Authenticator, id)
                    .filter(|_| crate::realm::features::enabled("scripts"))
            else {
                return Ok(Step::End(Flow::Unsupported));
            };
            let session = crate::scripts::Model::new()
                .nested(
                    "realm",
                    crate::scripts::Model::new()
                        .string("name", Some(&realm.name))
                        .string("id", Some(&realm.id)),
                )
                .nested(
                    "client",
                    crate::scripts::Model::new()
                        .string("clientId", Some(&client.client_id))
                        .string("id", Some(&client.id)),
                )
                .string(
                    "protocol",
                    Some(client.protocol.as_deref().unwrap_or("openid-connect")),
                );
            let mut bindings = vec![
                (
                    "script",
                    crate::scripts::Model::new()
                        .string("name", Some(&script.name))
                        .string("description", script.description.as_deref()),
                ),
                ("authenticationSession", session),
                (
                    "realm",
                    crate::scripts::Model::new()
                        .string("name", Some(&realm.name))
                        .string("id", Some(&realm.id)),
                ),
            ];
            if let Some(u) = user.as_ref() {
                bindings.push((
                    "user",
                    crate::scripts::Model::new()
                        .string("username", Some(&u.username))
                        .string("id", Some(&u.id)),
                ));
            }
            let outcome =
                crate::scripts::invoke_authenticator(&script.code, "authenticate", &bindings);
            // `context.failure(<error>)` of an error the flow does not answer (everything but the challenge
            // errors) is `AuthenticationFlowException`, and so is a script that throws (`INTERNAL_ERROR`): the
            // oracle answers 500 `unknown_error` for both.
            match outcome {
                Ok(crate::scripts::FlowOutcome::Success) => Ok(Step::Success),
                Ok(crate::scripts::FlowOutcome::Failure(_)) => {
                    Err("AuthenticationFlowException".into())
                }
                Ok(crate::scripts::FlowOutcome::Undecided) => Ok(Step::End(Flow::Unsupported)),
                Err(e) => Err(format!(
                    "Could not execute script '{}' problem was: {e}",
                    script.name
                )),
            }
        }
        _ => Ok(Step::End(Flow::Unsupported)),
    }
}

/// An authenticator's `context.form().setError(message).createErrorPage(status)` in the direct grant flow
/// (`FreeMarkerLoginFormsProvider.createErrorPage`): for a JSON request (`resources::is_json_request`) the
/// `OAuth2ErrorRepresentation` whose `error` is the formatted message (the login theme's bundle in the locale
/// `resolveLocale(user)` picks), else the login theme's error page.
async fn error_page(
    request: &Request,
    realm: &Realm,
    client: &Client,
    walk: &Walk,
    user: Option<&User>,
    status: u16,
    message: &str,
) -> Response {
    if !crate::theme::resources::is_json_request(request) {
        // `createErrorPage` with the grant's authentication session: its tab (action `AUTHENTICATE`, empty client data)
        // and the root's session checker.
        if let Some(tab) = &walk.tab {
            return crate::stack::debug_boxed(|| {
                super::browser::tab_error_page(
                    request,
                    realm,
                    client,
                    &walk.root_id,
                    tab,
                    super::browser::Headers::default(),
                    false,
                    status,
                    message,
                    &[],
                )
            })
            .await;
        }
        return crate::theme::resources::error_page_with(
            realm,
            request,
            Some(client),
            status,
            message,
            &[],
        );
    }
    let mut forms =
        crate::theme::login_forms::LoginForms::new(crate::theme::login_forms::RealmView::of(realm));
    if let Ok(texts) =
        crate::stack::debug_boxed(|| crate::email::templates::localization_texts(&realm.id)).await
    {
        forms.realm.localization_texts = texts;
    }
    forms.locale_inputs = crate::theme::messages::locale::LocaleInputs {
        user_attribute: user.and_then(|u| u.first_attribute("locale")),
        cookie: super::identity::request_cookie(request, cookies::LOCALE),
        accept_language: request.header("Accept-Language").map(str::to_owned),
        ..Default::default()
    };
    let body = crate::theme::resources::json_error_body(&forms, message, &[]);
    // The token endpoint adds `Cache-Control` and `Pragma` ahead of these (`respond`).
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    crate::realm::http::security_headers(r, Some(realm), true).body(body)
}

/// `AuthenticationManager.evaluateRequiredActionTriggers` of the direct grant: the browser login's one evaluation
/// ([`required_actions::evaluate_triggers`]) on a tab state of its own, with the `PASSWORD_VALIDATED` note
/// `direct-grant-validate-password` sets. Returns whether the auth session gained a required action; user changes
/// are stored by the evaluation, cookies go to `cookies`.
async fn evaluate_required_actions(
    realm: &Realm,
    client: &Client,
    scope: Option<&str>,
    password_validated: bool,
    user: &mut User,
    cookies: &mut Cookies<'_>,
) -> Result<bool, String> {
    let mut state = required_actions::TabState::default();
    if password_validated {
        state.set_note(required_actions::PASSWORD_VALIDATED, "true");
    }
    let scopes = crate::user_profile::form::requested_scope_names(realm, client, scope);
    crate::main_plane::boxed(|| {
        required_actions::evaluate_triggers(realm, user, &mut state, &[], scopes)
    })
    .await?;
    // `UpdateUserLocaleAction.evaluateTriggers`: no `USER_REQUEST_LOCALE` note in a direct grant, so the user's
    // `locale` attribute, whatever the realm supports, or an expired cookie.
    if realm
        .required_actions
        .iter()
        .any(|p| p.enabled && p.provider_id == "update_user_locale")
    {
        match user.first_attribute("locale") {
            Some(locale) => cookies.set(cookies::LOCALE, &locale),
            None => cookies.expire(cookies::LOCALE),
        }
    }
    Ok(!state.required_actions.is_empty())
}

/// `ResourceOwnerPasswordCredentialsGrantType.process`.
pub async fn grant<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Answer<'a> {
    match crate::stack::debug_boxed(|| process(request, realm, client, params, event)).await {
        Ok(answer) => answer,
        Err(e) => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Error,
                category: "org.keycloak.services.error.KeycloakErrorHandler",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 1,
                message: &format!("Uncaught server error: {e}"),
            });
            Answer::error(
                500,
                "unknown_error",
                "For more on this error consult the server log.",
                CorsMode::None,
            )
        }
    }
}

async fn process<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
) -> Result<Answer<'a>, String> {
    let cors = CorsMode::Client(client);
    event.detail(details::AUTH_METHOD, Some("oauth_credentials"));
    if !client.direct_access_grants_enabled {
        let description = "Client not allowed for direct access grants";
        event.detail(details::REASON, Some(description));
        event.error("not_allowed");
        return Ok(Answer::error(400, "unauthorized_client", description, cors));
    }
    if client.consent_required {
        let description = "Client requires user consent";
        event.detail(details::REASON, Some(description));
        event.error("consent_denied");
        return Ok(Answer::error(400, "invalid_client", description, cors));
    }
    // `triggerOnEvent(new ResourceOwnerPasswordCredentialsContext(formParams))`.
    let facts = client_policies::ClientFacts::of(realm, client);
    let mut trigger = client_policies::Trigger::new(
        client_policies::Event::ResourceOwnerPasswordCredentialsRequest,
    );
    trigger.client = Some(&facts);
    let lightweight = match client_policies::run(realm, &mut trigger) {
        Ok(outcome) => outcome.lightweight,
        Err(client_policies::Refusal::Runtime(m)) => return Err(m),
        Err(client_policies::Refusal::Policy { error, detail }) => {
            return Ok(client_policy_error(event, &error, &detail, cors));
        }
    };
    let scope = params.first("scope");
    // `getRequestedScopes`: the dynamic-scope parser runs before the validation and may throw (a 500).
    if let Some(m) = tokens::scope_regexp_failure(realm, client, scope) {
        return Err(format!("java.util.regex.PatternSyntaxException: {m}"));
    }
    if !crate::stack::debug_boxed(|| super::organization::is_valid_scope(realm, client, scope))
        .await?
    {
        let description = format!("Invalid scopes: {}", scope.unwrap_or_default());
        event.detail(details::REASON, Some(&description));
        event.error("invalid_request");
        return Ok(Answer::error(400, "invalid_scope", &description, cors));
    }

    // `createAuthenticationSession(realm, false)` and its one tab: "Resource Owner Password Credentials Grant" is
    // single-request scoped authentication, so the session is removed however the request ends (upstream on a
    // challenge, on missing required actions and, through `attachAuthenticationSession`, on success). Its root id is
    // the user session's (`attachSession`). Nothing reads the tab's protocol, action and `iss`/`scope` notes here.
    let mut root = super::auth_session::create_root(realm);
    let tab = super::auth_session::create_tab(&mut root, &client.id, &client.client_id);
    event.auth_session(&root.id, &tab.tab_id);
    let answer = crate::stack::debug_boxed(|| {
        authenticate_and_issue(
            request,
            realm,
            client,
            params,
            event,
            lightweight,
            scope,
            &root.id,
            &tab,
        )
    })
    .await;
    super::auth_session::remove_tab(&root.id, &tab.tab_id);
    answer
}

/// The rest of [`process`] once the authentication session exists: `authenticateOnly`, the required action triggers
/// and `attachSession` with the user session `session_id`.
#[allow(clippy::too_many_arguments)]
async fn authenticate_and_issue<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    params: &Params,
    event: &mut EventBuilder,
    lightweight: bool,
    scope: Option<&str>,
    session_id: &str,
    tab: &super::auth_session::AuthSession,
) -> Result<Answer<'a>, String> {
    let cors = CorsMode::Client(client);
    // `AuthenticationProcessor.authenticateOnly`: the client and the authentication session's protocol.
    event
        .client(Some(&client.client_id))
        .detail(details::AUTH_METHOD, Some("openid-connect"));
    let mut writes = Vec::new();
    let mut failed = None;
    let flow = crate::stack::debug_boxed(|| {
        run_flow(
            request,
            realm,
            client,
            params,
            &mut writes,
            event,
            &mut failed,
            session_id,
            tab,
        )
    })
    .await?;
    if let Some(user_id) = &failed {
        // `AuthenticationProcessor.logFailure`: the executor counts the failure after the request's events are
        // stored, so the grant's `LOGIN_ERROR` precedes the lockout event it causes.
        crate::stack::debug_boxed(|| {
            attack_detection::failed_login_after(realm, request, user_id, event)
        })
        .await?;
    }
    let (mut user, completed, walk) = match flow {
        Flow::Success {
            user,
            completed,
            walk,
        } => (user, completed, walk),
        Flow::Challenge(status, error, description) => {
            return Ok(Answer::error(status, error, &description, cors));
        }
        Flow::Page(page) => return Ok(Answer::page(page)),
        Flow::Unsupported => return Err("unsupported direct grant flow".into()),
    };
    // The password rehash runs in its own transaction after this one.
    let rehash: Vec<Write> = std::mem::take(&mut writes);

    let mut cookies = Cookies::new(request, realm);
    let session_actions = crate::stack::debug_boxed(|| {
        evaluate_required_actions(
            realm,
            client,
            params.first("scope"),
            walk.password_validated,
            &mut user,
            &mut cookies,
        )
    })
    .await?;
    if !user.required_actions.is_empty() || session_actions || walk.session_actions {
        crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
        crate::stack::debug_boxed(|| store::backend().execute(&rehash)).await?;
        let description = "Account is not fully set up";
        event.detail(details::REASON, Some(description));
        event.error("resolve_required_actions");
        // `CorsErrorResponseException`: the request's transaction rolls back; the error was sent in a transaction of
        // its own and reaches every listener (the `email` one sends nothing: the event has no user yet).
        event.rollback();
        let mut answer = Answer::error(400, "invalid_grant", description, cors);
        answer.cookies = cookies.into_headers();
        return Ok(answer);
    }
    // `attachSession`: the user and the name they gave (`ATTEMPTED_USERNAME`), else the user's username.
    event.user(Some(&user.id)).detail(
        details::USERNAME,
        Some(walk.attempted_username.as_deref().unwrap_or(&user.username)),
    );

    let mut role_ids = user.role_ids.clone();
    for g in &user.groups {
        role_ids.extend(crate::stack::debug_boxed(|| users::group_role_ids_with_parents(g)).await?);
    }
    // `UserSessionManager.createUserSession` attaches the device from the request's `User-Agent`.
    let device = crate::oidc::cookies::device::note(request);
    let grant = Grant {
        user: &user,
        role_ids: &role_ids,
        scope,
        shortcut: "ro",
        use_refresh: client.attribute("use.refresh.tokens") != Some("false"),
        // `createUserSession(..., persistenceState)` of the `USER_SESSION_PERSISTENT_STATE` client note.
        transient: walk.transient(),
        transient_sid: true,
        auth_method: "openid-connect",
        state: Some("LOGGED_IN"),
        user_notes: Box::new(move |now| {
            let mut notes = JMap::new();
            notes.insert(
                "authenticators-completed".to_owned(),
                JValue::str(session::authenticators_completed(&completed, now)),
            );
            session::attach_device(&mut notes, device);
            notes
        }),
        // `attachAuthenticationSession` copies the authentication session's client notes.
        client_notes: walk.client_notes.clone(),
        access_exp_limit: None,
        restricted_scopes: None,
        lightweight,
        response_event: Some(client_policies::Event::ResourceOwnerPasswordCredentialsResponse),
        authorization_details: None,
        untracked: false,
    };
    // `AuthenticationProcessor.attachSession`: the user session becomes the context's (`setUserSession`: the MDC's
    // `userId`, `sessionId` and `ipAddress`). The other grants that bring an authentication session create the user
    // session directly and never set it on the context.
    crate::logging::mdc_request_put("userId", Some(&user.id));
    crate::logging::mdc_request_put("sessionId", Some(session_id));
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::SESSION_ID,
        session_id,
    );
    crate::logging::mdc_request_put("ipAddress", request.remote_host().as_deref());
    let answer = crate::stack::debug_boxed(|| {
        issue_with(
            request, realm, client, grant, writes, rehash, event, cookies, session_id,
        )
    })
    .await?;
    if answer.status == 200 {
        // `AuthenticationManager.logSuccess`.
        attack_detection::successful_login(realm, &user.id);
    }
    Ok(answer)
}

/// What a grant hands to [`issue`] once it has a user.
pub(super) struct Grant<'g> {
    pub user: &'g User,
    pub role_ids: &'g [String],
    pub scope: Option<&'g str>,
    /// The grant's token-id shortcut (`ro`, `cc`, `ag`).
    pub shortcut: &'static str,
    pub use_refresh: bool,
    /// A `TRANSIENT` user session: no rows, no `sid` in the tokens or the response.
    pub transient: bool,
    /// With `transient`: the session keeps its id in the tokens, the response and the event, as the one
    /// `attachSession` creates for the `USER_SESSION_PERSISTENT_STATE=TRANSIENT` client note.
    pub transient_sid: bool,
    /// `UserSessionModel.getAuthMethod`.
    pub auth_method: &'static str,
    /// `UserSessionModel.getState`.
    pub state: Option<&'static str>,
    /// The user session's notes, given the session's start (epoch seconds).
    pub user_notes: Box<dyn FnOnce(i64) -> JMap + Send + 'g>,
    /// Client session notes set after `attachAuthenticationSession`, in order; an offline client session (a copy made
    /// before them) does not get them.
    pub client_notes: Vec<(String, String)>,
    /// An expiration the access token may not outlive (the JWT authorization grant's
    /// `jwtAuthorizationGrantLimitAccessTokenExp`: the assertion's `exp`).
    pub access_exp_limit: Option<i64>,
    /// `attachAuthenticationSession`'s `restrictedScopes` (the downscope client-policy executor), `None` for no
    /// restriction.
    pub restricted_scopes: Option<Vec<String>>,
    /// `USE_LIGHTWEIGHT_ACCESS_TOKEN_ENABLED`, set by the `use-lightweight-access-token` client-policy executor on the
    /// request.
    pub lightweight: bool,
    /// The client-policy response context `createTokenResponse` triggers once the tokens are built
    /// (`SERVICE_ACCOUNT_TOKEN_RESPONSE`, `RESOURCE_OWNER_PASSWORD_CREDENTIALS_RESPONSE`), if any.
    pub response_event: Option<client_policies::Event>,
    /// The `authorization_details` the access token (`setOtherClaims`) and the response carry, as the JSON array's
    /// text, when the grant produced them (`PreAuthorizedCodeGrantType`).
    pub authorization_details: Option<String>,
    /// A user session without a remote address, and an event without the session: how
    /// `PreAuthorizedCodeGrantType` creates its session (`createUserSession(null, ..., ipAddress = null, ...)`).
    pub untracked: bool,
}

/// A `ClientPolicyException` caught by a grant: the event's `client_policy_error` details and error, and the answer
/// `CorsErrorResponseException(cors, error, detail, status)`.
pub(super) fn client_policy_error<'a>(
    event: &mut EventBuilder,
    error: &str,
    detail: &str,
    cors: CorsMode<'a>,
) -> Answer<'a> {
    event
        .detail(details::REASON, Some(details::CLIENT_POLICY_ERROR))
        .detail(details::CLIENT_POLICY_ERROR, Some(error))
        .detail(details::CLIENT_POLICY_ERROR_DETAIL, Some(detail));
    event.error(error);
    // Thrown: the request's transaction rolls back.
    event.rollback();
    Answer::error(400, error, detail, cors)
}

/// The user and client sessions of a grant that created a single-request authentication session (client
/// credentials, JWT authorization grant), then `createTokenResponse`: access, refresh and ID tokens and the
/// `AccessTokenResponse`. The user session takes the authentication session's root id `session_id`.
pub(super) async fn issue<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    grant: Grant<'_>,
    event: &mut EventBuilder,
    session_id: &str,
) -> Result<Answer<'a>, String> {
    let cookies = Cookies::new(request, realm);
    crate::stack::debug_boxed(|| {
        issue_with(
            request,
            realm,
            client,
            grant,
            Vec::new(),
            Vec::new(),
            event,
            cookies,
            session_id,
        )
    })
    .await
}

/// [`issue`] with the cookies the grant set before: `TokenManager.attachAuthenticationSession` ends with
/// `updateAuthenticationSessionAfterSuccessfulAuthentication`, which expires `KC_RESTART`; every answer from here on
/// carries the cookies.
#[allow(clippy::too_many_arguments)]
async fn issue_with<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    grant: Grant<'_>,
    writes: Vec<Write>,
    after: Vec<Write>,
    event: &mut EventBuilder,
    mut cookies: Cookies<'_>,
    session_id: &str,
) -> Result<Answer<'a>, String> {
    cookies.expire(cookies::AUTH_RESTART);
    let mut answer = crate::stack::debug_boxed(|| {
        issue_tokens(
            request, realm, client, grant, writes, after, event, session_id,
        )
    })
    .await?;
    answer.cookies = cookies.into_headers();
    Ok(answer)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn issue_tokens<'a>(
    request: &Request,
    realm: &'a Realm,
    client: &'a Client,
    grant: Grant<'_>,
    mut writes: Vec<Write>,
    after: Vec<Write>,
    event: &mut EventBuilder,
    session_id: &str,
) -> Result<Answer<'a>, String> {
    let cors = CorsMode::Client(client);
    let (user, scope) = (grant.user, grant.scope);
    let now_ms = now_millis();
    let now = crate::clock::seconds(now_ms);
    let issuer = super::verify::realm_url(request, realm);
    // Every grant here made a single-request authentication session; the user session takes its root id
    // (`createUserSession(authSession.getParentSession().getId(), ...)`).
    let sid = session_id.to_owned();
    let user_notes = (grant.user_notes)(now);

    let mut ctx = Context::restricted(
        realm,
        client,
        user,
        grant.role_ids,
        scope,
        grant.shortcut,
        grant.restricted_scopes.as_deref(),
    );
    ctx.lightweight |= grant.lightweight;
    ctx.authorization_details = grant.authorization_details.clone();
    ctx.user_session_notes = user_notes
        .iter()
        .filter_map(|(k, v)| match v {
            JValue::Json(Value::String(s)) => Some((k.clone(), s.clone())),
            _ => None,
        })
        .collect();
    crate::stack::debug_boxed(|| super::tokens::load_mapper_inputs(&mut ctx)).await?;
    let offline = ctx.offline_requested();
    let use_refresh = grant.use_refresh;
    let session_type = if grant.transient {
        "tr"
    } else if offline {
        "of"
    } else {
        "on"
    };

    // Access token (`initToken` + mappers).
    let exp = access_expiration(
        realm,
        client,
        now_ms,
        now,
        now,
        offline && !grant.transient,
        false,
    );
    let exp = grant
        .access_exp_limit
        .filter(|limit| *limit < exp)
        .unwrap_or(exp);
    // `checkAndBindMtlsHoKToken`: a bound client's tokens carry the request certificate's thumbprint; the missing
    // certificate is refused after the refresh token is generated.
    let mtls_bound = super::mtls::bound_client(client);
    let mtls_x5t = if mtls_bound {
        super::mtls::thumbprint()
    } else {
        None
    };
    let (mut access, mut access_token, token_type) = access_token_of(
        &ctx,
        &issuer,
        &sid,
        now,
        exp,
        session_type,
        mtls_x5t.as_deref(),
    )?;
    if grant.transient && !grant.transient_sid {
        // Transient sessions do not add the session id to the token.
        access.sid = None;
        let alg = signature_algorithm(realm, client, "access.token.signed.response.alg");
        let header_typ = if client.attribute_true("access.token.header.type.rfc9068") {
            "at+jwt"
        } else {
            "JWT"
        };
        access_token = sign(realm, &alg, header_typ, &access.to_json())?;
    }

    // Refresh token.
    let mut refresh_token = None;
    let mut refresh_exp = None;
    let mut refresh_jti = None;
    let mut refresh_typ = None;
    if use_refresh {
        let mut refresh = Claims {
            iss: access.iss.clone(),
            sub: access.sub.clone(),
            azp: access.azp.clone(),
            sid: access.sid.clone(),
            nonce: access.nonce.clone(),
            aud: vec![issuer.clone()],
            jti: Some(crypto::secure_uuid()),
            iat: Some(now),
            typ: Some(if offline { "Offline" } else { "Refresh" }.into()),
            cnf_jkt: refresh_confirmation(client, &access),
            scope: Some(ctx.scope_string(true)),
            ..Claims::default()
        };
        super::mtls::bind_refresh(&mut refresh, &access);
        if offline {
            if !ctx
                .roles
                .iter()
                .any(|r| r.client.is_none() && r.name == "offline_access")
            {
                // `createOrUpdateOfflineSession`.
                let description = "Offline tokens not allowed for the user or client";
                event.detail(details::REASON, Some(description));
                event.error("not_allowed");
                // `ErrorResponseException`: the request's transaction rolls back.
                event.rollback();
                return Ok(Answer::error(
                    400,
                    "not_allowed",
                    description,
                    CorsMode::None,
                ));
            }
            if realm.attribute("offlineSessionMaxLifespanEnabled") == Some("true") {
                refresh.exp = Some(refresh_expiration(
                    realm, client, now, now, now, true, false,
                ));
            }
        } else {
            refresh.exp = Some(refresh_expiration(
                realm, client, now, now, now, false, false,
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
        refresh_token = Some(sign(realm, "HS512", "JWT", &refresh.to_json())?);
    }
    if mtls_bound && mtls_x5t.is_none() {
        return Ok(mtls_missing(event, cors));
    }

    // ID token.
    let id_token = if tokens::is_oidc_request(scope) {
        match id_token(&ctx, &access, &access_token, now, None) {
            Ok(t) => Some(t),
            // `createTokenResponse(.., code = true)` (every grant but the password and device ones).
            Err(e)
                if e == super::authorize::response_jwe::KEK_MISSING && grant.shortcut != "ro" =>
            {
                return Ok(kek_missing(event, cors));
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    // `triggerOnEvent(clientPolicyContextGenerator.apply(responseBuilder))`.
    if let Some(response_event) = grant.response_event {
        let facts = client_policies::ClientFacts::of(realm, client);
        let mut trigger = client_policies::Trigger::new(response_event);
        trigger.client = Some(&facts);
        trigger.scope_param = scope;
        match client_policies::run(realm, &mut trigger) {
            Ok(_) => {}
            Err(client_policies::Refusal::Runtime(m)) => return Err(m),
            Err(client_policies::Refusal::Policy { error, detail }) => {
                event.session((!grant.transient || grant.transient_sid).then_some(sid.as_str()));
                return Ok(client_policy_error(event, &error, &detail, cors));
            }
        }
    }

    // Sessions.
    if !grant.transient {
        let mut client_notes = session::client_notes(&client.id, &issuer, scope, now);
        if !offline {
            for (name, value) in grant.client_notes {
                client_notes.insert(name, JValue::str(value));
            }
        }
        let new_session = NewSession {
            broker_session_id: None,
            broker_user_id: None,
            id: sid.clone(),
            user_id: user.id.clone(),
            realm_id: realm.id.clone(),
            started: now,
            ip_address: if grant.untracked {
                String::new()
            } else {
                request.remote_host().unwrap_or_default()
            },
            auth_method: grant.auth_method,
            state: grant.state,
            remember_me: false,
            user_notes,
            client_internal_id: client.id.clone(),
            client_notes,
        };
        writes.extend(new_session.writes(if offline { "1" } else { "0" }));
    }
    crate::stack::debug_boxed(|| store::backend().execute(&writes)).await?;
    crate::stack::debug_boxed(|| store::backend().execute(&after)).await?;

    // The user session (none for a transient one), then `AccessTokenResponseBuilder.build` and `success()`.
    event.session(
        (!grant.untracked && (!grant.transient || grant.transient_sid)).then_some(sid.as_str()),
    );
    token_details(
        event,
        &access,
        refresh_jti.as_deref(),
        refresh_typ.as_deref(),
    );
    event.success();

    Ok(Answer {
        status: 200,
        body: token_response(
            &ctx,
            &access,
            &access_token,
            token_type,
            refresh_token.as_deref(),
            refresh_exp,
            id_token.as_deref(),
            now,
        )?,
        cors,
        cookies: Vec::new(),
        page: None,
    })
}

/// `checkAndBindMtlsHoKToken`'s refusal of a bound client's request without a client certificate.
/// `OAuth2GrantTypeBase.createTokenResponse`: `CorsErrorResponseException(cors, invalid_request, "can not get
/// encryption KEK", 400)`.
pub(super) fn kek_missing<'a>(event: &mut EventBuilder, cors: CorsMode<'a>) -> Answer<'a> {
    // The exception leaves the event unsent and the transaction rolled back.
    event.rollback();
    Answer::error(400, "invalid_request", "can not get encryption KEK", cors)
}

pub(super) fn mtls_missing<'a>(event: &mut EventBuilder, cors: CorsMode<'a>) -> Answer<'a> {
    event.detail(details::REASON, Some(super::mtls::BIND_MISSING_DESC));
    event.error("invalid_request");
    // `CorsErrorResponseException`: the request's transaction rolls back.
    event.rollback();
    Answer::error(400, "invalid_request", super::mtls::BIND_MISSING_DESC, cors)
}

/// `TokenManager.getConfirmation`: RFC 9449 section 5, only a public client's refresh token carries the access token's
/// confirmation (a confidential client's is bound by its authentication already).
pub(super) fn refresh_confirmation(client: &Client, access: &Claims) -> Option<String> {
    // `dpop-bind-enforcer` with `allow-only-refresh-token-binding`: the proof's key, though the access token is not bound.
    if super::dpop::bind_only_refresh()
        && let Some(proof) = super::dpop::current_proof()
    {
        return Some(proof.thumbprint);
    }
    client
        .public_client
        .then(|| access.cnf_jkt.clone())
        .flatten()
}

/// The details `AccessTokenResponseBuilder.build` records: the access token's id, the refresh token's (as
/// `updated_refresh_token_id` when the event already names the refresh token it replaces) and type, and the response
/// scope.
pub(super) fn token_details(
    event: &mut EventBuilder,
    access: &Claims,
    refresh_id: Option<&str>,
    refresh_type: Option<&str>,
) {
    event.detail(details::TOKEN_ID, access.jti.as_deref());
    if let Some(id) = refresh_id {
        let key = if event.has_detail(details::REFRESH_TOKEN_ID) {
            details::UPDATED_REFRESH_TOKEN_ID
        } else {
            details::REFRESH_TOKEN_ID
        };
        event
            .detail(key, Some(id))
            .detail(details::REFRESH_TOKEN_TYPE, refresh_type);
    }
    event.detail(details::SCOPE, access.scope.as_deref());
}

/// `initToken` and the access token mappers, signed: the claims, the encoded token and the response's token type.
pub(super) fn access_token(
    ctx: &Context<'_>,
    issuer: &str,
    sid: &str,
    now: i64,
    exp: i64,
    offline: bool,
) -> Result<(Claims, String, &'static str), String> {
    access_token_mtls(ctx, issuer, sid, now, exp, offline, None)
}

/// [`access_token`] bound to the request certificate's `x5t#S256` thumbprint (`checkAndBindMtlsHoKToken`).
pub(super) fn access_token_mtls(
    ctx: &Context<'_>,
    issuer: &str,
    sid: &str,
    now: i64,
    exp: i64,
    offline: bool,
    x5t: Option<&str>,
) -> Result<(Claims, String, &'static str), String> {
    access_token_of(
        ctx,
        issuer,
        sid,
        now,
        exp,
        if offline { "of" } else { "on" },
        x5t,
    )
}

/// [`access_token`] for a session type (`on`, `of`, `tr`, `nt`, `ft`: `AccessTokenContext.SessionType`).
pub(super) fn access_token_of(
    ctx: &Context<'_>,
    issuer: &str,
    sid: &str,
    now: i64,
    exp: i64,
    session_type: &str,
    x5t: Option<&str>,
) -> Result<(Claims, String, &'static str), String> {
    let (realm, client) = (ctx.realm, ctx.client);
    let lowercase = client.attribute_true("token.response.type.bearer.lower-case");
    let token_type = if lowercase { "bearer" } else { "Bearer" };
    let mut access = Claims {
        jti: Some(format!(
            "{}{}{}:{}",
            session_type,
            if ctx.lightweight { "lt" } else { "rt" },
            ctx.grant_shortcut,
            crypto::secure_uuid()
        )),
        typ: Some(token_type.into()),
        iat: Some(now),
        azp: Some(client.client_id.clone()),
        iss: Some(issuer.to_owned()),
        scope: Some(ctx.scope_string(false)),
        sid: Some(sid.to_owned()),
        exp: Some(exp),
        // `initToken`: a transient session's token names its user whatever the mappers say (a lightweight token
        // has no sub mapper output).
        sub: matches!(session_type, "tr" | "nt" | "ft").then(|| ctx.user.id.clone()),
        acr: step_up_off_acr(ctx),
        ..Claims::default()
    };
    // `initToken`'s tracing, before the mappers.
    crate::tracing_provider::trace_token(
        access.iss.as_deref(),
        access.sid.as_deref().filter(|s| !s.is_empty()),
        access.jti.as_deref(),
    );
    if let Err(failure) = tokens::apply_mappers(ctx, &mut access, Target::Access) {
        return Err(failure.text().into());
    }
    // `TokenManager.restrictRequestedAudience`, after the mappers.
    if let Some(requested) = &ctx.requested_audience
        && !access.aud.is_empty()
    {
        access.aud.retain(|a| requested.contains(&a.as_str()));
        if let Some(resources) = &mut access.resource_access {
            let aud = &access.aud;
            resources.retain(|client, _| aud.contains(client));
        }
    }
    // `accessToken.setOtherClaims(AUTHORIZATION_DETAILS, ..)`, after the mappers.
    if let Some(details) = ctx
        .authorization_details
        .as_deref()
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
    {
        access
            .other
            .insert("authorization_details".into(), JValue::Json(details));
    }
    // `DpopProtocolMapper.transformAccessToken` (`DPoPUtil.getTransientProtocolMapper`, last of the mappers for an
    // OpenID Connect client): the proof's key binds the token and makes it a `DPoP` one.
    let mut token_type = token_type;
    if let Some(proof) = super::dpop::current_proof().filter(|_| !super::dpop::bind_only_refresh())
    {
        access.cnf_jkt = Some(proof.thumbprint);
        access.typ = Some("DPoP".into());
        // `formatTokenType`: the token's type, lower-cased for `token.response.type.bearer.lower-case`.
        token_type = if lowercase { "dpop" } else { "DPoP" };
    }
    // `checkAndBindMtlsHoKToken` replaces the confirmation whole.
    if let Some(x5t) = x5t {
        access.cnf_x5t = Some(x5t.to_owned());
        access.cnf_jkt = None;
    }
    let encoded = sign_access(realm, client, &access)?;
    Ok((access, encoded, token_type))
}

/// `session.tokens().encode(accessToken)`: the access token's claims signed with the client's access token algorithm.
pub(super) fn sign_access(
    realm: &Realm,
    client: &Client,
    access: &Claims,
) -> Result<String, String> {
    let access_alg = signature_algorithm(realm, client, "access.token.signed.response.alg");
    let header_typ = if client.attribute_true("access.token.header.type.rfc9068") {
        "at+jwt"
    } else {
        "JWT"
    };
    sign(realm, &access_alg, header_typ, &access.to_json())
}

/// `initToken`'s backwards-compatible `acr` without `step-up-authentication` (no `AcrProtocolMapper` then):
/// `AuthenticationManager.isSSOAuthentication(clientSession) ? "0" : "1"`, the client session's `SSO_AUTH` note.
fn step_up_off_acr(ctx: &Context<'_>) -> Option<String> {
    if crate::realm::features::enabled("step-up-authentication") {
        return None;
    }
    let sso = ctx
        .client_session_notes
        .get(super::acr::SSO_AUTH)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    Some(if sso { "0" } else { "1" }.to_owned())
}

/// `generateIDToken` and `generateAccessTokenHash`, signed.
pub(super) fn id_token(
    ctx: &Context<'_>,
    access: &Claims,
    access_token: &str,
    now: i64,
    nonce: Option<&str>,
) -> Result<String, String> {
    id_token_of(ctx, access, Some(access_token), now, nonce)
}

/// [`id_token`] with `at_hash` only for the access token given.
pub(super) fn id_token_of(
    ctx: &Context<'_>,
    access: &Claims,
    access_token: Option<&str>,
    now: i64,
    nonce: Option<&str>,
) -> Result<String, String> {
    let mut id = Claims {
        jti: Some(crypto::secure_uuid()),
        typ: Some("ID".into()),
        sub: Some(ctx.user.id.clone()),
        aud: vec![ctx.client.client_id.clone()],
        iat: Some(now),
        azp: access.azp.clone(),
        iss: access.iss.clone(),
        nonce: nonce.map(str::to_owned),
        sid: access.sid.clone(),
        exp: access.exp,
        // `generateIDToken`: without step-up the access token's `acr`, as no mapper sets it.
        acr: step_up_off_acr(ctx).and(access.acr.clone()),
        ..Claims::default()
    };
    if let Err(failure) = tokens::apply_mappers(ctx, &mut id, Target::Id) {
        return Err(failure.text().into());
    }
    let alg = signature_algorithm(ctx.realm, ctx.client, "id.token.signed.response.alg");
    id.at_hash = access_token.map(|t| oidc_hash(ctx.realm, &alg, t));
    let signed = sign(ctx.realm, &alg, "JWT", &id.to_json())?;
    // `session.tokens().encodeAndEncrypt(idToken)`.
    super::authorize::response_jwe::encrypt_by(
        &ctx.realm.id,
        ctx.client,
        &super::authorize::response_jwe::ID,
        Some("JWT"),
        signed,
    )
}

/// `AccessTokenResponseBuilder.build`: the `AccessTokenResponse` JSON.
#[allow(clippy::too_many_arguments)]
pub(super) fn token_response(
    ctx: &Context<'_>,
    access: &Claims,
    access_token: &str,
    token_type: &str,
    refresh_token: Option<&str>,
    refresh_exp: Option<i64>,
    id_token: Option<&str>,
    now: i64,
) -> Result<String, String> {
    // A transient user's not-before is its creation time, which the response leaves out.
    let user_not_before = if crate::lightweight::is_id(&ctx.user.id) {
        0
    } else {
        ctx.user.not_before
    };
    let not_before = ctx
        .realm
        .not_before
        .max(ctx.client.not_before)
        .max(user_not_before);
    let mut w = ObjectWriter::new();
    w.str("access_token", Some(access_token))
        .num("expires_in", Some(access.exp.map_or(0, |e| e - now)))
        .num(
            "refresh_expires_in",
            Some(refresh_exp.filter(|e| *e > 0).map_or(0, |e| e - now)),
        )
        .str("refresh_token", refresh_token)
        .str("token_type", Some(token_type))
        .str("id_token", id_token)
        .num("not-before-policy", Some(not_before))
        .str("session_state", access.sid.as_deref())
        .str("scope", access.scope.as_deref());
    // `TokenManager.transformAccessTokenResponse`: the response mappers' claims, other claims after the properties.
    let mut response = Claims {
        response: true,
        ..Claims::default()
    };
    if let Err(failure) = tokens::apply_mappers(ctx, &mut response, Target::TokenResponse) {
        return Err(failure.text().into());
    }
    w.any(&response.other);
    // `tokenResponse.setOtherClaims(AUTHORIZATION_DETAILS, ..)`, after the response mappers.
    if let Some(details) = ctx
        .authorization_details
        .as_ref()
        .or(ctx.response_authorization_details.as_ref())
    {
        w.raw("authorization_details", details);
    }
    Ok(w.finish())
}

pub(super) fn signature_algorithm(realm: &Realm, client: &Client, attribute: &str) -> String {
    client
        .attribute(attribute)
        .filter(|a| !a.is_empty())
        .or(realm.attribute("defaultSignatureAlgorithm"))
        .unwrap_or("RS256")
        .to_owned()
}

/// `TokenManager.generateOIDCHash`: the hash the ID token's signer names (`getHashAlgorithm`), which for `EdDSA`
/// follows the active key's curve; a realm without one gets the Ed25519 fallback, hashed as SHA-512.
pub(super) fn oidc_hash(realm: &Realm, alg: &str, input: &str) -> String {
    let curve = realm.active_key("SIG", alg).and_then(jose::okp_curve);
    jose::oidc_hash_on(alg, curve, input)
}

pub(super) fn sign(realm: &Realm, alg: &str, typ: &str, payload: &str) -> Result<String, String> {
    let fallback;
    let key = match realm.active_key("SIG", alg) {
        Some(k) => k,
        None => {
            fallback = signing_fallback(realm, alg)?;
            &fallback
        }
    };
    jose::sign(key, alg, typ, payload).ok_or_else(|| format!("cannot sign {alg}"))
}

/// `DefaultKeyManager.getActiveKey` when the realm snapshot has no active key for `alg`: the key of a fallback
/// component, created as Keycloak creates it while signing (the token builders are synchronous, so the store write
/// runs on this worker thread).
fn signing_fallback(realm: &Realm, alg: &str) -> Result<crate::realm::Key, String> {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(h) if h.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| {
                h.block_on(crate::realm::keys::active_or_fallback(realm, "SIG", alg))
            })
        }
        _ => Err(format!("no active {alg} key")),
    }
}

fn attr_i64(realm: &Realm, name: &str) -> i64 {
    realm
        .attribute(name)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn client_timeout(client: &Client, name: &str) -> i64 {
    client
        .attribute(name)
        .filter(|v| !v.trim().is_empty())
        .and_then(|v| v.parse().ok())
        .unwrap_or(-1)
}

fn positive_or(v: i64, default: i64) -> i64 {
    if v <= 0 { default } else { v }
}

/// `RealmExpiration.getLifespan` (seconds).
fn regular_lifespan(realm: &Realm, remember_me: bool) -> i64 {
    super::session::RealmExpiration::of(realm).lifespan(remember_me)
}

/// `RealmExpiration.getMaxIdle` (seconds).
fn regular_max_idle(realm: &Realm, remember_me: bool) -> i64 {
    super::session::RealmExpiration::of(realm).max_idle(remember_me)
}

/// `SessionExpirationUtils.calculateUserSessionMaxLifespanTimestamp` (milliseconds; -1 for none).
pub(super) fn user_session_max_lifespan(
    realm: &Realm,
    created_ms: i64,
    offline: bool,
    remember_me: bool,
) -> i64 {
    if offline {
        if realm.attribute("offlineSessionMaxLifespanEnabled") == Some("true") {
            created_ms + positive_or(attr_i64(realm, "offlineSessionMaxLifespan"), 5_184_000) * 1000
        } else {
            -1
        }
    } else {
        created_ms + regular_lifespan(realm, remember_me) * 1000
    }
}

/// `SessionExpirationUtils.calculateUserSessionIdleTimestamp` (milliseconds).
pub(super) fn user_session_idle(
    realm: &Realm,
    last_refresh_ms: i64,
    offline: bool,
    remember_me: bool,
) -> i64 {
    if offline {
        last_refresh_ms
            + positive_or(realm.column_i64("offline_session_idle_timeout"), 2_592_000) * 1000
    } else {
        last_refresh_ms + regular_max_idle(realm, remember_me) * 1000
    }
}

/// `SessionExpirationUtils.calculateClientSessionMaxLifespanTimestamp` (milliseconds; -1 for none).
pub(super) fn client_session_max_lifespan(
    realm: &Realm,
    client: &Client,
    client_started_ms: i64,
    user_started_ms: i64,
    offline: bool,
    remember_me: bool,
) -> i64 {
    if offline {
        let per_client = client_timeout(client, "client.offline.session.max.lifespan");
        let enabled = realm.attribute("offlineSessionMaxLifespanEnabled") == Some("true");
        if !(enabled || per_client > 0) {
            return -1;
        }
        let lifespan = if per_client > 0 {
            per_client
        } else if attr_i64(realm, "clientOfflineSessionMaxLifespan") > 0 {
            attr_i64(realm, "clientOfflineSessionMaxLifespan")
        } else {
            positive_or(attr_i64(realm, "offlineSessionMaxLifespan"), 5_184_000)
        };
        let ts = client_started_ms + lifespan * 1000;
        let user_expires = user_session_max_lifespan(realm, user_started_ms, true, remember_me);
        if user_expires > 0 {
            ts.min(user_expires)
        } else {
            ts
        }
    } else {
        let mut sso_max = positive_or(realm.column_i64("sso_max_lifespan"), 36_000);
        if remember_me {
            sso_max = sso_max.max(realm.column_i64("sso_max_lifespan_remember_me"));
        }
        let per_client = client_timeout(client, "client.session.max.lifespan");
        let lifespan = if per_client > 0 {
            per_client
        } else if attr_i64(realm, "clientSessionMaxLifespan") > 0 {
            attr_i64(realm, "clientSessionMaxLifespan")
        } else {
            sso_max
        };
        let ts = client_started_ms + lifespan * 1000;
        ts.min(user_session_max_lifespan(
            realm,
            user_started_ms,
            false,
            remember_me,
        ))
    }
}

/// `SessionExpirationUtils.calculateClientSessionIdleTimestamp` (milliseconds).
pub(super) fn client_session_idle(
    realm: &Realm,
    client: &Client,
    last_refresh_ms: i64,
    offline: bool,
    remember_me: bool,
) -> i64 {
    let idle = if offline {
        let per_client = client_timeout(client, "client.offline.session.idle.timeout");
        if per_client > 0 {
            per_client
        } else if attr_i64(realm, "clientOfflineSessionIdleTimeout") > 0 {
            attr_i64(realm, "clientOfflineSessionIdleTimeout")
        } else {
            positive_or(realm.column_i64("offline_session_idle_timeout"), 2_592_000)
        }
    } else {
        let per_client = client_timeout(client, "client.session.idle.timeout");
        if per_client > 0 {
            per_client
        } else if attr_i64(realm, "clientSessionIdleTimeout") > 0 {
            attr_i64(realm, "clientSessionIdleTimeout")
        } else {
            regular_max_idle(realm, remember_me)
        }
    };
    last_refresh_ms + idle * 1000
}

/// `TokenManager.getTokenExpiration`'s lifespan -1: the user session's start plus the realm's SSO max lifespan, or
/// its remember-me one (when set) for a remember-me session (milliseconds).
pub(super) fn session_bound_expiration(realm: &Realm, user_started: i64, remember_me: bool) -> i64 {
    let remember_lifespan = realm.column_i64("sso_max_lifespan_remember_me");
    let lifespan = if remember_me && remember_lifespan > 0 {
        remember_lifespan
    } else {
        realm.column_i64("sso_max_lifespan")
    };
    (user_started + lifespan) * 1000
}

/// `TokenManager.getTokenExpiration` (seconds): `client_started` and `user_started` are the sessions' start times in
/// seconds.
pub(super) fn access_expiration(
    realm: &Realm,
    client: &Client,
    now_ms: i64,
    client_started: i64,
    user_started: i64,
    offline: bool,
    remember_me: bool,
) -> i64 {
    let lifespan = client
        .attribute("access.token.lifespan")
        .filter(|v| !v.trim().is_empty())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| realm.column_i64("access_token_lifespan"));
    let mut expiration = if lifespan == -1 {
        session_bound_expiration(realm, user_started, remember_me)
    } else {
        now_ms + lifespan * 1000
    };
    let session_expires = client_session_max_lifespan(
        realm,
        client,
        client_started * 1000,
        user_started * 1000,
        offline,
        remember_me,
    );
    if session_expires > 0 {
        expiration = expiration.min(session_expires);
    }
    expiration / 1000
}

/// `AccessTokenResponseBuilder.getExpiration` (seconds) for a client session whose timestamp is `timestamp`.
pub(super) fn refresh_expiration(
    realm: &Realm,
    client: &Client,
    timestamp: i64,
    client_started: i64,
    user_started: i64,
    offline: bool,
    remember_me: bool,
) -> i64 {
    let mut expiration = client_session_idle(realm, client, timestamp * 1000, offline, remember_me);
    let lifespan = client_session_max_lifespan(
        realm,
        client,
        client_started * 1000,
        user_started * 1000,
        offline,
        remember_me,
    );
    if lifespan > 0 {
        expiration = expiration.min(lifespan);
    }
    expiration / 1000
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh realm (`ssoSessionIdleTimeout` 1800, `ssoSessionMaxLifespan` 36000, remember-me ones 0) with the
    /// given `REALM` columns, and its `account` client (no per-client session timeouts).
    fn realm_with(columns: &[(&str, i64)]) -> (Realm, Client) {
        let tables =
            crate::realm::template::new_realm("rm", "rm-id", &|_| Some("ref".into())).unwrap();
        let mut realm = Realm::from_tables(&tables, "rm").unwrap();
        for (name, v) in columns {
            realm
                .columns
                .insert((*name).to_owned(), serde_json::json!(v));
        }
        let client = realm.client_by_client_id("account").unwrap().clone();
        (realm, client)
    }

    /// `SessionExpirationUtils`/`RealmExpiration.fromRealm`: a remember-me session takes the larger of the regular
    /// and remember-me limits; the remember-me limits never shorten a session.
    #[test]
    fn remember_me_lifespans_follow_session_expiration_utils() {
        let (realm, client) = realm_with(&[
            ("sso_idle_timeout_remember_me", 7200),
            ("sso_max_lifespan_remember_me", 86_400),
        ]);
        let t = 1_000_000_000_000;
        assert_eq!(
            user_session_max_lifespan(&realm, t, false, false),
            t + 36_000_000
        );
        assert_eq!(
            user_session_max_lifespan(&realm, t, false, true),
            t + 86_400_000
        );
        assert_eq!(user_session_idle(&realm, t, false, false), t + 1_800_000);
        assert_eq!(user_session_idle(&realm, t, false, true), t + 7_200_000);
        assert_eq!(
            client_session_idle(&realm, &client, t, false, true),
            t + 7_200_000
        );
        assert_eq!(
            client_session_max_lifespan(&realm, &client, t, t, false, true),
            t + 86_400_000
        );
        assert_eq!(
            client_session_max_lifespan(&realm, &client, t, t, false, false),
            t + 36_000_000
        );
        // `getExpiration`: the refresh token by the remember-me idle, bounded by the remember-me lifespan.
        let s = t / 1000;
        assert_eq!(
            refresh_expiration(&realm, &client, s, s, s, false, true),
            s + 7200
        );
        assert_eq!(
            refresh_expiration(&realm, &client, s, s, s, false, false),
            s + 1800
        );

        // Remember-me limits below the regular ones: the regular ones.
        let (short, client) = realm_with(&[
            ("sso_idle_timeout_remember_me", 60),
            ("sso_max_lifespan_remember_me", 120),
        ]);
        assert_eq!(user_session_idle(&short, t, false, true), t + 1_800_000);
        assert_eq!(
            user_session_max_lifespan(&short, t, false, true),
            t + 36_000_000
        );
        assert_eq!(
            client_session_idle(&short, &client, t, false, true),
            t + 1_800_000
        );
        // Unset regular limits: the `Constants` defaults.
        let (unset, _) = realm_with(&[("sso_idle_timeout", 0), ("sso_max_lifespan", 0)]);
        assert_eq!(user_session_idle(&unset, t, false, true), t + 1_800_000);
        assert_eq!(
            user_session_max_lifespan(&unset, t, false, false),
            t + 36_000_000
        );
    }

    /// `TokenManager.getTokenExpiration` with an access token lifespan of -1: the session's start plus the
    /// remember-me max lifespan when set (not the larger of the two), else the SSO max lifespan.
    #[test]
    fn session_bound_access_token_takes_the_remember_me_lifespan_when_set() {
        let (realm, _) = realm_with(&[("sso_max_lifespan_remember_me", 600)]);
        assert_eq!(
            session_bound_expiration(&realm, 1000, true),
            (1000 + 600) * 1000
        );
        assert_eq!(
            session_bound_expiration(&realm, 1000, false),
            (1000 + 36_000) * 1000
        );
        let (unset, _) = realm_with(&[]);
        assert_eq!(
            session_bound_expiration(&unset, 1000, true),
            (1000 + 36_000) * 1000
        );
    }

    /// RFC 6238 appendix B, SHA-1, T = 59 s.
    #[test]
    fn hotp_matches_rfc_vectors() {
        assert_eq!(
            hotp(b"12345678901234567890", 1, 8, "HmacSHA1").as_deref(),
            Some("94287082")
        );
        assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo");
    }
}

/// A form authenticator's challenge in the direct grant (`context.challenge(form)`), which `authenticateOnly`
/// returns as the grant's answer: the page of the grant's authentication session, its tab's current execution the
/// challenging one, the user the flow set.
#[allow(clippy::too_many_arguments)]
async fn form_challenge(
    request: &Request,
    realm: &Realm,
    client: &Client,
    execution: &Execution,
    params: &Params,
    walk: &Walk,
    user: Option<&User>,
    form: super::browser::Form,
) -> Response {
    use super::login_actions::required_actions;
    let Some(mut tab) = walk.tab.clone() else {
        return crate::theme::resources::server_error(realm, "unknown_error");
    };
    // `sendChallenge`: `CURRENT_AUTHENTICATION_EXECUTION`.
    tab.execution = Some(execution.id.clone());
    let mut state = required_actions::state(&walk.root_id, &tab.tab_id);
    state.user_id = user.map(|u| u.id.clone());
    required_actions::put_state(&walk.root_id, &tab.tab_id, state);
    let mut form_state = match (form, user) {
        (super::browser::Form::Otp, Some(u)) => {
            super::login_actions::second_factor_state(form, &tab, u, None, None, false)
        }
        _ => super::browser::FormState::default(),
    };
    // `processor.setFlowPath("token")`: the form posts to `login-actions/token`.
    form_state.flow_path = Some(super::browser::TOKEN_PATH);
    form_state.selections = Some(walk.selections);
    // `Result.form()`: the POST's decoded form parameters are the form data (the grant's `username` fills the login
    // form).
    for (name, value) in &params.0 {
        form_state
            .form_data
            .entry(name.clone())
            .or_insert_with(|| value.clone());
    }
    let page = crate::stack::debug_boxed(|| {
        super::browser::form_page(
            request,
            realm,
            client,
            &walk.root_id,
            &mut tab,
            form,
            form_state,
            super::browser::Headers::default(),
        )
    })
    .await;
    // The grant removes its authentication session after the challenge.
    required_actions::remove_state(&walk.root_id, &tab.tab_id);
    page
}
