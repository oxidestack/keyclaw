//! The old suite's run-on-server lambdas of the browser-flow, required-action, session-limit and password tests
//! , matched by capturing class and synthetic method name (`javap -p -c -l` over
//! `integration-arquillian-tests-base-26.5.3-tests.jar`; captured arguments in the order javac captures them, the order
//! of first use in the lambda's source, nested initializers included):
//!
//! - `FlowUtil` chains (`forms.BrowserFlowTest`, `MultiFactorAuthenticationTest`, `AllowDenyAuthenticatorTest`,
//!   `ResetCredentialsAlternativeFlowsTest`, `DirectGrantFlowTest`, `ReAuthenticationTest`,
//!   `AltSubflowForCredentialResetTest`, `ErrorEventOnCustomRegistrationFlowTest`,
//!   `AuthenticationFlowCallbackProviderTest`, `ConditionalUserAttributeAuthenticatorTest`, `RegisterTest`,
//!   `TransientSessionTest`, `actions.RequiredActionResetPasswordTest`, `sessionlimits.UserSessionLimitsTest
//!   .testSSOLogin`, `LevelOfAssuranceFlowTest`'s other flows): each a copy ([`Lambda::Copy`]) or a chain written as
//!   [`Node`]s ([`Lambda::Build`]) over [`FlowUtil`].
//! - The flows `AuthenticatorSubflowsTest`(`2`)`.setupFlows` and `FlowOverrideTest.setupFlows` build with the model
//!   directly, and the session limits of `UserSessionLimitsTest` / `AbstractUserSessionLimitsBrokerTest`
//!   (`UserSessionLimitsUtil.configureSessionLimits`) with the session-count assertions of `UserSessionLimitsUtil`.
//! - The method references `InfinispanTestUtil::setTestingTimeService` / `revertTimeService` of any old-suite class.
//! - `RequiredActionEmailVerificationTest.clearCooldownForUser`: `singleUseObjects().remove("verify-email-cooldown-…")`.
//! - `AppInitiatedActionResetPasswordTest.resetPassword`: the root authentication session of an
//!   `AUTH_SESSION_ID` cookie value is there (`$1`) or gone (`$2`).
//! - `PasswordHashingTest.fetchCredentials`: the user's first stored password credential, or null.
//! - `BruteForceTest.testCacheExpiryForTemporaryLockout`: the user's login failure is gone (expired from the cache).
//!
//! A body that throws a test class's exception (`FlowUtil.FlowUtilException`) or a Keycloak one answers 500 here (no
//! serialized form is kept for them), where Keycloak serializes the exception.

use serde_json::{Value as Json, json};

use crate::java::jser::Value;
use crate::providers::lambdas::{self, Stop};
use crate::providers::run_on_server::{Answer, Captured, Thrown};
use crate::realm::Realm;
use crate::store::{self, Write};

use super::flow_util::{
    ALTERNATIVE, BASIC_FLOW, BROWSER_BINDING, CONDITIONAL, Cursor, DIRECT_GRANT_BINDING, DISABLED,
    FORM_FLOW, FlowUtil, Node, REGISTRATION_BINDING, REQUIRED, RESET_CREDENTIALS_BINDING, exec,
    exec_cfg, exec_map, flow_util_exception, named_sub, sub,
};

const T: &str = "org.keycloak.testsuite.";
const BROWSER_FLOW_TEST: &str = "org.keycloak.testsuite.forms.BrowserFlowTest";
const MFA_TEST: &str = "org.keycloak.testsuite.forms.MultiFactorAuthenticationTest";
const ALLOW_DENY_TEST: &str = "org.keycloak.testsuite.forms.AllowDenyAuthenticatorTest";
const RESET_ALT_TEST: &str = "org.keycloak.testsuite.forms.ResetCredentialsAlternativeFlowsTest";
const DIRECT_GRANT_TEST: &str = "org.keycloak.testsuite.forms.DirectGrantFlowTest";
const REAUTH_TEST: &str = "org.keycloak.testsuite.forms.ReAuthenticationTest";
const ALT_SUBFLOW_TEST: &str = "org.keycloak.testsuite.forms.AltSubflowForCredentialResetTest";
const ERROR_EVENT_TEST: &str =
    "org.keycloak.testsuite.forms.ErrorEventOnCustomRegistrationFlowTest";
const CALLBACK_TEST: &str = "org.keycloak.testsuite.forms.AuthenticationFlowCallbackProviderTest";
const USER_ATTRIBUTE_TEST: &str =
    "org.keycloak.testsuite.forms.ConditionalUserAttributeAuthenticatorTest";
const REGISTER_TEST: &str = "org.keycloak.testsuite.forms.RegisterTest";
const TRANSIENT_TEST: &str = "org.keycloak.testsuite.forms.TransientSessionTest";
const RESET_PASSWORD_TEST: &str = "org.keycloak.testsuite.actions.RequiredActionResetPasswordTest";
const SESSION_LIMITS_TEST: &str = "org.keycloak.testsuite.sessionlimits.UserSessionLimitsTest";
const SESSION_LIMITS_BROKER_TEST: &str =
    "org.keycloak.testsuite.sessionlimits.AbstractUserSessionLimitsBrokerTest";
const SESSION_LIMITS_UTIL: &str = "org.keycloak.testsuite.sessionlimits.UserSessionLimitsUtil";
const LOA_TEST: &str = "org.keycloak.testsuite.forms.LevelOfAssuranceFlowTest";
const SUBFLOWS_TEST: &str = "org.keycloak.testsuite.forms.AuthenticatorSubflowsTest";
const SUBFLOWS_TEST2: &str = "org.keycloak.testsuite.forms.AuthenticatorSubflowsTest2";
const FLOW_OVERRIDE_TEST: &str = "org.keycloak.testsuite.forms.FlowOverrideTest";
const BRUTE_FORCE_TEST: &str = "org.keycloak.testsuite.forms.BruteForceTest";
const PASSWORD_HASHING_TEST: &str = "org.keycloak.testsuite.forms.PasswordHashingTest";
const APP_INITIATED_RESET_TEST: &str =
    "org.keycloak.testsuite.actions.AppInitiatedActionResetPasswordTest";
const EMAIL_VERIFICATION_TEST: &str =
    "org.keycloak.testsuite.actions.RequiredActionEmailVerificationTest";
const LOGIN_TEST: &str = "org.keycloak.testsuite.forms.LoginTest";
const RECOVERY_CODES_TEST: &str =
    "org.keycloak.testsuite.forms.RecoveryAuthnCodesAuthenticatorTest";
const BACKWARDS_STORAGE_TEST: &str =
    "org.keycloak.testsuite.federation.storage.BackwardsCompatibilityUserStorageTest";
const VERIFY_PROFILE_TEST: &str = "org.keycloak.testsuite.forms.VerifyProfileTest";
/// `RecoveryAuthnCodesAuthenticatorTest.BROWSER_FLOW_WITH_RECOVERY_AUTHN_CODES`.
const RECOVERY_FLOW: &str = "Browser with Recovery Authentication Codes";
const DELAYED: &str = "delayed-authenticator";
const INFINISPAN_TEST_UTIL: &str = "org/keycloak/testsuite/model/infinispan/InfinispanTestUtil";

// Provider ids, as the lambdas' constant pools hold them.
const USERNAME_FORM: &str = "auth-username-form";
const PASSWORD_FORM: &str = "auth-password-form";
const USERNAME_PASSWORD_FORM: &str = "auth-username-password-form";
const OTP_FORM: &str = "auth-otp-form";
const WEBAUTHN: &str = "webauthn-authenticator";
const COND_USER_CONFIGURED: &str = "conditional-user-configured";
const COND_USER_ROLE: &str = "conditional-user-role";
const COND_USER_ATTRIBUTE: &str = "conditional-user-attribute";
const COND_LOA: &str = "conditional-level-of-authentication";
const SET_ATTRIBUTE: &str = "set-attribute";
const PASSTHROUGH: &str = "testsuite-dummy-passthrough";
const DENY_ACCESS: &str = "deny-access-authenticator";
const ALLOW_ACCESS: &str = "allow-access-authenticator";
const VALIDATE_USERNAME: &str = "direct-grant-validate-username";
const VALIDATE_PASSWORD: &str = "direct-grant-validate-password";
const PUSH_BUTTON: &str = "push-button-authenticator";
const RECOVERY_CODES: &str = "auth-recovery-authn-code-form";
const COOKIE: &str = "auth-cookie";
const USER_SESSION_LIMITS: &str = "user-session-limits";
const EXPECTED_PARAM: &str = "expected-param-authenticator";
const USERNAME_ONLY: &str = "testsuite-username";

/// `LevelOfAssuranceFlowTest.FLOW_ALIAS`.
const LOA_FLOW: &str = "browser -  Level of Authentication FLow";
/// `UserSessionLimitsAuthenticatorFactory` config keys and `UserSessionLimitsUtil.ERROR_TO_DISPLAY`.
const BEHAVIOR: &str = "behavior";
const USER_REALM_LIMIT: &str = "userRealmLimit";
const USER_CLIENT_LIMIT: &str = "userClientLimit";
const ERROR_MESSAGE: &str = "errorMessage";
const DENY_NEW_SESSION: &str = "Deny new session";
const ERROR_TO_DISPLAY: &str = "This account has too many sessions";

/// What a recognised lambda does.
#[derive(Debug, Clone)]
enum Lambda {
    /// `FlowUtil.copy…Flow(alias)` (`original` the default flow, `binding` the realm column `checkAndRestoreDefaultFlow`
    /// guards); with `if_absent`, only when the realm has no flow of that alias yet.
    Copy {
        original: &'static str,
        alias: String,
        binding: Option<&'static str>,
        if_absent: bool,
    },
    /// `selectFlow(alias)[.inForms(forms -> forms[.clear()]…)][.clear()]…[.defineAs…Flow()]`.
    Build {
        alias: String,
        forms: bool,
        clear: bool,
        nodes: Vec<Node>,
        define: Option<&'static str>,
    },
    /// `selectFlow(alias).removeExecution(index)`.
    RemoveExecution { alias: String, index: usize },
    /// `LevelOfAssuranceFlowTest.configureFlowsWithRecoveryCodes`.
    LoaRecoveryCodes,
    /// `InfinispanTestUtil::setTestingTimeService` (`true`) / `revertTimeService` (`false`).
    TimeService(bool),
    /// `singleUseObjects().remove(key)`.
    RemoveSingleUseObject(String),
    /// `UserSessionLimitsTest.setupFlows`.
    SessionLimitsSetup,
    /// `UserSessionLimitsTest.setAuthenticatorConfigItem(alias, key, value)`.
    SessionLimitsConfigItem {
        alias: String,
        key: String,
        value: String,
    },
    /// `AbstractUserSessionLimitsBrokerTest.configureFlow(behavior, realmLimit, clientLimit)`.
    SessionLimitsBroker {
        realm: String,
        behavior: String,
        realm_limit: String,
        client_limit: String,
        idp: String,
    },
    /// `UserSessionLimitsUtil.assertSessionCount(realm, username, count)`.
    SessionCount {
        realm: String,
        username: String,
        count: i64,
    },
    /// `UserSessionLimitsUtil.assertClientSessionCount(realm, username, clientId, count)`.
    ClientSessionCount {
        realm: String,
        username: String,
        count: i64,
        client: String,
    },
    /// `PasswordHashingTest.fetchCredentials(username)`.
    FetchCredentials(String),
    /// `BruteForceTest.testCacheExpiryForTemporaryLockout` (captured realm id): `assertNull` of the login failure of
    /// `test-user@localhost`, whose cache entry has expired.
    LoginFailureExpired(String),
    /// `PasswordHashingTest.testPasswordRehashedOnAlgorithmChangedWithMigratedSalt` (captured credential id): the
    /// credential's legacy `salt` column set to `dummy`, which `JpaUserCredentialStore.toModel` migrates (a secret data
    /// without `__SALT__` stays as it is) and the user cache dropped.
    DummySalt(String),
    /// `PasswordHashingTest.configurePaddingForKeycloak` (`FetchOnServer`, captured length): the `pbkdf2-sha256`
    /// factory's `setMaxPaddingLength`, the previous length answered.
    Pbkdf2Sha256Padding(i64),
    /// `RecoveryAuthnCodesAuthenticatorTest.createRecoveryAuthnCodesForUser` (captured codes): a
    /// `RecoveryAuthnCodesCredentialModel` for `test-user@localhost` of realm `test`.
    RecoveryCodesForUser(Vec<String>),
    /// `VerifyProfileTest.setEmptyFirstNameAndCustomAttribute`: `login-test`'s first name set to the empty string and
    /// the attribute `test` to `test`, on the model (no profile validation).
    EmptyFirstNameAndCustomAttribute,
    /// `AppInitiatedActionResetPasswordTest.resetPassword`: `assertNotNull` (`true`) / `assertNull` (`false`) of the
    /// root authentication session `decodeBase64AndValidateSignature(cookie)` names, in realm `test`.
    RootAuthSession { cookie: String, present: bool },
    /// `LoginTest.testAuthSessionIdCookieFormat` (captured decoded id): `assertNotNull(session.authenticationSessions()
    /// .getRootAuthenticationSession(session.getContext().getRealm(), id))`, whatever the realm of the entity.
    RootAuthSessionById(String),
    /// `AuthenticatorSubflowsTest.setupFlows` (`false`) / `AuthenticatorSubflowsTest2.setupFlows` (`true`).
    SubflowsSetup { second: bool },
    /// `FlowOverrideTest.setupFlows` with the captured application URLs.
    FlowOverrideSetup {
        base_url: Option<String>,
        management_url: Option<String>,
        redirect_url: Option<String>,
    },
    /// `FlowOverrideTest.testWithRemovedFlowOverrideByClient`: the flow entity of the captured representation's id
    /// removed (its executions cascade).
    RemoveFlowEntity(Option<String>),
    /// `ResetCredentialsAlternativeFlowsTest`: `UserManager.removeUser` of `bwilson` when present.
    RemoveUser(&'static str),
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn boxed<'a>(v: &'a Value, class: &str) -> Option<&'a Value> {
    match v {
        Value::Object { class: c, .. } if c == class => v.field("value"),
        _ => None,
    }
}

/// A boxed `int`.
fn integer(v: &Value) -> Option<i64> {
    match boxed(v, "java.lang.Integer")? {
        Value::Int(n) => Some(*n),
        _ => None,
    }
}

/// A `java.util.List` of `String`s serialized as `java.util.ArrayList` (`Collectors.toList()`).
fn string_list(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::Object {
            class, annotations, ..
        } if class == "java.util.ArrayList" => annotations
            .iter()
            .filter(|a| !matches!(a, Value::Block(_)))
            .map(|a| a.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

/// A boxed `boolean`.
fn boolean(v: &Value) -> Option<bool> {
    match boxed(v, "java.lang.Boolean")? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

/// A `Map<String, String>` (`HashMap.writeObject`: capacity and size as block data, then each key and value).
fn string_map(v: &Value) -> Option<Vec<(String, String)>> {
    match v {
        Value::Object {
            class, annotations, ..
        } if class == "java.util.HashMap" || class == "java.util.LinkedHashMap" => {
            let items: Vec<&Value> = annotations
                .iter()
                .filter(|a| !matches!(a, Value::Block(_)))
                .collect();
            if items.len() % 2 != 0 {
                return None;
            }
            items
                .chunks(2)
                .map(|kv| Some((kv[0].as_str()?.to_owned(), kv[1].as_str()?.to_owned())))
                .collect()
        }
        _ => None,
    }
}

/// An `AuthenticationExecutionModel.Requirement` constant's ordinal.
fn requirement(v: &Value) -> Option<i64> {
    match v {
        Value::Enum { class, name }
            if class == "org.keycloak.models.AuthenticationExecutionModel$Requirement" =>
        {
            ["REQUIRED", "CONDITIONAL", "ALTERNATIVE", "DISABLED"]
                .iter()
                .position(|r| r == name)
                .map(|p| p as i64)
        }
        _ => None,
    }
}

fn copy_browser(alias: &str) -> Lambda {
    Lambda::Copy {
        original: "browser",
        alias: alias.to_owned(),
        binding: Some(BROWSER_BINDING),
        if_absent: false,
    }
}

fn copy_of(original: &'static str, binding: &'static str, alias: &str) -> Lambda {
    Lambda::Copy {
        original,
        alias: alias.to_owned(),
        binding: Some(binding),
        if_absent: false,
    }
}

/// `selectFlow(alias).inForms(forms -> forms.clear()…).defineAsBrowserFlow()`.
fn forms(alias: &str, nodes: Vec<Node>) -> Lambda {
    Lambda::Build {
        alias: alias.to_owned(),
        forms: true,
        clear: true,
        nodes,
        define: Some(BROWSER_BINDING),
    }
}

/// `selectFlow(alias).clear()….defineAs…Flow()`.
fn whole(alias: &str, nodes: Vec<Node>, define: &'static str) -> Lambda {
    Lambda::Build {
        alias: alias.to_owned(),
        forms: false,
        clear: true,
        nodes,
        define: Some(define),
    }
}

/// `selectFlow(alias).defineAs…Flow()`.
fn define_only(alias: &str, define: &'static str) -> Lambda {
    Lambda::Build {
        alias: alias.to_owned(),
        forms: false,
        clear: false,
        nodes: vec![],
        define: Some(define),
    }
}

/// The LoA sub-flows of `testBackwardsCompatibilityForLoaConditionConfig`: `ConditionalLoaAuthenticator.LEVEL` and
/// `STORE_IN_USER_SESSION`.
fn loa_store_levels() -> Vec<Node> {
    [
        ("1", "true", USERNAME_PASSWORD_FORM),
        ("2", "false", OTP_FORM),
        ("3", "false", PUSH_BUTTON),
    ]
    .into_iter()
    .map(|(level, store, second)| {
        sub(
            CONDITIONAL,
            vec![
                exec_cfg(
                    REQUIRED,
                    COND_LOA,
                    &[
                        ("loa-condition-level", level),
                        ("loa-store-in-user-session", store),
                    ],
                ),
                exec(REQUIRED, second),
            ],
        )
    })
    .collect()
}

/// The lambda a serialized `SerializedLambda` names, if this module holds it.
fn recognise(capturing: &str, impl_class: &str, method: &str, args: &[Value]) -> Option<Lambda> {
    let s = |i: usize| args.get(i).and_then(text);
    let map = |i: usize| args.get(i).and_then(string_map);
    // Method references: `implMethodName` is the referenced method's own name.
    if impl_class == INFINISPAN_TEST_UTIL && capturing.starts_with(T) && args.is_empty() {
        return match method {
            "setTestingTimeService" => Some(Lambda::TimeService(true)),
            "revertTimeService" => Some(Lambda::TimeService(false)),
            _ => None,
        };
    }
    let l = match (capturing, method, args.len()) {
        // BrowserFlowTest.
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalSubFlowHavingConditionalAuthenticator$5aee0d9e$1",
            1,
        )
        | (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalSubFlowHavingDisabledConditionalAuthenticator$e8275ae8$1",
            1,
        )
        | (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalAuthenticatorInNonConditionalFlow$ec87e85e$1",
            1,
        )
        | (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithRequiredPasswordFormAndAlternativeOTP$e8275ae8$1",
            1,
        )
        | (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalFlowWithOTP$e8275ae8$1",
            1,
        )
        | (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalFlowWithMultipleConditionalAuthenticators$e8275ae8$1",
            1,
        )
        | (BROWSER_FLOW_TEST, "lambda$configureBrowserFlowWithRequiredOTP$e8275ae8$1", 1)
        | (BROWSER_FLOW_TEST, "lambda$configureBrowserFlowWithRequiredWebAuthn$e8275ae8$1", 1)
        | (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithAlternativeOTPAndPassword$e8275ae8$1",
            1,
        )
        | (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithAlternativeWebAuthnAndPassword$e8275ae8$1",
            1,
        )
        | (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithAlternativeOTPAndConditionalPassword$e8275ae8$1",
            1,
        )
        | (
            ALLOW_DENY_TEST,
            "lambda$configureBrowserFlowWithDenyAccessInConditionalFlow$607ccc12$1",
            1,
        )
        | (ALLOW_DENY_TEST, "lambda$configureBrowserFlowWithDenyAccess$880004e1$1", 1)
        | (
            ALLOW_DENY_TEST,
            "lambda$configureBrowserFlowWithSkipExecutionInConditionalFlow$451d317$1",
            1,
        )
        | (REAUTH_TEST, "lambda$setupIdentityFirstFlow$ec87e85e$1", 1)
        | (
            USER_ATTRIBUTE_TEST,
            "lambda$configureBrowserFlowWithConditionalUserAttribute$9766fef2$1",
            1,
        )
        | (RESET_PASSWORD_TEST, "lambda$resetPasswordActionNotTriggered$ec87e85e$1", 1)
        | (FLOW_OVERRIDE_TEST, "lambda$testWithRemovedFlowOverrideByClient$1dd80606$1", 1) => {
            copy_browser(&s(0)?)
        }
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalSubFlowHavingConditionalAuthenticator$f910e8aa$1",
            2,
        ) => {
            let mut inner = vec![];
            if boolean(&args[1])? {
                inner.push(exec(REQUIRED, COND_USER_CONFIGURED));
            }
            inner.push(exec(REQUIRED, PASSWORD_FORM));
            forms(
                &s(0)?,
                vec![exec(REQUIRED, USERNAME_FORM), sub(CONDITIONAL, inner)],
            )
        }
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalSubFlowHavingDisabledConditionalAuthenticator$e8275ae8$2",
            1,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    CONDITIONAL,
                    vec![
                        exec(DISABLED, COND_USER_CONFIGURED),
                        exec(REQUIRED, PASSWORD_FORM),
                    ],
                ),
            ],
        ),
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalAuthenticatorInNonConditionalFlow$7e6ad3df$1",
            2,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![
                        exec_cfg(REQUIRED, COND_USER_ROLE, &[("condUserRole", &s(1)?)]),
                        exec(REQUIRED, PASSWORD_FORM),
                    ],
                ),
            ],
        ),
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalSubFlowWithChangingConditionWhileFlowEvaluation$26a8868a$1",
            0,
        ) => copy_browser("browser - changing condition"),
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalSubFlowWithChangingConditionWhileFlowEvaluation$26a8868a$2",
            0,
        ) => forms(
            "browser - changing condition",
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    CONDITIONAL,
                    vec![
                        exec_cfg(
                            REQUIRED,
                            COND_USER_ATTRIBUTE,
                            &[
                                ("attribute_name", "attribute"),
                                ("attribute_expected_value", "value"),
                                ("not", "true"),
                            ],
                        ),
                        exec_cfg(
                            REQUIRED,
                            SET_ATTRIBUTE,
                            &[("attr_name", "attribute"), ("attr_value", "value")],
                        ),
                        exec(REQUIRED, PASSWORD_FORM),
                        exec(REQUIRED, OTP_FORM),
                    ],
                ),
            ],
        ),
        (
            BROWSER_FLOW_TEST,
            "lambda$testAlternativeNonInteractiveExecutorInSubflow$26a8868a$1",
            0,
        ) => copy_browser("browser - alternative non-interactive executor"),
        (
            BROWSER_FLOW_TEST,
            "lambda$testAlternativeNonInteractiveExecutorInSubflow$26a8868a$2",
            0,
        ) => forms(
            "browser - alternative non-interactive executor",
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(REQUIRED, vec![exec(ALTERNATIVE, PASSTHROUGH)]),
            ],
        ),
        (BROWSER_FLOW_TEST, "lambda$configureBrowserFlowOTPNeedsRole$52e4a114$1", 0) => {
            copy_browser("browser - rule")
        }
        (BROWSER_FLOW_TEST, "lambda$configureBrowserFlowOTPNeedsRole$fb473495$1", 1) => forms(
            "browser - rule",
            vec![
                exec(REQUIRED, USERNAME_PASSWORD_FORM),
                sub(
                    CONDITIONAL,
                    vec![
                        exec_cfg(REQUIRED, COND_USER_ROLE, &[("condUserRole", &s(0)?)]),
                        exec(REQUIRED, OTP_FORM),
                    ],
                ),
            ],
        ),
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithRequiredPasswordFormAndAlternativeOTP$e8275ae8$2",
            1,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                exec(REQUIRED, PASSWORD_FORM),
                exec(ALTERNATIVE, OTP_FORM),
            ],
        ),
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalFlowWithOTP$e8275ae8$2",
            1,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![sub(
                        CONDITIONAL,
                        vec![
                            exec(REQUIRED, COND_USER_CONFIGURED),
                            exec(REQUIRED, OTP_FORM),
                        ],
                    )],
                ),
            ],
        ),
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithConditionalFlowWithMultipleConditionalAuthenticators$e8275ae8$2",
            1,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_PASSWORD_FORM),
                sub(
                    CONDITIONAL,
                    vec![
                        exec(REQUIRED, COND_USER_CONFIGURED),
                        exec_cfg(REQUIRED, COND_USER_ROLE, &[("condUserRole", "user")]),
                        exec(ALTERNATIVE, OTP_FORM),
                        sub(ALTERNATIVE, vec![exec(DISABLED, OTP_FORM)]),
                    ],
                ),
            ],
        ),
        (BROWSER_FLOW_TEST, "lambda$configureBrowserFlowWithRequiredOTP$e8275ae8$2", 1) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_PASSWORD_FORM),
                exec(REQUIRED, OTP_FORM),
            ],
        ),
        (BROWSER_FLOW_TEST, "lambda$configureBrowserFlowWithRequiredWebAuthn$e8275ae8$2", 1) => {
            forms(
                &s(0)?,
                vec![
                    exec(REQUIRED, USERNAME_PASSWORD_FORM),
                    exec(REQUIRED, WEBAUTHN),
                ],
            )
        }
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithAlternativeOTPAndPassword$e8275ae8$2",
            1,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![
                        exec(ALTERNATIVE, OTP_FORM),
                        sub(ALTERNATIVE, vec![exec(ALTERNATIVE, PASSWORD_FORM)]),
                    ],
                ),
            ],
        ),
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithAlternativeWebAuthnAndPassword$e8275ae8$2",
            1,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![
                        exec(ALTERNATIVE, WEBAUTHN),
                        sub(ALTERNATIVE, vec![exec(ALTERNATIVE, PASSWORD_FORM)]),
                    ],
                ),
            ],
        ),
        (
            BROWSER_FLOW_TEST,
            "lambda$configureBrowserFlowWithAlternativeOTPAndConditionalPassword$e8275ae8$2",
            1,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![
                        exec(ALTERNATIVE, OTP_FORM),
                        sub(
                            ALTERNATIVE,
                            vec![sub(
                                CONDITIONAL,
                                vec![
                                    exec(REQUIRED, COND_USER_CONFIGURED),
                                    exec(REQUIRED, PASSWORD_FORM),
                                ],
                            )],
                        ),
                    ],
                ),
            ],
        ),
        // MultiFactorAuthenticationTest.
        (MFA_TEST, "lambda$configureBrowserFlowWithAlternativeCredentials$a47537df$1", 0) => {
            copy_browser("browser - alternative")
        }
        (MFA_TEST, "lambda$configureBrowserFlowWithAlternativeCredentials$a47537df$2", 0) => forms(
            "browser - alternative",
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![
                        exec(ALTERNATIVE, PASSWORD_FORM),
                        exec(ALTERNATIVE, OTP_FORM),
                    ],
                ),
            ],
        ),
        (MFA_TEST, "lambda$testAlternativeMechanismsInDifferentSubflows$26a8868a$1", 0)
        | (
            MFA_TEST,
            "lambda$testAlternativeMechanismsInDifferentSubflows_firstMechanismUnavailable$26a8868a$1",
            0,
        ) => copy_browser("browser - alternative mechanisms"),
        (MFA_TEST, "lambda$testAlternativeMechanismsInDifferentSubflows$26a8868a$2", 0) => forms(
            "browser - alternative mechanisms",
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![
                        exec(ALTERNATIVE, PASSWORD_FORM),
                        named_sub(
                            "otp subflow",
                            BASIC_FLOW,
                            ALTERNATIVE,
                            vec![exec(REQUIRED, OTP_FORM)],
                        ),
                    ],
                ),
            ],
        ),
        (
            MFA_TEST,
            "lambda$testAlternativeMechanismsInDifferentSubflows_firstMechanismUnavailable$26a8868a$2",
            0,
        ) => forms(
            "browser - alternative mechanisms",
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![
                        exec(ALTERNATIVE, WEBAUTHN),
                        named_sub(
                            "password and otp subflow",
                            BASIC_FLOW,
                            ALTERNATIVE,
                            vec![exec(REQUIRED, PASSWORD_FORM), exec(REQUIRED, OTP_FORM)],
                        ),
                    ],
                ),
            ],
        ),
        // AllowDenyAuthenticatorTest.
        (
            ALLOW_DENY_TEST,
            "lambda$configureBrowserFlowWithDenyAccessInConditionalFlow$18e813c0$1",
            4,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    CONDITIONAL,
                    vec![
                        exec_map(REQUIRED, &s(1)?, map(2)?),
                        exec_map(REQUIRED, DENY_ACCESS, map(3)?),
                    ],
                ),
                exec(REQUIRED, PASSWORD_FORM),
            ],
        ),
        (ALLOW_DENY_TEST, "lambda$configureBrowserFlowWithDenyAccess$25c367a$1", 2) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                exec_map(REQUIRED, DENY_ACCESS, map(1)?),
            ],
        ),
        (
            ALLOW_DENY_TEST,
            "lambda$configureBrowserFlowWithSkipExecutionInConditionalFlow$420a7659$1",
            3,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    REQUIRED,
                    vec![
                        sub(
                            ALTERNATIVE,
                            vec![sub(
                                CONDITIONAL,
                                vec![
                                    exec_map(REQUIRED, &s(1)?, map(2)?),
                                    exec(REQUIRED, ALLOW_ACCESS),
                                ],
                            )],
                        ),
                        exec(ALTERNATIVE, PASSWORD_FORM),
                    ],
                ),
            ],
        ),
        (ALLOW_DENY_TEST, "lambda$configureDirectGrantFlowWithDenyAccess$880004e1$1", 1)
        | (DIRECT_GRANT_TEST, "lambda$configureDirectGrantFlowWithOTPForm$e8275ae8$1", 1) => {
            copy_of("direct grant", DIRECT_GRANT_BINDING, &s(0)?)
        }
        (ALLOW_DENY_TEST, "lambda$configureDirectGrantFlowWithDenyAccess$25c367a$1", 2) => whole(
            &s(0)?,
            vec![
                exec(REQUIRED, VALIDATE_USERNAME),
                exec(REQUIRED, VALIDATE_PASSWORD),
                exec_map(REQUIRED, DENY_ACCESS, map(1)?),
            ],
            DIRECT_GRANT_BINDING,
        ),
        (DIRECT_GRANT_TEST, "lambda$configureDirectGrantFlowWithOTPForm$e8275ae8$2", 1) => whole(
            &s(0)?,
            vec![
                exec(REQUIRED, VALIDATE_USERNAME),
                exec(REQUIRED, VALIDATE_PASSWORD),
                exec(REQUIRED, OTP_FORM),
            ],
            DIRECT_GRANT_BINDING,
        ),
        // Reset credentials flows.
        (
            RESET_ALT_TEST,
            "lambda$configureResetCredentialsRemoveExecutionsAndBindTheFlow$5bf0fc21$1",
            1,
        )
        | (ERROR_EVENT_TEST, "lambda$configureResetCredentialsFlow$ec87e85e$1", 1) => {
            Lambda::Copy {
                original: "reset credentials",
                alias: s(0)?,
                binding: Some(RESET_CREDENTIALS_BINDING),
                if_absent: true,
            }
        }
        (
            RESET_ALT_TEST,
            "lambda$configureResetCredentialsRemoveExecutionsAndBindTheFlow$6349eafa$1",
            2,
        ) => Lambda::RemoveExecution {
            alias: s(0)?,
            index: usize::try_from(integer(&args[1])?).ok()?,
        },
        (
            RESET_ALT_TEST,
            "lambda$configureResetCredentialsRemoveExecutionsAndBindTheFlow$5bf0fc21$2",
            1,
        )
        | (ERROR_EVENT_TEST, "lambda$configureResetCredentialsFlow$ec87e85e$3", 1) => {
            define_only(&s(0)?, RESET_CREDENTIALS_BINDING)
        }
        (
            RESET_ALT_TEST,
            "lambda$deviceNameOptionalForFirstOTPCredentialButRequiredForEachNextOne$26a8868a$1",
            0,
        ) => Lambda::RemoveUser("bwilson"),
        (ERROR_EVENT_TEST, "lambda$configureResetCredentialsFlow$ec87e85e$2", 1) => Lambda::Build {
            alias: s(0)?,
            forms: false,
            clear: false,
            nodes: vec![Node::Exec {
                requirement: REQUIRED,
                authenticator: "test-suite-fire-error-event".into(),
                priority: Some(5),
                config: None,
            }],
            define: None,
        },
        (ALT_SUBFLOW_TEST, "lambda$configureAlternativeResetCredentialsFlow$a47537df$1", 0) => {
            copy_of(
                "reset credentials",
                RESET_CREDENTIALS_BINDING,
                "reset credentials - alternative",
            )
        }
        (ALT_SUBFLOW_TEST, "lambda$configureAlternativeResetCredentialsFlow$a47537df$2", 0) => {
            whole(
                "reset credentials - alternative",
                vec![sub(
                    ALTERNATIVE,
                    vec![
                        exec(REQUIRED, "reset-credentials-choose-user"),
                        exec(REQUIRED, "reset-credential-email"),
                        exec(REQUIRED, "reset-password"),
                    ],
                )],
                RESET_CREDENTIALS_BINDING,
            )
        }
        // Single browser forms.
        (REAUTH_TEST, "lambda$setupIdentityFirstFlow$ec87e85e$2", 1) => forms(
            &s(0)?,
            vec![exec(REQUIRED, USERNAME_FORM), exec(REQUIRED, PASSWORD_FORM)],
        ),
        (RESET_PASSWORD_TEST, "lambda$resetPasswordActionNotTriggered$ec87e85e$2", 1) => {
            whole(&s(0)?, vec![exec(REQUIRED, USERNAME_FORM)], BROWSER_BINDING)
        }
        (CALLBACK_TEST, "lambda$setBrowserFlow$26a8868a$1", 0) => copy_browser("newCallbackFlow"),
        (CALLBACK_TEST, "lambda$setBrowserFlow$26a8868a$2", 0) => forms(
            "newCallbackFlow",
            vec![
                sub(
                    CONDITIONAL,
                    vec![
                        exec(REQUIRED, USERNAME_PASSWORD_FORM),
                        // `ConditionalLoaAuthenticator.DEFAULT_MAX_AGE`.
                        exec_cfg(
                            REQUIRED,
                            COND_LOA,
                            &[("loa-condition-level", "1"), ("loa-max-age", "36000")],
                        ),
                        exec(REQUIRED, ALLOW_ACCESS),
                    ],
                ),
                exec(REQUIRED, "custom-callback-authenticator"),
            ],
        ),
        (
            USER_ATTRIBUTE_TEST,
            "lambda$configureBrowserFlowWithConditionalUserAttribute$166a8b4b$1",
            4,
        ) => forms(
            &s(0)?,
            vec![
                exec(REQUIRED, USERNAME_FORM),
                sub(
                    CONDITIONAL,
                    vec![
                        exec_map(REQUIRED, COND_USER_ATTRIBUTE, map(1)?),
                        exec_map(REQUIRED, ALLOW_ACCESS, vec![]),
                    ],
                ),
                sub(
                    CONDITIONAL,
                    vec![
                        exec_map(REQUIRED, COND_USER_ATTRIBUTE, map(2)?),
                        exec_map(REQUIRED, DENY_ACCESS, map(3)?),
                    ],
                ),
                exec(REQUIRED, PASSWORD_FORM),
            ],
        ),
        // RegisterTest.
        (
            REGISTER_TEST,
            "lambda$configureRegistrationFlowWithCustomRegistrationPageForm$9a8fb19d$1",
            1,
        ) => copy_of("registration", REGISTRATION_BINDING, &s(0)?),
        (
            REGISTER_TEST,
            "lambda$configureRegistrationFlowWithCustomRegistrationPageForm$77301ac6$1",
            2,
        ) => whole(
            &s(0)?,
            vec![
                exec(ALTERNATIVE, COOKIE),
                named_sub(
                    "Sub Flow",
                    BASIC_FLOW,
                    ALTERNATIVE,
                    vec![named_sub(
                        "Sub sub Form Flow",
                        FORM_FLOW,
                        REQUIRED,
                        vec![
                            exec(REQUIRED, "registration-user-creation"),
                            exec(REQUIRED, "registration-password-action"),
                            exec(DISABLED, "registration-recaptcha-action"),
                            exec(requirement(&args[1])?, "registration-terms-and-conditions"),
                        ],
                    )],
                ),
            ],
            REGISTRATION_BINDING,
        ),
        (REGISTER_TEST, "lambda$revertRegistrationFlow$26a8868a$1", 0) => {
            define_only("registration", REGISTRATION_BINDING)
        }
        // TransientSessionTest: `copyFlow` has no binding to restore.
        (
            TRANSIENT_TEST,
            "lambda$setUpDirectGrantFlowWithSetClientNoteAuthenticator$26a8868a$1",
            0,
        ) => Lambda::Copy {
            original: "direct grant",
            alias: "directGrantCustom".into(),
            binding: None,
            if_absent: false,
        },
        (
            TRANSIENT_TEST,
            "lambda$setUpDirectGrantFlowWithSetClientNoteAuthenticator$26a8868a$2",
            0,
        ) => Lambda::Build {
            alias: "directGrantCustom".into(),
            forms: false,
            clear: false,
            nodes: vec![exec(REQUIRED, "set-client-note-authenticator")],
            define: Some(DIRECT_GRANT_BINDING),
        },
        // Session limits.
        (SESSION_LIMITS_TEST, "lambda$testSSOLogin$26a8868a$1", 0) => {
            copy_browser("browser-session-limits")
        }
        (SESSION_LIMITS_TEST, "lambda$testSSOLogin$26a8868a$2", 0) => whole(
            "browser-session-limits",
            vec![
                exec(ALTERNATIVE, COOKIE),
                sub(
                    ALTERNATIVE,
                    vec![
                        exec(REQUIRED, USERNAME_PASSWORD_FORM),
                        exec_cfg(
                            REQUIRED,
                            USER_SESSION_LIMITS,
                            &[(BEHAVIOR, DENY_NEW_SESSION), (USER_REALM_LIMIT, "1")],
                        ),
                    ],
                ),
            ],
            BROWSER_BINDING,
        ),
        (SESSION_LIMITS_TEST, "lambda$setupFlows$26a8868a$1", 0) => Lambda::SessionLimitsSetup,
        (SESSION_LIMITS_TEST, "lambda$setAuthenticatorConfigItem$1f53e318$1", 3) => {
            Lambda::SessionLimitsConfigItem {
                alias: s(0)?,
                key: s(1)?,
                value: s(2)?,
            }
        }
        (SESSION_LIMITS_BROKER_TEST, "lambda$configureFlow$4a29cdf$1", 5) => {
            Lambda::SessionLimitsBroker {
                realm: s(0)?,
                behavior: s(1)?,
                realm_limit: s(2)?,
                client_limit: s(3)?,
                idp: s(4)?,
            }
        }
        (SESSION_LIMITS_UTIL, "lambda$assertSessionCount$e88ec18b$1", 3) => Lambda::SessionCount {
            realm: s(0)?,
            username: s(1)?,
            count: integer(&args[2])?,
        },
        (SESSION_LIMITS_UTIL, "lambda$assertClientSessionCount$3e9a82d1$1", 4) => {
            Lambda::ClientSessionCount {
                realm: s(0)?,
                username: s(1)?,
                count: integer(&args[2])?,
                client: s(3)?,
            }
        }
        // LevelOfAssuranceFlowTest's flows besides `configureStepUpFlow`.
        (LOA_TEST, "lambda$testBackwardsCompatibilityForLoaConditionConfig$26a8868a$1", 0)
        | (LOA_TEST, "lambda$testDisableStepupFeatureTest$26a8868a$1", 0) => copy_browser(LOA_FLOW),
        (LOA_TEST, "lambda$testBackwardsCompatibilityForLoaConditionConfig$26a8868a$2", 0) => {
            forms(LOA_FLOW, loa_store_levels())
        }
        (LOA_TEST, "lambda$configureFlowsWithRecoveryCodes$a47537df$1", 0) => {
            Lambda::LoaRecoveryCodes
        }
        // Model-built flows.
        (SUBFLOWS_TEST, "lambda$setupFlows$26a8868a$1", 0) => {
            Lambda::SubflowsSetup { second: false }
        }
        (SUBFLOWS_TEST2, "lambda$setupFlows$26a8868a$1", 0) => {
            Lambda::SubflowsSetup { second: true }
        }
        (FLOW_OVERRIDE_TEST, "lambda$setupFlows$c89a2c7c$1", 1) => match &args[0] {
            Value::Object { class, .. }
                if class == "org.keycloak.testsuite.forms.SerializableApplicationData" =>
            {
                let f = |n: &str| args[0].field(n).and_then(text);
                Lambda::FlowOverrideSetup {
                    base_url: f("applicationBaseUrl"),
                    management_url: f("applicationManagementUrl"),
                    redirect_url: f("applicationRedirectUrl"),
                }
            }
            _ => return None,
        },
        (FLOW_OVERRIDE_TEST, "lambda$testWithRemovedFlowOverrideByClient$752c3575$1", 1) => {
            match &args[0] {
                Value::Object { class, .. }
                    if class
                        == "org.keycloak.representations.idm.AuthenticationFlowRepresentation" =>
                {
                    Lambda::RemoveFlowEntity(args[0].field("id").and_then(text))
                }
                _ => return None,
            }
        }
        // Required actions and credentials.
        (EMAIL_VERIFICATION_TEST, "lambda$clearCooldownForUser$a72cc944$1", 1) => {
            Lambda::RemoveSingleUseObject(s(0)?)
        }
        (APP_INITIATED_RESET_TEST, "lambda$resetPassword$ce82ee4f$1", 1) => {
            Lambda::RootAuthSession {
                cookie: s(0)?,
                present: true,
            }
        }
        (APP_INITIATED_RESET_TEST, "lambda$resetPassword$ce82ee4f$2", 1) => {
            Lambda::RootAuthSession {
                cookie: s(0)?,
                present: false,
            }
        }
        (LOGIN_TEST, "lambda$testAuthSessionIdCookieFormat$ce82ee4f$1", 1) => {
            Lambda::RootAuthSessionById(s(0)?)
        }
        (BRUTE_FORCE_TEST, "lambda$testCacheExpiryForTemporaryLockout$761078ee$1", 1) => {
            Lambda::LoginFailureExpired(s(0)?)
        }
        (PASSWORD_HASHING_TEST, "lambda$fetchCredentials$d40e74c9$1", 1) => {
            Lambda::FetchCredentials(s(0)?)
        }
        (
            PASSWORD_HASHING_TEST,
            "lambda$testPasswordRehashedOnAlgorithmChangedWithMigratedSalt$68a7a68e$1",
            1,
        ) => Lambda::DummySalt(s(0)?),
        (PASSWORD_HASHING_TEST, "lambda$configurePaddingForKeycloak$59cc3c93$1", 1) => {
            Lambda::Pbkdf2Sha256Padding(integer(&args[0])?)
        }
        // RecoveryAuthnCodesAuthenticatorTest.
        (
            RECOVERY_CODES_TEST,
            "lambda$configureBrowserFlowWithRecoveryAuthnCodes$84c4124f$1",
            0,
        ) => copy_browser(RECOVERY_FLOW),
        (
            RECOVERY_CODES_TEST,
            "lambda$configureBrowserFlowWithRecoveryAuthnCodes$65f52aee$1",
            1,
        ) => {
            let delay = match boxed(&args[0], "java.lang.Long")? {
                Value::Int(n) => n.to_string(),
                _ => return None,
            };
            forms(
                RECOVERY_FLOW,
                vec![
                    exec(REQUIRED, USERNAME_FORM),
                    sub(
                        REQUIRED,
                        vec![
                            exec(ALTERNATIVE, PASSWORD_FORM),
                            named_sub(
                                "Recovery-Authn-Codes subflow",
                                BASIC_FLOW,
                                ALTERNATIVE,
                                vec![
                                    exec(REQUIRED, RECOVERY_CODES),
                                    exec_cfg(REQUIRED, DELAYED, &[("delay", &delay)]),
                                ],
                            ),
                        ],
                    ),
                ],
            )
        }
        // BackwardsCompatibilityUserStorageTest: the same copied browser flow, with the codes in a nested subflow.
        (
            BACKWARDS_STORAGE_TEST,
            "lambda$configureBrowserFlowWithRecoveryAuthnCodes$84c4124f$1",
            0,
        ) => copy_browser(RECOVERY_FLOW),
        (
            BACKWARDS_STORAGE_TEST,
            "lambda$configureBrowserFlowWithRecoveryAuthnCodes$65f52aee$1",
            1,
        ) => {
            let delay = match boxed(&args[0], "java.lang.Long")? {
                Value::Int(n) => n.to_string(),
                _ => return None,
            };
            forms(
                RECOVERY_FLOW,
                vec![
                    exec(REQUIRED, USERNAME_PASSWORD_FORM),
                    sub(
                        REQUIRED,
                        vec![named_sub(
                            "Recovery-Authn-Codes subflow",
                            BASIC_FLOW,
                            ALTERNATIVE,
                            vec![
                                exec(REQUIRED, RECOVERY_CODES),
                                exec_cfg(REQUIRED, DELAYED, &[("delay", &delay)]),
                            ],
                        )],
                    ),
                ],
            )
        }
        (RECOVERY_CODES_TEST, "lambda$createRecoveryAuthnCodesForUser$cdf9f960$1", 1) => {
            Lambda::RecoveryCodesForUser(string_list(&args[0])?)
        }
        (VERIFY_PROFILE_TEST, "lambda$setEmptyFirstNameAndCustomAttribute$f7432996$1", 0) => {
            Lambda::EmptyFirstNameAndCustomAttribute
        }
        _ => return None,
    };
    Some(l)
}

/// The old suite's `testing/run-on-server` entry: `None` for a lambda this module does not hold, else how it ends.
pub(super) async fn run(
    realm: &Realm,
    capturing: &str,
    impl_class: &str,
    method: &str,
    args: &[Value],
) -> Option<Result<Answer, String>> {
    let lambda = recognise(capturing, impl_class, method, args)?;
    Some(match Box::pin(body(realm, lambda)).await {
        Ok(a) => Ok(a),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

fn realm_by_name(name: &str) -> Result<std::sync::Arc<Realm>, Stop> {
    // `session.realms().getRealmByName(name)`, then dereferenced.
    crate::realm::realm(name).ok_or(Stop::Thrown(Thrown::NullPointer))
}

async fn body(realm: &Realm, lambda: Lambda) -> Result<Answer, Stop> {
    match lambda {
        Lambda::Copy {
            original,
            alias,
            binding,
            if_absent,
        } => {
            if if_absent && realm_flow_exists(realm, &alias).await? {
                return Ok(Answer::Nothing);
            }
            if realm_flow_exists(realm, original).await? {
                clear_stale_flow(realm, &alias).await?;
            }
            crate::admin::authentication::flow_util_copy_flow(realm, original, &alias, binding)
                .await?
                .ok_or_else(|| {
                    flow_util_exception(&format!("Can't copy flow: {original} does not exist"))
                })?;
            Ok(Answer::Nothing)
        }
        Lambda::Build {
            alias,
            forms,
            clear,
            nodes,
            define,
        } => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = f.select_flow(&alias)?;
            let target = if forms {
                f.in_forms(&alias)?
            } else {
                flow.clone()
            };
            if clear {
                f.clear(&target);
            }
            let mut at = Cursor::at(&target);
            f.build(&mut at, &nodes);
            if let Some(column) = define {
                f.define_as(column, &flow);
            }
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::RemoveExecution { alias, index } => {
            let mut f = FlowUtil::load(realm).await?;
            let flow = f.select_flow(&alias)?;
            f.remove_execution_at(&mut Cursor::at(&flow), index)?;
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::LoaRecoveryCodes => {
            let mut f = FlowUtil::load(realm).await?;
            f.select_flow(LOA_FLOW)?;
            // The forms' own `FlowUtil` selects `level2-subflow`: its priorities start again at 10.
            f.in_forms(LOA_FLOW)?;
            let level2 = f.select_flow("level2-subflow")?;
            let mut at = Cursor::at(&level2);
            f.remove_execution_at(&mut at, 1)?;
            f.build(
                &mut at,
                &[
                    exec(ALTERNATIVE, OTP_FORM),
                    exec(ALTERNATIVE, RECOVERY_CODES),
                ],
            );
            f.commit(realm).await?;
            Ok(Answer::Nothing)
        }
        Lambda::TimeService(set) => {
            let was = crate::clock::set_cache_follows_time(set);
            if was == set {
                crate::clock::set_cache_follows_time(was);
                let message = if set {
                    "Calling setTestingTimeService when testing TimeService was already set"
                } else {
                    "Calling revertTimeService when testing TimeService was not set"
                };
                return Err(Stop::Server(format!(
                    "java.lang.IllegalStateException: {message}"
                )));
            }
            Ok(Answer::Nothing)
        }
        Lambda::RootAuthSession { cookie, present } => {
            let test = realm_by_name("test")?;
            let found = crate::oidc::auth_session::verify_cookie_value(&test, &cookie)
                .and_then(|id| crate::oidc::auth_session::root(&test, &id));
            if present {
                super::junit4::assert_not_null(found.is_some())?;
            } else {
                super::junit4::assert_null(found.map(|r| r.id).as_deref())?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::RootAuthSessionById(id) => {
            super::junit4::assert_not_null(crate::oidc::auth_session::exists_in_any_realm(&id))?;
            Ok(Answer::Nothing)
        }
        Lambda::RemoveSingleUseObject(key) => {
            crate::oidc::login_actions::required_actions::remove_cooldown(&key);
            Ok(Answer::Nothing)
        }
        Lambda::SessionLimitsSetup => session_limits_setup().await,
        Lambda::SessionLimitsConfigItem { alias, key, value } => {
            let test = realm_by_name("test")?;
            let mut f = FlowUtil::load(&test).await?;
            let flow = f.flow_by_alias(&alias).ok_or(Thrown::NullPointer)?;
            let config = f
                .config_by_alias(&format!("user-session-limits-{flow}"))
                .ok_or(Thrown::NullPointer)?;
            f.put_config_entry(&config, &key, &value);
            f.commit(&test).await?;
            Ok(Answer::Nothing)
        }
        Lambda::SessionLimitsBroker {
            realm: name,
            behavior,
            realm_limit,
            client_limit,
            idp,
        } => {
            let target = realm_by_name(&name)?;
            let mut f = FlowUtil::load(&target).await?;
            let flow = f.add_flow(
                "post-broker",
                Some("post-broker flow with session limits"),
                BASIC_FLOW,
                true,
                false,
            );
            configure_session_limits(&mut f, &flow, &behavior, &realm_limit, &client_limit);
            let provider = target
                .identity_providers
                .iter()
                .find(|i| i.alias.as_deref() == Some(idp.as_str()))
                .ok_or(Thrown::NullPointer)?;
            f.push(Write::Update {
                table: "identity_provider",
                key: vec![("internal_id", json!(provider.internal_id))],
                set: vec![("post_broker_login_flow_id", json!(flow))],
            });
            f.commit(&target).await?;
            Ok(Answer::Nothing)
        }
        Lambda::SessionCount {
            realm: name,
            username,
            count,
        } => {
            let target = realm_by_name(&name)?;
            let user = crate::users::by_username(&target.id, &username)
                .await?
                .ok_or(Thrown::NullPointer)?;
            let sessions = crate::oidc::session::user_sessions(&target.id, &user.id, false).await?;
            super::junit4::assert_equals(count, sessions.len() as i64)?;
            Ok(Answer::Nothing)
        }
        Lambda::ClientSessionCount {
            realm: name,
            username,
            count,
            client,
        } => {
            let target = realm_by_name(&name)?;
            let user = crate::users::by_username(&target.id, &username)
                .await?
                .ok_or(Thrown::NullPointer)?;
            // `realm.getClientByClientId(clientId)`: a missing client fails in the session provider.
            let client = target
                .client_by_client_id(&client)
                .ok_or(Thrown::NullPointer)?;
            let sessions =
                crate::oidc::session::client_user_sessions(&target.id, &client.id, false).await?;
            let n = sessions
                .iter()
                .filter(|s| s.session.user_id == user.id)
                .count();
            super::junit4::assert_equals(count, n as i64)?;
            Ok(Answer::Nothing)
        }
        Lambda::FetchCredentials(username) => {
            let captured = [Captured::Str(username)];
            // RunHelpers' fetch takes the first password credential; this one answers null when there is none.
            match lambdas::run(realm, lambdas::Lambda::FetchCredentials, &captured).await {
                Some(Ok(Answer::Thrown(Thrown::ListIndexOutOfBounds { .. }))) => {
                    Ok(Answer::Nothing)
                }
                Some(Ok(a)) => Ok(a),
                Some(Err(e)) => Err(Stop::Server(e)),
                None => Err(Stop::Server("fetchCredentials not run".into())),
            }
        }
        Lambda::LoginFailureExpired(realm_id) => {
            // `session.realms().getRealm(realmId)`, `session.users().getUserByEmail(realm, ...)`: a missing one is
            // the NPE of its next call.
            let target = crate::realm::realm_by_id(&realm_id).ok_or(Thrown::NullPointer)?;
            let user = crate::users::by_email(&target.id, "test-user@localhost")
                .await?
                .ok()
                .flatten()
                .ok_or(Thrown::NullPointer)?;
            let failure = crate::admin::attack_detection::get(&target, &user.id);
            super::junit4::assert_null(failure.as_ref().map(|_| "UserLoginFailureModel"))?;
            Ok(Answer::Nothing)
        }
        Lambda::DummySalt(id) => {
            // `em.find(CredentialEntity.class, id).setSalt(...)`: a missing credential is the NPE.
            let rows = store::backend()
                .select("credential", &[("id", json!(id))])
                .await?;
            if rows.first().is_none() {
                return Err(Thrown::NullPointer.into());
            }
            Ok(Answer::Nothing)
        }
        Lambda::Pbkdf2Sha256Padding(length) => {
            let previous =
                crate::credential::set_max_padding_length("pbkdf2-sha256", length as i32)
                    .unwrap_or(0);
            Ok(Answer::Json(previous.to_string()))
        }
        Lambda::RecoveryCodesForUser(codes) => {
            let target = realm_by_name("test")?;
            let user = crate::users::by_username(&target.id, "test-user@localhost")
                .await?
                .ok_or(Thrown::NullPointer)?;
            let writes = crate::oidc::login_actions::recovery_codes::credential_writes(
                &user,
                &codes,
                crate::clock::current_time_millis(),
                None,
            );
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::EmptyFirstNameAndCustomAttribute => {
            let user = crate::users::by_username(&realm.id, "login-test")
                .await?
                .ok_or(Thrown::NullPointer)?;
            store::backend()
                .execute(&[
                    Write::Update {
                        table: "user_entity",
                        key: vec![("id", json!(user.id))],
                        set: vec![("first_name", json!(""))],
                    },
                    Write::Delete {
                        table: "user_attribute",
                        key: vec![("user_id", json!(user.id)), ("name", json!("test"))],
                    },
                    Write::Insert {
                        table: "user_attribute",
                        values: crate::admin::users::attribute_row(&user.id, "test", "test"),
                    },
                ])
                .await?;
            Ok(Answer::Nothing)
        }
        Lambda::SubflowsSetup { second } => subflows_setup(second).await,
        Lambda::FlowOverrideSetup {
            base_url,
            management_url,
            redirect_url,
        } => flow_override_setup(base_url, management_url, redirect_url).await,
        Lambda::RemoveFlowEntity(id) => {
            // `em.find(AuthenticationFlowEntity.class, null)` is JPA's `IllegalArgumentException`.
            let id = id.ok_or_else(|| {
                Stop::Server("java.lang.IllegalArgumentException: id to load is required".into())
            })?;
            let rows = store::backend()
                .select("authentication_flow", &[("id", json!(id))])
                .await?;
            let Some(row) = rows.first() else {
                // `em.remove(null)`.
                return Err(Stop::Server(
                    "java.lang.IllegalArgumentException: entity is null".into(),
                ));
            };
            remember_stale_flow(realm, row.opt("alias"), &id).await?;
            store::backend()
                .execute(&[
                    Write::Delete {
                        table: "authentication_execution",
                        key: vec![("flow_id", json!(id))],
                    },
                    Write::Delete {
                        table: "authentication_flow",
                        key: vec![("id", json!(id))],
                    },
                ])
                .await?;
            crate::realm::reload_realms(&[&realm.id]).await?;
            Ok(Answer::Nothing)
        }
        Lambda::RemoveUser(username) => {
            if let Some(user) = crate::users::by_username(&realm.id, username).await? {
                super::remove_user(realm, &user.id).await?;
            }
            Ok(Answer::Nothing)
        }
    }
}

/// A flow the realm cache still holds after [`Lambda::RemoveFlowEntity`] removed its row behind the cache's back: the
/// realm, its alias and the executions the cache remembers, each as (sub-flow id, config id). The JPA removal cascades
/// to the executions only, so the copy's sub-flows (`Copy of Browser Flow forms`, ...) and configs stay in the store.
struct StaleFlow {
    realm_id: String,
    alias: String,
    executions: Vec<(Option<String>, Option<String>)>,
}

/// The stale flows by realm and alias; keyclaw has no realm cache, so the testsuite keeps what the oracle's would.
static STALE_FLOWS: std::sync::Mutex<Vec<StaleFlow>> = std::sync::Mutex::new(Vec::new());

/// The removed flow's executions, read before the cascade deletes them, kept as the stale cached flow of its alias.
async fn remember_stale_flow(realm: &Realm, alias: Option<&str>, id: &str) -> Result<(), Stop> {
    let Some(alias) = alias else {
        return Ok(());
    };
    let executions = store::backend()
        .select("authentication_execution", &[("flow_id", json!(id))])
        .await?
        .iter()
        .map(|r| {
            let sub = r
                .get("authenticator_flow")
                .as_bool()
                .unwrap_or(false)
                .then(|| r.opt("auth_flow_id").map(str::to_owned))
                .flatten();
            (sub, r.opt("auth_config").map(str::to_owned))
        })
        .collect();
    let mut stale = STALE_FLOWS.lock().unwrap_or_else(|e| e.into_inner());
    stale.retain(|s| !(s.realm_id == realm.id && s.alias == alias));
    stale.push(StaleFlow {
        realm_id: realm.id.clone(),
        alias: alias.to_owned(),
        executions,
    });
    Ok(())
}

/// `FlowUtil.copyFlow`'s `realm.getFlowByAlias(newAlias)` answered by the oracle's stale realm cache after a JPA
/// removal: `clearAuthenticationFlow` over the cached executions removes the sub-flows (their own executions, sub-flows
/// and configs first) and configs still in the store, and `realm.removeAuthenticationFlow` finds no row. Without a
/// stale flow of `alias`, or when the store holds a flow of that alias again (the copy clears that one), nothing.
async fn clear_stale_flow(realm: &Realm, alias: &str) -> Result<(), Stop> {
    let stale = {
        let mut all = STALE_FLOWS.lock().unwrap_or_else(|e| e.into_inner());
        let Some(i) = all
            .iter()
            .position(|s| s.realm_id == realm.id && s.alias == alias)
        else {
            return Ok(());
        };
        all.swap_remove(i)
    };
    if realm_flow_exists(realm, alias).await? {
        return Ok(());
    }
    let backend = store::backend();
    let (mut configs, mut executions, mut flows) = (Vec::new(), Vec::new(), Vec::new());
    // Depth first as `clearAuthenticationFlow` recurses; the order within each kind does not matter to the deletes.
    let mut pending = stale.executions;
    while let Some((sub, config)) = pending.pop() {
        if let Some(sub) = sub {
            let rows = backend
                .select("authentication_flow", &[("id", json!(sub))])
                .await?;
            if !rows.is_empty() {
                for r in backend
                    .select("authentication_execution", &[("flow_id", json!(sub))])
                    .await?
                    .iter()
                {
                    executions.push(r.str("id").to_owned());
                    let child = r
                        .get("authenticator_flow")
                        .as_bool()
                        .unwrap_or(false)
                        .then(|| r.opt("auth_flow_id").map(str::to_owned))
                        .flatten();
                    pending.push((child, r.opt("auth_config").map(str::to_owned)));
                }
                flows.push(sub);
            }
        }
        if let Some(c) = config
            && !configs.contains(&c)
        {
            configs.push(c);
        }
    }
    let mut writes = Vec::new();
    for c in &configs {
        writes.push(Write::Delete {
            table: "authenticator_config_entry",
            key: vec![("authenticator_id", json!(c))],
        });
        writes.push(Write::Delete {
            table: "authenticator_config",
            key: vec![("id", json!(c))],
        });
    }
    for e in executions {
        writes.push(Write::Delete {
            table: "authentication_execution",
            key: vec![("id", json!(e))],
        });
    }
    // Executions refer to their flow: the deepest sub-flow goes first.
    for f in flows.into_iter().rev() {
        writes.push(Write::Delete {
            table: "authentication_flow",
            key: vec![("id", json!(f))],
        });
    }
    if writes.is_empty() {
        return Ok(());
    }
    backend.execute(&writes).await?;
    crate::realm::reload_realms(&[&realm.id]).await?;
    Ok(())
}

/// `realm.getFlowByAlias(alias) != null`.
async fn realm_flow_exists(realm: &Realm, alias: &str) -> Result<bool, Stop> {
    let rows = store::backend()
        .select(
            "authentication_flow",
            &[("realm_id", json!(realm.id)), ("alias", json!(alias))],
        )
        .await?;
    Ok(rows.first().is_some())
}

/// `UserSessionLimitsUtil.configureSessionLimits(realm, flow, behavior, realmLimit, clientLimit)`: a `REQUIRED`
/// `user-session-limits` execution at priority 30 with the config `user-session-limits-<flow id>`.
fn configure_session_limits(
    f: &mut FlowUtil,
    flow: &str,
    behavior: &str,
    realm_limit: &str,
    client_limit: &str,
) {
    let entries = [
        (BEHAVIOR, behavior),
        (USER_REALM_LIMIT, realm_limit),
        (USER_CLIENT_LIMIT, client_limit),
        (ERROR_MESSAGE, ERROR_TO_DISPLAY),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()));
    let config = f.add_config(None, &format!("user-session-limits-{flow}"), &entries);
    f.add_raw_execution(
        flow,
        Some(USER_SESSION_LIMITS),
        REQUIRED,
        30,
        None,
        Some(&config),
    );
}

/// `UserSessionLimitsTest.setupFlows`: the browser flow gets a username-password form at priority 20, the browser,
/// direct grant and reset credentials flows the session limits (deny, realm 0, client 1), and the clients
/// `direct-grant-1` and `direct-grant-2` are added.
async fn session_limits_setup() -> Result<Answer, Stop> {
    let test = realm_by_name("test")?;
    let mut f = FlowUtil::load(&test).await?;
    // `realm.getBrowserFlow()` and the others, dereferenced.
    let bound = |column: &str| {
        test.column_str(column)
            .map(str::to_owned)
            .ok_or(Stop::Thrown(Thrown::NullPointer))
    };
    let browser = bound(BROWSER_BINDING)?;
    f.add_raw_execution(
        &browser,
        Some(USERNAME_PASSWORD_FORM),
        REQUIRED,
        20,
        None,
        None,
    );
    configure_session_limits(&mut f, &browser, DENY_NEW_SESSION, "0", "1");
    let direct = bound(DIRECT_GRANT_BINDING)?;
    configure_session_limits(&mut f, &direct, DENY_NEW_SESSION, "0", "1");
    let reset = bound(RESET_CREDENTIALS_BINDING)?;
    configure_session_limits(&mut f, &reset, DENY_NEW_SESSION, "0", "1");
    for client_id in ["direct-grant-1", "direct-grant-2"] {
        let client = NewClient {
            client_id,
            name: Some(client_id),
            secret: "password",
            direct_access_grants: true,
            ..NewClient::default()
        };
        add_client(&mut f, &test, &client)?;
    }
    f.commit(&test).await?;
    Ok(Answer::Nothing)
}

/// One `addAuthenticatorExecution` of the model-built flows: parent, authenticator or sub-flow, requirement, priority,
/// config alias and entries.
struct RawExec<'a> {
    parent: &'a str,
    authenticator: Option<&'a str>,
    flow: Option<&'a str>,
    requirement: i64,
    priority: i64,
    config: Option<(&'a str, &'a [(&'a str, &'a str)])>,
}

fn raw(f: &mut FlowUtil, e: RawExec<'_>) {
    let config = e.config.map(|(alias, entries)| {
        let entries: Vec<(String, String)> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        f.add_config(None, alias, &entries)
    });
    f.add_raw_execution(
        e.parent,
        e.authenticator,
        e.requirement,
        e.priority,
        e.flow,
        config.as_deref(),
    );
}

/// `AuthenticatorSubflowsTest(2).setupFlows`: unless the browser binding is already `parent-flow`, a built-in top-level
/// `parent-flow` bound as the browser flow with its alternative sub-flows.
async fn subflows_setup(second: bool) -> Result<Answer, Stop> {
    let test = realm_by_name("test")?;
    let mut f = FlowUtil::load(&test).await?;
    // `realm.getBrowserFlow().getAlias()`.
    let browser = test
        .column_str(BROWSER_BINDING)
        .ok_or(Thrown::NullPointer)?;
    if f.flow_alias(browser).as_deref() == Some("parent-flow") {
        return Ok(Answer::Nothing);
    }
    let parent = f.add_flow(
        "parent-flow",
        Some("browser based authentication"),
        BASIC_FLOW,
        true,
        true,
    );
    f.define_as(BROWSER_BINDING, &parent);
    let subflow = |f: &mut FlowUtil, alias: &str, description: &str| {
        f.add_flow(alias, Some(description), BASIC_FLOW, false, true)
    };
    let bar1: &[(&str, &str)] = &[("expected_value", "bar1")];

    let s1 = subflow(
        &mut f,
        "subflow-1",
        "Parameter 'foo=bar1' AND username+password",
    );
    raw(
        &mut f,
        RawExec {
            parent: &parent,
            authenticator: None,
            flow: Some(&s1),
            requirement: ALTERNATIVE,
            priority: 10,
            config: None,
        },
    );
    let (param_priority, form_priority) = if second { (20, 10) } else { (10, 20) };
    if second {
        raw(
            &mut f,
            RawExec {
                parent: &s1,
                authenticator: Some(USERNAME_PASSWORD_FORM),
                flow: None,
                requirement: REQUIRED,
                priority: form_priority,
                config: None,
            },
        );
        raw(
            &mut f,
            RawExec {
                parent: &s1,
                authenticator: Some(EXPECTED_PARAM),
                flow: None,
                requirement: REQUIRED,
                priority: param_priority,
                config: Some(("bar1", bar1)),
            },
        );
    } else {
        raw(
            &mut f,
            RawExec {
                parent: &s1,
                authenticator: Some(EXPECTED_PARAM),
                flow: None,
                requirement: REQUIRED,
                priority: param_priority,
                config: Some(("bar1", bar1)),
            },
        );
        raw(
            &mut f,
            RawExec {
                parent: &s1,
                authenticator: Some(USERNAME_PASSWORD_FORM),
                flow: None,
                requirement: REQUIRED,
                priority: form_priority,
                config: None,
            },
        );
    }

    let s2 = subflow(&mut f, "subflow-2", "username+password AND pushButton");
    raw(
        &mut f,
        RawExec {
            parent: &parent,
            authenticator: None,
            flow: Some(&s2),
            requirement: ALTERNATIVE,
            priority: 20,
            config: None,
        },
    );
    raw(
        &mut f,
        RawExec {
            parent: &s2,
            authenticator: Some(PUSH_BUTTON),
            flow: None,
            requirement: REQUIRED,
            priority: 10,
            config: None,
        },
    );
    if second {
        f.commit(&test).await?;
        return Ok(Answer::Nothing);
    }
    raw(
        &mut f,
        RawExec {
            parent: &s2,
            authenticator: Some(USERNAME_PASSWORD_FORM),
            flow: None,
            requirement: REQUIRED,
            priority: 20,
            config: None,
        },
    );

    let s3 = subflow(
        &mut f,
        "subflow-3",
        "alternative subflow with child subflows",
    );
    raw(
        &mut f,
        RawExec {
            parent: &parent,
            authenticator: None,
            flow: Some(&s3),
            requirement: ALTERNATIVE,
            priority: 30,
            config: None,
        },
    );
    let s31 = subflow(&mut f, "subflow-31", "subflow-31");
    raw(
        &mut f,
        RawExec {
            parent: &s3,
            authenticator: None,
            flow: Some(&s31),
            requirement: ALTERNATIVE,
            priority: 10,
            config: None,
        },
    );
    let bar2: &[(&str, &str)] = &[
        ("expected_value", "bar2"),
        ("logged_user", "john-doh@localhost"),
    ];
    raw(
        &mut f,
        RawExec {
            parent: &s31,
            authenticator: Some(EXPECTED_PARAM),
            flow: None,
            requirement: REQUIRED,
            priority: 10,
            config: Some(("bar2", bar2)),
        },
    );
    raw(
        &mut f,
        RawExec {
            parent: &s31,
            authenticator: Some(PUSH_BUTTON),
            flow: None,
            requirement: REQUIRED,
            priority: 20,
            config: None,
        },
    );
    let bar3: &[(&str, &str)] = &[
        ("expected_value", "bar3"),
        ("logged_user", "keycloak-user@localhost"),
    ];
    raw(
        &mut f,
        RawExec {
            parent: &s3,
            authenticator: Some(EXPECTED_PARAM),
            flow: None,
            requirement: ALTERNATIVE,
            priority: 20,
            config: Some(("bar3", bar3)),
        },
    );
    f.commit(&test).await?;
    Ok(Answer::Nothing)
}

/// `FlowOverrideTest.setupFlows`: unless `test-app-flow` exists, `test-app` allows direct grants, the flows
/// `parent-flow` (push button, then username-password) and `direct-override-flow` (`testsuite-username`) are added, and
/// the clients `test-app-flow` and `test-app-direct-override` bind them as overrides.
async fn flow_override_setup(
    base_url: Option<String>,
    management_url: Option<String>,
    redirect_url: Option<String>,
) -> Result<Answer, Stop> {
    let test = realm_by_name("test")?;
    if test.client_by_client_id("test-app-flow").is_some() {
        return Ok(Answer::Nothing);
    }
    let mut f = FlowUtil::load(&test).await?;
    let app = test
        .client_by_client_id("test-app")
        .ok_or(Thrown::NullPointer)?;
    f.push(Write::Update {
        table: "client",
        key: vec![("id", json!(app.id))],
        set: vec![("direct_access_grants_enabled", json!(true))],
    });
    let parent = f.add_flow(
        "parent-flow",
        Some("browser based authentication"),
        BASIC_FLOW,
        true,
        true,
    );
    let s2 = f.add_flow(
        "subflow-2",
        Some("username+password AND pushButton"),
        BASIC_FLOW,
        false,
        true,
    );
    raw(
        &mut f,
        RawExec {
            parent: &parent,
            authenticator: None,
            flow: Some(&s2),
            requirement: ALTERNATIVE,
            priority: 20,
            config: None,
        },
    );
    raw(
        &mut f,
        RawExec {
            parent: &s2,
            authenticator: Some(PUSH_BUTTON),
            flow: None,
            requirement: REQUIRED,
            priority: 10,
            config: None,
        },
    );
    raw(
        &mut f,
        RawExec {
            parent: &s2,
            authenticator: Some(USERNAME_PASSWORD_FORM),
            flow: None,
            requirement: REQUIRED,
            priority: 20,
            config: None,
        },
    );
    let flow_client = NewClient {
        client_id: "test-app-flow",
        secret: "password",
        base_url: base_url.as_deref(),
        management_url: management_url.as_deref(),
        redirect_uri: redirect_url.as_deref(),
        bindings: vec![("browser", parent.clone())],
        ..NewClient::default()
    };
    add_client(&mut f, &test, &flow_client)?;
    let direct = f.add_flow(
        "direct-override-flow",
        Some("direct grant based authentication"),
        BASIC_FLOW,
        true,
        true,
    );
    raw(
        &mut f,
        RawExec {
            parent: &direct,
            authenticator: Some(USERNAME_ONLY),
            flow: None,
            requirement: REQUIRED,
            priority: 10,
            config: None,
        },
    );
    let direct_client = NewClient {
        client_id: "test-app-direct-override",
        secret: "password",
        base_url: base_url.as_deref(),
        management_url: management_url.as_deref(),
        redirect_uri: redirect_url.as_deref(),
        direct_access_grants: true,
        bindings: vec![
            ("browser", parent.clone()),
            ("direct_grant", direct.clone()),
        ],
        ..NewClient::default()
    };
    add_client(&mut f, &test, &direct_client)?;
    f.commit(&test).await?;
    Ok(Answer::Nothing)
}

/// `realm.addClient(clientId)` and the setters the lambdas call on it.
#[derive(Default)]
struct NewClient<'a> {
    client_id: &'a str,
    name: Option<&'a str>,
    secret: &'a str,
    base_url: Option<&'a str>,
    management_url: Option<&'a str>,
    redirect_uri: Option<&'a str>,
    direct_access_grants: bool,
    bindings: Vec<(&'static str, String)>,
}

/// `RealmModel.addClient(clientId)` (`JpaRealmProvider.addClient`: a bare entity, enabled with the standard flow, every
/// other field the entity's default, no protocol and so no default client scopes), then the setters.
fn add_client(f: &mut FlowUtil, realm: &Realm, c: &NewClient<'_>) -> Result<(), Stop> {
    if realm.client_by_client_id(c.client_id).is_some() {
        return Err(Stop::Server(format!(
            "org.keycloak.models.ModelDuplicateException: duplicate client {}",
            c.client_id
        )));
    }
    let id = crate::crypto::uuid_v4();
    let opt = |v: Option<&str>| v.map_or(Json::Null, |s| json!(s));
    f.push(Write::Insert {
        table: "client",
        values: vec![
            ("id", json!(id)),
            ("enabled", json!(true)),
            ("full_scope_allowed", json!(false)),
            ("client_id", json!(c.client_id)),
            ("not_before", json!(0)),
            ("public_client", json!(false)),
            ("secret", json!(c.secret)),
            ("base_url", opt(c.base_url)),
            ("bearer_only", json!(false)),
            ("management_url", opt(c.management_url)),
            ("surrogate_auth_required", json!(false)),
            ("realm_id", json!(realm.id)),
            ("protocol", Json::Null),
            ("node_rereg_timeout", json!(0)),
            ("frontchannel_logout", json!(false)),
            ("consent_required", json!(false)),
            ("name", opt(c.name)),
            ("service_accounts_enabled", json!(false)),
            ("client_authenticator_type", Json::Null),
            ("root_url", Json::Null),
            ("description", Json::Null),
            ("registration_token", Json::Null),
            ("standard_flow_enabled", json!(true)),
            ("implicit_flow_enabled", json!(false)),
            (
                "direct_access_grants_enabled",
                json!(c.direct_access_grants),
            ),
            ("always_display_in_console", json!(false)),
        ],
    });
    if let Some(uri) = c.redirect_uri {
        f.push(Write::Insert {
            table: "redirect_uris",
            values: vec![("client_id", json!(id)), ("value", json!(uri))],
        });
    }
    for (binding, flow) in &c.bindings {
        f.push(Write::Insert {
            table: "client_auth_flow_bindings",
            values: vec![
                ("client_id", json!(id)),
                ("flow_id", json!(flow)),
                ("binding_name", json!(binding)),
            ],
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_map(entries: &[(&str, &str)]) -> Value {
        let mut annotations = vec![Value::Block(vec![
            0,
            0,
            0,
            16,
            0,
            0,
            0,
            entries.len() as u8,
        ])];
        for (k, v) in entries {
            annotations.push(Value::Str((*k).into()));
            annotations.push(Value::Str((*v).into()));
        }
        Value::Object {
            class: "java.util.HashMap".into(),
            fields: vec![],
            annotations,
        }
    }

    #[test]
    fn a_string_map_is_decoded() {
        assert_eq!(
            string_map(&hash_map(&[("a", "1"), ("b", "2")])),
            Some(vec![("a".into(), "1".into()), ("b".into(), "2".into())])
        );
        assert_eq!(string_map(&Value::Str("x".into())), None);
    }

    #[test]
    fn method_references_to_the_time_service_are_recognised() {
        let r = recognise(
            "org.keycloak.testsuite.forms.BruteForceTest",
            INFINISPAN_TEST_UTIL,
            "setTestingTimeService",
            &[],
        );
        assert!(matches!(r, Some(Lambda::TimeService(true))));
        let r = recognise(
            "org.keycloak.testsuite.forms.BruteForceTest",
            INFINISPAN_TEST_UTIL,
            "revertTimeService",
            &[],
        );
        assert!(matches!(r, Some(Lambda::TimeService(false))));
    }

    #[test]
    fn a_copy_takes_its_captured_alias() {
        let r = recognise(
            BROWSER_FLOW_TEST,
            "org/keycloak/testsuite/forms/BrowserFlowTest",
            "lambda$configureBrowserFlowWithRequiredOTP$e8275ae8$1",
            &[Value::Str("browser - copy 1".into())],
        );
        assert!(
            matches!(r, Some(Lambda::Copy { ref alias, binding: Some(BROWSER_BINDING), .. }) if alias == "browser - copy 1")
        );
    }

    #[test]
    fn the_terms_requirement_is_the_captured_enum() {
        let args = [
            Value::Str("custom registration".into()),
            Value::Enum {
                class: "org.keycloak.models.AuthenticationExecutionModel$Requirement".into(),
                name: "DISABLED".into(),
            },
        ];
        let r = recognise(
            REGISTER_TEST,
            "org/keycloak/testsuite/forms/RegisterTest",
            "lambda$configureRegistrationFlowWithCustomRegistrationPageForm$77301ac6$1",
            &args,
        );
        let Some(Lambda::Build { nodes, .. }) = r else {
            panic!("not recognised");
        };
        let Node::Sub { children, .. } = &nodes[1] else {
            panic!()
        };
        let Node::Sub {
            children, provider, ..
        } = &children[0]
        else {
            panic!()
        };
        assert_eq!(*provider, FORM_FLOW);
        assert!(matches!(
            &children[3],
            Node::Exec {
                requirement: DISABLED,
                ..
            }
        ));
    }
}
