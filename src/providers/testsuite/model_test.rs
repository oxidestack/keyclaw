//! `testing/run-model-test-on-server` (`TestingResourceProvider.runModelTestOnServer`): the old suite's
//! `ModelTestExecutor` runs a `@ModelTest` method on the server instead of in the test JVM. It posts the method's
//! declaring class and name as the `testClassName` and `testMethodName` query parameters (no body) to the realm
//! `@ModelTest.realmName()` names, `master` by default; Keycloak loads the class through `TestClassLoader` (the test's
//! class server), instantiates it with its no-argument constructor, invokes the method with the request's
//! `KeycloakSession` and answers `SUCCESS`, or `EXCEPTION:<base64 of the serialized Throwable>` for anything thrown
//! (an `InvocationTargetException` unwrapped to the method's own throwable). `KeycloakTestingClient.runModelTest`
//! rethrows an `AssertionError` as itself, anything else wrapped in a `RunOnServerException`.
//!
//! keyclaw runs no Java: it runs the ported `@ModelTest` methods natively, recognised by class and method name
//! ([`TABLE`]). Any other class answers as Keycloak does when the class server cannot supply it:
//! `ClassNotFoundException(<class>)`; another method of a ported class answers `NoSuchMethodException` as
//! `Class.getDeclaredMethod(name, KeycloakSession.class)` throws it.
//!
//! Ported (from `testsuite/integration-arquillian/tests/base/src/test/java/org/keycloak/testsuite/`):
//!
//! - `federation.UserStorageGracefulDegradationTest`'s three methods, over `UserStorageManager`'s graceful degradation
//!   (`queryWithGracefulDegradation`, `getTotalUserCountWithGracefulDegradation`, 26.5.3): a user storage provider
//!   that throws while searching or counting is logged and contributes no users, the others still answer. The
//!   providers consulted are the local (JPA) storage and the realm's enabled `failing-user-storage` components
//!   ([`custom_storage::failing_user_storages`]); the old suite's other storage factories are not modelled here.
//! - `migration.MigrationDeniedTest`'s two methods: `new DefaultMigrationManager(session, false).migrate()`
//!   with `Version.VERSION` and the stored model version swapped for a snapshot and a release, which must throw the
//!   `ModelException` `Incorrect state of migration. …` ([`postgres::migration_denied`], the check startup makes);
//!   the test rolls its transaction back, so nothing is written here either.

use super::super::custom_storage::{self, StorageComponent};
use super::super::lambdas::Stop;
use super::super::run_on_server::{self as ros, Outcome, Thrown, exception, hamcrest};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::storage::postgres::{self, ModelVersion};

// `SerializationUtil.encodeException` of `new ClassNotFoundException(s)` and `new NoSuchMethodException(s)`, stack
// traces emptied (Temurin 21), without the "EXCEPTION:" prefix.
const CLASS_NOT_FOUND: &str = "rO0ABXNyACBqYXZhLmxhbmcuQ2xhc3NOb3RGb3VuZEV4Y2VwdGlvbn9azWY+1CCOAwABTAACZXh0ABVMamF2YS9sYW5nL1Rocm93YWJsZTt4cgAmamF2YS5sYW5nLlJlZmxlY3RpdmVPcGVyYXRpb25FeGNlcHRpb24AAAAAB1vNFQIAAHhyABNqYXZhLmxhbmcuRXhjZXB0aW9u0P0fPho7HMQCAAB4cgATamF2YS5sYW5nLlRocm93YWJsZdXGNSc5d7jLAwAETAAFY2F1c2VxAH4AAUwADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBwdAAFQEAwQEB1cgAeW0xqYXZhLmxhbmcuU3RhY2tUcmFjZUVsZW1lbnQ7AkYqPDz9IjkCAAB4cAAAAABzcgAfamF2YS51dGlsLkNvbGxlY3Rpb25zJEVtcHR5TGlzdHq4F7Q8p57eAgAAeHB4cHg=";
const NO_SUCH_METHOD: &str = "rO0ABXNyAB9qYXZhLmxhbmcuTm9TdWNoTWV0aG9kRXhjZXB0aW9uRd29nl7GBdsCAAB4cgAmamF2YS5sYW5nLlJlZmxlY3RpdmVPcGVyYXRpb25FeGNlcHRpb24AAAAAB1vNFQIAAHhyABNqYXZhLmxhbmcuRXhjZXB0aW9u0P0fPho7HMQCAAB4cgATamF2YS5sYW5nLlRocm93YWJsZdXGNSc5d7jLAwAETAAFY2F1c2V0ABVMamF2YS9sYW5nL1Rocm93YWJsZTtMAA1kZXRhaWxNZXNzYWdldAASTGphdmEvbGFuZy9TdHJpbmc7WwAKc3RhY2tUcmFjZXQAHltMamF2YS9sYW5nL1N0YWNrVHJhY2VFbGVtZW50O0wAFHN1cHByZXNzZWRFeGNlcHRpb25zdAAQTGphdmEvdXRpbC9MaXN0O3hwcQB+AAh0AAVAQDBAQHVyAB5bTGphdmEubGFuZy5TdGFja1RyYWNlRWxlbWVudDsCRio8PP0iOQIAAHhwAAAAAHNyAB9qYXZhLnV0aWwuQ29sbGVjdGlvbnMkRW1wdHlMaXN0ergXtDynnt4CAAB4cHg=";

/// The `@ModelTest` methods keyclaw runs natively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelTest {
    /// `UserStorageGracefulDegradationTest.testGracefulDegradationOnSearchFailure`.
    GracefulSearch,
    /// `UserStorageGracefulDegradationTest.testGracefulDegradationWithSearchString`.
    GracefulSearchString,
    /// `UserStorageGracefulDegradationTest.testGracefulDegradationOnCountFailure`.
    GracefulCount,
    /// A `validation.ValidatorsTest` / `validation.BuiltinValidatorsTest` method, by name.
    Validators(&'static str),
    /// A `user.profile.UserProfileTest` method, by name.
    UserProfile(&'static str),
    /// `MigrationDeniedTest.testMigrationDeniedWithDBSnapshotAndServerNonSnapshot` (`true`) and
    /// `testMigrationDeniedWithDBNonSnapshotAndServerSnapshot` (`false`).
    MigrationDenied { database_snapshot: bool },
    /// `UserStorageTest.testCast` (KEYCLOAK-4013): every credential provider that supports
    /// `CredentialAuthentication` is instantiated; none fails here.
    CredentialProvidersCast,
    /// `UserStorageTest.testCredentialCRUD`.
    CredentialCrud,
    /// A `federation.ldap.UserStorageGracefulDegradationLdapTest` method, by name: `ldap_lambdas`' steps.
    Ldap(&'static str),
}

const GRACEFUL: &str = "org.keycloak.testsuite.federation.UserStorageGracefulDegradationTest";
const VALIDATORS: &str = "org.keycloak.testsuite.validation.ValidatorsTest";
const BUILTIN_VALIDATORS: &str = "org.keycloak.testsuite.validation.BuiltinValidatorsTest";
const USER_PROFILE: &str = "org.keycloak.testsuite.user.profile.UserProfileTest";
const USER_STORAGE_TEST: &str = "org.keycloak.testsuite.federation.storage.UserStorageTest";
const GRACEFUL_LDAP: &str =
    "org.keycloak.testsuite.federation.ldap.UserStorageGracefulDegradationLdapTest";
const MIGRATION_DENIED: &str = "org.keycloak.testsuite.migration.MigrationDeniedTest";

/// (declaring class, method name, body).
pub const TABLE: &[(&str, &str, ModelTest)] = &[
    (
        GRACEFUL,
        "testGracefulDegradationOnSearchFailure",
        ModelTest::GracefulSearch,
    ),
    (
        GRACEFUL,
        "testGracefulDegradationWithSearchString",
        ModelTest::GracefulSearchString,
    ),
    (
        GRACEFUL,
        "testGracefulDegradationOnCountFailure",
        ModelTest::GracefulCount,
    ),
    (
        VALIDATORS,
        "simpleValidationWithContext",
        ModelTest::Validators("simpleValidationWithContext"),
    ),
    (
        VALIDATORS,
        "simpleValidationFluent",
        ModelTest::Validators("simpleValidationFluent"),
    ),
    (
        VALIDATORS,
        "simpleValidationLookup",
        ModelTest::Validators("simpleValidationLookup"),
    ),
    (
        VALIDATORS,
        "simpleValidationError",
        ModelTest::Validators("simpleValidationError"),
    ),
    (
        VALIDATORS,
        "forEachError",
        ModelTest::Validators("forEachError"),
    ),
    (
        VALIDATORS,
        "formatError",
        ModelTest::Validators("formatError"),
    ),
    (
        VALIDATORS,
        "multipleValidations",
        ModelTest::Validators("multipleValidations"),
    ),
    (
        VALIDATORS,
        "multipleValidationsError",
        ModelTest::Validators("multipleValidationsError"),
    ),
    (
        VALIDATORS,
        "validateValidatorConfigSimple",
        ModelTest::Validators("validateValidatorConfigSimple"),
    ),
    (
        VALIDATORS,
        "validateEmailValidator",
        ModelTest::Validators("validateEmailValidator"),
    ),
    (
        VALIDATORS,
        "validateValidatorConfigMultipleOptions",
        ModelTest::Validators("validateValidatorConfigMultipleOptions"),
    ),
    (
        VALIDATORS,
        "validateValidatorConfigMultipleOptionsInvalidValues",
        ModelTest::Validators("validateValidatorConfigMultipleOptionsInvalidValues"),
    ),
    (
        VALIDATORS,
        "validateValidatorConfigViaValidatorFactory",
        ModelTest::Validators("validateValidatorConfigViaValidatorFactory"),
    ),
    (
        VALIDATORS,
        "nestedValidation",
        ModelTest::Validators("nestedValidation"),
    ),
    (
        BUILTIN_VALIDATORS,
        "testLengthValidator_ConfigValidation",
        ModelTest::Validators("testLengthValidator_ConfigValidation"),
    ),
    (
        BUILTIN_VALIDATORS,
        "testDoubleValidator_ConfigValidation",
        ModelTest::Validators("testDoubleValidator_ConfigValidation"),
    ),
    (
        BUILTIN_VALIDATORS,
        "testIntegerValidator_ConfigValidation",
        ModelTest::Validators("testIntegerValidator_ConfigValidation"),
    ),
    (
        BUILTIN_VALIDATORS,
        "testOptionsValidator_Config_Validation",
        ModelTest::Validators("testOptionsValidator_Config_Validation"),
    ),
    (
        BUILTIN_VALIDATORS,
        "testMultivaluedValidatorConfiguration",
        ModelTest::Validators("testMultivaluedValidatorConfiguration"),
    ),
    (
        USER_PROFILE,
        "testPersonNameProhibitedCharsValidator",
        ModelTest::UserProfile("testPersonNameProhibitedCharsValidator"),
    ),
    (
        USER_PROFILE,
        "testUriValidator",
        ModelTest::UserProfile("testUriValidator"),
    ),
    (
        USER_PROFILE,
        "testEmailRequired",
        ModelTest::UserProfile("testEmailRequired"),
    ),
    (
        USER_PROFILE,
        "testRequiredByClientScope",
        ModelTest::UserProfile("testRequiredByClientScope"),
    ),
    (
        USER_PROFILE,
        "testRequiredByOptionalClientScope",
        ModelTest::UserProfile("testRequiredByOptionalClientScope"),
    ),
    (
        MIGRATION_DENIED,
        "testMigrationDeniedWithDBSnapshotAndServerNonSnapshot",
        ModelTest::MigrationDenied {
            database_snapshot: true,
        },
    ),
    (
        MIGRATION_DENIED,
        "testMigrationDeniedWithDBNonSnapshotAndServerSnapshot",
        ModelTest::MigrationDenied {
            database_snapshot: false,
        },
    ),
    (
        USER_STORAGE_TEST,
        "testCast",
        ModelTest::CredentialProvidersCast,
    ),
    (
        USER_STORAGE_TEST,
        "testCredentialCRUD",
        ModelTest::CredentialCrud,
    ),
    (
        GRACEFUL_LDAP,
        "testGracefulDegradationWhenLdapGoesDown",
        ModelTest::Ldap("testGracefulDegradationWhenLdapGoesDown"),
    ),
];

/// What `TestClassLoader.loadClass` and `getDeclaredMethod(name, KeycloakSession.class)` make of the parameters: the
/// ported body, or the exception body Keycloak answers.
fn resolve(class: Option<&str>, method: Option<&str>) -> Result<ModelTest, String> {
    // `ClassLoader.loadClass(null)`: `NullPointerException`.
    let Some(class) = class else {
        return Err(Thrown::NullPointer.body());
    };
    if !TABLE.iter().any(|(c, _, _)| *c == class) {
        return Err(exception(CLASS_NOT_FOUND, class));
    }
    // `getDeclaredMethod(null, ..)`: `NullPointerException`.
    let Some(method) = method else {
        return Err(Thrown::NullPointer.body());
    };
    TABLE
        .iter()
        .find(|(c, m, _)| *c == class && *m == method)
        .map(|(_, _, t)| *t)
        .ok_or_else(|| {
            exception(
                NO_SUCH_METHOD,
                &format!("{class}.{method}(org.keycloak.models.KeycloakSession)"),
            )
        })
}

/// `POST testing/run-model-test-on-server`.
pub async fn handle(request: &Request, realm: &Realm) -> Response {
    // `@Consumes(TEXT_PLAIN_UTF_8)`: no content type is taken as text; the charset is not compared.
    let text = request.header("Content-Type").is_none_or(|ct| {
        let essence = ct.split(';').next().unwrap_or("").trim();
        essence.is_empty() || essence.eq_ignore_ascii_case("text/plain")
    });
    if !text {
        return super::unsupported(realm);
    }
    let class = crate::admin::realms::query_param(request, "testClassName");
    let method = crate::admin::realms::query_param(request, "testMethodName");
    let outcome = match resolve(class.as_deref(), method.as_deref()) {
        Err(body) => Ok(Outcome::Exception(body)),
        Ok(test) => match run(test, request, realm).await {
            Ok(()) => Ok(Outcome::Result("SUCCESS".into())),
            Err(Stop::Thrown(t)) => Ok(Outcome::Exception(t.body())),
            Err(Stop::Server(e)) => Err(e),
        },
    };
    ros::respond(request, realm, outcome)
}

async fn run(test: ModelTest, request: &Request, realm: &Realm) -> Result<(), Stop> {
    match test {
        ModelTest::Validators(name) => Ok(
            super::run_on_server::user_profile_lambdas::validators_model_test(
                name, realm, request,
            )?,
        ),
        ModelTest::UserProfile(name) => {
            super::run_on_server::user_profile_lambdas::user_profile_model_test(name, realm).await
        }
        ModelTest::GracefulSearch => graceful_search().await,
        ModelTest::GracefulSearchString => graceful_search_string().await,
        ModelTest::GracefulCount => graceful_count().await,
        ModelTest::MigrationDenied { database_snapshot } => {
            Ok(migration_denied(database_snapshot)?)
        }
        ModelTest::CredentialProvidersCast => Ok(()),
        ModelTest::CredentialCrud => super::run_on_server::storage_lambdas::credential_crud().await,
        ModelTest::Ldap(name) => {
            super::run_on_server::ldap_lambdas::run_model_test(GRACEFUL_LDAP, name).await
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `UserStorageManager` with graceful degradation (local storage plus `failing-user-storage` components).

/// `UserModel.SEARCH`.
const SEARCH: &str = "keycloak.session.realm.users.query.search";

/// `queryWithGracefulDegradation` / `countQueryWithGracefulDegradation`'s warning for a provider that threw.
fn degraded(operation: &str, message: &str) {
    crate::logging::request_record(
        crate::logging::Level::Warn,
        "org.keycloak.storage.UserStorageManager",
        &format!(
            "User storage provider FailingUserStorageProvider failed during {operation} operation. Continuing with \
             other providers for graceful degradation. This may indicate an issue with external user store \
             connectivity (e.g., LDAP server down).: java.lang.RuntimeException: {message}"
        ),
    );
}

/// `JpaUserProvider.searchForUserStream(realm, attributes)` (ordered by username) or `getUsersCount(realm,
/// attributes)`: the user ids. `params` is the Java map; without `INCLUDE_SERVICE_ACCOUNT` in it no service-account
/// predicate is added, so service accounts are included.
async fn local(realm: &Realm, params: &[(&str, &str)]) -> Result<Vec<String>, Stop> {
    let mut params: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    params.push(("includeServiceAccount".into(), "true".into()));
    Ok(crate::admin::users::search(realm, &params)
        .await?
        .into_iter()
        .map(|c| c.id)
        .collect())
}

/// `UserStorageManager.searchForUserStream(realm, params, 0, max)`: `query` from the first result, so
/// `queryProviders` over the local storage then each enabled query provider in priority order, until `max` users
/// are found; a provider that throws is logged and skipped. The usernames.
async fn search(realm: &Realm, params: &[(&str, &str)], max: usize) -> Result<Vec<String>, Stop> {
    let mut ids = local(realm, params).await?;
    ids.truncate(max);
    let providers: Vec<StorageComponent> = custom_storage::failing_user_storages(&realm.id).await?;
    for p in &providers {
        if ids.len() >= max {
            break;
        }
        if let Err(message) = p.failing_search() {
            degraded("query", message);
        }
    }
    let mut usernames = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(u) = crate::users::by_id(&id).await? {
            usernames.push(u.username);
        }
    }
    Ok(usernames)
}

/// `UserStorageManager.getUsersCount(realm, params)` (`getTotalUserCountWithGracefulDegradation`): the local count
/// plus every enabled storage provider's, a provider that throws counted as 0.
async fn count(realm: &Realm, params: &[(&str, &str)]) -> Result<usize, Stop> {
    let mut total = local(realm, params).await?.len();
    for p in custom_storage::failing_user_storages(&realm.id).await? {
        match p.failing_count() {
            Ok(n) => total += n,
            Err(message) => degraded("count", message),
        }
    }
    Ok(total)
}

/// `session.realms().getRealm("test")`: by id; a missing realm is dereferenced by the next call.
fn test_realm() -> Result<std::sync::Arc<Realm>, Stop> {
    Ok(crate::realm::realm_by_id("test").ok_or(Thrown::NullPointer)?)
}

/// JUnit 4's `Assert.assertTrue(message, condition)`: `fail(message)`.
fn assert_true(message: &str, condition: bool) -> Result<(), Thrown> {
    if condition {
        Ok(())
    } else {
        Err(Thrown::Assertion(message.to_owned()))
    }
}

/// Hamcrest's `assertThat(reason, actual, containsString(substring))`.
fn contains_string(reason: &str, actual: &str, substring: &str) -> Result<(), Thrown> {
    if actual.contains(substring) {
        return Ok(());
    }
    Err(Thrown::Assertion(format!(
        "{reason}\nExpected: a string containing {}\n     but: was {}",
        hamcrest::quoted(substring),
        hamcrest::quoted(actual)
    )))
}

// ---------------------------------------------------------------------------------------------------------------
// The bodies.

async fn graceful_search() -> Result<(), Stop> {
    let realm = test_realm()?;
    let usernames = search(&realm, &[], 10).await?;
    hamcrest::has_items(
        "Should contain our local users",
        &usernames,
        &["local-user1", "local-user2", "local-admin"],
    )?;
    assert_true(
        &format!("Should have at least 3 users, found: {}", usernames.len()),
        usernames.len() >= 3,
    )?;
    Ok(())
}

async fn graceful_search_string() -> Result<(), Stop> {
    let realm = test_realm()?;
    let usernames = search(&realm, &[(SEARCH, "user")], 10).await?;
    // `Assert.assertFalse(message, condition)`: `assertTrue(message, !condition)`.
    assert_true(
        "Should find some users matching 'user'",
        !usernames.is_empty(),
    )?;
    for username in &usernames {
        // `String.toLowerCase()` (default locale, en in the image).
        contains_string(
            "Username should contain 'user'",
            &username.to_lowercase(),
            "user",
        )?;
    }
    Ok(())
}

async fn graceful_count() -> Result<(), Stop> {
    let realm = test_realm()?;
    let count = count(&realm, &[]).await?;
    assert_true(
        &format!("User count should be at least 3, but was: {count}"),
        count >= 3,
    )?;
    Ok(())
}

/// `MigrationDeniedTest`'s two methods: the stored version read, `Version.VERSION` and the stored version swapped,
/// `DefaultMigrationManager.migrate()` expected to throw a `ModelException` whose message starts with the method's
/// prefix (`Assert.assertTrue` without a message otherwise).
fn migration_denied(database_snapshot: bool) -> Result<(), Thrown> {
    // `model.getStoredVersion()`, asserted not null; it only names the database in the failure message.
    let database_version = postgres::stored_version();
    let snapshot = postgres::SNAPSHOT_VERSION;
    let release = ModelVersion(23, 0, 0);
    let (current, stored, prefix) = if database_snapshot {
        (
            release,
            snapshot,
            "Incorrect state of migration. You are trying to run server version",
        )
    } else {
        (
            snapshot,
            release,
            "Incorrect state of migration. You are trying to run nightly server version",
        )
    };
    match postgres::migration_denied(current, Some(stored), false) {
        // `Assert.fail(message)` after a migration that did not throw.
        None => Err(Thrown::Assertion(format!(
            "Not expected to successfully run migration. DB version was {database_version}. Keycloak version was {}",
            postgres::VERSION
        ))),
        Some(message) if message.starts_with(prefix) => Ok(()),
        Some(_) => Err(Thrown::AssertionNoMessage),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::java::jser::{self, Value};
    use base64::Engine;

    fn decoded(body: &str) -> Value {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(body.strip_prefix("EXCEPTION:").unwrap())
            .unwrap();
        jser::read(&bytes).unwrap().contents[0].clone()
    }

    #[test]
    fn ported_methods_resolve() {
        for (class, method, test) in TABLE {
            assert_eq!(resolve(Some(class), Some(method)), Ok(*test));
        }
    }

    #[test]
    fn an_unknown_class_is_not_found() {
        let body = resolve(Some("org.keycloak.testsuite.model.Other"), Some("test")).unwrap_err();
        let e = decoded(&body);
        assert!(
            matches!(&e, Value::Object { class, .. } if class == "java.lang.ClassNotFoundException")
        );
        assert_eq!(
            e.field("detailMessage").and_then(Value::as_str),
            Some("org.keycloak.testsuite.model.Other")
        );
    }

    #[test]
    fn an_unknown_method_of_a_ported_class_is_no_such_method() {
        let body = resolve(Some(GRACEFUL), Some("other")).unwrap_err();
        let e = decoded(&body);
        assert!(
            matches!(&e, Value::Object { class, .. } if class == "java.lang.NoSuchMethodException")
        );
        assert_eq!(
            e.field("detailMessage").and_then(Value::as_str),
            Some(format!("{GRACEFUL}.other(org.keycloak.models.KeycloakSession)").as_str())
        );
    }

    #[test]
    fn migration_denied_methods_pass() {
        assert_eq!(migration_denied(true), Ok(()));
        assert_eq!(migration_denied(false), Ok(()));
    }

    #[test]
    fn missing_parameters_are_null_pointers() {
        assert_eq!(resolve(None, Some("x")), Err(Thrown::NullPointer.body()));
        assert_eq!(
            resolve(Some(GRACEFUL), None),
            Err(Thrown::NullPointer.body())
        );
    }

    #[test]
    fn contains_string_mismatch_reads_as_hamcrest() {
        assert_eq!(contains_string("r", "a-user", "user"), Ok(()));
        assert_eq!(
            contains_string("r", "admin", "user"),
            Err(Thrown::Assertion(
                "r\nExpected: a string containing \"user\"\n     but: was \"admin\"".into()
            ))
        );
    }
}
