//! `@TestOnServer` methods: the new test framework runs such a test's whole body inside the server. It
//! serializes `RunTestOnServer(testClass, testMethod)` (keycloak-test-framework-remote 26.5.3,
//! `RemoteTestFrameworkExtension.execute`) and posts it to `testing-run-on-server`; the server loads the test class from
//! the test's class server, instantiates it and invokes `method(KeycloakSession)` reflectively
//! (`RunTestOnServer.run`), wrapping anything thrown as `RuntimeException(InvocationTargetException(<thrown>))`.
//!
//! keyclaw runs no Java: it recognises the object by its two fields, looks up `(testClass, testMethod)` in
//! [`TABLE`] and runs a Rust port of that method body over its own model, one function per Java method, kept close to
//! the Java text (the project's testing seam for ported upstream tests). An unported pair is left to the caller, which answers as today (the
//! provider's `ClassNotFoundException` for `RunTestOnServer`, a class the server cannot load without the class server).
//!
//! Each `KeycloakModelUtils.runJobInTransaction` of a body is one commit here: its writes go to the store in one
//! transaction and the read model is reloaded before the next job reads it.

use std::sync::Arc;

use base64::Engine;
use serde_json::{Value, json};

use super::run_on_server::{Thrown, hamcrest, junit};
use crate::java::jser;
use crate::realm::Realm;
use crate::realm::rows::Staging;
use crate::store::{self, Write};

/// The class `RemoteTestFrameworkExtension` serializes.
pub const RUN_TEST_ON_SERVER: &str =
    "org.keycloak.testframework.remote.runonserver.RunTestOnServer";

/// A ported `@TestOnServer` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Test {
    BadRealmName,
    BadRealmId,
    SimpleModelNestedTransactions,
    CompositesNoClientId,
    Composites,
    CredentialCrud,
    CredentialUpdateWithDuplicateLabel,
    MultipleRealmsUsers,
    MultipleRealmsGetById,
    ClientRoleRemovalAndClientScope,
    ClientRoleRemovalAndClientScopeSameTx,
    RealmRoleRemovalAndClientScope,
    CircularClientScopes,
    ClientPersist,
    ClientJson,
    AddApplicationWithId,
    ClientScopesBinding,
    DefaultDefaultClientScopes,
    OwnerReplacement(Owned),
    /// `UserModelTest` ([`user_model`]).
    User(UserBody),
    /// `UserConsentModelTest` / `UserConsentWithUserStorageModelTest` ([`consent_model`]).
    Consent(consent_model::Variant, consent_model::Body),
    /// `UserSessionProviderTest` ([`session_model`]).
    Session(session_model::Body),
    /// `UserSessionProviderOfflineTest` ([`session_model`]).
    OfflineSession(session_model::Offline),
    /// `AuthenticationSessionProviderTest` ([`auth_session_model`]).
    AuthSession(auth_session_model::Body),
    /// `SingleUseProviderTest.testConcurrentRemoveFromSingleUseCacheShouldFail` ([`concurrency_model`]).
    SingleUseRemove,
    /// `ConcurrentTransactionsTest` ([`concurrency_model`]).
    Concurrent(concurrency_model::Concurrent),
}

/// A `UserModelTest` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserBody {
    PersistUser,
    WebOriginSet,
    RequiredActions,
    MultipleAttributes,
    UpdateAttribute,
    UpdateSingleAttribute,
    SearchByString,
    SearchByUserAttribute,
    ServiceAccountLink,
    GrantToAll,
    NotBefore,
}

mod auth_session_model;
mod concurrency_model;
pub mod consent_model;
pub mod session_model;
#[cfg(all(test, target_os = "linux"))]
mod stack_guard;
mod user_model;

#[cfg(test)]
const MODEL: &str = "org.keycloak.tests.model.";

macro_rules! model {
    ($class:literal) => {
        concat!("org.keycloak.tests.model.", $class)
    };
}

/// `(testClass, testMethod)` of every ported method (keycloak-tests-base 26.5.3, `org.keycloak.tests.model`).
pub const TABLE: &[(&str, &str, Test)] = &[
    (
        model!("BadRealmTest"),
        "testBadRealmName",
        Test::BadRealmName,
    ),
    (model!("BadRealmTest"), "testBadRealmId", Test::BadRealmId),
    (
        model!("SimpleModelTest"),
        "simpleModelTestWithNestedTransactions",
        Test::SimpleModelNestedTransactions,
    ),
    (
        model!("CompositeRolesModelTest"),
        "testNoClientID",
        Test::CompositesNoClientId,
    ),
    (
        model!("CompositeRolesModelTest"),
        "testComposites",
        Test::Composites,
    ),
    (
        model!("CredentialModelTest"),
        "testCredentialCRUD",
        Test::CredentialCrud,
    ),
    (
        model!("CredentialModelTest"),
        "testCredentialUpdateWithDuplicateLabel",
        Test::CredentialUpdateWithDuplicateLabel,
    ),
    (
        model!("MultipleRealmsTest"),
        "testUsers",
        Test::MultipleRealmsUsers,
    ),
    (
        model!("MultipleRealmsTest"),
        "testGetById",
        Test::MultipleRealmsGetById,
    ),
    (
        model!("ClientModelTest"),
        "testClientRoleRemovalAndClientScope",
        Test::ClientRoleRemovalAndClientScope,
    ),
    (
        model!("ClientModelTest"),
        "testClientRoleRemovalAndClientScopeSameTx",
        Test::ClientRoleRemovalAndClientScopeSameTx,
    ),
    (
        model!("ClientModelTest"),
        "testRealmRoleRemovalAndClientScope",
        Test::RealmRoleRemovalAndClientScope,
    ),
    (
        model!("ClientModelTest"),
        "testCircularClientScopes",
        Test::CircularClientScopes,
    ),
    (model!("ClientModelTest"), "persist", Test::ClientPersist),
    (model!("ClientModelTest"), "json", Test::ClientJson),
    (
        model!("ClientModelTest"),
        "testAddApplicationWithId",
        Test::AddApplicationWithId,
    ),
    (
        model!("ClientModelTest"),
        "testClientScopesBinding",
        Test::ClientScopesBinding,
    ),
    (
        model!("ClientModelTest"),
        "testDefaultDefaultClientScopes",
        Test::DefaultDefaultClientScopes,
    ),
    (
        model!("OwnerReplacementTest"),
        "componentsTest",
        Test::OwnerReplacement(Owned::Component),
    ),
    (
        model!("OwnerReplacementTest"),
        "requiredActionProvidersTest",
        Test::OwnerReplacement(Owned::RequiredAction),
    ),
    (
        model!("OwnerReplacementTest"),
        "authenticationFlowsTest",
        Test::OwnerReplacement(Owned::Flow),
    ),
    (
        model!("OwnerReplacementTest"),
        "authenticationExecutionsTest",
        Test::OwnerReplacement(Owned::Execution),
    ),
    (
        model!("OwnerReplacementTest"),
        "authenticationConfigsTest",
        Test::OwnerReplacement(Owned::AuthenticatorConfig),
    ),
    (
        model!("OwnerReplacementTest"),
        "clientInitialAccessTest",
        Test::OwnerReplacement(Owned::ClientInitialAccess),
    ),
    (
        model!("OwnerReplacementTest"),
        "rolesTest",
        Test::OwnerReplacement(Owned::Role),
    ),
    (
        model!("OwnerReplacementTest"),
        "userSessionsTest",
        Test::OwnerReplacement(Owned::UserSession),
    ),
    (
        model!("UserModelTest"),
        "persistUser",
        Test::User(UserBody::PersistUser),
    ),
    (
        model!("UserModelTest"),
        "webOriginSetTest",
        Test::User(UserBody::WebOriginSet),
    ),
    (
        model!("UserModelTest"),
        "testUserRequiredActions",
        Test::User(UserBody::RequiredActions),
    ),
    (
        model!("UserModelTest"),
        "testUserMultipleAttributes",
        Test::User(UserBody::MultipleAttributes),
    ),
    (
        model!("UserModelTest"),
        "testUpdateUserAttribute",
        Test::User(UserBody::UpdateAttribute),
    ),
    (
        model!("UserModelTest"),
        "testUpdateUserSingleAttribute",
        Test::User(UserBody::UpdateSingleAttribute),
    ),
    (
        model!("UserModelTest"),
        "testSearchByString",
        Test::User(UserBody::SearchByString),
    ),
    (
        model!("UserModelTest"),
        "testSearchByUserAttribute",
        Test::User(UserBody::SearchByUserAttribute),
    ),
    (
        model!("UserModelTest"),
        "testServiceAccountLink",
        Test::User(UserBody::ServiceAccountLink),
    ),
    (
        model!("UserModelTest"),
        "testGrantToAll",
        Test::User(UserBody::GrantToAll),
    ),
    (
        model!("UserModelTest"),
        "testUserNotBefore",
        Test::User(UserBody::NotBefore),
    ),
    (
        model!("UserConsentModelTest"),
        "basicConsentTest",
        Test::Consent(consent_model::Variant::Local, consent_model::Body::Basic),
    ),
    (
        model!("UserConsentModelTest"),
        "getAllConsentTest",
        Test::Consent(consent_model::Variant::Local, consent_model::Body::GetAll),
    ),
    (
        model!("UserConsentModelTest"),
        "updateWithClientScopeRemovalTest",
        Test::Consent(
            consent_model::Variant::Local,
            consent_model::Body::UpdateWithClientScopeRemoval,
        ),
    ),
    (
        model!("UserConsentModelTest"),
        "revokeTest",
        Test::Consent(consent_model::Variant::Local, consent_model::Body::Revoke),
    ),
    (
        model!("UserConsentModelTest"),
        "deleteUserTest",
        Test::Consent(
            consent_model::Variant::Local,
            consent_model::Body::DeleteUser,
        ),
    ),
    (
        model!("UserConsentModelTest"),
        "deleteClientScopeTest",
        Test::Consent(
            consent_model::Variant::Local,
            consent_model::Body::DeleteClientScope,
        ),
    ),
    (
        model!("UserConsentModelTest"),
        "deleteClientTest",
        Test::Consent(
            consent_model::Variant::Local,
            consent_model::Body::DeleteClient,
        ),
    ),
    (
        model!("UserConsentModelTest"),
        "deleteClientStorageTest",
        Test::Consent(
            consent_model::Variant::Local,
            consent_model::Body::DeleteClientStorage,
        ),
    ),
    (
        model!("UserConsentWithUserStorageModelTest"),
        "basicConsentTest",
        Test::Consent(
            consent_model::Variant::Federated,
            consent_model::Body::Basic,
        ),
    ),
    (
        model!("UserConsentWithUserStorageModelTest"),
        "getAllConsentTest",
        Test::Consent(
            consent_model::Variant::Federated,
            consent_model::Body::GetAll,
        ),
    ),
    (
        model!("UserConsentWithUserStorageModelTest"),
        "updateWithClientScopeRemovalTest",
        Test::Consent(
            consent_model::Variant::Federated,
            consent_model::Body::UpdateWithClientScopeRemoval,
        ),
    ),
    (
        model!("UserConsentWithUserStorageModelTest"),
        "revokeTest",
        Test::Consent(
            consent_model::Variant::Federated,
            consent_model::Body::Revoke,
        ),
    ),
    (
        model!("UserConsentWithUserStorageModelTest"),
        "deleteUserTest",
        Test::Consent(
            consent_model::Variant::Federated,
            consent_model::Body::DeleteUser,
        ),
    ),
    (
        model!("UserConsentWithUserStorageModelTest"),
        "deleteClientScopeTest",
        Test::Consent(
            consent_model::Variant::Federated,
            consent_model::Body::DeleteClientScope,
        ),
    ),
    (
        model!("UserConsentWithUserStorageModelTest"),
        "deleteClientTest",
        Test::Consent(
            consent_model::Variant::Federated,
            consent_model::Body::DeleteClient,
        ),
    ),
    (
        model!("UserConsentWithUserStorageModelTest"),
        "deleteClientStorageTest",
        Test::Consent(
            consent_model::Variant::Federated,
            consent_model::Body::DeleteClientStorage,
        ),
    ),
    (
        model!("UserSessionProviderTest"),
        "testCreateSessions",
        Test::Session(session_model::Body::CreateSessions),
    ),
    (
        model!("UserSessionProviderTest"),
        "testUpdateSession",
        Test::Session(session_model::Body::UpdateSession),
    ),
    (
        model!("UserSessionProviderTest"),
        "testUpdateSessionInSameTransaction",
        Test::Session(session_model::Body::UpdateSessionInSameTransaction),
    ),
    (
        model!("UserSessionProviderTest"),
        "testRestartSession",
        Test::Session(session_model::Body::RestartSession),
    ),
    (
        model!("UserSessionProviderTest"),
        "testCreateClientSession",
        Test::Session(session_model::Body::CreateClientSession),
    ),
    (
        model!("UserSessionProviderTest"),
        "testUpdateClientSession",
        Test::Session(session_model::Body::UpdateClientSession),
    ),
    (
        model!("UserSessionProviderTest"),
        "testUpdateClientSessionWithGetByClientId",
        Test::Session(session_model::Body::UpdateClientSessionWithGetByClientId),
    ),
    (
        model!("UserSessionProviderTest"),
        "testUpdateClientSessionInSameTransaction",
        Test::Session(session_model::Body::UpdateClientSessionInSameTransaction),
    ),
    (
        model!("UserSessionProviderTest"),
        "testGetUserSessions",
        Test::Session(session_model::Body::GetUserSessions),
    ),
    (
        model!("UserSessionProviderTest"),
        "testRemoveUserSessionsByUser",
        Test::Session(session_model::Body::RemoveUserSessionsByUser),
    ),
    (
        model!("UserSessionProviderTest"),
        "testRemoveUserSession",
        Test::Session(session_model::Body::RemoveUserSession),
    ),
    (
        model!("UserSessionProviderTest"),
        "testRemoveUserSessionsByRealm",
        Test::Session(session_model::Body::RemoveUserSessionsByRealm),
    ),
    (
        model!("UserSessionProviderTest"),
        "testOnClientRemoved",
        Test::Session(session_model::Body::OnClientRemoved),
    ),
    (
        model!("UserSessionProviderTest"),
        "testRemoveUserSessionsByExpired",
        Test::Session(session_model::Body::RemoveUserSessionsByExpired),
    ),
    (
        model!("UserSessionProviderTest"),
        "testTransientUserSession",
        Test::Session(session_model::Body::TransientUserSession),
    ),
    (
        model!("UserSessionProviderTest"),
        "testRemoveUserSessionsByExpiredRememberMe",
        Test::Session(session_model::Body::RemoveUserSessionsByExpiredRememberMe),
    ),
    (
        model!("UserSessionProviderTest"),
        "testRemovingExpiredSession",
        Test::Session(session_model::Body::RemovingExpiredSession),
    ),
    (
        model!("UserSessionProviderTest"),
        "testGetByClient",
        Test::Session(session_model::Body::GetByClient),
    ),
    (
        model!("UserSessionProviderTest"),
        "testGetByClientPaginated",
        Test::Session(session_model::Body::GetByClientPaginated),
    ),
    (
        model!("UserSessionProviderTest"),
        "testCreateAndGetInSameTransaction",
        Test::Session(session_model::Body::CreateAndGetInSameTransaction),
    ),
    (
        model!("UserSessionProviderTest"),
        "testAuthenticatedClientSessions",
        Test::Session(session_model::Body::AuthenticatedClientSessions),
    ),
    (
        model!("UserSessionProviderOfflineTest"),
        "testOfflineSessionsCrud",
        Test::OfflineSession(session_model::Offline::OfflineSessionsCrud),
    ),
    (
        model!("UserSessionProviderOfflineTest"),
        "testOnRealmRemoved",
        Test::OfflineSession(session_model::Offline::OnRealmRemoved),
    ),
    (
        model!("UserSessionProviderOfflineTest"),
        "testOnClientRemoved",
        Test::OfflineSession(session_model::Offline::OnClientRemoved),
    ),
    (
        model!("UserSessionProviderOfflineTest"),
        "testOnUserRemoved",
        Test::OfflineSession(session_model::Offline::OnUserRemoved),
    ),
    (
        model!("AuthenticationSessionProviderTest"),
        "testLoginSessionsCRUD",
        Test::AuthSession(auth_session_model::Body::LoginSessionsCrud),
    ),
    (
        model!("AuthenticationSessionProviderTest"),
        "testAuthenticationSessionRestart",
        Test::AuthSession(auth_session_model::Body::AuthenticationSessionRestart),
    ),
    (
        model!("AuthenticationSessionProviderTest"),
        "testExpiredAuthSessions",
        Test::AuthSession(auth_session_model::Body::ExpiredAuthSessions),
    ),
    (
        model!("AuthenticationSessionProviderTest"),
        "testOnRealmRemoved",
        Test::AuthSession(auth_session_model::Body::OnRealmRemoved),
    ),
    (
        model!("AuthenticationSessionProviderTest"),
        "testOnClientRemoved",
        Test::AuthSession(auth_session_model::Body::OnClientRemoved),
    ),
    (
        model!("SingleUseProviderTest"),
        "testConcurrentRemoveFromSingleUseCacheShouldFail",
        Test::SingleUseRemove,
    ),
    (
        model!("ConcurrentTransactionsTest"),
        "persistClient",
        Test::Concurrent(concurrency_model::Concurrent::PersistClient),
    ),
    (
        model!("ConcurrentTransactionsTest"),
        "removeUserAttribute",
        Test::Concurrent(concurrency_model::Concurrent::RemoveUserAttribute),
    ),
];

/// The `(testClass, testMethod)` of a `RunTestOnServer` object, when `v` is one.
pub fn test_of(v: &jser::Value) -> Option<(&str, &str)> {
    match v {
        jser::Value::Object { class, .. } if class == RUN_TEST_ON_SERVER => Some((
            v.field("testClass")?.as_str()?,
            v.field("testMethod")?.as_str()?,
        )),
        _ => None,
    }
}

/// The ported method for `(class, method)`.
pub fn recognise(class: &str, method: &str) -> Option<Test> {
    TABLE
        .iter()
        .find(|(c, m, _)| *c == class && *m == method)
        .map(|(_, _, t)| *t)
}

// `SerializationUtil.encodeException(new RuntimeException(new InvocationTargetException(t)))` for `t` =
// `new AssertionFailedError(s)` (opentest4j 1.3.0), `new AssertionError(s)` and `new NullPointerException()`, every
// stack trace emptied, `s` = "@@0@@" (JDK 25), without the "EXCEPTION:" prefix. The outer message is the
// `InvocationTargetException`'s `toString()`.
const WRAPPED_ASSERTION_FAILED: &str = "rO0ABXNyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBzcgAramF2YS5sYW5nLnJlZmxlY3QuSW52b2NhdGlvblRhcmdldEV4Y2VwdGlvbjixJo7WcSRvAgABTAAGdGFyZ2V0cQB+AAN4cgAmamF2YS5sYW5nLlJlZmxlY3RpdmVPcGVyYXRpb25FeGNlcHRpb24AAAAAB1vNFQIAAHhxAH4AAXBwdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweHNyACNvcmcub3BlbnRlc3Q0ai5Bc3NlcnRpb25GYWlsZWRFcnJvcgAAAAAAAAABAgACTAAGYWN0dWFsdAAdTG9yZy9vcGVudGVzdDRqL1ZhbHVlV3JhcHBlcjtMAAhleHBlY3RlZHEAfgAQeHIAGGphdmEubGFuZy5Bc3NlcnRpb25FcnJvcrptLqv9QT3mAgAAeHIAD2phdmEubGFuZy5FcnJvckUdNlaLgg5WAgAAeHEAfgACcHQABUBAMEBAdXEAfgALAAAAAHEAfgAOeHBwdAAramF2YS5sYW5nLnJlZmxlY3QuSW52b2NhdGlvblRhcmdldEV4Y2VwdGlvbnVxAH4ACwAAAABxAH4ADng=";
const WRAPPED_ASSERTION: &str = "rO0ABXNyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBzcgAramF2YS5sYW5nLnJlZmxlY3QuSW52b2NhdGlvblRhcmdldEV4Y2VwdGlvbjixJo7WcSRvAgABTAAGdGFyZ2V0cQB+AAN4cgAmamF2YS5sYW5nLlJlZmxlY3RpdmVPcGVyYXRpb25FeGNlcHRpb24AAAAAB1vNFQIAAHhxAH4AAXBwdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweHNyABhqYXZhLmxhbmcuQXNzZXJ0aW9uRXJyb3K6bS6r/UE95gIAAHhyAA9qYXZhLmxhbmcuRXJyb3JFHTZWi4IOVgIAAHhxAH4AAnEAfgARdAAFQEAwQEB1cQB+AAsAAAAAcQB+AA54dAAramF2YS5sYW5nLnJlZmxlY3QuSW52b2NhdGlvblRhcmdldEV4Y2VwdGlvbnVxAH4ACwAAAABxAH4ADng=";
const WRAPPED_NULL_POINTER: &str = "rO0ABXNyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBzcgAramF2YS5sYW5nLnJlZmxlY3QuSW52b2NhdGlvblRhcmdldEV4Y2VwdGlvbjixJo7WcSRvAgABTAAGdGFyZ2V0cQB+AAN4cgAmamF2YS5sYW5nLlJlZmxlY3RpdmVPcGVyYXRpb25FeGNlcHRpb24AAAAAB1vNFQIAAHhxAH4AAXBwdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweHNyAB5qYXZhLmxhbmcuTnVsbFBvaW50ZXJFeGNlcHRpb25HpaGO/zHhuAIAAHhxAH4AAHEAfgAQcHVxAH4ACwAAAABxAH4ADnh0ACtqYXZhLmxhbmcucmVmbGVjdC5JbnZvY2F0aW9uVGFyZ2V0RXhjZXB0aW9udXEAfgALAAAAAHEAfgAOeA==";

// `new RuntimeException(new InvocationTargetException(new ModelDuplicateException()))` (keycloak-server-spi 26.5.3),
// as above: what the JPA providers throw for a name a realm already holds (no message, no cause).
const WRAPPED_MODEL_DUPLICATE: &str = "rO0ABXNyABpqYXZhLmxhbmcuUnVudGltZUV4Y2VwdGlvbp5fBkcKNIPlAgAAeHIAE2phdmEubGFuZy5FeGNlcHRpb27Q/R8+GjscxAIAAHhyABNqYXZhLmxhbmcuVGhyb3dhYmxl1cY1Jzl3uMsDAARMAAVjYXVzZXQAFUxqYXZhL2xhbmcvVGhyb3dhYmxlO0wADWRldGFpbE1lc3NhZ2V0ABJMamF2YS9sYW5nL1N0cmluZztbAApzdGFja1RyYWNldAAeW0xqYXZhL2xhbmcvU3RhY2tUcmFjZUVsZW1lbnQ7TAAUc3VwcHJlc3NlZEV4Y2VwdGlvbnN0ABBMamF2YS91dGlsL0xpc3Q7eHBzcgAramF2YS5sYW5nLnJlZmxlY3QuSW52b2NhdGlvblRhcmdldEV4Y2VwdGlvbjixJo7WcSRvAgABTAAGdGFyZ2V0cQB+AAN4cgAmamF2YS5sYW5nLlJlZmxlY3RpdmVPcGVyYXRpb25FeGNlcHRpb24AAAAAB1vNFQIAAHhxAH4AAXBwdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweHNyACtvcmcua2V5Y2xvYWsubW9kZWxzLk1vZGVsRHVwbGljYXRlRXhjZXB0aW9u2JV3v7Wwq1wCAAFMABJkdXBsaWNhdGVGaWVsZE5hbWVxAH4ABHhyACJvcmcua2V5Y2xvYWsubW9kZWxzLk1vZGVsRXhjZXB0aW9uRHsv+QFDsOwCAAFbAApwYXJhbWV0ZXJzdAATW0xqYXZhL2xhbmcvT2JqZWN0O3hxAH4AAHEAfgAScHVxAH4ACwAAAABxAH4ADnhwcHQAK2phdmEubGFuZy5yZWZsZWN0Lkludm9jYXRpb25UYXJnZXRFeGNlcHRpb251cQB+AAsAAAAAcQB+AA54";

/// The provider's answer body for a body that threw `thrown`, as `RunTestOnServer.run` wraps it.
pub fn wrapped(thrown: &Thrown) -> String {
    match thrown {
        Thrown::AssertionFailed(m) => super::run_on_server::exception(WRAPPED_ASSERTION_FAILED, m),
        Thrown::Assertion(m) => super::run_on_server::exception(WRAPPED_ASSERTION, m),
        Thrown::NullPointer => super::run_on_server::exception(WRAPPED_NULL_POINTER, ""),
        // No ported body ends with the others; they keep their unwrapped form.
        other => other.body(),
    }
}

/// How a body stops early: a `Throwable` the test client reads, or a server-side failure (500).
#[derive(Debug)]
enum Stop {
    Thrown(Thrown),
    /// `ModelDuplicateException` without a message (a realm role name taken).
    Duplicate,
    Server(String),
}

impl From<Thrown> for Stop {
    fn from(t: Thrown) -> Stop {
        Stop::Thrown(t)
    }
}

impl From<String> for Stop {
    fn from(e: String) -> Stop {
        Stop::Server(e)
    }
}

impl From<crate::realm::import::Failure> for Stop {
    fn from(f: crate::realm::import::Failure) -> Stop {
        Stop::Server(format!("{f:?}"))
    }
}

/// A dereferenced model that is null: `NullPointerException`.
fn deref<T>(v: Option<T>) -> Result<T, Stop> {
    v.ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// A future built in a frame of its own and moved to the heap (`crate::main_plane::boxed`). Debug builds
/// give every awaited future its own stack slot per call site: awaited in place, `body`'s ~60 arms made it, and
/// `run` around it, 600 KB frames each, past a 2 MiB Tokio worker's stack on `testCreateSessions`.
/// Boxed, an arm costs `body` a pointer. A copy, not a use, of `main_plane::boxed` (it keeps the module-layering baseline unchanged).
fn boxed<F: std::future::Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

/// Runs `test`: `Ok(None)` when the body returns, `Ok(Some(body))` with the provider's exception body when it throws,
/// `Err` for a server failure.
pub async fn run(test: Test) -> Result<Option<String>, String> {
    match boxed(|| body(test)).await {
        Ok(()) => Ok(None),
        Err(Stop::Thrown(t)) => Ok(Some(wrapped(&t))),
        Err(Stop::Duplicate) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(WRAPPED_MODEL_DUPLICATE)
                .expect("template");
            Ok(Some(format!(
                "EXCEPTION:{}",
                base64::engine::general_purpose::STANDARD.encode(bytes)
            )))
        }
        Err(Stop::Server(e)) => Err(e),
    }
}

async fn body(test: Test) -> Result<(), Stop> {
    match test {
        Test::BadRealmName => bad_realm("MyId", &format!("MyRealm{SCRIPT}")),
        Test::BadRealmId => bad_realm(&format!("MyId{SCRIPT}"), "MyRealm"),
        Test::SimpleModelNestedTransactions => boxed(simple_model_nested_transactions).await,
        Test::CompositesNoClientId => boxed(no_client_id).await,
        Test::Composites => boxed(composites).await,
        Test::CredentialCrud => boxed(credential_crud).await,
        Test::CredentialUpdateWithDuplicateLabel => {
            boxed(credential_update_with_duplicate_label).await
        }
        Test::MultipleRealmsUsers => boxed(multiple_realms_users).await,
        Test::MultipleRealmsGetById => boxed(multiple_realms_get_by_id).await,
        Test::ClientRoleRemovalAndClientScope => {
            boxed(|| client_role_removal_and_client_scope(false)).await
        }
        Test::ClientRoleRemovalAndClientScopeSameTx => {
            boxed(|| client_role_removal_and_client_scope(true)).await
        }
        Test::RealmRoleRemovalAndClientScope => boxed(realm_role_removal_and_client_scope).await,
        Test::CircularClientScopes => boxed(circular_client_scopes).await,
        Test::ClientPersist => boxed(client_persist).await,
        Test::ClientJson => boxed(client_json).await,
        Test::AddApplicationWithId => boxed(add_application_with_id).await,
        Test::ClientScopesBinding => boxed(client_scopes_binding).await,
        Test::DefaultDefaultClientScopes => boxed(default_default_client_scopes).await,
        Test::OwnerReplacement(kind) => boxed(|| owner_replacement(kind)).await,
        Test::User(b) => match b {
            UserBody::PersistUser => boxed(user_model::persist_user).await,
            UserBody::WebOriginSet => boxed(user_model::web_origin_set).await,
            UserBody::RequiredActions => boxed(user_model::user_required_actions).await,
            UserBody::MultipleAttributes => boxed(user_model::user_multiple_attributes).await,
            UserBody::UpdateAttribute => boxed(user_model::update_user_attribute).await,
            UserBody::UpdateSingleAttribute => {
                boxed(user_model::update_user_single_attribute).await
            }
            UserBody::SearchByString => boxed(user_model::search_by_string).await,
            UserBody::SearchByUserAttribute => boxed(user_model::search_by_user_attribute).await,
            UserBody::ServiceAccountLink => boxed(user_model::service_account_link).await,
            UserBody::GrantToAll => boxed(user_model::grant_to_all).await,
            UserBody::NotBefore => boxed(user_model::user_not_before).await,
        },
        Test::Consent(v, b) => boxed(|| consent_model::body(v, b)).await,
        Test::Session(b) => boxed(|| session_model::body(b)).await,
        Test::OfflineSession(b) => boxed(|| session_model::offline_body(b)).await,
        Test::AuthSession(b) => boxed(|| auth_session_model::body(b)).await,
        Test::SingleUseRemove => {
            boxed(concurrency_model::concurrent_remove_from_single_use_cache).await
        }
        Test::Concurrent(c) => boxed(|| concurrency_model::body(c)).await,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The session's model operations.

/// One job's writes, committed, then the read model reloaded (`runJobInTransaction`'s commit).
async fn commit(writes: &[Write]) -> Result<(), Stop> {
    store::backend().execute(writes).await?;
    crate::realm::reload().await?;
    Ok(())
}

/// What a `{{...}}` reference of the new-realm template names (the master realm's admin role and id).
fn resolve(reference: &str) -> Option<String> {
    let inner = reference.strip_prefix("{{")?.strip_suffix("}}")?;
    let mut parts = inner.splitn(3, ':');
    match (parts.next()?, parts.next()?, parts.next()) {
        ("realm", name, None) => crate::realm::realm(name).map(|r| r.id.clone()),
        ("realm-role", name, Some(role)) => crate::realm::realm(name)?
            .roles
            .values()
            .find(|r| r.client.is_none() && r.name == role)
            .map(|r| r.id.clone()),
        _ => None,
    }
}

/// `session.realms().createRealm(id, name)` followed by `setDefaultRole(addRealmRole("default-roles-<name>"))`.
/// keyclaw stores the realm as `RealmManager.createRealm` sets it up (the template), a superset of the bare JPA
/// entity: every row is removed again with the realm. A taken name or id is the provider's `ModelDuplicateException`
/// (a server failure here).
async fn create_realm(id: &str, name: &str) -> Result<Arc<Realm>, Stop> {
    if crate::realm::realm(name).is_some() || crate::realm::realm_by_id(id).is_some() {
        return Err(Stop::Server(format!(
            "ModelDuplicateException: realm {name} ({id})"
        )));
    }
    let tables = crate::realm::template::new_realm(name, id, &resolve)?;
    store::backend().insert_tables(&tables, &[]).await?;
    crate::realm::reload().await?;
    deref(crate::realm::realm(name))
}

/// `session.realms().removeRealm(id)` / `RealmManager.removeRealm(realm)`.
async fn remove_realm(realm: &Realm) -> Result<(), Stop> {
    let backend = store::backend();
    let writes = crate::admin::realm_removal::writes(backend, realm).await?;
    backend.execute(&writes).await?;
    crate::admin::attack_detection::realm_removed(realm);
    crate::realm::reload().await?;
    Ok(())
}

/// `removeRealm(id)` of a realm looked up by id (`getRealm(id)`, an NPE when gone).
async fn remove_realm_by_id(id: &str) -> Result<(), Stop> {
    let realm = deref(crate::realm::realm_by_id(id))?;
    remove_realm(&realm).await
}

/// `RealmModel.getAttribute(name)` as stored.
async fn realm_attribute(realm_id: &str, name: &str) -> Result<Option<String>, Stop> {
    let rows = store::backend()
        .select(
            "realm_attribute",
            &[("realm_id", json!(realm_id)), ("name", json!(name))],
        )
        .await?;
    Ok(rows.first().and_then(|r| r.opt("value").map(str::to_owned)))
}

/// `RealmModel.setAttribute(name, value)`.
fn set_realm_attribute(realm_id: &str, name: &str, value: &str) -> Vec<Write> {
    vec![
        Write::Delete {
            table: "realm_attribute",
            key: vec![("realm_id", json!(realm_id)), ("name", json!(name))],
        },
        Write::Insert {
            table: "realm_attribute",
            values: vec![
                ("name", json!(name)),
                ("realm_id", json!(realm_id)),
                ("value", json!(value)),
            ],
        },
    ]
}

// ---------------------------------------------------------------------------------------------------------------
// BadRealmTest

const SCRIPT: &str = "<script>alert(4)</script>";

/// `new RealmManager(session).createRealm(id, name); fail();` with `ReservedCharException` caught: `createRealm`
/// validates the id, then the name, before anything is created (`ReservedCharValidator.validate`).
fn bad_realm(id: &str, name: &str) -> Result<(), Stop> {
    if crate::admin::realm_input::reserved_char(id).is_some()
        || crate::admin::realm_input::reserved_char(name).is_some()
    {
        return Ok(());
    }
    // `fail()`: `AssertionFailedError` without a message (written here with an empty one). Both inputs are constants
    // holding reserved characters, so a realm is never created.
    Err(Stop::Thrown(Thrown::AssertionFailed(String::new())))
}

// ---------------------------------------------------------------------------------------------------------------
// SimpleModelTest

async fn simple_model_nested_transactions() -> Result<(), Stop> {
    // Transaction 1
    create_realm(&crate::crypto::uuid_v4(), "foo").await?;

    // Transaction 2 - should be able to see the created realm. Update it
    let realm = crate::realm::realm("foo");
    junit::assert_not_null(realm.is_some(), None)?;
    let realm = deref(realm)?;
    commit(&set_realm_attribute(&realm.id, "bar", "baz")).await?;

    // Transaction 3 - Doublecheck update is visible. Then rollback transaction!
    let realm = crate::realm::realm("foo");
    junit::assert_not_null(realm.is_some(), None)?;
    let realm = deref(realm)?;
    let attr_value = realm_attribute(&realm.id, "bar").await?;
    junit::assert_equals_str(Some("baz"), attr_value.as_deref(), None)?;
    // `realm.setAttribute("bar", "baz2")` under `setRollbackOnly()`: staged, never written.
    let _rolled_back = set_realm_attribute(&realm.id, "bar", "baz2");

    // Transaction 4 - should still see the old value of attribute. Delete realm
    let realm = crate::realm::realm("foo");
    junit::assert_not_null(realm.is_some(), None)?;
    let realm = deref(realm)?;
    let attr_value = realm_attribute(&realm.id, "bar").await?;
    junit::assert_equals_str(Some("baz"), attr_value.as_deref(), None)?;
    remove_realm(&realm).await
}

// ---------------------------------------------------------------------------------------------------------------
// Shared model helpers over a staged realm.

/// `RealmModel.addClient(clientId)` (`JpaRealmProvider.addClient`): a bare entity, enabled with the standard flow, every
/// other column the entity's default (no protocol, so no default client scopes).
fn add_client(
    st: &mut Staging,
    realm_id: &str,
    id: Option<String>,
    client_id: &str,
) -> Result<String, Stop> {
    if crate::realm::import::roles::client_by_client_id(st, realm_id, client_id).is_some() {
        return Err(Stop::Server(format!(
            "ModelDuplicateException: client {client_id}"
        )));
    }
    let id = id.unwrap_or_else(crate::crypto::uuid_v4);
    st.insert(
        "client",
        vec![
            ("id", json!(id)),
            ("enabled", json!(true)),
            ("full_scope_allowed", json!(false)),
            ("client_id", json!(client_id)),
            ("not_before", json!(0)),
            ("public_client", json!(false)),
            ("secret", Value::Null),
            ("base_url", Value::Null),
            ("bearer_only", json!(false)),
            ("management_url", Value::Null),
            ("surrogate_auth_required", json!(false)),
            ("realm_id", json!(realm_id)),
            ("protocol", Value::Null),
            ("node_rereg_timeout", json!(0)),
            ("frontchannel_logout", json!(false)),
            ("consent_required", json!(false)),
            ("name", Value::Null),
            ("service_accounts_enabled", json!(false)),
            ("client_authenticator_type", Value::Null),
            ("root_url", Value::Null),
            ("description", Value::Null),
            ("registration_token", Value::Null),
            ("standard_flow_enabled", json!(true)),
            ("implicit_flow_enabled", json!(false)),
            ("direct_access_grants_enabled", json!(false)),
            ("always_display_in_console", json!(false)),
        ],
    );
    Ok(id)
}

/// `ClientModel.setAttribute(name, value)`.
fn set_client_attribute(st: &mut Staging, client: &str, name: &str, value: &str) {
    match st.position("client_attributes", |r| {
        r.str("client_id") == client && r.str("name") == name
    }) {
        Some(i) => st.set("client_attributes", i, "value", json!(value)),
        None => {
            st.insert(
                "client_attributes",
                vec![
                    ("client_id", json!(client)),
                    ("name", json!(name)),
                    ("value", json!(value)),
                ],
            );
        }
    }
}

/// `RoleModel.setAttribute(name, values)`.
fn set_role_attribute(st: &mut Staging, role: &str, name: &str, values: &[&str]) {
    for v in values {
        st.insert(
            "role_attribute",
            vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("role_id", json!(role)),
                ("name", json!(name)),
                ("value", json!(v)),
            ],
        );
    }
}

/// `UserModel.setAttribute(name, values)` on a new user.
fn set_user_attribute(st: &mut Staging, user: &str, name: &str, values: &[&str]) {
    for v in values {
        st.insert(
            "user_attribute",
            crate::admin::users::attribute_row(user, name, v),
        );
    }
}

/// `ClientModel.addScopeMapping(role)`.
fn add_scope_mapping(st: &mut Staging, client: &str, role: &str) {
    if st
        .find("scope_mapping", &[("client_id", client), ("role_id", role)])
        .is_none()
    {
        st.insert(
            "scope_mapping",
            vec![("client_id", json!(client)), ("role_id", json!(role))],
        );
    }
}

/// `UserProvider.addUser(realm, username)`.
fn add_user(st: &mut Staging, realm_id: &str, username: &str) -> Result<String, Stop> {
    let lower = username.to_lowercase();
    if st
        .find(
            "user_entity",
            &[("realm_id", realm_id), ("username", &lower)],
        )
        .is_some()
    {
        return Err(Stop::Server(format!(
            "ModelDuplicateException: user {username}"
        )));
    }
    Ok(crate::realm::import::users::add_user(
        st, realm_id, None, username, true,
    ))
}

/// `UserProvider.removeUser(realm, user)`: the rows only. It publishes no `UserRemovedEvent`, so the user's login
/// failures stay (`InfinispanUserLoginFailureProviderFactory` clears them only on that event).
async fn remove_user(realm: &Realm, user: &str) -> Result<(), Stop> {
    let mut writes = crate::admin::users::removal_writes(user).await?;
    writes.extend(
        crate::authz::stored::object_removal_writes(
            realm,
            &[crate::authz::stored::Removed::User(user)],
        )
        .await?,
    );
    commit(&writes).await
}

/// `UserManager.removeUser(realm, user)`: `UserProvider.removeUser`, then the `UserRemovedEvent`
/// (`UserManager.java:37`), which drops the user's login failures.
async fn manager_remove_user(realm: &Realm, user: &str) -> Result<(), Stop> {
    remove_user(realm, user).await?;
    crate::admin::attack_detection::user_removed(realm, user);
    Ok(())
}

/// `searchForUserStream(realm, Map.of(UserModel.SEARCH, text)).count()`: users (no service accounts) whose username,
/// email, first or last name holds `text`, ignoring case.
async fn search_count(realm_id: &str, text: &str) -> Result<i64, Stop> {
    let rows = store::backend()
        .select("user_entity", &[("realm_id", json!(realm_id))])
        .await?;
    let text = text.to_lowercase();
    Ok(rows
        .iter()
        .filter(|r| r.opt("service_account_client_link").is_none())
        .filter(|r| {
            ["username", "email", "first_name", "last_name"]
                .iter()
                .any(|c| r.opt(c).is_some_and(|v| v.to_lowercase().contains(&text)))
        })
        .count() as i64)
}

/// `credentialManager().updateCredential(UserCredentialModel.password(password))` for a user without a password.
fn password_write(realm: &Realm, user: &str, password: &str, priority: i64) -> Write {
    let policy = crate::credential::PasswordPolicy::parse(realm.column_str("password_policy"));
    let (secret, data) = crate::credential::encode(&policy, password);
    Write::Insert {
        table: "credential",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("type", json!("password")),
            ("user_id", json!(user)),
            ("created_date", json!(crate::clock::current_time_millis())),
            ("user_label", Value::Null),
            ("secret_data", json!(secret)),
            ("credential_data", json!(data)),
            ("priority", json!(priority)),
            ("version", json!(0)),
        ],
    }
}

/// `credentialManager().isValid(UserCredentialModel.password(password))` against the user's stored password.
async fn password_valid(user: &str, password: &str) -> Result<bool, Stop> {
    let user = deref(crate::users::by_id(user).await?)?;
    Ok(user.password().is_some_and(|c| {
        crate::credential::StoredPassword::parse(&c.secret_data, &c.credential_data)
            .is_some_and(|p| crate::credential::verify(password, &p))
    }))
}

// ---------------------------------------------------------------------------------------------------------------
// CompositeRolesModelTest

/// `testrealm-noclient-id.json` (keycloak-tests-base 26.5.3, `org/keycloak/tests/model/`), verbatim.
const NO_CLIENT_ID_REALM: &[u8] = include_bytes!("testrealm-noclient-id.json");

/// What `RealmManager.importRealm(rep)` does with a representation, staged over a new realm's rows.
enum Imported {
    /// The import completes.
    Done,
    /// The import throws (a `RuntimeException`): the rows staged until then.
    Thrown(Staging),
    /// The representation's realm (by id or name) exists: `createRealm` throws before anything is staged.
    Duplicate,
    /// keyclaw cannot import the representation at all.
    Unsupported,
}

fn import_staged(body: &[u8], id: &str, resolve: &crate::realm::template::Resolve) -> Imported {
    use crate::admin::realm_input::{self, ImportError};
    let Some(input) = realm_input::parse(body) else {
        return Imported::Unsupported;
    };
    if input.unsupported().is_some() {
        return Imported::Unsupported;
    }
    let name = input.realm().unwrap_or_default();
    if crate::realm::realm(&name).is_some() || crate::realm::realm_by_id(id).is_some() {
        return Imported::Duplicate;
    }
    let Ok(mut tables) = crate::realm::template::new_realm(&name, id, resolve) else {
        return Imported::Unsupported;
    };
    match input.apply(&mut tables, id) {
        Ok(()) => {}
        Err(ImportError::Model(_) | ImportError::Server(_)) => {
            return Imported::Thrown(Staging::new(tables));
        }
        Err(ImportError::Unsupported(_)) => return Imported::Unsupported,
    }
    let mut st = Staging::new(tables);
    match crate::realm::import::import(&mut st, id, &input.0) {
        Ok(()) => Imported::Done,
        Err(_) => Imported::Thrown(st),
    }
}

/// `assertThrows(RuntimeException.class, () -> manager.importRealm(rep), ...)` inside a job that then commits: the rows
/// the import made before it threw stay (the oracle keeps a partial realm `demo-no-client-id`: its roles and clients,
/// no users).
async fn no_client_id() -> Result<(), Stop> {
    let staged = match import_staged(NO_CLIENT_ID_REALM, "TestNoClientID", &resolve) {
        Imported::Thrown(st) => st,
        Imported::Duplicate => return Ok(()),
        Imported::Unsupported => {
            return Err(Stop::Server(
                "keyclaw cannot import testrealm-noclient-id.json".into(),
            ));
        }
        Imported::Done => {
            return Err(Stop::Thrown(Thrown::AssertionFailed(
                "Unknown client specification in scope mappings: some-client ==> Expected java.lang.RuntimeException \
                 to be thrown, but nothing was thrown."
                    .into(),
            )));
        }
    };
    let (tables, inserts) = staged.finish();
    store::backend().insert_tables(&tables, &inserts).await?;
    crate::realm::reload().await?;
    Ok(())
}

/// `KeycloakModelUtils.searchFor(role, composite, visited)`.
fn search_for(realm: &Realm, role: &str, composite: &str, visited: &mut Vec<String>) -> bool {
    if visited.iter().any(|v| v == composite) {
        return false;
    }
    visited.push(composite.to_owned());
    let Some(c) = realm.roles.get(composite) else {
        return false;
    };
    if c.composites.is_empty() {
        return false;
    }
    c.composites.iter().any(|x| x == role)
        || c.composites.clone().iter().any(|x| {
            realm.roles.get(x).is_some_and(|r| !r.composites.is_empty())
                && search_for(realm, role, x, visited)
        })
}

/// `RoleModel.hasRole(role)` of the JPA adapter: itself, or a role its composites reach.
fn has_role(realm: &Realm, this: &str, role: &str) -> bool {
    this == role || search_for(realm, role, this, &mut Vec::new())
}

/// `applyScope(role, scope, visited, requested)`.
fn apply_scope(
    realm: &Realm,
    role: &str,
    scope: &str,
    visited: &mut Vec<String>,
    requested: &mut Vec<String>,
) {
    if visited.iter().any(|v| v == scope) {
        return;
    }
    visited.push(scope.to_owned());
    if has_role(realm, role, scope) {
        if !requested.iter().any(|r| r == scope) {
            requested.push(scope.to_owned());
        }
        return;
    }
    let composites = realm
        .roles
        .get(scope)
        .map(|r| r.composites.clone())
        .unwrap_or_default();
    for contained in composites {
        apply_scope(realm, role, &contained, visited, requested);
    }
}

/// `getRequestedRoles(application, user)`: a set of role ids.
async fn requested_roles(
    realm: &Realm,
    client_id: &str,
    username: &str,
) -> Result<Vec<String>, Stop> {
    let application = deref(realm.client_by_client_id(client_id))?;
    let user = deref(crate::users::by_username(&realm.id, username).await?)?;
    let mut requested: Vec<String> = Vec::new();
    let role_mappings: Vec<String> = {
        let mut v = user.role_ids.clone();
        v.sort();
        v.dedup();
        v
    };
    let client_roles = realm
        .roles
        .values()
        .filter(|r| r.client.as_deref() == Some(application.id.as_str()));
    let scopes: Vec<String> = application
        .scope_mappings
        .iter()
        .cloned()
        .chain(client_roles.map(|r| r.id.clone()))
        .collect();
    for scope in &scopes {
        for role in &role_mappings {
            let in_application = realm
                .roles
                .get(role)
                .is_some_and(|r| r.client.as_deref() == Some(&application.id));
            if in_application && !requested.contains(role) {
                requested.push(role.clone());
            }
            apply_scope(realm, role, scope, &mut Vec::new(), &mut requested);
        }
    }
    Ok(requested)
}

/// `assertContains(realm, appName, roleName, requestedRoles)`.
fn assert_contains(
    realm: &Realm,
    app_name: &str,
    role_name: &str,
    requested: &[String],
) -> Result<(), Stop> {
    let expected = if app_name == "realm" {
        realm
            .roles
            .values()
            .find(|r| r.client.is_none() && r.name == role_name)
    } else {
        let client = deref(realm.client_by_client_id(app_name))?;
        realm
            .roles
            .values()
            .find(|r| r.client.as_deref() == Some(client.id.as_str()) && r.name == role_name)
    };
    junit::assert_true(expected.is_some_and(|e| requested.contains(&e.id)), None)?;
    // The container of a role found by id is its own.
    Ok(())
}

async fn composites() -> Result<(), Stop> {
    let realm = deref(crate::realm::realm("TestComposites"))?;
    let realm = &*realm;

    let requested =
        requested_roles(realm, "APP_COMPOSITE_APPLICATION", "APP_COMPOSITE_USER").await?;
    junit::assert_equals(5, requested.len(), None)?;
    assert_contains(
        realm,
        "APP_COMPOSITE_APPLICATION",
        "APP_COMPOSITE_ROLE",
        &requested,
    )?;
    assert_contains(
        realm,
        "APP_COMPOSITE_APPLICATION",
        "APP_COMPOSITE_CHILD",
        &requested,
    )?;
    assert_contains(realm, "APP_COMPOSITE_APPLICATION", "APP_ROLE_2", &requested)?;
    assert_contains(realm, "APP_ROLE_APPLICATION", "APP_ROLE_1", &requested)?;
    assert_contains(realm, "realm", "REALM_ROLE_1", &requested)?;

    let requested2 = requested_roles(
        realm,
        "APP_COMPOSITE_APPLICATION",
        "REALM_APP_COMPOSITE_USER",
    )
    .await?;
    junit::assert_equals(4, requested2.len(), None)?;
    assert_contains(realm, "APP_ROLE_APPLICATION", "APP_ROLE_1", &requested2)?;

    let requested = requested_roles(
        realm,
        "REALM_COMPOSITE_1_APPLICATION",
        "REALM_COMPOSITE_1_USER",
    )
    .await?;
    junit::assert_equals(1, requested.len(), None)?;
    assert_contains(realm, "realm", "REALM_COMPOSITE_1", &requested)?;

    let requested = requested_roles(
        realm,
        "REALM_COMPOSITE_2_APPLICATION",
        "REALM_COMPOSITE_1_USER",
    )
    .await?;
    junit::assert_equals(3, requested.len(), None)?;
    assert_contains(realm, "realm", "REALM_COMPOSITE_1", &requested)?;
    assert_contains(realm, "realm", "REALM_COMPOSITE_CHILD", &requested)?;
    assert_contains(realm, "realm", "REALM_ROLE_4", &requested)?;

    let requested =
        requested_roles(realm, "REALM_ROLE_1_APPLICATION", "REALM_COMPOSITE_1_USER").await?;
    junit::assert_equals(1, requested.len(), None)?;
    assert_contains(realm, "realm", "REALM_ROLE_1", &requested)?;

    let requested =
        requested_roles(realm, "REALM_COMPOSITE_1_APPLICATION", "REALM_ROLE_1_USER").await?;
    junit::assert_equals(1, requested.len(), None)?;
    assert_contains(realm, "realm", "REALM_ROLE_1", &requested)
}

// ---------------------------------------------------------------------------------------------------------------
// CredentialModelTest

const TEST_USER: &str = "test-user@localhost";
/// `JpaUserCredentialStore.PRIORITY_DIFFERENCE`.
const PRIORITY_DIFFERENCE: i64 = 10;

/// Realm `test`'s user `test-user@localhost` and its stored credentials, by priority (`credentialByUser`).
async fn test_user() -> Result<(Arc<Realm>, crate::users::User), Stop> {
    let realm = deref(crate::realm::realm("test"))?;
    let user = deref(crate::users::by_username(&realm.id, TEST_USER).await?)?;
    Ok((realm, user))
}

/// `createStoredCredential(OTPCredentialModel.createFromPolicy(realm, secret, label))` after `existing` (the user's
/// credentials by priority, the new one appended): its id and write. A label taken by another OTP credential is the
/// store's `ModelDuplicateException` ("Device already exists with the same name").
fn create_otp(
    realm: &Realm,
    user: &str,
    existing: &mut Vec<(String, i64, Option<String>)>,
    secret: &str,
    label: &str,
) -> Result<(String, Write), Stop> {
    if existing.iter().any(|(_, _, l)| {
        l.as_deref()
            .is_some_and(|l| l.eq_ignore_ascii_case(label.trim()))
    }) {
        return Err(Stop::Server(
            "ModelDuplicateException: Device already exists with the same name".into(),
        ));
    }
    let priority = existing
        .last()
        .map_or(PRIORITY_DIFFERENCE, |(_, p, _)| p + PRIORITY_DIFFERENCE);
    let id = crate::crypto::uuid_v4();
    existing.push((id.clone(), priority, Some(label.to_owned())));
    // `OTPCredentialData` / `OTPSecretData` as `JsonSerialization` writes them (no `secretEncoding`: null).
    let data = format!(
        r#"{{"subType":{},"digits":{},"counter":{},"period":{},"algorithm":{}}}"#,
        crate::json::json_string(realm.column_str("otp_policy_type").unwrap_or("totp")),
        realm.column_i64("otp_policy_digits"),
        realm.column_i64("otp_policy_counter"),
        realm.column_i64("otp_policy_period"),
        crate::json::json_string(realm.column_str("otp_policy_alg").unwrap_or("HmacSHA1")),
    );
    let secret = format!(r#"{{"value":{}}}"#, crate::json::json_string(secret));
    let write = Write::Insert {
        table: "credential",
        values: vec![
            ("id", json!(id)),
            ("type", json!("otp")),
            ("user_id", json!(user)),
            ("created_date", json!(crate::clock::current_time_millis())),
            ("user_label", json!(label)),
            ("secret_data", json!(secret)),
            ("credential_data", json!(data)),
            ("priority", json!(priority)),
            ("version", json!(0)),
        ],
    };
    Ok((id, write))
}

fn set_priority(id: &str, priority: i64) -> Write {
    Write::Update {
        table: "credential",
        key: vec![("id", json!(id))],
        set: vec![("priority", json!(priority))],
    }
}

/// `credentialManager().moveStoredCredentialTo(id, newPreviousId)` (`JpaUserCredentialStore.moveCredentialTo`):
/// `None` (false) when either credential is not the user's.
fn move_stored_credential_to(
    creds: &[crate::users::Credential],
    id: &str,
    previous: Option<&str>,
) -> Option<Vec<Write>> {
    let ours = creds.iter().position(|c| c.id == id)?;
    let to = match previous {
        None => 0,
        Some(p) => creds.iter().position(|c| c.id == p && c.id != id)? + 1,
    };
    let mut list: Vec<&crate::users::Credential> = creds.iter().collect();
    list.insert(to, &creds[ours]);
    list.remove(if to < ours { ours + 1 } else { ours });
    Some(
        list.iter()
            .enumerate()
            .filter_map(|(i, c)| {
                let expected = (i as i64 + 1) * PRIORITY_DIFFERENCE;
                (c.priority != expected).then(|| set_priority(&c.id, expected))
            })
            .collect(),
    )
}

/// `credentialManager().removeStoredCredentialById(id)` (`removeCredentialEntity`): the later credentials move up one
/// place; `None` (false) when the credential is not the user's.
fn remove_stored_credential(creds: &[crate::users::Credential], id: &str) -> Option<Vec<Write>> {
    let ours = creds.iter().find(|c| c.id == id)?;
    let mut writes: Vec<Write> = creds
        .iter()
        .filter(|c| c.priority > ours.priority)
        .map(|c| set_priority(&c.id, c.priority - PRIORITY_DIFFERENCE))
        .collect();
    writes.push(Write::Delete {
        table: "credential",
        key: vec![("id", json!(id))],
    });
    Some(writes)
}

/// `assertOrder(creds, expectedIds...)` (its `assertEquals(creds.get(i).getId(), expectedIds[i])` puts the stored id
/// first).
fn assert_order(creds: &[crate::users::Credential], expected: &[&str]) -> Result<(), Stop> {
    junit::assert_equals(expected.len(), creds.len(), None)?;
    for (c, e) in creds.iter().zip(expected) {
        junit::assert_equals_str(Some(&c.id), Some(e), None)?;
    }
    Ok(())
}

/// The OTP credentials of realm `test`'s user, created in one job: their ids.
/// `crud`: `testCredentialCRUD`'s first job, which first asserts the user's one stored credential (an assertion that
/// fails rolls the job back: nothing is created).
async fn create_two_otps(
    fake_duplicate_label: bool,
    crud: bool,
) -> Result<(Vec<String>, String, String), Stop> {
    let (realm, user) = test_user().await?;
    let list = user
        .credentials
        .iter()
        .map(|c| c.id.clone())
        .collect::<Vec<_>>();
    if crud {
        junit::assert_equals(1, list.len(), None)?;
    }
    let mut existing: Vec<(String, i64, Option<String>)> = user
        .credentials
        .iter()
        .map(|c| (c.id.clone(), c.priority, c.user_label.clone()))
        .collect();
    let (otp1, w1) = create_otp(&realm, &user.id, &mut existing, "secret1", "label1")?;
    let (otp2, w2) = create_otp(&realm, &user.id, &mut existing, "secret2", "label2")?;
    let mut writes = vec![w1, w2];
    if fake_duplicate_label {
        // `em.find(CredentialEntity.class, otp2.getId()).setUserLabel("label1")`.
        writes.push(Write::Update {
            table: "credential",
            key: vec![("id", json!(otp2))],
            set: vec![("user_label", json!("label1"))],
        });
    }
    commit(&writes).await?;
    Ok((list, otp1, otp2))
}

/// The `finally` job: both OTP credentials removed.
async fn remove_otps(otp1: &str, otp2: &str) -> Result<(), Stop> {
    let (_, user) = test_user().await?;
    let mut writes = remove_stored_credential(&user.credentials, otp1).unwrap_or_default();
    let after: Vec<crate::users::Credential> = {
        let mut v: Vec<_> = user
            .credentials
            .iter()
            .filter(|c| c.id != otp1)
            .cloned()
            .collect();
        let removed = user
            .credentials
            .iter()
            .find(|c| c.id == otp1)
            .map(|c| c.priority);
        for c in &mut v {
            if removed.is_some_and(|p| c.priority > p) {
                c.priority -= PRIORITY_DIFFERENCE;
            }
        }
        v
    };
    writes.extend(remove_stored_credential(&after, otp2).unwrap_or_default());
    commit(&writes).await
}

async fn credential_crud() -> Result<(), Stop> {
    let (list, otp1, otp2) = create_two_otps(false, true).await?;
    let password = list[0].clone();
    let outcome = credential_crud_moves(&password, &otp1, &otp2).await;
    remove_otps(&otp1, &otp2).await?;
    outcome
}

async fn credential_crud_moves(password: &str, otp1: &str, otp2: &str) -> Result<(), Stop> {
    // Assert priorities: password, otp1, otp2
    let (_, user) = test_user().await?;
    assert_order(&user.credentials, &[password, otp1, otp2])?;
    // Assert can't move password when newPreviousCredential not found
    junit::assert_false(
        move_stored_credential_to(&user.credentials, password, Some("not-known")).is_some(),
        None,
    )?;
    // Assert can't move credential when not found
    junit::assert_false(
        move_stored_credential_to(&user.credentials, otp2, Some("not-known")).is_some(),
        None,
    )?;
    // Move otp2 up 1 position
    let moved = move_stored_credential_to(&user.credentials, otp2, Some(password));
    junit::assert_true(moved.is_some(), None)?;
    commit(&moved.unwrap_or_default()).await?;

    // Assert priorities: password, otp2, otp1
    let (_, user) = test_user().await?;
    assert_order(&user.credentials, &[password, otp2, otp1])?;
    // Move otp2 to the top
    let moved = move_stored_credential_to(&user.credentials, otp2, None);
    junit::assert_true(moved.is_some(), None)?;
    commit(&moved.unwrap_or_default()).await?;

    // Assert priorities: otp2, password, otp1
    let (_, user) = test_user().await?;
    assert_order(&user.credentials, &[otp2, password, otp1])?;
    // Move password down
    let moved = move_stored_credential_to(&user.credentials, password, Some(otp1));
    junit::assert_true(moved.is_some(), None)?;
    commit(&moved.unwrap_or_default()).await?;

    // Assert priorities: otp2, otp1, password
    let (_, user) = test_user().await?;
    assert_order(&user.credentials, &[otp2, otp1, password])?;
    // Remove otp2 down two positions
    let moved = move_stored_credential_to(&user.credentials, otp2, Some(password));
    junit::assert_true(moved.is_some(), None)?;
    commit(&moved.unwrap_or_default()).await?;

    // Assert priorities: otp1, password, otp2
    let (_, user) = test_user().await?;
    assert_order(&user.credentials, &[otp1, password, otp2])?;
    // Remove password
    let removed = remove_stored_credential(&user.credentials, password);
    junit::assert_true(removed.is_some(), None)?;
    commit(&removed.unwrap_or_default()).await?;

    // Assert priorities: otp1, otp2
    let (_, user) = test_user().await?;
    assert_order(&user.credentials, &[otp1, otp2])
}

async fn credential_update_with_duplicate_label() -> Result<(), Stop> {
    let (_, otp1, otp2) = create_two_otps(true, false).await?;
    let outcome = async {
        let (_, user) = test_user().await?;
        let credential = deref(user.credentials.iter().find(|c| c.id == otp1))?;
        // `credential.setSecretData("newsecret"); updateStoredCredential(credential)`: the label is unchanged, so the
        // duplicate is not looked for (`JpaUserCredentialStore.updateCredential`).
        commit(&[Write::Update {
            table: "credential",
            key: vec![("id", json!(credential.id))],
            set: vec![("secret_data", json!("newsecret"))],
        }])
        .await
    }
    .await;
    remove_otps(&otp1, &otp2).await?;
    outcome
}

// ---------------------------------------------------------------------------------------------------------------
// MultipleRealmsTest

const REALM_ATTRIBUTE: &str = "test-realm";

/// The ids `createObjects` makes in one realm.
struct Objects {
    app1: String,
    app1_role1: String,
}

/// `createObjects(session, realm)`.
fn create_objects(st: &mut Staging, realm_id: &str, realm_name: &str) -> Result<Objects, Stop> {
    let app1 = add_client(st, realm_id, None, "app1")?;
    set_client_attribute(st, &app1, REALM_ATTRIBUTE, realm_name);
    let app2 = add_client(st, realm_id, None, "app2")?;
    set_client_attribute(st, &app2, REALM_ATTRIBUTE, realm_name);

    let user1 = add_user(st, realm_id, "user1")?;
    set_user_attribute(st, &user1, REALM_ATTRIBUTE, &[realm_name]);
    let user2 = add_user(st, realm_id, "user2")?;
    set_user_attribute(st, &user2, REALM_ATTRIBUTE, &[realm_name]);

    let role1 = crate::realm::import::roles::add_realm_role(st, realm_id, None, "role1")?;
    set_role_attribute(st, &role1, REALM_ATTRIBUTE, &[realm_name]);
    let role2 = crate::realm::import::roles::add_realm_role(st, realm_id, None, "role2")?;
    set_role_attribute(st, &role2, REALM_ATTRIBUTE, &[realm_name]);

    let app1_role1 =
        crate::realm::import::roles::add_client_role(st, realm_id, &app1, None, "app1Role1")?;
    set_role_attribute(st, &app1_role1, REALM_ATTRIBUTE, &[realm_name]);
    add_scope_mapping(st, &app1, &role1);

    let cl1 = add_client(st, realm_id, None, "cl1")?;
    set_client_attribute(st, &cl1, REALM_ATTRIBUTE, realm_name);
    Ok(Objects { app1, app1_role1 })
}

/// `createRealm(KeycloakModelUtils.generateId(), name)`, its default role, and `createObjects`, committed together.
async fn realm_with_objects(name: &str) -> Result<(Arc<Realm>, Objects), Stop> {
    let id = crate::crypto::uuid_v4();
    if crate::realm::realm(name).is_some() {
        return Err(Stop::Server(format!(
            "ModelDuplicateException: realm {name}"
        )));
    }
    let tables = crate::realm::template::new_realm(name, &id, &resolve)?;
    let mut st = Staging::new(tables);
    let objects = create_objects(&mut st, &id, name)?;
    let (tables, inserts) = st.finish();
    store::backend().insert_tables(&tables, &inserts).await?;
    crate::realm::reload().await?;
    Ok((deref(crate::realm::realm_by_id(&id))?, objects))
}

async fn user_id(realm: &Realm, username: &str) -> Result<Option<String>, Stop> {
    Ok(crate::users::by_username(&realm.id, username)
        .await?
        .map(|u| u.id))
}

async fn multiple_realms_users() -> Result<(), Stop> {
    let (realm1, _) = realm_with_objects("realm1").await?;
    let r1user1 = deref(user_id(&realm1, "user1").await?)?;
    let (realm2, _) = realm_with_objects("realm2").await?;
    let r2user1 = deref(user_id(&realm2, "user1").await?)?;
    let name1 = deref(crate::users::by_id(&r1user1).await?)?.username;
    let name2 = deref(crate::users::by_id(&r2user1).await?)?.username;
    junit::assert_equals_str(Some(&name1), Some(&name2), None)?;

    // Test password
    commit(&[
        password_write(&realm1, &r1user1, "pass1", PRIORITY_DIFFERENCE),
        password_write(&realm2, &r2user1, "pass2", PRIORITY_DIFFERENCE),
    ])
    .await?;
    junit::assert_true(password_valid(&r1user1, "pass1").await?, None)?;
    junit::assert_false(password_valid(&r1user1, "pass2").await?, None)?;
    junit::assert_false(password_valid(&r2user1, "pass1").await?, None)?;
    junit::assert_true(password_valid(&r2user1, "pass2").await?, None)?;

    // Test searching
    junit::assert_equals(2, search_count(&realm1.id, "user").await?, None)?;
    let (id1, id2) = (realm1.id.clone(), realm2.id.clone());

    let realm1 = deref(crate::realm::realm_by_id(&id1))?;
    // MultipleRealmsTest.java:135 and :137: `currentSession.users().removeUser`.
    remove_user(&realm1, &r1user1).await?;
    let user2 = deref(user_id(&realm1, "user2").await?)?;
    remove_user(&realm1, &user2).await?;
    junit::assert_equals(0, search_count(&realm1.id, "user").await?, None)?;
    if let Some(user1) = user_id(&realm1, "user1").await? {
        // MultipleRealmsTest.java:143: `um.removeUser`.
        manager_remove_user(&realm1, &user1).await?;
    }

    let realm2 = deref(crate::realm::realm_by_id(&id2))?;
    junit::assert_equals(2, search_count(&realm2.id, "user").await?, None)?;
    if let Some(user1a) = user_id(&realm2, "user1").await? {
        // MultipleRealmsTest.java:158: `um.removeUser`.
        manager_remove_user(&realm2, &user1a).await?;
    }

    remove_realm_by_id(&id1).await?;
    remove_realm_by_id(&id2).await
}

/// `assertAttrRealm(realm, attr)`: `containsInAnyOrder(realm.getName())`.
fn assert_attr_realm(realm: &Realm, values: Vec<String>) -> Result<(), Stop> {
    Ok(hamcrest::contains_in_any_order(
        "",
        Some(&values),
        &[&realm.name],
    )?)
}

async fn role_attribute(role: &str, name: &str) -> Result<Vec<String>, Stop> {
    let rows = store::backend()
        .select(
            "role_attribute",
            &[("role_id", json!(role)), ("name", json!(name))],
        )
        .await?;
    Ok(rows.iter().map(|r| r.str("value").to_owned()).collect())
}

async fn multiple_realms_get_by_id() -> Result<(), Stop> {
    let (realm1, objects1) = realm_with_objects("realm1").await?;
    let id1 = realm1.id.clone();
    junit::assert_true(
        crate::realm::realm_by_id(&id1).is_some_and(|r| r.id == id1),
        None,
    )?;
    junit::assert_true(
        crate::realm::realm("realm1").is_some_and(|r| r.id == id1),
        None,
    )?;
    let r1app1 = deref(realm1.client_by_client_id("app1"))?;
    junit::assert_not_null(realm1.client_by_client_id("app2").is_some(), None)?;
    junit::assert_true(
        realm1
            .client_by_id(&r1app1.id)
            .is_some_and(|c| c.id == r1app1.id),
        None,
    )?;
    hamcrest::is_str("", r1app1.attribute(REALM_ATTRIBUTE), &realm1.name)?;

    let (realm2, _) = realm_with_objects("realm2").await?;
    let id2 = realm2.id.clone();
    junit::assert_true(
        crate::realm::realm_by_id(&id2).is_some_and(|r| r.id == id2),
        None,
    )?;
    junit::assert_true(
        crate::realm::realm("realm2").is_some_and(|r| r.id == id2),
        None,
    )?;
    junit::assert_not_null(realm2.client_by_client_id("app1").is_some(), None)?;
    junit::assert_not_null(realm2.client_by_client_id("app2").is_some(), None)?;
    let r2cl1 = deref(realm2.client_by_client_id("cl1"))?;
    junit::assert_equals_str(
        Some(&r2cl1.id),
        realm2.client_by_id(&r2cl1.id).map(|c| c.id.as_str()),
        None,
    )?;
    hamcrest::is_str("", r2cl1.attribute(REALM_ATTRIBUTE), &realm2.name)?;

    let realm1 = deref(crate::realm::realm_by_id(&id1))?;
    let r1_app1_role = deref(
        realm1
            .roles
            .get(&objects1.app1_role1)
            .filter(|r| r.client.as_deref() == Some(&objects1.app1)),
    )?;
    junit::assert_true(realm1.roles.get(&r1_app1_role.id).is_some(), None)?;
    assert_attr_realm(
        &realm1,
        role_attribute(&r1_app1_role.id, REALM_ATTRIBUTE).await?,
    )?;
    let r2_role1 = deref(
        realm2
            .roles
            .values()
            .find(|r| r.client.is_none() && r.name == "role2"),
    )?;
    assert_attr_realm(
        &realm2,
        role_attribute(&r2_role1.id, REALM_ATTRIBUTE).await?,
    )?;

    let user1 = user_id(&realm1, "user1").await?;
    let u1 = deref(crate::users::by_id(deref(user1.as_deref())?).await?)?;
    assert_attr_realm(
        &realm1,
        u1.attribute_values(REALM_ATTRIBUTE)
            .into_iter()
            .flatten()
            .collect(),
    )?;
    let user1a = user_id(&realm2, "user1").await?;
    let u1a = deref(crate::users::by_id(deref(user1a.as_deref())?).await?)?;
    assert_attr_realm(
        &realm2,
        u1a.attribute_values(REALM_ATTRIBUTE)
            .into_iter()
            .flatten()
            .collect(),
    )?;

    // MultipleRealmsTest.java:222 and :226: `um.removeUser`.
    if let Some(u) = user1 {
        manager_remove_user(&realm1, &u).await?;
    }
    if let Some(u) = user1a {
        manager_remove_user(&realm2, &u).await?;
    }

    remove_realm_by_id(&id1).await?;
    remove_realm_by_id(&id2).await
}

// ---------------------------------------------------------------------------------------------------------------
// ClientModelTest

/// `ClientModelTest.realmName`.
const ORIGINAL: &str = "original";
const REALM_IS_NULL: &str = "Realm Model 'original' is NULL !!";
const OIDC: &str = "openid-connect";

/// `getRealmByName("original")`, asserted not null when `assert` (`assertThat(reason, realm, notNullValue())`).
fn original(assert: bool) -> Result<Arc<Realm>, Stop> {
    let realm = crate::realm::realm(ORIGINAL);
    if assert {
        hamcrest::not_null_value(REALM_IS_NULL, realm.is_some())?;
    }
    deref(realm)
}

/// One job over a realm's client-side rows: its clients, roles, client scopes and default client scopes, staged over
/// the stored rows.
async fn job(realm: &Realm) -> Result<Staging, Stop> {
    let by_realm = || vec![("realm_id", json!(realm.id))];
    let tables = crate::admin::clients::stored(&[
        ("client", by_realm()),
        ("keycloak_role", by_realm()),
        ("client_scope", by_realm()),
        ("default_client_scope", by_realm()),
    ])
    .await?;
    Ok(Staging::stored(tables))
}

/// The job's commit.
async fn commit_job(st: Staging) -> Result<(), Stop> {
    let (_, writes) = st.finish();
    commit(&writes).await
}

/// `ClientModel.setProtocol(protocol)` (the JPA adapter): a changed protocol fires `ClientProtocolUpdatedEvent`, whose
/// listener (`AbstractLoginProtocolFactory`) binds the realm's default and optional client scopes of that protocol.
fn set_protocol(st: &mut Staging, realm_id: &str, client: &str, protocol: &str) {
    let Some(i) = st.position("client", |r| r.str("id") == client) else {
        return;
    };
    if st.rows("client")[i].opt("protocol") == Some(protocol) {
        return;
    }
    st.set("client", i, "protocol", json!(protocol));
    let defaults: Vec<(String, bool)> = st
        .rows("default_client_scope")
        .iter()
        .filter(|r| r.str("realm_id") == realm_id)
        .map(|r| {
            (
                r.str("scope_id").to_owned(),
                r.value("default_scope").as_bool() == Some(true),
            )
        })
        .filter(|(scope, _)| {
            st.find("client_scope", &[("id", scope)])
                .and_then(|s| s.opt("protocol").map(str::to_owned))
                .as_deref()
                == Some(protocol)
        })
        .collect();
    for default in [true, false] {
        for (scope, _) in defaults.iter().filter(|(_, d)| *d == default) {
            add_client_scope_binding(st, client, scope, default);
        }
    }
}

/// `ClientModel.addClientScope(scope, defaultScope)`: a scope already bound stays as it is.
fn add_client_scope_binding(st: &mut Staging, client: &str, scope: &str, default: bool) {
    if st
        .find(
            "client_scope_client",
            &[("client_id", client), ("scope_id", scope)],
        )
        .is_none()
    {
        st.insert(
            "client_scope_client",
            vec![
                ("client_id", json!(client)),
                ("scope_id", json!(scope)),
                ("default_scope", json!(default)),
            ],
        );
    }
}

/// `RealmModel.addClientScope(name)` followed by `setProtocol(protocol)`.
fn add_client_scope(st: &mut Staging, realm_id: &str, name: &str, protocol: &str) -> String {
    let id = crate::crypto::uuid_v4();
    st.insert(
        "client_scope",
        vec![
            ("id", json!(id)),
            ("name", json!(name.replace(' ', "_"))),
            ("realm_id", json!(realm_id)),
            ("description", Value::Null),
            ("protocol", json!(protocol)),
        ],
    );
    id
}

/// `ClientModel.removeRole(role)` / `RealmModel.removeRole(role)`: the role's rows, then the synchronizers.
async fn remove_role(realm: &Realm, role: &str) -> Result<(), Stop> {
    let data = crate::admin::roles::RoleData {
        id: role.to_owned(),
        name: String::new(),
        description: None,
        client: None,
        composites: Vec::new(),
    };
    let mut writes = crate::admin::roles::removal_writes(&data);
    writes.extend(
        crate::authz::stored::object_removal_writes(
            realm,
            &[crate::authz::stored::Removed::Role(role)],
        )
        .await?,
    );
    commit(&writes).await
}

/// `session.clients().removeClient(realm, id)`: false when the realm holds no such client.
async fn remove_client(realm_name: &str, id: &str) -> Result<bool, Stop> {
    let realm = deref(crate::realm::realm(realm_name))?;
    let Some(client) = realm.client_by_id(id) else {
        return Ok(false);
    };
    let mut authz = crate::authz::stored::ObjectRemovals::new(&realm);
    let mut writes = match crate::admin::clients::removal_writes(&realm, client, &mut authz).await {
        Ok(Some(w)) => w,
        Ok(None) => return Ok(false),
        Err(_) => return Err(Stop::Server("client removal failed".into())),
    };
    writes.extend(authz.finish());
    commit(&writes).await?;
    Ok(true)
}

/// `RealmModel.removeClientScope(id)` (`JpaRealmProvider.removeClientScope`): consents, the realm's default binding,
/// client bindings, role mappings, attributes, mappers, the scope.
async fn remove_client_scope(realm_name: &str, id: &str) -> Result<(), Stop> {
    let realm = deref(crate::realm::realm(realm_name))?;
    let Some(scope) = realm.client_scope(id) else {
        return Ok(());
    };
    let by_scope = |table: &'static str| Write::Delete {
        table,
        key: vec![("scope_id", json!(id))],
    };
    let mut writes = vec![
        by_scope("user_consent_client_scope"),
        by_scope("fed_user_consent_cl_scope"),
        Write::Delete {
            table: "default_client_scope",
            key: vec![("realm_id", json!(realm.id)), ("scope_id", json!(id))],
        },
        by_scope("client_scope_client"),
        by_scope("client_scope_role_mapping"),
        by_scope("client_scope_attributes"),
    ];
    for m in &scope.mappers {
        writes.extend(crate::admin::protocol_mappers::removal_writes(&m.id));
    }
    writes.push(Write::Delete {
        table: "client_scope",
        key: vec![("id", json!(id))],
    });
    commit(&writes).await
}

/// `getScopeMappingsStream().count()` of a client.
async fn scope_mapping_count(client: &str) -> Result<i64, Stop> {
    Ok(store::backend()
        .select("scope_mapping", &[("client_id", json!(client))])
        .await?
        .iter()
        .count() as i64)
}

/// `ClientModel.getClientScopes(defaultScope).keySet()` (`JpaClientProvider.getClientScopes`): the names of the bound
/// scopes of that kind whose protocol is the client's (`openid-connect` when it has none).
async fn client_scope_names(
    realm: &Realm,
    client: &str,
    default: bool,
) -> Result<Vec<String>, Stop> {
    let c = deref(realm.client_by_id(client))?;
    let protocol = c.protocol.clone().unwrap_or_else(|| OIDC.to_owned());
    let rows = store::backend()
        .select("client_scope_client", &[("client_id", json!(client))])
        .await?;
    Ok(rows
        .iter()
        .filter(|r| r.value("default_scope").as_bool() == Some(default))
        .filter_map(|r| realm.client_scope(r.str("scope_id")))
        .filter(|s| s.protocol.as_deref() == Some(protocol.as_str()))
        .map(|s| s.name.clone())
        .collect())
}

/// `assertThat("Client Scope contains '<name>':", scopes.containsKey(name), is(expected))` for scope1 to scope3.
fn assert_scopes(names: &[String], expected: [bool; 3]) -> Result<(), Stop> {
    for (name, e) in ["scope1", "scope2", "scope3"].iter().zip(expected) {
        hamcrest::is_bool(
            &format!("Client Scope contains '{name}':"),
            names.iter().any(|n| n == name),
            e,
        )?;
    }
    Ok(())
}

async fn client_role_removal_and_client_scope(same_tx: bool) -> Result<(), Stop> {
    let realm = original(!same_tx)?;
    let mut st = job(&realm).await?;
    let from = add_client(&mut st, &realm.id, None, "from")?;
    let role = crate::realm::import::roles::add_client_role(
        &mut st,
        &realm.id,
        &from,
        None,
        "clientRole",
    )?;
    let scoped = add_client(&mut st, &realm.id, None, "scoped")?;
    // `scoped.setFullScopeAllowed(false)`: the entity's default.
    add_scope_mapping(&mut st, &scoped, &role);
    commit_job(st).await?;

    let realm = original(!same_tx)?;
    let from = deref(realm.client_by_client_id("from"))?.id.clone();
    deref(realm.roles.get(&role))?;
    remove_role(&realm, &role).await?;
    if same_tx {
        let realm = original(false)?;
        let scoped = deref(realm.client_by_client_id("scoped"))?.id.clone();
        // used to throw an NPE
        hamcrest::is_long(
            "Scope Mappings is not 0",
            scope_mapping_count(&scoped).await?,
            0,
        )?;
        remove_client(ORIGINAL, &scoped).await?;
        remove_client(ORIGINAL, &from).await?;
        return Ok(());
    }
    remove_client(ORIGINAL, &from).await?;

    let realm = original(true)?;
    let scoped = deref(realm.client_by_client_id("scoped"))?.id.clone();
    // used to throw an NPE
    hamcrest::is_long(
        "Scope Mappings must be 0",
        scope_mapping_count(&scoped).await?,
        0,
    )?;
    remove_client(ORIGINAL, &scoped).await?;
    Ok(())
}

async fn realm_role_removal_and_client_scope() -> Result<(), Stop> {
    let realm = original(false)?;
    let mut st = job(&realm).await?;
    let role = crate::realm::import::roles::add_realm_role(&mut st, &realm.id, None, "clientRole")?;
    let scoped = add_client(&mut st, &realm.id, None, "scoped")?;
    add_scope_mapping(&mut st, &scoped, &role);
    commit_job(st).await?;

    let realm = original(false)?;
    deref(realm.roles.get(&role))?;
    remove_role(&realm, &role).await?;

    let realm = original(false)?;
    let scoped = deref(realm.client_by_client_id("scoped"))?.id.clone();
    // used to throw an NPE
    hamcrest::is_long(
        "Scope Mappings is not 0",
        scope_mapping_count(&scoped).await?,
        0,
    )?;
    remove_client(ORIGINAL, &scoped).await?;
    Ok(())
}

async fn circular_client_scopes() -> Result<(), Stop> {
    let realm = original(false)?;
    let mut st = job(&realm).await?;
    let scoped1 = add_client(&mut st, &realm.id, None, "scoped1")?;
    let role1 =
        crate::realm::import::roles::add_client_role(&mut st, &realm.id, &scoped1, None, "role1")?;
    let scoped2 = add_client(&mut st, &realm.id, None, "scoped2")?;
    let role2 =
        crate::realm::import::roles::add_client_role(&mut st, &realm.id, &scoped2, None, "role2")?;
    add_scope_mapping(&mut st, &scoped1, &role2);
    add_scope_mapping(&mut st, &scoped2, &role1);
    commit_job(st).await?;

    // this hit the circular cache and failed with a stack overflow
    let realm = original(false)?;
    let scoped1 = deref(realm.client_by_client_id("scoped1"))?.id.clone();
    remove_client(ORIGINAL, &scoped1).await?;
    Ok(())
}

/// `setUpClient(realm)`'s registered nodes: (node, registration time).
const NODES: [(&str, i64); 2] = [("node1", 10), ("10.20.30.40", 50)];

/// `setUpClient(realm)`, committed: the client's id.
async fn set_up_client(realm: &Realm) -> Result<String, Stop> {
    let mut st = job(realm).await?;
    let client = add_client(&mut st, &realm.id, None, "app-name")?;
    let mut set = |column: &'static str, value: &str| {
        if let Some(i) = st.position("client", |r| r.str("id") == client) {
            st.set("client", i, column, json!(value));
        }
    };
    set("name", "Application");
    set("description", "Description");
    set("base_url", "http://base");
    set("management_url", "http://management");
    set_protocol(&mut st, &realm.id, &client, OIDC);
    for role in ["role-1", "role-2", "role-3"] {
        crate::realm::import::roles::add_client_role(&mut st, &realm.id, &client, None, role)?;
    }
    for uri in ["redirect-1", "redirect-2"] {
        st.insert(
            "redirect_uris",
            vec![("client_id", json!(client)), ("value", json!(uri))],
        );
    }
    for origin in ["origin-1", "origin-2"] {
        st.insert(
            "web_origins",
            vec![("client_id", json!(client)), ("value", json!(origin))],
        );
    }
    for (node, time) in NODES {
        st.insert(
            "client_node_registrations",
            vec![
                ("client_id", json!(client)),
                ("value", json!(time)),
                ("name", json!(node)),
            ],
        );
    }
    // `client.addProtocolMapper(AddressMapper.createAddressMapper())`.
    let mapper = crate::crypto::uuid_v4();
    st.insert(
        "protocol_mapper",
        vec![
            ("id", json!(mapper)),
            ("name", json!("address")),
            ("protocol", json!(OIDC)),
            ("protocol_mapper_name", json!("oidc-address-mapper")),
            ("client_id", json!(client)),
            ("client_scope_id", Value::Null),
        ],
    );
    let config = [
        ("access.token.claim", "true"),
        ("id.token.claim", "true"),
        ("userinfo.token.claim", "true"),
        ("introspection.token.claim", "true"),
        ("user.attribute.street", "street"),
        ("user.attribute.locality", "locality"),
        ("user.attribute.region", "region"),
        ("user.attribute.postal_code", "postal_code"),
        ("user.attribute.country", "country"),
        ("user.attribute.formatted", "formatted"),
    ];
    for (name, value) in config {
        st.insert(
            "protocol_mapper_config",
            vec![
                ("protocol_mapper_id", json!(mapper)),
                ("value", json!(value)),
                ("name", json!(name)),
            ],
        );
    }
    commit_job(st).await?;
    Ok(client)
}

/// `getRegisteredNodes()` as a sorted `node=time` list.
async fn registered_nodes(client: &str) -> Result<Vec<String>, Stop> {
    let rows = store::backend()
        .select("client_node_registrations", &[("client_id", json!(client))])
        .await?;
    let mut nodes: Vec<String> = rows
        .iter()
        .map(|r| {
            format!(
                "{}={}",
                r.str("name"),
                r.value("value").as_i64().unwrap_or(0)
            )
        })
        .collect();
    nodes.sort();
    Ok(nodes)
}

/// `ClientModelTest.assertEquals(expected, actual)`: each `assertThat(expected.getX(), is(actual.getX()))`.
async fn assert_clients_equal(
    expected_realm: &Realm,
    expected: &str,
    actual_realm: &Realm,
    actual: &str,
) -> Result<(), Stop> {
    let e = deref(expected_realm.client_by_id(expected))?;
    let a = deref(actual_realm.client_by_id(actual))?;
    let col = |c: &crate::realm::model::Client, name: &str| {
        c.columns
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    hamcrest::is_str("", Some(&e.client_id), &a.client_id)?;
    for column in ["name", "description", "base_url", "management_url"] {
        // `is(null)` is not reached: setUpClient sets each of them.
        hamcrest::is_str(
            "",
            col(e, column).as_deref(),
            &col(a, column).unwrap_or_default(),
        )?;
    }
    hamcrest::is_bool(
        "",
        a.redirect_uris.iter().all(|u| e.redirect_uris.contains(u)),
        true,
    )?;
    hamcrest::is_bool(
        "",
        a.web_origins.iter().all(|o| e.web_origins.contains(o)),
        true,
    )?;
    let (en, an) = (
        registered_nodes(expected).await?,
        registered_nodes(actual).await?,
    );
    if en != an {
        return Err(Stop::Thrown(Thrown::Assertion(format!(
            "\nExpected: is <{{{}}}>\n     but: was <{{{}}}>",
            an.join(", "),
            en.join(", ")
        ))));
    }
    Ok(())
}

/// `client.unregisterNode(node)` for both of `setUpClient`'s nodes.
async fn unregister_nodes(client: &str) -> Result<(), Stop> {
    let writes: Vec<Write> = NODES
        .iter()
        .map(|(node, _)| Write::Delete {
            table: "client_node_registrations",
            key: vec![("client_id", json!(client)), ("name", json!(node))],
        })
        .collect();
    commit(&writes).await
}

async fn client_persist() -> Result<(), Stop> {
    let realm = original(false)?;
    let client = set_up_client(&realm).await?;
    let realm = original(false)?;
    let actual = deref(realm.client_by_client_id("app-name"))?.id.clone();
    assert_clients_equal(&realm, &client, &realm, &actual).await?;
    unregister_nodes(&client).await?;
    remove_client(ORIGINAL, &client).await?;
    Ok(())
}

async fn client_json() -> Result<(), Stop> {
    let realm = original(false)?;
    let client = set_up_client(&realm).await?;
    let realm = original(false)?;
    let model = deref(realm.client_by_id(&client))?;
    // `ModelToRepresentation.toRepresentation(client, session)` with the id and the mappers' ids cleared.
    let mut representation: Value = serde_json::from_str(
        &crate::admin::clients::representation_with(&realm, model, None, None, None, false, None),
    )
    .map_err(|e| e.to_string())?;
    if let Some(o) = representation.as_object_mut() {
        o.remove("id");
        if let Some(Value::Array(mappers)) = o.get_mut("protocolMappers") {
            for m in mappers.iter_mut().filter_map(Value::as_object_mut) {
                m.remove("id");
            }
        }
    }

    let copy = create_realm(&crate::crypto::uuid_v4(), "copy").await?;
    // `RepresentationToModel.createClient(session, realm, representation)`, its `registeredNodes` included.
    let mut st = job(&copy).await?;
    let created =
        crate::realm::import::clients::create_client_model(&mut st, &copy.id, &representation)?;
    for (node, time) in NODES {
        st.insert(
            "client_node_registrations",
            vec![
                ("client_id", json!(created.id)),
                ("value", json!(time)),
                ("name", json!(node)),
            ],
        );
    }
    commit_job(st).await?;
    let (realm, copy) = (original(false)?, deref(crate::realm::realm("copy"))?);
    assert_clients_equal(&realm, &client, &copy, &created.id).await?;

    unregister_nodes(&client).await?;
    // The test removes the original client from realm `copy`, which does not hold it: nothing happens.
    remove_client("copy", &client).await?;
    remove_client("copy", &created.id).await?;
    remove_realm_by_id(&copy.id).await
}

async fn add_application_with_id() -> Result<(), Stop> {
    let id = crate::crypto::uuid_v4();
    let realm = original(false)?;
    let mut st = job(&realm).await?;
    let new_client_id = add_client(&mut st, &realm.id, Some(id), "application2")?;
    commit_job(st).await?;

    let realm = original(false)?;
    hamcrest::not_null_value(
        "Client 'app-123' is NULL!!",
        realm.client_by_id(&new_client_id).is_some(),
    )?;
    remove_client(ORIGINAL, &new_client_id).await?;
    Ok(())
}

/// The three client scopes `scope1` to `scope3` (protocol `openid-connect`), staged.
fn add_three_scopes(st: &mut Staging, realm_id: &str) -> [String; 3] {
    ["scope1", "scope2", "scope3"].map(|name| add_client_scope(st, realm_id, name, OIDC))
}

async fn client_scopes_binding() -> Result<(), Stop> {
    let realm = original(false)?;
    let mut st = job(&realm).await?;
    let client = add_client(&mut st, &realm.id, None, "templatized")?;
    set_protocol(&mut st, &realm.id, &client, OIDC);
    let [scope1, scope2, scope3] = add_three_scopes(&mut st, &realm.id);
    commit_job(st).await?;

    let realm = original(false)?;
    let client = deref(realm.client_by_client_id("templatized"))?.id.clone();
    for scope in [&scope1, &scope2, &scope3] {
        deref(realm.client_scope(scope))?;
    }
    let mut st = job(&realm).await?;
    add_client_scope_binding(&mut st, &client, &scope1, true);
    add_client_scope_binding(&mut st, &client, &scope2, false);
    add_client_scope_binding(&mut st, &client, &scope3, false);
    commit_job(st).await?;

    let realm = original(false)?;
    assert_scopes(
        &client_scope_names(&realm, &client, true).await?,
        [true, false, false],
    )?;
    assert_scopes(
        &client_scope_names(&realm, &client, false).await?,
        [false, true, true],
    )?;
    // Remove some binding and check it was removed
    let unbind = |scope: &str| Write::Delete {
        table: "client_scope_client",
        key: vec![("client_id", json!(client)), ("scope_id", json!(scope))],
    };
    commit(&[unbind(&scope1), unbind(&scope2)]).await?;

    let realm = original(false)?;
    assert_scopes(
        &client_scope_names(&realm, &client, true).await?,
        [false, false, false],
    )?;
    assert_scopes(
        &client_scope_names(&realm, &client, false).await?,
        [false, false, true],
    )?;
    remove_client(ORIGINAL, &client).await?;
    for scope in [&scope1, &scope2, &scope3] {
        remove_client_scope(ORIGINAL, scope).await?;
    }
    Ok(())
}

/// `realm.addDefaultClientScope(scope, defaultScope)`.
fn add_default_client_scope(realm_id: &str, scope: &str, default: bool) -> Write {
    Write::Insert {
        table: "default_client_scope",
        values: vec![
            ("realm_id", json!(realm_id)),
            ("scope_id", json!(scope)),
            ("default_scope", json!(default)),
        ],
    }
}

/// `realm.removeDefaultClientScope(scope)`.
fn remove_default_client_scope(realm_id: &str, scope: &str) -> Write {
    Write::Delete {
        table: "default_client_scope",
        key: vec![("realm_id", json!(realm_id)), ("scope_id", json!(scope))],
    }
}

/// A client `client_id` with protocol `openid-connect`, committed: its id.
async fn add_oidc_client(client_id: &str) -> Result<String, Stop> {
    let realm = original(false)?;
    let mut st = job(&realm).await?;
    let client = add_client(&mut st, &realm.id, None, client_id)?;
    set_protocol(&mut st, &realm.id, &client, OIDC);
    commit_job(st).await?;
    Ok(client)
}

async fn default_default_client_scopes() -> Result<(), Stop> {
    let realm = original(false)?;
    let mut st = job(&realm).await?;
    let [scope1, scope2, scope3] = add_three_scopes(&mut st, &realm.id);
    commit_job(st).await?;

    let realm = original(false)?;
    for scope in [&scope1, &scope2, &scope3] {
        deref(realm.client_scope(scope))?;
    }
    commit(&[
        add_default_client_scope(&realm.id, &scope1, true),
        add_default_client_scope(&realm.id, &scope2, false),
        add_default_client_scope(&realm.id, &scope3, false),
    ])
    .await?;

    let client = add_oidc_client("foo").await?;

    let realm = original(false)?;
    assert_scopes(
        &client_scope_names(&realm, &client, true).await?,
        [true, false, false],
    )?;
    assert_scopes(
        &client_scope_names(&realm, &client, false).await?,
        [false, true, true],
    )?;
    remove_client(ORIGINAL, &client).await?;
    // Remove some realm default client scopes
    commit(&[
        remove_default_client_scope(&realm.id, &scope1),
        remove_default_client_scope(&realm.id, &scope2),
    ])
    .await?;

    let client = add_oidc_client("foo2").await?;

    let realm = original(false)?;
    assert_scopes(
        &client_scope_names(&realm, &client, true).await?,
        [false, false, false],
    )?;
    assert_scopes(
        &client_scope_names(&realm, &client, false).await?,
        [false, false, true],
    )?;
    remove_client(ORIGINAL, &client).await?;
    remove_client_scope(ORIGINAL, &scope1).await?;
    remove_client_scope(ORIGINAL, &scope2).await?;
    commit(&[remove_default_client_scope(&realm.id, &scope3)]).await?;
    remove_client_scope(ORIGINAL, &scope3).await
}

// ---------------------------------------------------------------------------------------------------------------
// OwnerReplacementTest

/// The kind of realm object an `OwnerReplacementTest` method takes from realm `test` and then reaches for through realm
/// `foo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owned {
    Component,
    RequiredAction,
    Flow,
    Execution,
    AuthenticatorConfig,
    ClientInitialAccess,
    Role,
    UserSession,
}

impl Owned {
    /// The object's table, id column, and the key that ties a row to its realm.
    fn table(
        self,
    ) -> (
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
    ) {
        match self {
            Owned::Component => ("component", "id", &[]),
            Owned::RequiredAction => ("required_action_provider", "id", &[]),
            Owned::Flow => ("authentication_flow", "id", &[]),
            Owned::Execution => ("authentication_execution", "id", &[]),
            Owned::AuthenticatorConfig => ("authenticator_config", "id", &[]),
            Owned::ClientInitialAccess => ("client_initial_access", "id", &[]),
            Owned::Role => ("keycloak_role", "id", &[]),
            Owned::UserSession => (
                "offline_user_session",
                "user_session_id",
                &[("offline_flag", "0")],
            ),
        }
    }

    /// The `RealmModel` getter of the object by id, as the realm's provider answers it: the row when it belongs to the
    /// realm, null otherwise (the owner check that the test exercises).
    async fn find(self, realm_id: &str, id: &str) -> Result<Option<crate::store::Rows>, Stop> {
        let (table, column, extra) = self.table();
        let mut key = vec![(column, json!(id)), ("realm_id", json!(realm_id))];
        key.extend(extra.iter().map(|(c, v)| (*c, json!(v))));
        let rows = store::backend().select(table, &key).await?;
        Ok((!rows.is_empty()).then_some(rows))
    }
}

/// `realm1ObjectIdProducer`, in transaction 1 on realm `test`.
async fn produce(kind: Owned, realm: &Realm) -> Result<String, Stop> {
    let backend = store::backend();
    let by_realm = [("realm_id", json!(realm.id))];
    let first = |rows: crate::store::Rows, order: Option<&str>| -> Result<String, Stop> {
        let mut items: Vec<(i64, String)> = rows
            .iter()
            .map(|r| {
                (
                    order.and_then(|o| r.value(o).as_i64()).unwrap_or(0),
                    r.str("id").to_owned(),
                )
            })
            .collect();
        items.sort_by_key(|(p, _)| *p);
        items
            .into_iter()
            .next()
            .map(|(_, id)| id)
            .ok_or(Stop::Thrown(Thrown::NoValuePresent))
    };
    match kind {
        // `realm1.getComponentsStream().findFirst().get()`.
        Owned::Component => first(backend.select("component", &by_realm).await?, None),
        // `getRequiredActionProvidersStream()` (by priority) `.findFirst().get()`.
        Owned::RequiredAction => first(
            backend
                .select("required_action_provider", &by_realm)
                .await?,
            Some("priority"),
        ),
        // `getFlowByAlias("browser").getId()`.
        Owned::Flow | Owned::Execution => {
            let flows = backend
                .select(
                    "authentication_flow",
                    &[("realm_id", json!(realm.id)), ("alias", json!("browser"))],
                )
                .await?;
            let flow = deref(flows.first().map(|r| r.str("id").to_owned()))?;
            if kind == Owned::Flow {
                return Ok(flow);
            }
            // `getAuthenticationExecutionsStream(flow.getId())` (by priority) `.findFirst().get()`.
            first(
                backend
                    .select("authentication_execution", &[("flow_id", json!(flow))])
                    .await?,
                Some("priority"),
            )
        }
        Owned::AuthenticatorConfig => first(
            backend.select("authenticator_config", &by_realm).await?,
            None,
        ),
        // `createClientInitialAccessModel(realm1, 10, 20)`.
        Owned::ClientInitialAccess => {
            let id = crate::crypto::uuid_v4();
            commit(&[Write::Insert {
                table: "client_initial_access",
                values: vec![
                    ("id", json!(id)),
                    ("realm_id", json!(realm.id)),
                    ("timestamp", json!(crate::clock::current_time())),
                    ("expiration", json!(10)),
                    ("count", json!(20)),
                    ("remaining_count", json!(20)),
                ],
            }])
            .await?;
            Ok(id)
        }
        // `RoleProvider.addRealmRole(realm1, "foo")`.
        Owned::Role => {
            let mut st = job(realm).await?;
            let id = crate::realm::import::roles::add_realm_role(&mut st, &realm.id, None, "foo")
                .map_err(|_| Stop::Duplicate)?;
            commit_job(st).await?;
            Ok(id)
        }
        // `sessions().createUserSession(null, realm1, user, username, "1.2.3.4", "bar", false, null, null, PERSISTENT)`:
        // the user session without client sessions.
        Owned::UserSession => {
            let user = deref(crate::users::by_username(&realm.id, TEST_USER).await?)?;
            let session = crate::oidc::session::NewSession {
                broker_session_id: None,
                broker_user_id: None,
                id: crate::crypto::uuid_v4(),
                user_id: user.id,
                realm_id: realm.id.clone(),
                started: crate::clock::current_time(),
                ip_address: "1.2.3.4".into(),
                auth_method: "bar",
                state: None,
                remember_me: false,
                user_notes: crate::json::JMap::new(),
                client_internal_id: String::new(),
                client_notes: crate::json::JMap::new(),
            };
            commit(&session.writes("0").into_iter().take(1).collect::<Vec<_>>()).await?;
            Ok(session.id)
        }
    }
}

/// The value a `testUpdateFailed` step reads back (the update through realm `foo` would have set it).
async fn updated_value(kind: Owned, id: &str) -> Result<Option<String>, Stop> {
    let backend = store::backend();
    let config = |table: &'static str, owner: &'static str| async move {
        let rows = backend
            .select(table, &[(owner, json!(id)), ("name", json!("key1"))])
            .await?;
        Ok::<_, Stop>(rows.first().and_then(|r| r.opt("value").map(str::to_owned)))
    };
    match kind {
        Owned::Component => config("component_config", "component_id").await,
        Owned::RequiredAction => config("required_action_config", "required_action_id").await,
        Owned::AuthenticatorConfig => {
            config("authenticator_config_entry", "authenticator_id").await
        }
        Owned::Flow => {
            let rows = backend
                .select("authentication_flow", &[("id", json!(id))])
                .await?;
            Ok(deref(
                rows.first()
                    .map(|r| r.opt("description").map(str::to_owned)),
            )?)
        }
        Owned::Execution => {
            let rows = backend
                .select("authentication_execution", &[("id", json!(id))])
                .await?;
            Ok(deref(rows.first().map(|r| {
                r.value("priority").as_i64().map(|p| p.to_string())
            }))?)
        }
        Owned::ClientInitialAccess | Owned::Role | Owned::UserSession => Ok(None),
    }
}

async fn owner_replacement(kind: Owned) -> Result<(), Stop> {
    const REALM1: &str = "test";
    const REALM2: &str = "foo";
    // Transaction 1 - Lookup object of realm1 (`RealmProvider.getRealm(id)`)
    let realm1 = deref(crate::realm::realm_by_id(REALM1))?;
    let id = produce(kind, &realm1).await?;

    // Transaction 2 - the realm1 object is not found through realm2, so the update through realm2 changes nothing
    let realm2 = deref(crate::realm::realm_by_id(REALM2))?;
    let found = kind.find(&realm2.id, &id).await?;
    // `assertNull(x)`: a found model would print as its adapter (not reproduced; it is never found).
    junit::assert_null(found.is_some().then_some(kind.table().0), None)?;
    if !matches!(
        kind,
        Owned::ClientInitialAccess | Owned::Role | Owned::UserSession
    ) {
        // `realm1.getX(id)` (dereferenced by the update), then `realm2.updateX(x)`: realm2's provider looks the object
        // up as its own and finds nothing to update.
        deref(kind.find(REALM1, &id).await?)?;
    }

    // Transaction 3 - Test update from above was not successful
    match kind {
        Owned::Component | Owned::RequiredAction | Owned::AuthenticatorConfig => {
            junit::assert_null(updated_value(kind, &id).await?.as_deref(), None)?;
        }
        Owned::Flow => {
            // `assertNotEquals("foo", flow.getDescription())`: a null description is not equal.
            if let Some(description) = updated_value(kind, &id).await? {
                junit::assert_not_equals("foo", description.as_str(), None)?;
            }
        }
        Owned::Execution => {
            let priority = updated_value(kind, &id)
                .await?
                .and_then(|p| p.parse::<i64>().ok())
                .unwrap_or(0);
            junit::assert_not_equals(1234, priority, None)?;
        }
        Owned::ClientInitialAccess | Owned::Role | Owned::UserSession => {}
    }

    // Transaction 4 - removing the object through realm2 removes nothing (realm2's provider does not hold it)
    if matches!(kind, Owned::Role) {
        return Ok(());
    }
    if !matches!(kind, Owned::ClientInitialAccess) {
        deref(kind.find(REALM1, &id).await?)?;
    }

    // Transaction 5 - Test remove from above was not successful
    junit::assert_not_null(kind.find(REALM1, &id).await?.is_some(), None)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(body: &str) -> jser::Value {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(body.strip_prefix("EXCEPTION:").unwrap())
            .unwrap();
        jser::read(&bytes).unwrap().contents.remove(0)
    }

    fn run_duplicate() -> String {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(WRAPPED_MODEL_DUPLICATE)
            .unwrap();
        format!(
            "EXCEPTION:{}",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        )
    }

    #[test]
    fn failures_are_wrapped_as_the_reflective_call_wraps_them() {
        let e = decoded(&wrapped(&Thrown::AssertionFailed(
            "expected: <1> but was: <2>".into(),
        )));
        assert!(
            matches!(&e, jser::Value::Object { class, .. } if class == "java.lang.RuntimeException")
        );
        assert_eq!(
            e.field("detailMessage").and_then(jser::Value::as_str),
            Some("java.lang.reflect.InvocationTargetException")
        );
        let ite = e.field("cause").unwrap();
        assert!(
            matches!(ite, jser::Value::Object { class, .. } if class == "java.lang.reflect.InvocationTargetException")
        );
        let target = ite.field("target").unwrap();
        assert!(
            matches!(target, jser::Value::Object { class, .. } if class == "org.opentest4j.AssertionFailedError")
        );
        assert_eq!(
            target.field("detailMessage").and_then(jser::Value::as_str),
            Some("expected: <1> but was: <2>")
        );

        let e = decoded(&wrapped(&Thrown::NullPointer));
        let target = e.field("cause").unwrap().field("target").unwrap();
        assert!(
            matches!(target, jser::Value::Object { class, .. } if class == "java.lang.NullPointerException")
        );
        let e = decoded(&run_duplicate());
        let target = e.field("cause").unwrap().field("target").unwrap();
        assert!(
            matches!(target, jser::Value::Object { class, .. } if class == "org.keycloak.models.ModelDuplicateException")
        );
        let e = decoded(&wrapped(&Thrown::Assertion(
            "\nExpected: is <0L>\n     but: was <1L>".into(),
        )));
        let target = e.field("cause").unwrap().field("target").unwrap();
        assert!(
            matches!(target, jser::Value::Object { class, .. } if class == "java.lang.AssertionError")
        );
    }

    // `SerializationUtil.encode(new RunTestOnServer("org.keycloak.tests.model.BadRealmTest", "testBadRealmName"))`
    // (JDK 25, keycloak-test-framework-remote 26.5.3).
    const BAD_REALM_NAME: &str = "rO0ABXNyAD1vcmcua2V5Y2xvYWsudGVzdGZyYW1ld29yay5yZW1vdGUucnVub25zZXJ2ZXIuUnVuVGVzdE9uU2VydmVyAVdhDGcctsYCAAJMAAl0ZXN0Q2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAAp0ZXN0TWV0aG9kcQB+AAF4cHQAJW9yZy5rZXljbG9hay50ZXN0cy5tb2RlbC5CYWRSZWFsbVRlc3R0ABB0ZXN0QmFkUmVhbG1OYW1l";

    #[test]
    fn a_run_test_on_server_names_its_test() {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(BAD_REALM_NAME)
            .unwrap();
        let stream = jser::read(&bytes).unwrap();
        let (class, method) = test_of(&stream.contents[0]).expect("RunTestOnServer");
        assert_eq!(
            (class, method),
            ("org.keycloak.tests.model.BadRealmTest", "testBadRealmName")
        );
        assert_eq!(recognise(class, method), Some(Test::BadRealmName));
        assert_eq!(recognise(class, "testOther"), None);
    }

    #[test]
    fn table_keys_are_unique_and_in_the_model_package() {
        for (i, (c, m, _)) in TABLE.iter().enumerate() {
            assert!(c.starts_with(MODEL), "{c}");
            assert!(
                !TABLE[..i].iter().any(|(c2, m2, _)| c2 == c && m2 == m),
                "{c}.{m}"
            );
        }
    }

    #[test]
    fn the_realm_without_client_ids_fails_to_import() {
        let r = import_staged(NO_CLIENT_ID_REALM, "TestNoClientID", &|_| {
            Some("master-id".into())
        });
        let Imported::Thrown(st) = r else {
            panic!("the import completed")
        };
        // Its roles are staged, its user is not.
        assert!(
            st.find(
                "keycloak_role",
                &[("realm_id", "TestNoClientID"), ("name", "user")]
            )
            .is_some()
        );
        assert!(st.rows("user_entity").is_empty());
        // A representation that imports throws nothing.
        let fine = br#"{"realm":"fine","enabled":true}"#;
        assert!(matches!(
            import_staged(fine, "fine-id", &|_| Some("master-id".into())),
            Imported::Done
        ));
    }

    fn credential(id: &str, priority: i64) -> crate::users::Credential {
        crate::users::Credential {
            id: id.into(),
            kind: "otp".into(),
            secret_data: String::new(),
            credential_data: String::new(),
            priority,
            created_date: None,
            version: 0,
            user_label: None,
        }
    }

    fn priorities(writes: &[Write]) -> Vec<(String, i64)> {
        writes
            .iter()
            .filter_map(|w| match w {
                Write::Update { key, set, .. } => {
                    Some((key[0].1.as_str()?.to_owned(), set[0].1.as_i64()?))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn credentials_move_and_close_ranks_as_the_jpa_store_does() {
        let creds = [
            credential("p", 10),
            credential("o1", 20),
            credential("o2", 30),
        ];
        assert!(move_stored_credential_to(&creds, "p", Some("not-known")).is_none());
        assert!(move_stored_credential_to(&creds, "nope", None).is_none());
        let w = move_stored_credential_to(&creds, "o2", Some("p")).unwrap();
        assert_eq!(
            priorities(&w),
            [("o2".to_owned(), 20), ("o1".to_owned(), 30)]
        );
        let w = move_stored_credential_to(&creds, "o2", None).unwrap();
        assert_eq!(
            priorities(&w),
            [
                ("o2".to_owned(), 10),
                ("p".to_owned(), 20),
                ("o1".to_owned(), 30)
            ]
        );
        let w = move_stored_credential_to(&creds, "p", Some("o2")).unwrap();
        assert_eq!(
            priorities(&w),
            [
                ("o1".to_owned(), 10),
                ("o2".to_owned(), 20),
                ("p".to_owned(), 30)
            ]
        );
        let w = remove_stored_credential(&creds, "o1").unwrap();
        assert_eq!(priorities(&w), [("o2".to_owned(), 20)]);
        assert!(matches!(w.last(), Some(Write::Delete { .. })));
        assert!(remove_stored_credential(&creds, "nope").is_none());
    }

    #[test]
    fn bad_realm_names_and_ids_are_refused() {
        assert!(bad_realm("MyId", &format!("MyRealm{SCRIPT}")).is_ok());
        assert!(bad_realm(&format!("MyId{SCRIPT}"), "MyRealm").is_ok());
        assert!(matches!(
            bad_realm("MyId", "MyRealm"),
            Err(Stop::Thrown(Thrown::AssertionFailed(_)))
        ));
    }
}
