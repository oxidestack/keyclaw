//! `testing/run-on-server` (`TestingResourceProvider.runOnServer`): the old suite's
//! `KeycloakTestingClient.Server.run` / `fetch` sends a serialized `RunOnServer` / `FetchOnServer` (base64 of Java
//! serialization, text body); Keycloak reads it through `TestClassLoader` (the test's class server on :8500), runs it
//! with the request's `KeycloakSession` and answers the result as JSON, nothing (204) for none, or
//! `EXCEPTION:<base64 of the serialized Throwable>` for anything it throws, the read included.
//!
//! It differs from the new framework's `testing-run-on-server` ([`super::super::run_on_server`]) in three ways the
//! client can see: there is no `executionId`, an object that is neither interface is `new IllegalArgumentException()`
//! (no message), and a serialized `null` takes that branch too (`null instanceof` is false).
//!
//! keyclaw runs no Java: the old suite's lambdas it ports are recognised by capturing class and synthetic method
//! name (`javap -p` over the 26.5.3 old-suite build: `integration-arquillian-tests-base-26.5.3-tests.jar` and
//! `integration-arquillian-testsuite-providers-26.5.3.jar`); any other lambda answers as Keycloak does when the
//! class server cannot supply the class: `RuntimeException(ClassNotFoundException(<class>))`.
//!
//! Boundary: a ported body whose Java original throws a Keycloak exception (`ModelException`,
//! `ModelDuplicateException`) or fails in the export-import engine answers 500 here (no serialized form is kept for
//! them), where Keycloak serializes the exception.

use serde_json::json;

use super::super::lambdas::{self, Lambda, Stop};
use super::super::run_on_server::{
    self as ros, Answer, CLASS_NOT_FOUND, Captured, EOF, Entry, Kind, Outcome, STREAM_CORRUPTED,
    Thrown, exception, mime_decode, recognise,
};
use super::export_import;
use super::federation;
use super::sync_federation::{self, Setup, SyncStep};
use crate::java::jser::{self, ReadError, Value};
use federated_storage as fed;

// The module is declared here, not in `testsuite.rs`, to keep `testsuite.rs` small; the path is relative to
// this file's directory.
#[path = "federated_storage.rs"]
mod federated_storage;
// Declared here for the same reason; `organization_cache` reaches its federated-user helpers.
#[path = "organization_lambdas.rs"]
pub(super) mod organization_lambdas;
// Declared here for the same reason.
#[path = "oauth_lambdas.rs"]
mod oauth_lambdas;
// Declared here for the same reason: `FlowUtil` (shared with `oauth_lambdas`) and the forms, required
// action and session limit lambdas.
#[path = "flow_util.rs"]
mod flow_util;
#[path = "forms_lambdas.rs"]
mod forms_lambdas;
// Declared here for the same reason: `org.keycloak.validate` as the validator tests call it, and the user
// profile and validator lambdas (`model_test` reaches `validate` too).
#[path = "user_profile_lambdas.rs"]
pub(super) mod user_profile_lambdas;
#[path = "validate.rs"]
pub(super) mod validate;
// Declared here for the same reason: the LDAP federation classes' lambdas.
#[path = "ldap_lambdas.rs"]
pub(super) mod ldap_lambdas;
// Declared here for the same reason: the brokering classes' lambdas and `RunOnServerTest`'s.
#[path = "broker_lambdas.rs"]
mod broker_lambdas;
#[path = "runonserver_lambdas.rs"]
mod runonserver_lambdas;
// Declared here for the same reason: the old suite's SAML classes' lambdas.
#[path = "saml_lambdas.rs"]
mod saml_lambdas;
// Declared here for the same reason: the old suite's user and client storage classes' lambdas.
#[path = "storage_lambdas.rs"]
pub(super) mod storage_lambdas;
#[path = "vault_lambdas.rs"]
mod vault_lambdas;
// Declared here for the same reason: `cookies.DefaultCookieProviderTest`'s lambdas.
#[path = "cookie_lambdas.rs"]
mod cookie_lambdas;
// Declared here for the same reason: `theme.ThemeResourceProviderTest`'s lambdas.
#[path = "theme_lambdas.rs"]
mod theme_lambdas;
// Declared here for the same reason: `authz.PolicyEvaluationTest`'s and
// `PolicyEvaluationCompositeRoleTest`'s method references.
#[path = "authz_lambdas.rs"]
mod authz_lambdas;
// Declared here for the same reason: `events.EventStoreProviderTest`'s and `EventMetricsProviderTest`'s
// lambdas.
#[path = "events_lambdas.rs"]
mod events_lambdas;
// Declared here for the same reason: the OID4VC signer, well-known and target-role mapper classes' lambdas.
#[path = "oid4vc_lambdas.rs"]
mod oid4vc_lambdas;
// And `signing.OID4VCIssuerWellKnownProviderTest`'s.
#[path = "oid4vc_issuer_lambdas.rs"]
mod oid4vc_issuer_lambdas;
// And `signing.OID4VCIssuerEndpointEncryptionTest`'s.
#[path = "oid4vc_encryption_lambdas.rs"]
mod oid4vc_encryption_lambdas;
// And `signing.OID4VCAttestationProofTest`'s and `OID4VCKeyAttestationTest`'s.
#[path = "oid4vc_attestation_lambdas.rs"]
mod oid4vc_attestation_lambdas;
use super::organization_cache::{self, Step};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::store;

// `SerializationUtil.encodeException(new IllegalArgumentException())`, stack trace emptied (Temurin 21,
// generated), without the "EXCEPTION:" prefix.
const ILLEGAL_ARGUMENT: &str = "rO0ABXNyACJqYXZhLmxhbmcuSWxsZWdhbEFyZ3VtZW50RXhjZXB0aW9utYlz031mj7wCAAB4cgAaamF2YS5sYW5nLlJ1bnRpbWVFeGNlcHRpb26eXwZHCjSD5QIAAHhyABNqYXZhLmxhbmcuRXhjZXB0aW9u0P0fPho7HMQCAAB4cgATamF2YS5sYW5nLlRocm93YWJsZdXGNSc5d7jLAwAETAAFY2F1c2V0ABVMamF2YS9sYW5nL1Rocm93YWJsZTtMAA1kZXRhaWxNZXNzYWdldAASTGphdmEvbGFuZy9TdHJpbmc7WwAKc3RhY2tUcmFjZXQAHltMamF2YS9sYW5nL1N0YWNrVHJhY2VFbGVtZW50O0wAFHN1cHByZXNzZWRFeGNlcHRpb25zdAAQTGphdmEvdXRpbC9MaXN0O3hwcQB+AAhwdXIAHltMamF2YS5sYW5nLlN0YWNrVHJhY2VFbGVtZW50OwJGKjw8/SI5AgAAeHAAAAAAc3IAH2phdmEudXRpbC5Db2xsZWN0aW9ucyRFbXB0eUxpc3R6uBe0PKee3gIAAHhweA==";

/// The old suite's lambdas keyclaw runs natively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OldLambda {
    /// `RunHelpers.internalRealm()` (`RunHelpers$1`): `ModelToRepresentation.toRepresentation(session, realm, true)`.
    InternalRealm,
    /// `RunHelpers.internalComponent(componentId)` (`RunHelpers$2`).
    InternalComponent,
    /// `RunHelpers.fetchCredentials(username)` (`RunHelpers$3`): the user's first stored password credential.
    FetchCredentials,
    /// `OrganizationTest.testCount`: `count()` is 10, the first organization removed, `count()` is 9.
    OrganizationCount,
    /// `OrganizationMemberTest.testAddMemberFromDifferentRealm`: a master user is no member candidate.
    AddMemberFromDifferentRealm,
    /// `OrganizationIdentityProviderTest.testAddIdpFromDifferentRealm`: a master broker is not linked.
    AddIdpFromDifferentRealm,
    /// `OrganizationGroupTest.testDeleteGroupOnOrganizationRemoval`: the internal group goes with the organization.
    DeleteGroupOnOrganizationRemoval,
    /// `ComponentExportImportTest.setDirs`: the realm `exported-component` removed when it exists.
    RemoveExportedComponentRealm,
    /// `ComponentExportImportTest.clearExportImportProperties`: every `keycloak.migration.*` property removed.
    ClearExportImportProperties,
    /// `ComponentExportImportTest.testSingleFile`'s export of `exported-component` to the captured file.
    ExportExportedComponent,
    /// `ComponentExportImportTest.testSingleFile`'s import (the realm absent first).
    ImportExportedComponent,
    /// `OrganizationCacheTest`'s lambdas.
    OrganizationCache(Step),
    /// `UserStorageGracefulDegradationTest.addUserStorageProvider`.
    GracefulDegradationSetup,
    /// `UserStorageGracefulDegradationTest.removeUserStorageProvider`.
    GracefulDegradationCleanup,
    /// `OrganizationFederationTest.afterImportTestRealm`.
    OrganizationFederationSetup,
    /// `FederatedStorageExportImportTest`'s lambdas.
    FederatedStorage(FedStep),
    /// `OrganizationGroupTest.testManagingOrganizationGroupNotInOrganizationScope`.
    OrganizationGroupNotInScope,
    /// `OrganizationAuthenticationTest.setAuthenticatorConfig(key, value)`.
    SetOrganizationAuthenticatorConfig,
    /// `OrganizationFederationTest.testGetByMember`'s lambda `$n`.
    OrganizationFederationGetByMember(u8),
    /// `SyncFederationTest`'s lambdas.
    SyncFederation(SyncStep),
    /// `OrganizationMemberWithLdapTest.testLdapUserJoiningAndLeavingOrganization`'s first lambda: the
    /// groups mapper in `LDAP_ONLY` mode, `johnkeycloak` imported, `/group1` found.
    LdapMemberSetup,
    /// Its second lambda (captures the organization id): the organization's group is not in LDAP.
    LdapMemberGroupNotPushed,
}

/// One `FederatedStorageExportImportTest` lambda.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FedStep {
    /// testSingleFile (`false`) / testDir (`true`) #1: the realm `exported`, its role and group, the federated user.
    Populate { dir: bool },
    /// #2: the export of `exported` to the captured file or directory, then the realm removed by the captured id.
    Export { dir: bool },
    /// #3: the realm absent, then the import.
    Import,
    /// #4: the imported federated user checked, the captured group id among its groups.
    Check { dir: bool },
    /// testCreateCredentialWithDuplicateUserLabelShouldFail.
    CreateDuplicateLabel,
    /// testUpdateCredentialWithDuplicateUserLabelShouldFail.
    UpdateDuplicateLabel,
}

const ORGANIZATION_TEST: &str = "org.keycloak.testsuite.organization.admin.OrganizationTest";
const ORGANIZATION_MEMBER_TEST: &str =
    "org.keycloak.testsuite.organization.member.OrganizationMemberTest";
const ORGANIZATION_IDP_TEST: &str =
    "org.keycloak.testsuite.organization.broker.OrganizationIdentityProviderTest";
const ORGANIZATION_GROUP_TEST: &str =
    "org.keycloak.testsuite.organization.admin.OrganizationGroupTest";
const COMPONENT_EXPORT_IMPORT_TEST: &str =
    "org.keycloak.testsuite.federation.storage.ComponentExportImportTest";
const ORGANIZATION_CACHE_TEST: &str =
    "org.keycloak.testsuite.organization.cache.OrganizationCacheTest";
const GRACEFUL_DEGRADATION_TEST: &str =
    "org.keycloak.testsuite.federation.UserStorageGracefulDegradationTest";
const ORGANIZATION_FEDERATION_TEST: &str =
    "org.keycloak.testsuite.organization.federation.OrganizationFederationTest";
const FEDERATED_STORAGE_TEST: &str =
    "org.keycloak.testsuite.federation.storage.FederatedStorageExportImportTest";
const SYNC_FEDERATION_TEST: &str = "org.keycloak.testsuite.federation.sync.SyncFederationTest";
const ORGANIZATION_MEMBER_LDAP_TEST: &str =
    "org.keycloak.testsuite.organization.member.OrganizationMemberWithLdapTest";
const ORGANIZATION_AUTHENTICATION_TEST: &str =
    "org.keycloak.testsuite.organization.authentication.OrganizationAuthenticationTest";

/// `ComponentExportImportTest.REALM_NAME`.
const EXPORTED_COMPONENT: &str = "exported-component";

macro_rules! entry {
    ($class:expr, $method:literal, [$($k:expr),*], $l:expr) => {
        Entry { class: $class, method: $method, args: &[$($k),*], lambda: $l }
    };
}

pub const TABLE: &[Entry<OldLambda>] = &[
    Entry {
        class: "org.keycloak.testsuite.runonserver.RunHelpers$1",
        method: "lambda$getRunOnServer$ead5bf38$1",
        args: &[],
        lambda: OldLambda::InternalRealm,
    },
    Entry {
        class: "org.keycloak.testsuite.runonserver.RunHelpers$2",
        method: "lambda$getRunOnServer$47c48352$1",
        args: &[Kind::Str],
        lambda: OldLambda::InternalComponent,
    },
    Entry {
        class: "org.keycloak.testsuite.runonserver.RunHelpers$3",
        method: "lambda$getRunOnServer$120217b8$1",
        args: &[Kind::Str],
        lambda: OldLambda::FetchCredentials,
    },
    entry!(
        ORGANIZATION_TEST,
        "lambda$testCount$b4daea5b$1",
        [Kind::StrList],
        OldLambda::OrganizationCount
    ),
    entry!(
        ORGANIZATION_MEMBER_TEST,
        "lambda$testAddMemberFromDifferentRealm$d00a3b79$1",
        [Kind::Str],
        OldLambda::AddMemberFromDifferentRealm
    ),
    entry!(
        ORGANIZATION_IDP_TEST,
        "lambda$testAddIdpFromDifferentRealm$d00a3b79$1",
        [Kind::Str],
        OldLambda::AddIdpFromDifferentRealm
    ),
    entry!(
        ORGANIZATION_GROUP_TEST,
        "lambda$testDeleteGroupOnOrganizationRemoval$da881b65$1",
        [Kind::Str],
        OldLambda::DeleteGroupOnOrganizationRemoval
    ),
    entry!(
        COMPONENT_EXPORT_IMPORT_TEST,
        "lambda$setDirs$26a8868a$1",
        [],
        OldLambda::RemoveExportedComponentRealm
    ),
    entry!(
        COMPONENT_EXPORT_IMPORT_TEST,
        "lambda$clearExportImportProperties$a47537df$1",
        [],
        OldLambda::ClearExportImportProperties
    ),
    entry!(
        COMPONENT_EXPORT_IMPORT_TEST,
        "lambda$testSingleFile$4fe3f62b$1",
        [Kind::Str],
        OldLambda::ExportExportedComponent
    ),
    entry!(
        COMPONENT_EXPORT_IMPORT_TEST,
        "lambda$testSingleFile$26a8868a$1",
        [],
        OldLambda::ImportExportedComponent
    ),
    // setup lambdas creating the testing providers JAR's user storage components.
    entry!(
        GRACEFUL_DEGRADATION_TEST,
        "lambda$addUserStorageProvider$2563fb74$1",
        [Kind::AtomicStr],
        OldLambda::GracefulDegradationSetup
    ),
    // An instance lambda: its captured `this` carries `failingStorageProviderId`.
    entry!(
        GRACEFUL_DEGRADATION_TEST,
        "lambda$removeUserStorageProvider$26a8868a$1",
        [Kind::Field(
            GRACEFUL_DEGRADATION_TEST,
            "failingStorageProviderId"
        )],
        OldLambda::GracefulDegradationCleanup
    ),
    entry!(
        ORGANIZATION_FEDERATION_TEST,
        "lambda$afterImportTestRealm$83042d4f$1",
        [Kind::Str],
        OldLambda::OrganizationFederationSetup
    ),
    // `javap -p -c`: the capturing lambda is `$a58f605c$1`, the capture-free one `$26a8868a$1`.
    entry!(
        ORGANIZATION_MEMBER_LDAP_TEST,
        "lambda$testLdapUserJoiningAndLeavingOrganization$26a8868a$1",
        [],
        OldLambda::LdapMemberSetup
    ),
    entry!(
        ORGANIZATION_MEMBER_LDAP_TEST,
        "lambda$testLdapUserJoiningAndLeavingOrganization$a58f605c$1",
        [Kind::AtomicStr],
        OldLambda::LdapMemberGroupNotPushed
    ),
    // The lambdas (`javap -p -c` over the 26.5.3 tests JAR: the captured strings in `aload` order before the
    // `invokedynamic`; `testGetByMember`'s `$1` calls `addMember`, `$2` `getByMember`).
    entry!(
        ORGANIZATION_GROUP_TEST,
        "lambda$testManagingOrganizationGroupNotInOrganizationScope$96d661c6$1",
        [Kind::Str, Kind::Str],
        OldLambda::OrganizationGroupNotInScope
    ),
    entry!(
        ORGANIZATION_AUTHENTICATION_TEST,
        "lambda$setAuthenticatorConfig$184bd790$1",
        [Kind::Str, Kind::Str],
        OldLambda::SetOrganizationAuthenticatorConfig
    ),
    entry!(
        ORGANIZATION_FEDERATION_TEST,
        "lambda$testGetByMember$26a8868a$1",
        [],
        OldLambda::OrganizationFederationGetByMember(1)
    ),
    entry!(
        ORGANIZATION_FEDERATION_TEST,
        "lambda$testGetByMember$26a8868a$2",
        [],
        OldLambda::OrganizationFederationGetByMember(2)
    ),
    // `FederatedStorageExportImportTest` (`javap -p -v`: the BootstrapMethods follow source order; the two
    // captured strings of #2 are the export file or directory, then the realm id).
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testSingleFile$26a8868a$1",
        [],
        OldLambda::FederatedStorage(FedStep::Populate { dir: false })
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testSingleFile$15010644$1",
        [Kind::Str, Kind::Str],
        OldLambda::FederatedStorage(FedStep::Export { dir: false })
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testSingleFile$26a8868a$2",
        [],
        OldLambda::FederatedStorage(FedStep::Import)
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testSingleFile$c77896fe$1",
        [Kind::Str],
        OldLambda::FederatedStorage(FedStep::Check { dir: false })
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testDir$26a8868a$1",
        [],
        OldLambda::FederatedStorage(FedStep::Populate { dir: true })
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testDir$bcd44795$1",
        [Kind::Str, Kind::Str],
        OldLambda::FederatedStorage(FedStep::Export { dir: true })
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testDir$26a8868a$2",
        [],
        OldLambda::FederatedStorage(FedStep::Import)
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testDir$c77896fe$1",
        [Kind::Str],
        OldLambda::FederatedStorage(FedStep::Check { dir: true })
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testCreateCredentialWithDuplicateUserLabelShouldFail$26a8868a$1",
        [],
        OldLambda::FederatedStorage(FedStep::CreateDuplicateLabel)
    ),
    entry!(
        FEDERATED_STORAGE_TEST,
        "lambda$testUpdateCredentialWithDuplicateUserLabelShouldFail$26a8868a$1",
        [],
        OldLambda::FederatedStorage(FedStep::UpdateDuplicateLabel)
    ),
    // `SyncFederationTest` (`javap -p -c` over the 26.5.3 tests JAR: per method and signature hash, javac
    // numbers the serializable lambdas in source order; `2a0bb2ed` captures the counters map of the `fetch`).
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test01PeriodicSyncOnCreate$cc744307$1",
        [],
        OldLambda::SyncFederation(SyncStep::Counters)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test01PeriodicSyncOnCreate$26a8868a$1",
        [],
        OldLambda::SyncFederation(SyncStep::Create(Setup::OnCreate))
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test01PeriodicSyncOnCreate$2a0bb2ed$1",
        [Kind::IntMap],
        OldLambda::SyncFederation(SyncStep::PeriodicSynced)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test01PeriodicSyncOnCreate$26a8868a$2",
        [],
        OldLambda::SyncFederation(SyncStep::Remove)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$testForceManualSync$26a8868a$1",
        [],
        OldLambda::SyncFederation(SyncStep::Create(Setup::ForceManual))
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$testForceManualSync$26a8868a$2",
        [],
        OldLambda::SyncFederation(SyncStep::ForceFull)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$testForceManualSync$26a8868a$3",
        [],
        OldLambda::SyncFederation(SyncStep::Remove)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test02PeriodicSyncOnUpdate$cc744307$1",
        [],
        OldLambda::SyncFederation(SyncStep::Counters)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test02PeriodicSyncOnUpdate$26a8868a$1",
        [],
        OldLambda::SyncFederation(SyncStep::Create(Setup::OnUpdate))
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test02PeriodicSyncOnUpdate$2a0bb2ed$1",
        [Kind::IntMap],
        OldLambda::SyncFederation(SyncStep::NoSync)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test02PeriodicSyncOnUpdate$26a8868a$2",
        [],
        OldLambda::SyncFederation(SyncStep::EnableChanged)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test02PeriodicSyncOnUpdate$2a0bb2ed$2",
        [Kind::IntMap],
        OldLambda::SyncFederation(SyncStep::PeriodicSynced)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test02PeriodicSyncOnUpdate$26a8868a$3",
        [],
        OldLambda::SyncFederation(SyncStep::Remove)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test03ConcurrentSync$26a8868a$1",
        [],
        OldLambda::SyncFederation(SyncStep::Create(Setup::Concurrent))
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test03ConcurrentSync$26a8868a$2",
        [],
        OldLambda::SyncFederation(SyncStep::Concurrent)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test03ConcurrentSync$26a8868a$3",
        [],
        OldLambda::SyncFederation(SyncStep::Remove)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test04IgnoredSync$26a8868a$1",
        [],
        OldLambda::SyncFederation(SyncStep::Create(Setup::Ignored))
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test04IgnoredSync$26a8868a$2",
        [],
        OldLambda::SyncFederation(SyncStep::BothIgnored)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test04IgnoredSync$26a8868a$3",
        [],
        OldLambda::SyncFederation(SyncStep::LastSyncZero)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test04IgnoredSync$26a8868a$4",
        [],
        OldLambda::SyncFederation(SyncStep::Remove)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test05LongSync$26a8868a$1",
        [],
        OldLambda::SyncFederation(SyncStep::Create(Setup::Long))
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test05LongSync$26a8868a$2",
        [],
        OldLambda::SyncFederation(SyncStep::BothIgnored)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test05LongSync$26a8868a$3",
        [],
        OldLambda::SyncFederation(SyncStep::LastSyncZero)
    ),
    entry!(
        SYNC_FEDERATION_TEST,
        "lambda$test05LongSync$26a8868a$4",
        [],
        OldLambda::SyncFederation(SyncStep::Remove)
    ),
    // `OrganizationCacheTest`: javac numbers a method's serializable lambdas of one signature in source order.
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByDomain$26a8868a$1",
        [],
        OldLambda::OrganizationCache(Step::ByDomain(1))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByDomain$26a8868a$2",
        [],
        OldLambda::OrganizationCache(Step::ByDomain(2))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByDomain$26a8868a$3",
        [],
        OldLambda::OrganizationCache(Step::ByDomain(3))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByDomain$26a8868a$4",
        [],
        OldLambda::OrganizationCache(Step::ByDomain(4))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMember$26a8868a$1",
        [],
        OldLambda::OrganizationCache(Step::ByMember(1))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMember$26a8868a$2",
        [],
        OldLambda::OrganizationCache(Step::ByMember(2))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMember$26a8868a$3",
        [],
        OldLambda::OrganizationCache(Step::ByMember(3))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMember$26a8868a$4",
        [],
        OldLambda::OrganizationCache(Step::ByMember(4))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMember$26a8868a$5",
        [],
        OldLambda::OrganizationCache(Step::ByMember(5))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMember$26a8868a$6",
        [],
        OldLambda::OrganizationCache(Step::ByMember(6))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMemberId$26a8868a$1",
        [],
        OldLambda::OrganizationCache(Step::ByMemberId(1))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMemberId$26a8868a$2",
        [],
        OldLambda::OrganizationCache(Step::ByMemberId(2))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMemberId$26a8868a$3",
        [],
        OldLambda::OrganizationCache(Step::ByMemberId(3))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMemberId$26a8868a$4",
        [],
        OldLambda::OrganizationCache(Step::ByMemberId(4))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMemberId$26a8868a$5",
        [],
        OldLambda::OrganizationCache(Step::ByMemberId(5))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testGetByMemberId$26a8868a$6",
        [],
        OldLambda::OrganizationCache(Step::ByMemberId(6))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testMembersCount$26a8868a$1",
        [],
        OldLambda::OrganizationCache(Step::MembersCount(1))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testMembersCount$26a8868a$2",
        [],
        OldLambda::OrganizationCache(Step::MembersCount(2))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testMembersCount$26a8868a$3",
        [],
        OldLambda::OrganizationCache(Step::MembersCount(3))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testMembersCount$26a8868a$4",
        [],
        OldLambda::OrganizationCache(Step::MembersCount(4))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testCacheIDPByOrg$edc900a5$1",
        [Kind::Str, Kind::Str],
        OldLambda::OrganizationCache(Step::IdpByOrg(1))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testCacheIDPByOrg$edc900a5$2",
        [Kind::Str, Kind::Str],
        OldLambda::OrganizationCache(Step::IdpByOrg(2))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testCacheIDPForLogin$3147be28$1",
        [Kind::Str],
        OldLambda::OrganizationCache(Step::IdpForLogin(1))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testCacheIDPForLogin$26a8868a$1",
        [],
        OldLambda::OrganizationCache(Step::IdpForLogin(2))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testCacheIDPForLogin$26a8868a$2",
        [],
        OldLambda::OrganizationCache(Step::IdpForLogin(3))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testCacheIDPForLogin$3147be28$2",
        [Kind::Str],
        OldLambda::OrganizationCache(Step::IdpForLogin(4))
    ),
    entry!(
        ORGANIZATION_CACHE_TEST,
        "lambda$testCacheIDPForLogin$3147be28$3",
        [Kind::Str],
        OldLambda::OrganizationCache(Step::IdpForLogin(5))
    ),
];

/// JUnit 4.13's `org.junit.Assert` failures, the old suite's assertions.
pub mod junit4 {
    use super::Thrown;

    /// `assertEquals(long expected, long actual)`: `failNotEquals(null, …)`.
    pub fn assert_equals(expected: i64, actual: i64) -> Result<(), Thrown> {
        if expected == actual {
            Ok(())
        } else {
            Err(Thrown::Assertion(format!(
                "expected:<{expected}> but was:<{actual}>"
            )))
        }
    }

    /// `assertTrue(condition)`: `fail(null)`, an `AssertionError` without a message.
    pub fn assert_true(condition: bool) -> Result<(), Thrown> {
        assert_false(!condition)
    }

    /// `assertFalse(condition)`: `fail(null)`, an `AssertionError` without a message.
    pub fn assert_false(condition: bool) -> Result<(), Thrown> {
        if condition {
            Err(Thrown::AssertionNoMessage)
        } else {
            Ok(())
        }
    }

    /// `assertNotNull(object)`: `fail(null)`.
    pub fn assert_not_null(present: bool) -> Result<(), Thrown> {
        if present {
            Ok(())
        } else {
            Err(Thrown::AssertionNoMessage)
        }
    }

    /// `assertNull(object)`: `actual` is the object's `toString()`, `None` for null.
    pub fn assert_null(actual: Option<&str>) -> Result<(), Thrown> {
        match actual {
            None => Ok(()),
            Some(a) => Err(Thrown::Assertion(format!("expected null, but was:<{a}>"))),
        }
    }
}

/// Classes the testing providers' class loader finds without the class server: the JDK's and Keycloak's own, and
/// the providers JAR's `runonserver` helpers; never the old suite's test classes (`org.keycloak.testsuite.*`).
fn on_server_class_path(class: &str) -> bool {
    let element = class.trim_start_matches('[');
    let name = match element.strip_prefix('L') {
        Some(n) if class.starts_with('[') => n.trim_end_matches(';'),
        _ if class.starts_with('[') => return true,
        _ => element,
    };
    ["java.", "javax.", "jdk.", "sun."]
        .iter()
        .any(|p| name.starts_with(p))
        || name.starts_with("org.keycloak.testsuite.runonserver.")
        || (name.starts_with("org.keycloak.") && !name.starts_with("org.keycloak.testsuite."))
}

/// `POST testing/run-on-server`.
pub async fn handle(request: &Request, realm: &Realm) -> Response {
    // `@Consumes(TEXT_PLAIN_UTF_8)`: no content type is taken as text; the charset is not compared.
    let text = request.header("Content-Type").is_none_or(|ct| {
        let essence = ct.split(';').next().unwrap_or("").trim();
        essence.is_empty() || essence.eq_ignore_ascii_case("text/plain")
    });
    if !text {
        return super::unsupported(realm);
    }
    ros::respond(request, realm, run(request, realm).await)
}

async fn run(request: &Request, realm: &Realm) -> Result<Outcome, String> {
    let bytes = mime_decode(&request.body);
    // `SerializationUtil.decode` wraps whatever the read throws in a `RuntimeException`.
    let stream = match jser::read(&bytes) {
        Ok(s) => s,
        Err(ReadError::Eof) => return Ok(Outcome::Exception(exception(EOF, ""))),
        Err(ReadError::InvalidHeader(magic, version)) => {
            let message = format!("invalid stream header: {magic:04X}{version:04X}");
            return Ok(Outcome::Exception(exception(STREAM_CORRUPTED, &message)));
        }
        Err(ReadError::Corrupted(message)) => {
            return Ok(Outcome::Exception(exception(STREAM_CORRUPTED, &message)));
        }
    };
    let lambda = &stream.contents[0];
    // A `RunOnServer` instance of a test class rather than a lambda.
    if let Some(answer) = vault_lambdas::run(realm, lambda) {
        return Ok(Outcome::of(answer));
    }
    if let Some(outcome) = boxed(|| run_known(request, realm, lambda)).await {
        return outcome;
    }
    let missing = stream
        .classes
        .iter()
        .find(|c| !on_server_class_path(c))
        .cloned()
        .or_else(|| match lambda {
            Value::Object { class, .. } if class == "java.lang.invoke.SerializedLambda" => {
                match lambda.field("capturingClass") {
                    Some(Value::Class(c)) => Some(c.clone()),
                    _ => None,
                }
            }
            _ => None,
        });
    Ok(Outcome::Exception(match missing {
        Some(class) => exception(CLASS_NOT_FOUND, &class),
        // Neither `FetchOnServer` nor `RunOnServer` (a serialized `null` included): `new IllegalArgumentException()`.
        None => exception(ILLEGAL_ARGUMENT, ""),
    }))
}

async fn run_known(
    request: &Request,
    realm: &Realm,
    lambda: &Value,
) -> Option<Result<Outcome, String>> {
    let capturing = match lambda.field("capturingClass")? {
        Value::Class(c) => c.as_str(),
        _ => return None,
    };
    let method = lambda.field("implMethodName")?.as_str()?;
    let args = match lambda.field("capturedArgs")? {
        Value::Array { items, .. } => items.as_slice(),
        _ => return None,
    };
    if let Some(answer) =
        boxed(|| lambdas::oidc_advanced_request_params_test::run(realm, capturing, method, args))
            .await
    {
        return Some(answer.map(Outcome::of));
    }
    if let Some(outcome) = cookie_lambdas::run(request, realm, capturing, method, args) {
        return Some(Ok(outcome));
    }
    if let Some(answer) = theme_lambdas::run(capturing, method, args) {
        return Some(answer.map(Outcome::of));
    }
    if let Some(answer) = boxed(|| oauth_lambdas::run(realm, capturing, method, args)).await {
        return Some(answer.map(Outcome::of));
    }
    let impl_class = match lambda.field("implClass") {
        Some(Value::Str(c)) => c.as_str(),
        _ => "",
    };
    if let Some(answer) =
        boxed(|| forms_lambdas::run(realm, capturing, impl_class, method, args)).await
    {
        return Some(answer.map(Outcome::of));
    }
    if let Some(answer) =
        boxed(|| user_profile_lambdas::run(request, realm, capturing, method, args)).await
    {
        return Some(answer.map(Outcome::of));
    }
    if let Some(answer) = boxed(|| ldap_lambdas::run(capturing, method, args)).await {
        return Some(answer.map(Outcome::of));
    }
    if let Some(answer) = boxed(|| storage_lambdas::run(capturing, method, args)).await {
        return Some(answer.map(Outcome::of));
    }
    if let Some(answer) = boxed(|| broker_lambdas::run(realm, capturing, method, args)).await {
        return Some(answer.map(Outcome::of));
    }
    if let Some(answer) = boxed(|| authz_lambdas::run(capturing, method, args)).await {
        return Some(answer.map(Outcome::of));
    }
    if let Some(answer) =
        boxed(|| events_lambdas::run(request, realm, capturing, method, args)).await
    {
        return Some(answer.map(Outcome::of));
    }
    if let Some(outcome) = boxed(|| runonserver_lambdas::run(capturing, method, args)).await {
        return Some(outcome);
    }
    if let Some(outcome) = boxed(|| saml_lambdas::run(capturing, method, args)).await {
        return Some(outcome);
    }
    if let Some(outcome) =
        boxed(|| oid4vc_lambdas::run(request, realm, capturing, method, args)).await
    {
        return Some(outcome);
    }
    if let Some(outcome) =
        boxed(|| oid4vc_issuer_lambdas::run(request, realm, capturing, method, args)).await
    {
        return Some(outcome);
    }
    if let Some(outcome) =
        boxed(|| oid4vc_encryption_lambdas::run(request, realm, capturing, method, args)).await
    {
        return Some(outcome);
    }
    if let Some(outcome) =
        boxed(|| oid4vc_attestation_lambdas::run(request, realm, capturing, method, args)).await
    {
        return Some(outcome);
    }
    if let Some((l, _)) = recognise(super::super::java_setup::TABLE, capturing, method, args) {
        // Boxed: `java_setup::run`'s poll frame is large and would otherwise widen this function's own.
        return boxed(|| super::super::java_setup::run(*l))
            .await
            .map(|answer| answer.map(Outcome::of));
    }
    let (l, captured) = recognise(TABLE, capturing, method, args)?;
    let answer = match *l {
        OldLambda::InternalRealm => {
            boxed(|| lambdas::run(realm, Lambda::InternalRealm, &captured)).await?
        }
        OldLambda::FetchCredentials => {
            boxed(|| lambdas::run(realm, Lambda::FetchCredentials, &captured)).await?
        }
        OldLambda::InternalComponent => {
            boxed(|| ros::internal_component(realm, captured[0].str())).await
        }
        other => match boxed(|| body(realm, other, &captured)).await {
            Ok(a) => Ok(a),
            Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
            Err(Stop::Server(e)) => Err(e),
        },
    };
    Some(answer.map(Outcome::of))
}

/// A stored organization: its id, realm and internal group.
pub(super) struct Org {
    pub(super) id: String,
    pub(super) realm_id: String,
    pub(super) group_id: String,
}

/// `OrganizationProvider.getById(id)` in the session's realm: `None` for no organization; another realm's is the
/// provider's `ModelException`.
pub(super) async fn organization(realm: &Realm, id: &str) -> Result<Option<Org>, Stop> {
    let rows = store::backend().select("org", &[("id", json!(id))]).await?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    if r.str("realm_id") != realm.id {
        return Err(Stop::Server(format!(
            "org.keycloak.models.ModelException: Organization [{id}] does not belong to realm [{}]",
            realm.id
        )));
    }
    Ok(Some(Org {
        id: r.str("id").to_owned(),
        realm_id: r.str("realm_id").to_owned(),
        group_id: r.str("group_id").to_owned(),
    }))
}

/// `OrganizationProvider.count()`: the session realm's organizations.
async fn organization_count(realm: &Realm) -> Result<i64, Stop> {
    let rows = store::backend()
        .select("org", &[("realm_id", json!(realm.id))])
        .await?;
    Ok(rows.iter().count() as i64)
}

/// `GroupProvider.getGroupById(realm, id)`: whether the realm has that group.
async fn group_exists(realm: &Realm, id: &str) -> Result<bool, Stop> {
    let rows = store::backend()
        .select(
            "keycloak_group",
            &[("id", json!(id)), ("realm_id", json!(realm.id))],
        )
        .await?;
    Ok(rows.first().is_some())
}

/// `JpaOrganizationProvider.remove(organization)`: the writes of `crate::admin::organizations::removal_writes`,
/// committed as `DELETE organizations/{id}` commits them, without the admin event.
pub(super) async fn remove_organization(realm: &Realm, org: &Org) -> Result<(), Stop> {
    let writes = crate::admin::organizations::removal_writes(&org.id, &org.group_id).await?;
    crate::admin::clients::commit(realm, writes, None)
        .await
        .map_err(|r| Stop::Server(format!("organization removal failed ({})", r.status)))?;
    Ok(())
}

/// `UserProvider.removeUser(realm, user)` (`session.users()`): the user's rows only. Unlike
/// `UserManager.removeUser` it publishes no `UserRemovedEvent`, so the user's login failures stay
/// (`InfinispanUserLoginFailureProviderFactory.onEvent` clears them on that event alone).
pub(super) async fn remove_user(_realm: &Realm, user_id: &str) -> Result<(), Stop> {
    store::backend()
        .execute(&crate::admin::users::removal_writes(user_id).await?)
        .await?;
    Ok(())
}

/// A future built in a frame of its own and moved to the heap (`crate::main_plane::boxed`). Debug builds
/// give every awaited future its own stack slot per call site, so `body` awaiting its arms in place has a poll frame
/// that grows with every arm and every store future (`setDirs`' realm removal overflowed a 1.5 MiB worker
/// on Linux). A copy, not a use, of `main_plane::boxed` (it keeps the module-layering baseline unchanged).
fn boxed<F: std::future::Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

async fn body(realm: &Realm, lambda: OldLambda, captured: &[Captured]) -> Result<Answer, Stop> {
    match lambda {
        OldLambda::OrganizationCount => {
            junit4::assert_equals(10, boxed(|| organization_count(realm)).await?)?;
            let ids = captured[0].list();
            let id = ids.first().ok_or(Thrown::ListIndexOutOfBounds {
                index: 0,
                length: ids.len(),
            })?;
            // `remove(null)`: `organization.getId()`.
            let org = boxed(|| organization(realm, id))
                .await?
                .ok_or(Thrown::NullPointer)?;
            boxed(|| remove_organization(realm, &org)).await?;
            junit4::assert_equals(9, boxed(|| organization_count(realm)).await?)?;
            Ok(Answer::Nothing)
        }
        OldLambda::AddMemberFromDifferentRealm => {
            let org = boxed(|| organization(realm, captured[0].str())).await?;
            let master = crate::realm::realm("master").ok_or(Thrown::NullPointer)?;
            const USERNAME: &str = "master-test-user";
            if boxed(|| crate::users::by_username(&master.id, USERNAME))
                .await?
                .is_some()
            {
                return Err(Stop::Server(format!(
                    "org.keycloak.models.ModelDuplicateException: {USERNAME}"
                )));
            }
            boxed(|| lambdas::add_user(&master, USERNAME, None)).await?;
            let user = boxed(|| crate::users::by_username(&master.id, USERNAME)).await?;
            // `addMember(organization, user)`, then `removeUser(realm, user)` in `finally`.
            let added = match (&org, &user) {
                (None, _) => Err(Stop::Server(
                    "org.keycloak.models.ModelException: Organization cannot be null".into(),
                )),
                (_, None) => Err(Stop::Server(
                    "org.keycloak.models.ModelException: User cannot be null".into(),
                )),
                // The user and the organization belong to different realms: not added.
                (Some(org), Some(user)) if user.realm_id != org.realm_id => Ok(false),
                (Some(_), Some(_)) => Err(Stop::Server(
                    "OrganizationProvider.addMember within one realm is not ported here".into(),
                )),
            };
            match &user {
                Some(u) => boxed(|| remove_user(&master, &u.id)).await?,
                None => return Err(Thrown::NullPointer.into()),
            }
            junit4::assert_false(added?)?;
            Ok(Answer::Nothing)
        }
        OldLambda::AddIdpFromDifferentRealm => {
            let org = boxed(|| organization(realm, captured[0].str())).await?;
            // `session.identityProviders().getByAlias(...)` with the master realm in the context.
            let master = crate::realm::realm("master").ok_or(Thrown::NullPointer)?;
            let idp = master
                .identity_providers
                .iter()
                .find(|i| i.alias.as_deref() == Some("master-identity-provider"));
            // `addIdentityProvider(organization, idp)`.
            let added = match (&org, idp) {
                (None, _) => {
                    return Err(Stop::Server(
                        "org.keycloak.models.ModelException: Organization cannot be null".into(),
                    ));
                }
                (_, None) => {
                    return Err(Stop::Server(
                        "org.keycloak.models.ModelException: Identity provider cannot be null"
                            .into(),
                    ));
                }
                // `checkOrgIdpAndRealm`: the session realm's broker of that alias must be this very one.
                (Some(_), Some(idp))
                    if !realm
                        .identity_providers
                        .iter()
                        .any(|o| o.alias == idp.alias && o.internal_id == idp.internal_id) =>
                {
                    false
                }
                (Some(_), Some(_)) => {
                    return Err(Stop::Server(
                        "OrganizationProvider.addIdentityProvider within one realm is not ported here".into(),
                    ));
                }
            };
            junit4::assert_false(added)?;
            Ok(Answer::Nothing)
        }
        OldLambda::DeleteGroupOnOrganizationRemoval => {
            // `(OrganizationAdapter) provider.getById(id)`, then `organization.getGroupId()`.
            let org = boxed(|| organization(realm, captured[0].str()))
                .await?
                .ok_or(Thrown::NullPointer)?;
            junit4::assert_not_null(boxed(|| group_exists(realm, &org.group_id)).await?)?;
            boxed(|| remove_organization(realm, &org)).await?;
            // The test looks the group up by the organization's id, which names no group.
            let left = boxed(|| group_exists(realm, &org.id)).await?;
            junit4::assert_null(left.then_some("GroupAdapter"))?;
            Ok(Answer::Nothing)
        }
        OldLambda::GracefulDegradationSetup => {
            boxed(federation::graceful_degradation_setup).await?;
            Ok(Answer::Nothing)
        }
        OldLambda::GracefulDegradationCleanup => {
            boxed(|| federation::graceful_degradation_cleanup(captured[0].str())).await?;
            Ok(Answer::Nothing)
        }
        OldLambda::OrganizationFederationSetup => {
            boxed(|| federation::organization_federation_setup(captured[0].str())).await?;
            Ok(Answer::Nothing)
        }
        OldLambda::RemoveExportedComponentRealm => {
            if let Some(r) = crate::realm::realm(EXPORTED_COMPONENT) {
                boxed(|| lambdas::remove_realm(&r)).await?;
            }
            Ok(Answer::Nothing)
        }
        OldLambda::ClearExportImportProperties => {
            export_import::clear_all();
            Ok(Answer::Nothing)
        }
        OldLambda::ExportExportedComponent => {
            export_import::configure(
                Some("singleFile"),
                Some(captured[0].str()),
                Some(Some(EXPORTED_COMPONENT)),
            );
            boxed(|| run_manager("export", true)).await?;
            Ok(Answer::Nothing)
        }
        OldLambda::ImportExportedComponent => {
            // `Assert.assertNull(getRealmByName(REALM_NAME))`: the realm's `toString()` is its cache adapter's.
            let present = crate::realm::realm(EXPORTED_COMPONENT).is_some();
            junit4::assert_null(
                present.then_some("org.keycloak.models.cache.infinispan.RealmAdapter"),
            )?;
            boxed(|| run_manager("import", false)).await?;
            Ok(Answer::Nothing)
        }
        OldLambda::OrganizationCache(step) => {
            boxed(|| organization_cache::run(realm, step, captured)).await
        }
        OldLambda::FederatedStorage(step) => boxed(|| federated_storage_step(step, captured)).await,
        OldLambda::SyncFederation(step) => boxed(|| sync_federation::run(step, captured)).await,
        OldLambda::OrganizationGroupNotInScope => {
            boxed(|| {
                organization_lambdas::group_not_in_scope(
                    realm,
                    captured[0].str(),
                    captured[1].str(),
                )
            })
            .await?;
            Ok(Answer::Nothing)
        }
        OldLambda::SetOrganizationAuthenticatorConfig => {
            boxed(|| {
                organization_lambdas::set_authenticator_config(
                    realm,
                    captured[0].str(),
                    captured[1].str(),
                )
            })
            .await?;
            Ok(Answer::Nothing)
        }
        OldLambda::OrganizationFederationGetByMember(step) => {
            boxed(|| organization_lambdas::federation_get_by_member(realm, step)).await?;
            Ok(Answer::Nothing)
        }
        OldLambda::LdapMemberSetup => {
            // `LDAPTestContext.init(session)`: the realm `test` whatever realm the request names.
            let target = ldap_test_realm()?;
            if !super::ldap::has_group_mapper(&target, "groupsMapper") {
                // `LDAPTestContext.init` finds no LDAP provider.
                return Err(Stop::Thrown(Thrown::NullPointer));
            }
            boxed(|| super::ldap::set_mapper_mode_ldap_only(&target, "groupsMapper"))
                .await
                .map_err(Stop::Server)?;
            let john = boxed(|| crate::ldap::user_by_username(&target.id, "johnkeycloak"))
                .await
                .map_err(Stop::Server)?;
            ros::hamcrest::not_null_value("", john.is_some())?;
            // The mapper update reloaded the realm.
            let target = ldap_test_realm()?;
            let group =
                boxed(|| super::ldap::group_path_present(&target, "groupsMapper", "/group1"))
                    .await
                    .map_err(Stop::Server)?;
            ros::hamcrest::not_null_value("", group)?;
            Ok(Answer::Nothing)
        }
        OldLambda::LdapMemberGroupNotPushed => {
            let target = ldap_test_realm()?;
            if !super::ldap::has_group_mapper(&target, "groupsMapper") {
                return Err(Stop::Thrown(Thrown::NullPointer));
            }
            let found = boxed(|| {
                super::ldap::ldap_group_present(&target, "groupsMapper", captured[0].str())
            })
            .await
            .map_err(Stop::Server)?;
            ros::hamcrest::null_value("", found.then_some(&[][..]))?;
            Ok(Answer::Nothing)
        }
        OldLambda::InternalRealm | OldLambda::InternalComponent | OldLambda::FetchCredentials => {
            unreachable!("run by the shared helpers")
        }
    }
}

/// `LDAPTestContext.init(session)`'s realm: `AbstractLDAPTest.TEST_REALM_NAME`.
fn ldap_test_realm() -> Result<std::sync::Arc<Realm>, Stop> {
    crate::realm::realm("test").ok_or_else(|| {
        Stop::Server(
            "java.lang.NullPointerException: Cannot invoke \"org.keycloak.models.RealmModel.getComponentsStream()\" \
             because \"realm\" is null"
                .to_owned(),
        )
    })
}

/// `FederatedStorageExportImportTest.REALM_NAME`.
const EXPORTED: &str = "exported";

/// The federated user of testSingleFile and testDir.
const PATH_USER: &str = "f:1:path";

/// The federated user of the duplicate label tests.
const TEST_USER: &str = "f:1:testUser";

/// `Assert.assertTrue(condition)`: `fail(null)`.
fn assert_true(condition: bool) -> Result<(), Thrown> {
    junit4::assert_false(!condition)
}

/// A `FederatedStorageExportImportTest` lambda's body (`session.realms()` and the federated storage are the server's,
/// not the request realm's).
async fn federated_storage_step(step: FedStep, captured: &[Captured]) -> Result<Answer, Stop> {
    match step {
        FedStep::Populate { dir } => {
            let realm = fed::create_realm(EXPORTED).await?;
            let role = fed::add_role(&realm, "test-role").await?;
            let group = fed::create_group(&realm, "test-group").await?;
            fed::set_single_attribute(&realm, PATH_USER, "single1", "value1").await?;
            fed::set_attribute(&realm, PATH_USER, "list1", &["1", "2"]).await?;
            fed::add_required_action(&realm, PATH_USER, "UPDATE_PASSWORD").await?;
            let credential = fed::encoded_password(&realm, "password");
            duplicate_unexpected(fed::create_credential(&realm, PATH_USER, &credential).await?)?;
            fed::grant_role(&realm, PATH_USER, &role).await?;
            fed::join_group(&realm, PATH_USER, &group).await?;
            if dir {
                fed::set_not_before(&realm, PATH_USER, 50).await?;
            }
            Ok(Answer::Nothing)
        }
        FedStep::Export { dir } => {
            let (target, realm_id) = (captured[0].str(), captured[1].str());
            if dir {
                export_import::configure(Some("dir"), None, Some(Some(EXPORTED)));
                export_import::set_dir(target);
            } else {
                export_import::configure(Some("singleFile"), Some(target), Some(Some(EXPORTED)));
            }
            run_manager("export", true).await?;
            // `session.realms().removeRealm(realmId)`: false (nothing) for no such realm.
            if let Some(r) = crate::realm::realm_by_id(realm_id) {
                lambdas::remove_realm(&r).await?;
            }
            Ok(Answer::Nothing)
        }
        FedStep::Import => {
            let present = crate::realm::realm(EXPORTED).is_some();
            junit4::assert_null(
                present.then_some("org.keycloak.models.cache.infinispan.RealmAdapter"),
            )?;
            run_manager("import", false).await?;
            Ok(Answer::Nothing)
        }
        FedStep::Check { dir } => {
            let realm = crate::realm::realm(EXPORTED);
            junit4::assert_not_null(realm.is_some())?;
            let realm = realm.ok_or(Thrown::NullPointer)?;
            let role = fed::realm_role(&realm, "test-role").await?;
            let group_id = captured[0].str();
            let group = fed::group_exists(&realm, group_id)
                .await?
                .then(|| group_id.to_owned());
            junit4::assert_equals(1, fed::stored_users_count(&realm).await?)?;
            let attributes = fed::attributes(&realm, PATH_USER).await?;
            junit4::assert_equals(3, attributes.len() as i64)?;
            let values = |name: &str| {
                attributes
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.clone())
            };
            let single1 = values("single1").and_then(|v| v.into_iter().next());
            if single1.as_deref() != Some("value1") {
                return Err(Thrown::Assertion(format!(
                    "expected:<value1> but was:<{}>",
                    single1.as_deref().unwrap_or("null")
                ))
                .into());
            }
            // `attributes.getList("list1")` is null without the attribute: `contains` dereferences it.
            let list1 = values("list1").ok_or(Thrown::NullPointer)?;
            assert_true(list1.iter().any(|v| v == "1"))?;
            assert_true(list1.iter().any(|v| v == "2"))?;
            let actions = fed::required_actions(&realm, PATH_USER).await?;
            assert_true(actions.iter().any(|a| a == "UPDATE_PASSWORD"))?;
            // `getRoleMappingsStream` maps each id through `realm::getRoleById`: a `Set` holding the role adapter.
            let mapped = fed::role_mappings(PATH_USER).await?;
            assert_true(role.as_ref().is_some_and(|r| mapped.contains(r)))?;
            let member_of = fed::groups(PATH_USER).await?;
            assert_true(group.as_ref().is_some_and(|g| member_of.contains(g)))?;
            if dir {
                junit4::assert_equals(50, fed::not_before(&realm, PATH_USER).await?)?;
            }
            let creds = fed::stored_credentials(PATH_USER).await?;
            junit4::assert_equals(1, creds.len() as i64)?;
            assert_true(fed::verify_password("password", &creds[0]))?;
            Ok(Answer::Nothing)
        }
        FedStep::CreateDuplicateLabel => {
            let realm = fed::create_realm(EXPORTED).await?;
            fed::set_single_attribute(&realm, TEST_USER, "dummy", "value").await?;
            let mut cred1 = fed::encoded_password(&realm, "secret1");
            cred1.user_label = Some("MyDevice".into());
            duplicate_unexpected(fed::create_credential(&realm, TEST_USER, &cred1).await?)?;
            let mut cred2 = fed::encoded_password(&realm, "secret2");
            cred2.user_label = Some("MyDevice".into());
            expect_duplicate(
                fed::create_credential(&realm, TEST_USER, &cred2)
                    .await?
                    .map(|_| ()),
            )?;
            Ok(Answer::Nothing)
        }
        FedStep::UpdateDuplicateLabel => {
            let realm = fed::create_realm(EXPORTED).await?;
            fed::set_single_attribute(&realm, TEST_USER, "dummy", "value").await?;
            for (secret, label) in [("secret1", "DeviceOne"), ("secret2", "DeviceTwo")] {
                let mut cred = fed::encoded_password(&realm, secret);
                cred.user_label = Some(label.into());
                duplicate_unexpected(fed::create_credential(&realm, TEST_USER, &cred).await?)?;
            }
            let mut update = fed::stored_credentials(TEST_USER)
                .await?
                .into_iter()
                .find(|c| c.user_label.as_deref() == Some("DeviceTwo"))
                .ok_or_else(|| {
                    Stop::Server("java.lang.IllegalStateException: Credential not found".into())
                })?;
            update.user_label = Some("DeviceOne".into());
            expect_duplicate(fed::update_credential(&realm, TEST_USER, &update).await?)?;
            Ok(Answer::Nothing)
        }
    }
}

/// A `ModelDuplicateException` the test does not catch: a server failure here (its serialized form is not kept).
fn duplicate_unexpected<T>(result: Result<T, fed::Duplicate>) -> Result<T, Stop> {
    result.map_err(|fed::Duplicate(m)| {
        Stop::Server(format!("org.keycloak.models.ModelDuplicateException: {m}"))
    })
}

/// `try { …; Assert.fail("Expected ModelDuplicateException was not thrown"); } catch (ModelDuplicateException ex) {
/// assertEquals("Device already exists with the same name", ex.getMessage()); }`.
fn expect_duplicate(result: Result<(), fed::Duplicate>) -> Result<(), Thrown> {
    match result {
        Ok(()) => Err(Thrown::Assertion(
            "Expected ModelDuplicateException was not thrown".into(),
        )),
        Err(fed::Duplicate(m)) if m == fed::DUPLICATE_LABEL => Ok(()),
        Err(fed::Duplicate(m)) => Err(Thrown::Assertion(format!(
            "expected:<{}> but was:<{m}>",
            fed::DUPLICATE_LABEL
        ))),
    }
}

/// `try (Closeable c = ExportImportConfig.setAction(action)) { new ExportImportManager(session).run…(); }`.
async fn run_manager(action: &str, export: bool) -> Result<(), Stop> {
    export_import::set_action(Some(action));
    let result = export_import::manager(export).await;
    export_import::set_action(None);
    result.map_err(Stop::Server)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_names_an_old_suite_class() {
        for e in TABLE {
            assert!(
                e.class.starts_with("org.keycloak.testsuite."),
                "{}",
                e.class
            );
            assert!(e.method.starts_with("lambda$"), "{}", e.method);
            assert!(
                !on_server_class_path(e.class)
                    || e.class
                        .starts_with("org.keycloak.testsuite.runonserver.RunHelpers"),
                "{}",
                e.class
            );
        }
    }

    /// The class's ten serializable lambdas (`javap -p` over the 26.5.3 old-suite build), each in the table once.
    #[test]
    fn every_federated_storage_lambda_is_in_the_table() {
        let methods = [
            "lambda$testSingleFile$26a8868a$1",
            "lambda$testSingleFile$15010644$1",
            "lambda$testSingleFile$26a8868a$2",
            "lambda$testSingleFile$c77896fe$1",
            "lambda$testDir$26a8868a$1",
            "lambda$testDir$bcd44795$1",
            "lambda$testDir$26a8868a$2",
            "lambda$testDir$c77896fe$1",
            "lambda$testCreateCredentialWithDuplicateUserLabelShouldFail$26a8868a$1",
            "lambda$testUpdateCredentialWithDuplicateUserLabelShouldFail$26a8868a$1",
        ];
        for m in methods {
            let n = TABLE
                .iter()
                .filter(|e| e.class == FEDERATED_STORAGE_TEST && e.method == m)
                .count();
            assert_eq!(n, 1, "{m}");
        }
        let all = TABLE
            .iter()
            .filter(|e| e.class == FEDERATED_STORAGE_TEST)
            .count();
        assert_eq!(all, methods.len());
    }

    /// The lambdas (`javap -p` over the 26.5.3 tests JAR), each in the table once with its captured kinds.
    #[test]
    fn every_0612_lambda_is_in_the_table() {
        let lambdas: [(&str, &str, &[Kind]); 4] = [
            (
                ORGANIZATION_GROUP_TEST,
                "lambda$testManagingOrganizationGroupNotInOrganizationScope$96d661c6$1",
                &[Kind::Str, Kind::Str],
            ),
            (
                ORGANIZATION_AUTHENTICATION_TEST,
                "lambda$setAuthenticatorConfig$184bd790$1",
                &[Kind::Str, Kind::Str],
            ),
            (
                ORGANIZATION_FEDERATION_TEST,
                "lambda$testGetByMember$26a8868a$1",
                &[],
            ),
            (
                ORGANIZATION_FEDERATION_TEST,
                "lambda$testGetByMember$26a8868a$2",
                &[],
            ),
        ];
        for (class, method, args) in lambdas {
            let found: Vec<_> = TABLE
                .iter()
                .filter(|e| e.class == class && e.method == method)
                .collect();
            assert_eq!(found.len(), 1, "{method}");
            assert_eq!(found[0].args, args, "{method}");
        }
    }

    #[test]
    fn a_duplicate_label_is_what_the_tests_catch() {
        assert_eq!(
            expect_duplicate(Err(fed::Duplicate(fed::DUPLICATE_LABEL))),
            Ok(())
        );
        assert_eq!(
            expect_duplicate(Ok(())),
            Err(Thrown::Assertion(
                "Expected ModelDuplicateException was not thrown".into()
            ))
        );
    }

    #[test]
    fn junit4_messages() {
        assert_eq!(
            junit4::assert_equals(10, 9),
            Err(Thrown::Assertion("expected:<10> but was:<9>".into()))
        );
        assert_eq!(junit4::assert_equals(9, 9), Ok(()));
        assert_eq!(junit4::assert_false(true), Err(Thrown::AssertionNoMessage));
        assert_eq!(
            junit4::assert_null(Some("x")),
            Err(Thrown::Assertion("expected null, but was:<x>".into()))
        );
        assert_eq!(junit4::assert_null(None), Ok(()));
    }

    #[test]
    fn the_class_path_keeps_test_classes_out() {
        assert!(on_server_class_path("java.lang.invoke.SerializedLambda"));
        assert!(on_server_class_path("[Ljava.lang.Object;"));
        assert!(on_server_class_path("org.keycloak.models.KeycloakSession"));
        assert!(on_server_class_path(
            "org.keycloak.testsuite.runonserver.RunHelpers$1"
        ));
        assert!(!on_server_class_path(ORGANIZATION_TEST));
        assert!(!on_server_class_path(
            "org.keycloak.testsuite.util.RealmBuilder"
        ));
    }

    /// The ids list a test captures (`Collectors.toList()`): `ArrayList.writeObject` as Temurin 21 writes it.
    #[test]
    fn an_array_list_of_strings_is_decoded() {
        let list = Value::Object {
            class: "java.util.ArrayList".into(),
            fields: vec![("size".into(), Value::Int(2))],
            annotations: vec![
                Value::Block(vec![0, 0, 0, 2]),
                Value::Str("a".into()),
                Value::Str("b".into()),
            ],
        };
        let entry = &TABLE
            .iter()
            .find(|e| e.lambda == OldLambda::OrganizationCount)
            .unwrap();
        let (_, captured) = recognise(TABLE, entry.class, entry.method, &[list]).unwrap();
        assert_eq!(captured[0].list(), ["a".to_owned(), "b".to_owned()]);
        assert!(recognise(TABLE, entry.class, entry.method, &[Value::Str("x".into())]).is_none());
    }

    #[test]
    fn a_non_lambda_is_an_illegal_argument_without_message() {
        let body = exception(ILLEGAL_ARGUMENT, "");
        let bytes = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            body.strip_prefix("EXCEPTION:").unwrap(),
        )
        .unwrap();
        let stream = jser::read(&bytes).unwrap();
        assert_eq!(
            stream.contents[0].field("detailMessage"),
            Some(&Value::Null)
        );
    }
}
