//! `ComponentResource` (`/admin/realms/{realm}/components`): list, create, read, update and delete a realm's
//! components (`RealmAdapter.addComponentModel` / `updateComponent` / `removeComponent` over the `COMPONENT` and
//! `COMPONENT_CONFIG` rows), with each factory's `validateConfiguration` and the stripped representations
//! (`ModelToRepresentation.toRepresentation(session, component, false)`, `StripSecretsUtils.stripComponent`), and the
//! sub-component types of a parent (`getSubcomponentConfig`).
//!
//! The component factories keyclaw knows ([`Factory`]): every built-in `ComponentFactory` of the 26.5.3
//! distribution, described as the oracle's server info describes it (`golden/serverinfo.json`, `componentTypes`), and
//! the test component SPI's `test-component` when upstream's `keycloak-tests-custom-providers` JAR is deployed
//! (`crate::providers`), with its user storage factories `dummy` and `user-password-map-arq`. Components of any of them
//! are listed and read. Key providers, client registration policies, the declarative user profile, the `ldap` and
//! `kerberos` user storage factories, the LDAP mappers and the test JAR's factories are created and updated as Keycloak
//! does (each factory's `validateConfiguration`, `onCreate`, `onUpdate` and `preRemove`); creating or updating another
//! known factory's component is refused with a WARN and a server error.

mod class_path;
pub(crate) mod ldap;
pub mod up_config;

use std::fmt::Write as _;
use std::sync::OnceLock;

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::{commit, event, relative_path};
use super::events::Operation;
use super::users::server_error;
use super::{NOT_FOUND, SERVER_ERROR, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{BindError, Class, Json, Shape};
use crate::realm::Realm;
use crate::realm::keys::{self, Config, Invalid, Property};
use crate::realm::model::Component;
use crate::store::Write;
use crate::user_storage_sync;

static CONFIG: Shape = Shape::Map(&Shape::List(&Shape::Str));

/// `ComponentRepresentation`.
static COMPONENT_REP: Class = Class {
    name: "ComponentRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("providerId", Shape::Str),
        ("providerType", Shape::Str),
        ("parentId", Shape::Str),
        ("subType", Shape::Str),
        ("config", CONFIG),
    ],
};

const USER_PROFILE: &str = "org.keycloak.userprofile.UserProfileProvider";
const REGISTRATION_POLICY: &str =
    "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy";
const USER_STORAGE: &str = "org.keycloak.storage.UserStorageProvider";
const CLIENT_STORAGE: &str = "org.keycloak.storage.client.ClientStorageProvider";
const ROLE_STORAGE: &str = "org.keycloak.storage.role.RoleStorageProvider";
const GROUP_STORAGE: &str = "org.keycloak.storage.group.GroupStorageProvider";
const LDAP_MAPPER: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";
/// The SPI of `keycloak-tests-custom-providers`' `TestComponentSpi`.
const TEST_COMPONENT: &str = "org.keycloak.testsuite.components.TestComponentProvider";

/// The oracle's server info: its `componentTypes` describe every configurable built-in factory, among them every
/// built-in `ComponentFactory`.
const SERVER_INFO: &str = include_str!("golden/serverinfo.json");

/// The provider interfaces whose built-in factories are `ComponentFactory` instances (`KeyProviderFactory`,
/// `ClientRegistrationPolicyFactory`, `UserProfileProviderFactory`, `UserStorageProviderFactory`,
/// `LDAPStorageMapperFactory`); the server info's other component types are configured providers that are not.
const COMPONENT_TYPES: &[&str] = &[
    keys::KEY_PROVIDER,
    REGISTRATION_POLICY,
    USER_PROFILE,
    USER_STORAGE,
    LDAP_MAPPER,
];

/// The provider interface of every SPI of the distribution (`Spi.getProviderClass()` of each
/// `org.keycloak.provider.Spi` service, listed by a `ServiceLoader` run in the 26.5.3 image): `Class.forName` loads
/// them, and those without a built-in `ComponentFactory` answer `[]` (oracle-checked). Other loadable classes (any
/// class on the server's class path, `java.lang.String` included) answer `[]` too ([`class_path`]).
const OTHER_PROVIDER_TYPES: &[&str] = &[
    "org.keycloak.authentication.Authenticator",
    "org.keycloak.authentication.ClientAuthenticator",
    "org.keycloak.authentication.FormAction",
    "org.keycloak.authentication.FormAuthenticator",
    "org.keycloak.authentication.RequiredActionProvider",
    "org.keycloak.authentication.actiontoken.ActionTokenHandler",
    "org.keycloak.authentication.otp.OTPApplicationProvider",
    "org.keycloak.authorization.AuthorizationProvider",
    "org.keycloak.authorization.policy.provider.PolicyProvider",
    "org.keycloak.authorization.store.StoreFactory",
    "org.keycloak.broker.provider.IdentityProvider",
    "org.keycloak.broker.provider.IdentityProviderMapper",
    "org.keycloak.broker.social.SocialIdentityProvider",
    "org.keycloak.cache.AlternativeLookupProvider",
    "org.keycloak.cache.LocalCacheProvider",
    "org.keycloak.client.clienttype.ClientTypeManager",
    "org.keycloak.client.clienttype.ClientTypeProvider",
    "org.keycloak.cluster.ClusterProvider",
    "org.keycloak.component.ComponentFactoryProvider",
    "org.keycloak.connections.httpclient.HttpClientProvider",
    "org.keycloak.connections.infinispan.InfinispanConnectionProvider",
    "org.keycloak.connections.jpa.JpaConnectionProvider",
    "org.keycloak.connections.jpa.entityprovider.JpaEntityProvider",
    "org.keycloak.connections.jpa.updater.JpaUpdaterProvider",
    "org.keycloak.connections.jpa.updater.liquibase.conn.LiquibaseConnectionProvider",
    "org.keycloak.cookie.CookieProvider",
    "org.keycloak.credential.CredentialProvider",
    "org.keycloak.credential.hash.PasswordHashProvider",
    "org.keycloak.crl.CrlStorageProvider",
    "org.keycloak.crypto.CekManagementProvider",
    "org.keycloak.crypto.ClientSignatureVerifierProvider",
    "org.keycloak.crypto.ContentEncryptionProvider",
    "org.keycloak.crypto.HashProvider",
    "org.keycloak.crypto.SignatureProvider",
    "org.keycloak.deployment.DeployedConfigurationsProvider",
    "org.keycloak.device.DeviceRepresentationProvider",
    "org.keycloak.email.EmailSenderProvider",
    "org.keycloak.email.EmailTemplateProvider",
    "org.keycloak.encoding.ResourceEncodingProvider",
    "org.keycloak.events.EventListenerProvider",
    "org.keycloak.events.EventStoreProvider",
    "org.keycloak.executors.ExecutorsProvider",
    "org.keycloak.exportimport.ClientDescriptionConverter",
    "org.keycloak.exportimport.ExportProvider",
    "org.keycloak.exportimport.ImportProvider",
    "org.keycloak.forms.login.LoginFormsProvider",
    "org.keycloak.headers.SecurityHeadersProvider",
    "org.keycloak.health.LoadBalancerCheckProvider",
    "org.keycloak.keys.KeyProvider",
    "org.keycloak.keys.PublicKeyStorageProvider",
    "org.keycloak.locale.LocaleSelectorProvider",
    "org.keycloak.locale.LocaleUpdaterProvider",
    "org.keycloak.logging.MappedDiagnosticContextProvider",
    "org.keycloak.migration.MigrationProvider",
    "org.keycloak.models.ClientProvider",
    "org.keycloak.models.ClientScopeProvider",
    "org.keycloak.models.DeploymentStateProvider",
    "org.keycloak.models.GroupProvider",
    "org.keycloak.models.IdentityProviderStorageProvider",
    "org.keycloak.models.OAuth2DeviceUserCodeProvider",
    "org.keycloak.models.RealmProvider",
    "org.keycloak.models.RoleProvider",
    "org.keycloak.models.SingleUseObjectProvider",
    "org.keycloak.models.ThemeManager",
    "org.keycloak.models.UserLoginFailureProvider",
    "org.keycloak.models.UserProvider",
    "org.keycloak.models.UserSessionProvider",
    "org.keycloak.models.cache.CacheCrlProvider",
    "org.keycloak.models.cache.CachePublicKeyProvider",
    "org.keycloak.models.cache.CacheRealmProvider",
    "org.keycloak.models.cache.UserCache",
    "org.keycloak.models.cache.authorization.CachedStoreFactoryProvider",
    "org.keycloak.models.dblock.DBLockProvider",
    "org.keycloak.models.session.RevokedTokenPersisterProvider",
    "org.keycloak.models.session.UserSessionPersisterProvider",
    "org.keycloak.models.sessions.infinispan.transaction.InfinispanTransactionProvider",
    "org.keycloak.models.workflow.WorkflowConditionProvider",
    "org.keycloak.models.workflow.WorkflowProvider",
    "org.keycloak.models.workflow.WorkflowStateProvider",
    "org.keycloak.models.workflow.WorkflowStepProvider",
    "org.keycloak.organization.OrganizationProvider",
    "org.keycloak.policy.PasswordPolicyManagerProvider",
    "org.keycloak.policy.PasswordPolicyProvider",
    "org.keycloak.protocol.ClientInstallationProvider",
    "org.keycloak.protocol.LoginProtocol",
    "org.keycloak.protocol.ProtocolMapper",
    "org.keycloak.protocol.oid4vc.issuance.credentialbuilder.CredentialBuilder",
    "org.keycloak.protocol.oid4vc.issuance.credentialoffer.CredentialOfferStorage",
    "org.keycloak.protocol.oid4vc.issuance.keybinding.CNonceHandler",
    "org.keycloak.protocol.oid4vc.issuance.keybinding.ProofValidator",
    "org.keycloak.protocol.oid4vc.issuance.signing.CredentialSigner",
    "org.keycloak.protocol.oidc.TokenExchangeProvider",
    "org.keycloak.protocol.oidc.TokenIntrospectionProvider",
    "org.keycloak.protocol.oidc.encode.TokenContextEncoderProvider",
    "org.keycloak.protocol.oidc.ext.OIDCExtProvider",
    "org.keycloak.protocol.oidc.grants.OAuth2GrantType",
    "org.keycloak.protocol.oidc.grants.ciba.channel.AuthenticationChannelProvider",
    "org.keycloak.protocol.oidc.grants.ciba.resolvers.CIBALoginUserResolver",
    "org.keycloak.protocol.oidc.rar.AuthorizationDetailsProcessor",
    "org.keycloak.protocol.oidc.rar.AuthorizationRequestParserProvider",
    "org.keycloak.protocol.saml.ArtifactResolver",
    "org.keycloak.protocol.saml.preprocessor.SamlAuthenticationPreprocessor",
    "org.keycloak.provider.ExceptionConverter",
    "org.keycloak.scripting.ScriptingProvider",
    "org.keycloak.securityprofile.SecurityProfileProvider",
    "org.keycloak.services.clientpolicy.ClientPolicyManager",
    "org.keycloak.services.clientpolicy.condition.ClientPolicyConditionProvider",
    "org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider",
    "org.keycloak.services.clientregistration.ClientRegistrationProvider",
    "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy",
    "org.keycloak.services.cors.Cors",
    "org.keycloak.services.managers.BruteForceProtector",
    "org.keycloak.services.managers.RealmManagerProviderFactory",
    "org.keycloak.services.resource.AccountResourceProvider",
    "org.keycloak.services.resource.RealmResourceProvider",
    "org.keycloak.services.resources.admin.ext.AdminRealmResourceProvider",
    "org.keycloak.services.ui.extend.UiPageProvider",
    "org.keycloak.services.ui.extend.UiTabProvider",
    "org.keycloak.services.x509.X509ClientCertificateLookup",
    "org.keycloak.sessions.AuthenticationSessionProvider",
    "org.keycloak.sessions.StickySessionEncoderProvider",
    "org.keycloak.spi.infinispan.CacheEmbeddedConfigProvider",
    "org.keycloak.spi.infinispan.CacheRemoteConfigProvider",
    "org.keycloak.spi.infinispan.JGroupsCertificateProvider",
    "org.keycloak.storage.DatastoreProvider",
    "org.keycloak.storage.UserStorageProvider",
    "org.keycloak.storage.client.ClientStorageProvider",
    "org.keycloak.storage.clientscope.ClientScopeStorageProvider",
    "org.keycloak.storage.configuration.ServerConfigStorageProvider",
    "org.keycloak.storage.federated.UserFederatedStorageProvider",
    "org.keycloak.storage.group.GroupStorageProvider",
    "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
    "org.keycloak.storage.role.RoleStorageProvider",
    "org.keycloak.theme.ThemeProvider",
    "org.keycloak.theme.ThemeResourceProvider",
    "org.keycloak.theme.ThemeSelectorProvider",
    "org.keycloak.theme.freemarker.FreeMarkerProvider",
    "org.keycloak.timer.TimerProvider",
    "org.keycloak.tracing.TracingProvider",
    "org.keycloak.transaction.JtaTransactionManagerLookup",
    "org.keycloak.truststore.TruststoreProvider",
    "org.keycloak.urls.HostnameProvider",
    "org.keycloak.userprofile.UserProfileProvider",
    "org.keycloak.validate.Validator",
    "org.keycloak.validation.ClientValidationProvider",
    "org.keycloak.vault.VaultProvider",
    "org.keycloak.wellknown.WellKnownProvider",
];

/// `TestComponentImplProviderFactory`'s `ComponentTypeRepresentation`
/// (`tests/custom-providers/src/main/java/org/keycloak/testsuite/components/TestComponentImplProviderFactory.java`).
const TEST_COMPONENT_TYPE: &str = concat!(
    r#"{"id":"test-component","helpText":"Provider to test component storage","properties":["#,
    r#"{"name":"secret","label":"Secret","helpText":"A secret value","type":"String","secret":true,"required":false,"readOnly":false},"#,
    r#"{"name":"number","label":"Number","helpText":"A number value","type":"String","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"required","label":"Required","helpText":"A required value","type":"String","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"val1","label":"Value 1","helpText":"Some more values","type":"String","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"val2","label":"Value 2","helpText":"Some more values","type":"String","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"val3","label":"Value 3","helpText":"Some more values","type":"String","secret":false,"required":false,"readOnly":false}"#,
    r#"],"metadata":{}}"#
);

/// The user storage factories of `keycloak-tests-custom-providers`
/// (`tests/custom-providers/src/main/java/org/keycloak/testsuite/federation/`): `DummyUserFederationProviderFactory`
/// (`dummy`, an `ImportSynchronization`) and `UserMapStorageFactory` (`user-password-map-arq`, one `attr` property); neither validates its
/// configuration nor overrides `onCreate`, `onUpdate` or `preRemove`.
const CUSTOM_USER_STORAGE_TYPES: &[&str] = &[
    concat!(
        r#"{"id":"dummy","helpText":"","properties":["#,
        r#"{"name":"important.config","type":"String","secret":false,"required":false,"readOnly":false}"#,
        r#"],"metadata":{"synchronizable":true}}"#
    ),
    // `UserMapStorageFactory.configProperties`: one `attr` string property (`ComponentExportImportTest` reads it back).
    concat!(
        r#"{"id":"user-password-map-arq","helpText":"","properties":["#,
        r#"{"name":"attr","label":"attr","helpText":"This is some attribute","type":"String","secret":false,"required":false,"readOnly":false}"#,
        r#"],"metadata":{}}"#
    ),
];

/// `keycloak-tests-custom-providers`' `HardcodedClientStorageProviderFactory` (`hardcoded-client`), as the 26.5.3
/// server info lists it with that JAR deployed; it neither validates its configuration nor overrides `onCreate`.
const HARDCODED_CLIENT_TYPE: &str = concat!(
    r#"{"id":"hardcoded-client","helpText":"","properties":["#,
    r#"{"name":"client_id","label":"Hardcoded Client Id","helpText":"Only this client id is available for lookup","type":"String","defaultValue":"hardcoded-client","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"redirect_uri","label":"Redirect Uri","helpText":"Valid redirect uri.  Only one allowed","type":"String","defaultValue":"http://localhost:8180/*","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"consent","label":"Consent Required","helpText":"Is consent required","type":"boolean","defaultValue":"false","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"delayed_search","label":"Delayes provider by 5s.","helpText":"If true it delayes search for clients within the provider by 5s.","type":"boolean","defaultValue":false,"secret":false,"required":false,"readOnly":false}"#,
    r#"],"metadata":{}}"#
);

/// The old suite's testing providers JAR's `HardcodedRoleStorageProviderFactory` (`hardcoded-role`): a read-only realm
/// role; neither `validateConfiguration` nor `onCreate` is overridden. The help text's typo is upstream's.
const HARDCODED_ROLE_TYPE: &str = concat!(
    r#"{"id":"hardcoded-role","helpText":"","properties":["#,
    r#"{"name":"role_name","label":"Hardcoded Role Name","helpText":"Only this role naem is available for lookup","type":"String","defaultValue":"hardcoded-role","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"delayed_search","label":"Delayes provider by 5s.","helpText":"If true it delayes search for clients within the provider by 5s.","type":"boolean","defaultValue":"false","secret":false,"required":false,"readOnly":false}"#,
    r#"],"metadata":{}}"#
);

/// `HardcodedGroupStorageProviderFactory` (`hardcoded-group`): a read-only top-level group. Its name property is
/// spelled `gorup_name` upstream.
const HARDCODED_GROUP_TYPE: &str = concat!(
    r#"{"id":"hardcoded-group","helpText":"","properties":["#,
    r#"{"name":"gorup_name","label":"Hardcoded Group Name","helpText":"Only this group name is available for lookup","type":"String","defaultValue":"hardcoded-group","secret":false,"required":false,"readOnly":false},"#,
    r#"{"name":"delayed_search","label":"Delayes provider by 5s.","helpText":"If true it delayes search for clients within the provider by 5s.","type":"boolean","defaultValue":"false","secret":false,"required":false,"readOnly":false}"#,
    r#"],"metadata":{}}"#
);

/// `ClientStorageProviderSpi.commonConfig`, which `ComponentUtil.getComponentConfigProperties` adds to a client
/// storage factory's own properties.
const CLIENT_STORAGE_COMMON: &[&str] = &[
    "enabled",
    "priority",
    "cachePolicy",
    "maxLifespan",
    "evictionHour",
    "evictionMinute",
    "evictionDay",
    "cacheInvalidBefore",
];

/// `KerberosFederationProviderFactory`'s id.
const KERBEROS: &str = "kerberos";

/// `UserStorageProviderSpi.commonConfig()`: `UserStorageProviderFactory.getCommonProviderConfigProperties`, which
/// `ComponentUtil.getComponentConfigProperties` adds to the factory's own.
const USER_STORAGE_COMMON: &[&str] = &[
    "enabled",
    "priority",
    "fullSyncPeriod",
    "changedSyncPeriod",
    "lastSync",
    "batchSizeForSync",
    "importEnabled",
    "cachePolicy",
    "maxLifespan",
    "evictionHour",
    "evictionMinute",
    "evictionDay",
    "cacheInvalidBefore",
    "removeInvalidUsersEnabled",
];

/// A configurable factory keyclaw knows: a `ComponentFactory` when its type is one of [`COMPONENT_TYPES`].
struct Factory {
    provider_type: &'static str,
    id: &'static str,
    /// Its `ComponentTypeRepresentation` (`toComponentTypeRepresentation`), in the oracle's member order.
    rep: Json,
    /// `ComponentUtil.getComponentConfigProperties`: the factory's properties, then the SPI's common ones.
    properties: &'static [Property],
}

fn leak(s: &str) -> &'static str {
    Box::leak(s.to_owned().into_boxed_str())
}

/// A factory from its `ComponentTypeRepresentation`.
fn factory(provider_type: &'static str, rep: Json) -> Option<Factory> {
    let member = |j: &Json, name: &str| {
        j.members()?
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    let Some(Json::String(id)) = member(&rep, "id") else {
        return None;
    };
    let mut properties = Vec::new();
    if let Some(Json::Array(items)) = member(&rep, "properties") {
        for p in &items {
            let Some(Json::String(name)) = member(p, "name") else {
                continue;
            };
            let label = match member(p, "label") {
                Some(Json::String(l)) => leak(&l),
                _ => "",
            };
            properties.push(Property {
                name: leak(&name),
                label,
                secret: member(p, "secret") == Some(Json::Bool(true)),
                options: &[],
            });
        }
    }
    let common = match provider_type {
        USER_STORAGE => USER_STORAGE_COMMON,
        // `RoleStorageProviderSpi` and `GroupStorageProviderSpi` list the same common properties.
        CLIENT_STORAGE | ROLE_STORAGE | GROUP_STORAGE => CLIENT_STORAGE_COMMON,
        _ => &[],
    };
    {
        for name in common {
            if !properties.iter().any(|p| p.name == *name) {
                properties.push(Property {
                    name,
                    label: "",
                    secret: false,
                    options: &[],
                });
            }
        }
    }
    Some(Factory {
        provider_type,
        id: leak(&id),
        rep,
        properties: Box::leak(properties.into_boxed_slice()),
    })
}

/// The configurable built-in factories, in the server info's order (by type, then by id).
fn built_in() -> &'static [Factory] {
    static FACTORIES: OnceLock<Vec<Factory>> = OnceLock::new();
    FACTORIES.get_or_init(|| {
        let Some(info) = crate::json::parse(SERVER_INFO) else {
            return Vec::new();
        };
        let Some(Json::Object(types)) = info
            .members()
            .and_then(|m| m.iter().find(|(k, _)| k == "componentTypes"))
            .map(|(_, v)| v.clone())
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (provider_type, list) in types {
            let provider_type = leak(&provider_type);
            if let Json::Array(items) = list {
                out.extend(
                    items
                        .into_iter()
                        .filter_map(|rep| factory(provider_type, rep)),
                );
            }
        }
        out
    })
}

/// `test-component`, when `keycloak-tests-custom-providers` is deployed.
fn test_component() -> Option<&'static Factory> {
    static FACTORY: OnceLock<Option<Factory>> = OnceLock::new();
    if !crate::providers::enabled(crate::providers::Known::CustomProviders) {
        return None;
    }
    FACTORY
        .get_or_init(|| {
            crate::json::parse(TEST_COMPONENT_TYPE).and_then(|rep| factory(TEST_COMPONENT, rep))
        })
        .as_ref()
}

/// The user storage factories of `keycloak-tests-custom-providers`, when it or the old suite's testing providers JAR
/// (the same `org.keycloak.testsuite.federation` sources) is deployed; with the old suite's JAR also its
/// other user storage factories (`custom_storage::old_suite_user_storage_types`).
fn custom_user_storage() -> &'static [Factory] {
    static FACTORIES: OnceLock<Vec<Factory>> = OnceLock::new();
    if !crate::providers::custom_storage::deployed() {
        return &[];
    }
    FACTORIES.get_or_init(|| {
        CUSTOM_USER_STORAGE_TYPES
            .iter()
            .chain(crate::providers::custom_storage::old_suite_user_storage_types())
            .filter_map(|t| crate::json::parse(t).and_then(|rep| factory(USER_STORAGE, rep)))
            .collect()
    })
}

/// The client storage factory of `keycloak-tests-custom-providers`, when it or the old suite's testing providers JAR
/// is deployed.
fn custom_client_storage() -> &'static [Factory] {
    static FACTORIES: OnceLock<Vec<Factory>> = OnceLock::new();
    if !crate::providers::custom_storage::deployed() {
        return &[];
    }
    FACTORIES.get_or_init(|| {
        crate::json::parse(HARDCODED_CLIENT_TYPE)
            .and_then(|rep| factory(CLIENT_STORAGE, rep))
            .into_iter()
            .collect()
    })
}

/// The role and group storage factories of the old suite's testing providers JAR (`custom_storage::
/// old_suite_user_storage_types`' JAR), when it is deployed.
fn old_suite_role_group_storage() -> &'static [Factory] {
    static FACTORIES: OnceLock<Vec<Factory>> = OnceLock::new();
    if crate::providers::custom_storage::old_suite_user_storage_types().is_empty() {
        return &[];
    }
    FACTORIES.get_or_init(|| {
        [
            (ROLE_STORAGE, HARDCODED_ROLE_TYPE),
            (GROUP_STORAGE, HARDCODED_GROUP_TYPE),
        ]
        .into_iter()
        .filter_map(|(t, rep)| crate::json::parse(rep).and_then(|rep| factory(t, rep)))
        .collect()
    })
}

/// The `ComponentFactory` instances among a provider type's factories (`getProviderFactoriesStream(providerClass)`
/// filtered); `None` when keyclaw knows no such provider type.
fn factories_of(provider_type: &str) -> Option<Vec<&'static Factory>> {
    if test_component().is_some_and(|f| f.provider_type == provider_type) {
        return Some(test_component().into_iter().collect());
    }
    let known = built_in().iter().any(|f| f.provider_type == provider_type);
    if !known && !OTHER_PROVIDER_TYPES.contains(&provider_type) {
        return None;
    }
    if provider_type == CLIENT_STORAGE {
        return Some(custom_client_storage().iter().collect());
    }
    if provider_type == ROLE_STORAGE || provider_type == GROUP_STORAGE {
        return Some(
            old_suite_role_group_storage()
                .iter()
                .filter(|f| f.provider_type == provider_type)
                .collect(),
        );
    }
    if !COMPONENT_TYPES.contains(&provider_type) {
        return Some(Vec::new());
    }
    let mut found: Vec<&'static Factory> = built_in()
        .iter()
        .filter(|f| f.provider_type == provider_type)
        .collect();
    if provider_type == USER_STORAGE {
        found.extend(custom_user_storage());
    }
    Some(found)
}

/// Whether a provider type and id name a built-in factory that is not a `ComponentFactory`: `ComponentUtil`'s cast
/// fails (`ClassCastException`, a server error).
fn not_a_component_factory(provider_type: &str, provider_id: &str) -> bool {
    !COMPONENT_TYPES.contains(&provider_type)
        && built_in()
            .iter()
            .any(|f| f.provider_type == provider_type && f.id == provider_id)
}

fn find_factory(provider_type: &str, provider_id: &str) -> Option<&'static Factory> {
    factories_of(provider_type)?
        .into_iter()
        .find(|f| f.id == provider_id)
}

const fn plain(name: &'static str) -> Property {
    Property {
        name,
        label: name,
        secret: false,
        options: &[],
    }
}

const PROTOCOL_MAPPERS_POLICY: &[Property] = &[plain("allowed-protocol-mapper-types")];
const TRUSTED_HOSTS_POLICY: &[Property] = &[
    plain("trusted-hosts"),
    plain("host-sending-registration-request-must-match"),
    plain("client-uris-must-match"),
];
const MAX_CLIENTS_POLICY: &[Property] = &[plain("max-clients")];
const WEB_ORIGINS_POLICY: &[Property] = &[plain("web-origins")];
const CLIENT_SCOPES_POLICY: &[Property] = &[
    plain("allowed-client-scopes"),
    plain("allow-default-scopes"),
];

/// `ComponentUtil.getComponentConfigProperties` of the factories keyclaw knows; `None` for other components.
fn config_properties(provider_type: &str, provider_id: &str) -> Option<&'static [Property]> {
    match provider_type {
        keys::KEY_PROVIDER => keys::properties(provider_id),
        REGISTRATION_POLICY => Some(match provider_id {
            "allowed-protocol-mappers" => PROTOCOL_MAPPERS_POLICY,
            "trusted-hosts" => TRUSTED_HOSTS_POLICY,
            "max-clients" => MAX_CLIENTS_POLICY,
            "registration-web-origins" => WEB_ORIGINS_POLICY,
            "allowed-client-templates" => CLIENT_SCOPES_POLICY,
            "scope" | "consent-required" | "client-disabled" => &[],
            _ => return None,
        }),
        _ => find_factory(provider_type, provider_id).map(|f| f.properties),
    }
}

/// `validateConfiguration` of the factories whose components keyclaw creates and updates, on the configuration as
/// the component will store it (key providers store the material they generate into it); `None` for the others.
fn validate(
    provider_type: &str,
    provider_id: &str,
    target: &Realm,
    config: &mut Config,
) -> Option<Result<(), Refused>> {
    let invalid = |r: Result<(), Invalid>| r.map_err(Refused::Invalid);
    // The old suite's testing providers JAR's other user storage factories.
    if provider_type == USER_STORAGE
        && let Some(r) =
            crate::providers::custom_storage::validate_old_suite_user_storage(provider_id, config)
    {
        return Some(invalid(r));
    }
    match provider_type {
        keys::KEY_PROVIDER => Some(invalid(keys::validate(
            provider_id,
            &target.name,
            config,
            crate::realm::seed::now_millis(),
        ))),
        REGISTRATION_POLICY => Some(invalid(
            crate::oidc::client_registration::policies::validate(provider_id, target, config),
        )),
        TEST_COMPONENT if provider_id == "test-component" && test_component().is_some() => {
            Some(invalid(validate_test_component(config)))
        }
        // `KerberosFederationProviderFactory.validateConfiguration`: the principal, realm and keytab trimmed.
        USER_STORAGE if provider_id == KERBEROS => {
            for key in ["serverPrincipal", "kerberosRealm", "keyTab"] {
                if let Some(v) = keys::get(config, key).map(str::to_owned)
                    && v.trim() != v
                {
                    keys::put(config, key, v.trim().to_owned());
                }
            }
            Some(Ok(()))
        }
        USER_PROFILE if provider_id == "declarative-user-profile" => {
            Some(invalid(validate_user_profile(target, config)))
        }
        // The custom providers' user storage factories inherit the no-op default.
        USER_STORAGE if custom_user_storage().iter().any(|f| f.id == provider_id) => Some(Ok(())),
        CLIENT_STORAGE if custom_client_storage().iter().any(|f| f.id == provider_id) => {
            Some(Ok(()))
        }
        ROLE_STORAGE | GROUP_STORAGE
            if old_suite_role_group_storage()
                .iter()
                .any(|f| f.provider_type == provider_type && f.id == provider_id) =>
        {
            Some(Ok(()))
        }
        USER_STORAGE if provider_id == ldap::PROVIDER_ID => {
            Some(ldap::validate(config).map_err(|e| match e {
                ldap::Refusal::Invalid(i) => Refused::Invalid(i),
                ldap::Refusal::IllegalArgument => Refused::BadProvider,
            }))
        }
        _ => None,
    }
}

/// `RealmAdapter.importComponentModel`'s factory lookup and `validateConfiguration` for a realm import:
/// `Ok` with the configuration as it will be stored, or why the import fails (every failure is an unexpected error of
/// the import; a component keyclaw cannot validate yet is refused with its reason). `lookups` is what an LDAP
/// mapper factory's validation reads from the realm being imported (its parent provider, roles and groups).
pub(crate) fn validate_import(
    provider_type: &str,
    provider_id: &str,
    target: &Realm,
    config: &mut Config,
    lookups: &ldap::MapperRealm,
) -> Result<(), String> {
    if config_properties(provider_type, provider_id).is_none()
        || not_a_component_factory(provider_type, provider_id)
    {
        return Err("java.lang.IllegalArgumentException: Invalid component type".into());
    }
    // The LDAP mapper factories (`ldap::validate_mapper`), with the lookups the import gives.
    let mapper = (provider_type == ldap::MAPPER_TYPE).then(|| {
        ldap::validate_mapper(provider_id, config, lookups).map(|r| {
            r.map_err(|e| match e {
                ldap::Refusal::Invalid(i) => Refused::Invalid(i),
                ldap::Refusal::IllegalArgument => Refused::BadProvider,
            })
        })
    });
    match mapper
        .flatten()
        .or_else(|| validate(provider_type, provider_id, target, config))
    {
        None => Err(format!(
            "keyclaw does not import {provider_type} components ({provider_id}) yet"
        )),
        Some(Ok(())) => Ok(()),
        Some(Err(Refused::Invalid(Invalid::Message(m) | Invalid::Unsupported(m)))) => Err(m),
        Some(Err(Refused::BadProvider)) => Err("java.lang.IllegalArgumentException".into()),
    }
}

/// `LDAPStorageProviderFactory.validateConfiguration`'s id for a provider imported without one.
pub(crate) fn import_id(provider_type: &str, provider_id: &str) -> Option<String> {
    is_ldap(provider_type, provider_id).then(ldap::short_id)
}

/// Why a component is not created or updated.
enum Refused {
    Invalid(Invalid),
    /// An `IllegalArgumentException` out of the factory: answered as an invalid provider.
    BadProvider,
}

/// An LDAP mapper's `validateConfiguration` (`ldap::validate_mapper`) with the realm lookups it makes, then its
/// factory's `onCreate` / `onUpdate` (`ldap::mapper_on_save`), on the configuration as it will be stored.
async fn validate_ldap_mapper(
    target: &Realm,
    parent_id: &str,
    provider_id: &str,
    config: &mut Config,
) -> Result<Option<Result<(), Refused>>, Response> {
    let parent = component(target, parent_id)
        .await
        .map_err(|e| server_error(&e))?;
    let parent = parent.as_ref().map(|c| &c.config);
    let groups = crate::store::backend()
        .select("keycloak_group", &[("realm_id", json!(target.id))])
        .await
        .map_err(|e| server_error(&e))?;
    let groups: Vec<(String, String, Option<String>, i64)> = groups
        .iter()
        .map(|g| {
            (
                g.str("id").to_owned(),
                g.str("name").to_owned(),
                g.opt("parent_group")
                    .filter(|p| !p.trim().is_empty())
                    .map(str::to_owned),
                g.value("type").as_i64().unwrap_or(0),
            )
        })
        .collect();
    let group_exists = |path: &str| {
        Some(
            super::groups::find_id_by_path(path, |parent, name| {
                groups
                    .iter()
                    .find(|(_, n, p, t)| n == name && p.as_deref() == parent && *t == 0)
                    .map(|(id, ..)| id.clone())
            })
            .is_some(),
        )
    };
    let role_exists = |name: &str| Some(role_from_string(target, name));
    let realm = ldap::MapperRealm {
        parent: Some(parent),
        role_exists: &role_exists,
        group_exists: &group_exists,
    };
    let refusal = |e| match e {
        ldap::Refusal::Invalid(i) => Refused::Invalid(i),
        ldap::Refusal::IllegalArgument => Refused::BadProvider,
    };
    match ldap::validate_mapper(provider_id, config, &realm) {
        None => Ok(None),
        Some(Err(e)) => Ok(Some(Err(refusal(e)))),
        Some(Ok(())) => {
            // `new UserStorageProviderModel(realm.getComponent(parentId))` of a missing parent: a NullPointerException.
            let Some(parent) = parent else {
                if provider_id != "group-ldap-mapper" {
                    return Ok(Some(Ok(())));
                }
                return Err(server_error(&format!(
                    "java.lang.NullPointerException: no parent component {parent_id}"
                )));
            };
            Ok(Some(
                ldap::mapper_on_save(provider_id, config, parent).map_err(refusal),
            ))
        }
    }
}

/// `KeycloakModelUtils.getRoleFromString` found a role: a client role for the first split at a dot (from the last one,
/// at most 25 tries) whose prefix names a client, else a realm role.
pub(crate) fn role_from_string(realm: &Realm, name: &str) -> bool {
    let mut end = name.len();
    let mut tries = 0;
    while let Some(i) = name[..end].rfind('.') {
        tries += 1;
        if tries > 25 {
            return false;
        }
        if let Some(client) = realm.client_by_client_id(&name[..i]) {
            let role = &name[i + 1..];
            return realm
                .roles
                .values()
                .any(|r| r.client.as_deref() == Some(client.id.as_str()) && r.name == role);
        }
        if i == 0 {
            break;
        }
        end = i;
    }
    realm
        .roles
        .values()
        .any(|r| r.client.is_none() && r.name == name)
}

/// `DeclarativeUserProfileProviderFactory.validateConfiguration`: a non-blank `kc.user.profile.config` is parsed
/// (`UPConfigUtils.parseConfig`) and validated (`UPConfigUtils.validate`); the errors' list text is the message
/// `localizedErrorResponse` formats.
fn validate_user_profile(target: &Realm, config: &Config) -> Result<(), Invalid> {
    let Some(text) =
        keys::get(config, crate::user_profile::CONFIG_KEY).filter(|t| !t.trim().is_empty())
    else {
        return Ok(());
    };
    // `UPConfigUtils.parseConfig`: Jackson's message, through `localizedErrorResponse`'s `MessageFormat`.
    match up_config::read(text) {
        // Content after the root value is not read.
        up_config::Read::Bound { .. } => {}
        up_config::Read::Refused(message) => {
            return Err(localized(&message));
        }
        up_config::Read::NullEntry => {
            return Err(Invalid::Unsupported(
                "UPConfigUtils.validate fails on a null configuration, attribute or group (a NullPointerException \
                 in Keycloak too)"
                    .into(),
            ));
        }
        up_config::Read::Unknown(why) => {
            return Err(Invalid::Unsupported(format!(
                "keyclaw does not know how Jackson reads this user profile configuration: {why}"
            )));
        }
    }
    let Some(parsed) = crate::user_profile::Config::parse(text) else {
        return Err(Invalid::Unsupported(
            "keyclaw does not bind a user profile configuration Jackson reads".into(),
        ));
    };
    let errors = parsed.validation_errors(target);
    if errors.is_empty() {
        return Ok(());
    }
    Err(localized(&format!("[{}]", errors.join(", "))))
}

/// `localizedErrorResponse`'s `MessageFormat.format(message, (Object[]) null)`.
#[derive(Debug, PartialEq, Eq)]
enum Formatted {
    Text(String),
    /// `applyPattern` throws an `IllegalArgumentException`: a server error in Keycloak.
    Refused(String),
    /// An argument with a format type (`{0,number}`), which keyclaw does not format.
    Unknown,
}

/// `MessageFormat.applyPattern` (JDK 21) and `format` without arguments: `''` is a quote, a single quote starts or ends
/// quoted text and is dropped; `{n}` (a non-negative `Integer.parseInt` index, no format type) prints as itself; an
/// argument whose index does not parse, or a pattern ending inside an argument, refuses the pattern, unless a nested
/// `{` is still open there, in which case the text so far is the whole pattern.
fn message_format(pattern: &str) -> Formatted {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::new();
    // Inside an argument: its index, type and modifier segments.
    let mut part = 0;
    let mut segments = [String::new(), String::new(), String::new()];
    let mut quoted = false;
    let mut braces = 0;
    let mut k = 0;
    while k < chars.len() {
        let c = chars[k];
        if part == 0 {
            if c == '\'' {
                if chars.get(k + 1) == Some(&'\'') {
                    out.push('\'');
                    k += 1;
                } else {
                    quoted = !quoted;
                }
            } else if c == '{' && !quoted {
                part = 1;
                segments = [String::new(), String::new(), String::new()];
            } else {
                out.push(c);
            }
        } else if quoted {
            segments[part - 1].push(c);
            if c == '\'' {
                quoted = false;
            }
        } else {
            match c {
                ',' if part < 3 => part += 1,
                '{' => {
                    braces += 1;
                    segments[part - 1].push(c);
                }
                '}' if braces == 0 => {
                    part = 0;
                    let index = &segments[0];
                    let digits = index.strip_prefix(['+', '-']).unwrap_or(index);
                    let Some(n) = (!digits.is_empty()
                        && digits.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| index.parse::<i32>().ok())
                    .flatten() else {
                        return Formatted::Refused(format!("can't parse argument number: {index}"));
                    };
                    if n < 0 {
                        return Formatted::Refused(format!("negative argument number: {n}"));
                    }
                    if !segments[1].is_empty() {
                        return Formatted::Unknown;
                    }
                    let _ = write!(out, "{{{n}}}");
                }
                '}' => {
                    braces -= 1;
                    segments[part - 1].push(c);
                }
                ' ' if part == 2 && segments[1].is_empty() => {}
                '\'' => {
                    quoted = true;
                    segments[part - 1].push(c);
                }
                c => segments[part - 1].push(c),
            }
        }
        k += 1;
    }
    if braces == 0 && part != 0 {
        return Formatted::Refused("Unmatched braces in the pattern.".into());
    }
    Formatted::Text(out)
}

/// A `ComponentValidationException` message as `localizedErrorResponse` answers it.
fn localized(message: &str) -> Invalid {
    match message_format(message) {
        Formatted::Text(m) => Invalid::Message(m),
        Formatted::Refused(why) => Invalid::Unsupported(format!(
            "MessageFormat refuses the validation message {message:?} ({why}; a server error in Keycloak too)"
        )),
        Formatted::Unknown => Invalid::Unsupported(format!(
            "keyclaw does not format the validation message {message:?} as MessageFormat does"
        )),
    }
}

/// `TestComponentImplProviderFactory.validateConfiguration`:
/// `ConfigurationValidationHelper.check(model).checkRequired("required", "Required").checkInt("number", "Number", false)`.
fn validate_test_component(config: &Config) -> Result<(), Invalid> {
    if !keys::contains(config, "required") {
        return Err(Invalid::Message("'Required' is required".into()));
    }
    let number = config
        .iter()
        .find(|(k, _)| k == "number")
        .map(|(_, v)| v.as_slice())
        .unwrap_or_default();
    if number.len() > 1 {
        return Err(Invalid::Message("'Number' should be a single entry".into()));
    }
    if let Some(v) = number.first()
        && parse_int(v).is_none()
    {
        return Err(Invalid::Message("'Number' should be a number".into()));
    }
    Ok(())
}

/// `Integer.parseInt`: an optional sign, then decimal digits, within 32 bits.
fn parse_int(v: &str) -> Option<i32> {
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// A component column [`components`] filters on.
fn column<'a>(c: &'a Component, name: &str) -> Option<&'a str> {
    match name {
        "id" => Some(c.id.as_str()),
        "name" => c.name.as_deref(),
        "provider_id" => c.provider_id.as_deref(),
        "provider_type" => c.provider_type.as_deref(),
        "parent_id" => c.parent_id.as_deref(),
        "sub_type" => c.sub_type.as_deref(),
        other => panic!("components are not filtered on {other}"),
    }
}

/// The realm's components whose columns equal `key` (a null column never matches), with their configuration, in
/// physical order. They come from the realm's model, which every component write refreshes: no round
/// trip. Before, each call selected the matching `COMPONENT` rows and then each one's `COMPONENT_CONFIG` rows (1 + k
/// round trips). Debug builds check the answer against the store.
async fn components(target: &Realm, key: &[(&str, Value)]) -> Result<Vec<Component>, String> {
    let found = matching(&target.components, key);
    #[cfg(debug_assertions)]
    check_against_store(target, key, &found).await?;
    Ok(found)
}

/// The components whose columns equal `key` (a null column never matches), in order.
fn matching(all: &[Component], key: &[(&str, Value)]) -> Vec<Component> {
    all.iter()
        .filter(|c| {
            key.iter()
                .all(|(col, v)| v.as_str().is_some_and(|v| column(c, col) == Some(v)))
        })
        .cloned()
        .collect()
}

/// Debug builds: [`components`] answers what the store holds now (the rows, their order and each configuration's
/// values in stored order), so the suites catch a component write that did not refresh the realm's model.
///
/// A write may land between the request taking its realm and this check (the user storage sync tasks store
/// `lastSync_<MODE>` from the timer), or be between its store commit and its model refresh. So a
/// difference from the request's realm is checked again against the realm's current model, for up to a second; a
/// write that never refreshes the model still differs at the end.
#[cfg(debug_assertions)]
async fn check_against_store(
    target: &Realm,
    key: &[(&str, Value)],
    found: &[Component],
) -> Result<(), String> {
    let mut expected = found.to_vec();
    let mut stored = stored_components(target, key).await?;
    for _ in 0..20 {
        if stored == expected {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let Some(current) = crate::realm::realm_by_id(&target.id) else {
            break;
        };
        expected = matching(&current.components, key);
        stored = stored_components(target, key).await?;
    }
    assert!(
        stored == expected,
        "realm {}: the model's components {key:?} differ from the store's:\nmodel {expected:?}\nstore {stored:?}",
        target.name
    );
    Ok(())
}

/// The realm's stored components whose columns equal `key`, with their configuration, as [`check_against_store`]
/// compares them.
#[cfg(debug_assertions)]
async fn stored_components(
    target: &Realm,
    key: &[(&str, Value)],
) -> Result<Vec<Component>, String> {
    let backend = crate::store::backend();
    let mut full = vec![("realm_id", json!(target.id))];
    full.extend(key.iter().map(|(c, v)| (*c, v.clone())));
    let rows = backend.select("component", &full).await?;
    let mut stored = Vec::new();
    for r in rows.iter() {
        let id = r.str("id").to_owned();
        let mut config = Config::new();
        let mut nulls = Vec::new();
        for c in backend
            .select("component_config", &[("component_id", json!(id))])
            .await?
            .iter()
        {
            let (name, value) = (c.str("name").to_owned(), c.str("value").to_owned());
            let null = c.opt("value").is_none();
            let at = match config.iter_mut().find(|(k, _)| *k == name) {
                Some((_, values)) => {
                    values.push(value);
                    values.len() - 1
                }
                None => {
                    config.push((name.clone(), vec![value]));
                    0
                }
            };
            if null {
                nulls.push((name, at));
            }
        }
        let text = |column: &str| r.opt(column).map(str::to_owned);
        stored.push(Component {
            name: text("name"),
            provider_id: text("provider_id"),
            provider_type: text("provider_type"),
            parent_id: text("parent_id"),
            sub_type: text("sub_type"),
            config,
            nulls,
            id,
        });
    }
    Ok(stored)
}

/// The realm's user storage providers with their configuration.
async fn user_storage(target: &Realm) -> Result<Vec<Component>, String> {
    components(target, &[("provider_type", json!(USER_STORAGE))]).await
}

/// The realm's component with this id, with its configuration.
async fn component(target: &Realm, id: &str) -> Result<Option<Component>, String> {
    Ok(components(target, &[("id", json!(id))])
        .await?
        .into_iter()
        .next())
}

/// The realm's enabled user storage providers as (component id, factory id): what
/// `UserStorageManager.getStorageProviderModel` and `getStorageProviderInstance` (no disabled providers;
/// `CacheableStorageProviderModel.isEnabled`: `enabled` absent or `Boolean.valueOf`) resolve a federation link to.
pub(crate) async fn enabled_user_storage(target: &Realm) -> Result<Vec<(String, String)>, String> {
    Ok(user_storage(target)
        .await?
        .into_iter()
        .filter(storage_enabled)
        .filter_map(|c| Some((c.id, c.provider_id?)))
        .collect())
}

/// An enabled `kerberos` user storage provider, as far as `KerberosFederationProvider` reads its `KerberosConfig`
/// without a KDC.
pub(crate) struct KerberosProvider {
    pub id: String,
    /// `getEditMode() == READ_ONLY` (absent: `UNSYNCED`).
    pub read_only: bool,
    /// `isAllowPasswordAuthentication()` (`Boolean.valueOf`): the provider supports, validates and updates passwords.
    pub allow_password_authentication: bool,
    /// `getKeyTab()`, `getServerPrincipal()`, `getKerberosRealm()`: what the SPNEGO acceptor logs in with.
    pub key_tab: Option<String>,
    pub server_principal: Option<String>,
    pub kerberos_realm: Option<String>,
    /// `isUpdateProfileFirstLogin()` (`Boolean.valueOf`).
    pub update_profile_first_login: bool,
    /// The provider's priority (`UserStorageProviderModel.getPriority`, 0 when absent).
    pub priority: i64,
}

/// The realm's enabled Kerberos user storage providers, in physical order.
pub(crate) async fn enabled_kerberos(target: &Realm) -> Result<Vec<KerberosProvider>, String> {
    let first = |c: &Component, key: &str| {
        c.config
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v.first().cloned())
    };
    Ok(components(
        target,
        &[
            ("provider_type", json!(USER_STORAGE)),
            ("provider_id", json!(KERBEROS)),
        ],
    )
    .await?
    .into_iter()
    .filter(storage_enabled)
    .map(|c| KerberosProvider {
        read_only: first(&c, "editMode").as_deref() == Some("READ_ONLY"),
        allow_password_authentication: first(&c, "allowPasswordAuthentication")
            .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        key_tab: first(&c, "keyTab"),
        server_principal: first(&c, "serverPrincipal"),
        kerberos_realm: first(&c, "kerberosRealm"),
        update_profile_first_login: first(&c, "updateProfileFirstLogin")
            .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        priority: first(&c, "priority")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        id: c.id,
    })
    .collect())
}

/// What `KerberosUsernamePasswordAuthenticator.isUserAvailable(username)` (a lookup) or `validUser(principal, ..)`
/// (a password check) throws without a reachable KDC, as `<exception class>: <message>`: `getKerberosPrincipal`
/// dereferences the name, `KerberosPrincipal` wants exactly one `@` (Java's `split` drops trailing empty parts), the
/// JAAS login refuses empty name components ("Kerberos illegal username"), and anything else cannot locate the KDC.
pub(crate) fn kerberos_failure(username: Option<&str>) -> String {
    let Some(username) = username else {
        return "java.lang.NullPointerException: Cannot invoke \"String.contains(java.lang.CharSequence)\" because \
                \"username\" is null"
            .to_owned();
    };
    let name = if username.contains('@') {
        let mut parts: Vec<&str> = username.split('@').collect();
        while parts.last().is_some_and(|p| p.is_empty()) {
            parts.pop();
        }
        if parts.len() != 2 {
            return format!(
                "java.lang.IllegalArgumentException: Kerberos principal '{username}' not valid"
            );
        }
        parts[0]
    } else {
        username
    };
    if name.is_empty() || name.split('/').any(str::is_empty) {
        "org.keycloak.models.ModelException: Kerberos illegal username".to_owned()
    } else {
        "org.keycloak.models.ModelException: Kerberos unreachable".to_owned()
    }
}

/// `CacheableStorageProviderModel.isEnabled`: `enabled` absent or `Boolean.valueOf`.
fn storage_enabled(c: &Component) -> bool {
    c.config
        .iter()
        .find(|(k, _)| k == "enabled")
        .and_then(|(_, v)| v.first())
        .is_none_or(|v| v.eq_ignore_ascii_case("true"))
}

/// The component ids of the realm's disabled user storage providers: `UserStorageManager.validateFederatedUser`
/// answers their users as `ReadOnlyUserModelDelegate(user, false)`.
pub(crate) async fn disabled_user_storage(target: &Realm) -> Result<Vec<String>, String> {
    Ok(user_storage(target)
        .await?
        .into_iter()
        .filter(|c| !storage_enabled(c))
        .map(|c| c.id)
        .collect())
}

fn optional(name: &str, v: &Option<String>) -> Option<String> {
    v.as_ref().map(|v| format!("\"{name}\":{}", json_string(v)))
}

/// `StripSecretsUtils.stripComponentConfigMap`: properties the factory does not declare are dropped, secret ones
/// masked unless they are vault references.
fn strip(
    config: &[(String, Vec<Option<String>>)],
    properties: &[Property],
) -> Vec<(String, Vec<Option<String>>)> {
    config
        .iter()
        .filter_map(|(k, values)| {
            let p = properties.iter().find(|p| p.name == k)?;
            if !p.secret {
                return Some((k.clone(), values.clone()));
            }
            let masked = if values.is_empty() {
                vec![Some(SECRET_VALUE.to_owned())]
            } else {
                values
                    .iter()
                    .map(|v| {
                        v.as_ref().map(|v| {
                            if is_vault(v) {
                                v.clone()
                            } else {
                                SECRET_VALUE.to_owned()
                            }
                        })
                    })
                    .collect()
            };
            Some((k.clone(), masked))
        })
        .collect()
}

/// `ComponentRepresentation.SECRET_VALUE`.
const SECRET_VALUE: &str = "**********";

/// `StripSecretsUtils.VAULT_VALUE`: `^\$\{vault\.(.+?)}$`.
fn is_vault(v: &str) -> bool {
    v.strip_prefix("${vault.")
        .and_then(|r| r.strip_suffix('}'))
        .is_some_and(|inner| !inner.is_empty())
}

/// A component's configuration with its null values (`Component::nulls`) restored.
fn some_values(c: &Component) -> Vec<(String, Vec<Option<String>>)> {
    c.config
        .iter()
        .map(|(k, v)| {
            let values = v
                .iter()
                .enumerate()
                .map(|(i, value)| {
                    let null = c.nulls.iter().any(|(n, at)| n == k && *at == i);
                    (!null).then(|| value.clone())
                })
                .collect();
            (k.clone(), values)
        })
        .collect()
}

fn optional_config_json(config: &[(String, Vec<Option<String>>)]) -> String {
    let items: Vec<String> = config
        .iter()
        .map(|(k, values)| {
            let vs: Vec<String> = values
                .iter()
                .map(|v| v.as_deref().map_or_else(|| "null".to_owned(), json_string))
                .collect();
            format!("{}:[{}]", json_string(k), vs.join(","))
        })
        .collect();
    format!("{{{}}}", items.join(","))
}

/// `ModelToRepresentation.toRepresentation(session, component, false)`; `None` when keyclaw does not know the
/// component's factory (Keycloak's `getComponentConfigProperties` would find it).
fn representation(c: &Component) -> Option<String> {
    let properties = config_properties(c.provider_type.as_deref()?, c.provider_id.as_deref()?)?;
    Some(represent(c, strip(&some_values(c), properties)))
}

/// `ModelToRepresentation.toRepresentationWithoutConfig`, which `ComponentResource.getComponents` falls back on when
/// `toRepresentation` throws (no factory behind the component, `BrokenUserStorageTest`): the config as stored.
fn representation_as_stored(c: &Component) -> String {
    represent(c, some_values(c))
}

fn represent(c: &Component, config: Vec<(String, Vec<Option<String>>)>) -> String {
    let parts: Vec<String> = [
        Some(format!("\"id\":{}", json_string(&c.id))),
        optional("name", &c.name),
        optional("providerId", &c.provider_id),
        optional("providerType", &c.provider_type),
        optional("parentId", &c.parent_id),
        optional("subType", &c.sub_type),
        Some(format!("\"config\":{}", optional_config_json(&config))),
    ]
    .into_iter()
    .flatten()
    .collect();
    format!("{{{}}}", parts.join(","))
}

/// `ModelToRepresentation.toRepresentation(session, component, true)`: a stored component with its whole configuration,
/// secrets included (what the run-on-server provider's `RunHelpers.internalComponent` fetches, `crate::providers`);
/// `None` when the realm has no component with this id.
pub async fn internal_representation(target: &Realm, id: &str) -> Result<Option<String>, String> {
    let Some(c) = component(target, id).await? else {
        return Ok(None);
    };
    let parts: Vec<String> = [
        Some(format!("\"id\":{}", json_string(&c.id))),
        optional("name", &c.name),
        optional("providerId", &c.provider_id),
        optional("providerType", &c.provider_type),
        optional("parentId", &c.parent_id),
        optional("subType", &c.sub_type),
        Some(format!(
            "\"config\":{}",
            optional_config_json(&some_values(&c))
        )),
    ]
    .into_iter()
    .flatten()
    .collect();
    Ok(Some(format!("{{{}}}", parts.join(","))))
}

fn unknown_component(c: &Component) -> Response {
    super::warn(&format!(
        "keyclaw does not know the component provider {} of type {}",
        c.provider_id.as_deref().unwrap_or("null"),
        c.provider_type.as_deref().unwrap_or("null")
    ));
    error(None, 500, SERVER_ERROR)
}

/// Everything under `/admin/realms/{realm}/components`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/')
            .map(crate::realm::http::percent_decode)
            .collect()
    };
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let p = auth.on(target);
    match (segs.as_slice(), method) {
        ([], "GET") => {
            if let Err(r) = p.require(p.can_view_realm()) {
                return r;
            }
            list(request, target).await
        }
        ([], "POST") => create(request, auth, target).await,
        ([id], "GET") => {
            if let Err(r) = p.require(p.can_view_realm()) {
                return r;
            }
            match find(target, id).await {
                Err(r) => r,
                Ok(c) => match representation(&c) {
                    Some(body) => entity(Some(target), body),
                    None => unknown_component(&c),
                },
            }
        }
        ([id], "PUT") => update(request, auth, target, id).await,
        ([id], "DELETE") => delete(request, auth, target, id).await,
        ([id, "sub-component-types"], "GET") => {
            if let Err(r) = p.require(p.can_view_realm()) {
                return r;
            }
            let parent = match find_or(target, id, "Could not find parent component").await {
                Ok(c) => c,
                Err(r) => return r,
            };
            // An empty `type=` binds as null too (oracle).
            let Some(subtype) =
                super::realms::query_param(request, "type").filter(|t| !t.is_empty())
            else {
                return error(Some(target), 400, r#"{"error":"must specify a subtype"}"#);
            };
            sub_component_types(target, &parent, &subtype)
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// `getSubcomponentConfig`: the `ComponentTypeRepresentation` of every factory of the type. The factories' order is
/// the provider registry's (a hash map's) in Keycloak, by id here. LDAP mappers describe themselves after
/// their parent's configuration (`SubComponentFactory`).
fn sub_component_types(target: &Realm, parent: &Component, subtype: &str) -> Response {
    let Some(found) = factories_of(subtype) else {
        // Any other class `Class.forName` loads (and initialises) has no factories: `[]`. A name it does not load is a
        // wrapped `ClassNotFoundException` (or a linkage or initialisation error): a server error.
        return match class_path::for_name(subtype) {
            class_path::Load::Initialised => entity(Some(target), "[]".to_owned()),
            class_path::Load::Fails => server_error(&format!(
                "java.lang.RuntimeException: java.lang.ClassNotFoundException: {subtype}"
            )),
        };
    };
    let mut items = Vec::new();
    for f in found {
        if subtype != LDAP_MAPPER {
            items.push(f.rep.to_text());
            continue;
        }
        match ldap::mapper_type(&f.rep, &parent.config) {
            Ok(rep) => items.push(rep.to_text()),
            Err(()) => {
                return server_error(&format!(
                    "java.lang.IllegalArgumentException: No enum constant \
                     org.keycloak.storage.UserStorageProvider.EditMode.{}",
                    keys::get(&parent.config, "editMode").unwrap_or_default()
                ));
            }
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

async fn find(target: &Realm, id: &str) -> Result<Component, Response> {
    find_or(target, id, "Could not find component").await
}

async fn find_or(target: &Realm, id: &str, message: &str) -> Result<Component, Response> {
    let found = component(target, id).await.map_err(|e| server_error(&e))?;
    found.ok_or_else(|| {
        error(
            Some(target),
            404,
            format!("{{\"error\":{}}}", json_string(message)),
        )
    })
}

/// `GET components?parent&type&name`.
async fn list(request: &Request, target: &Realm) -> Response {
    let parent = super::realms::query_param(request, "parent");
    let kind = super::realms::query_param(request, "type");
    let name = super::realms::query_param(request, "name");
    // `getComponentsStream()` / `(parent)` / `(realmId, type)` / `(parent, type)`.
    let parent = match (&parent, &kind) {
        (None, None) => None,
        (None, Some(_)) => Some(target.id.clone()),
        (Some(p), _) => Some(p.clone()),
    };
    let key: Vec<(&str, Value)> = [
        ("parent_id", parent),
        ("provider_type", kind),
        ("name", name),
    ]
    .into_iter()
    .filter_map(|(c, v)| Some((c, json!(v?))))
    .collect();
    let all = match components(target, &key).await {
        Ok(c) => c,
        Err(e) => return server_error(&e),
    };
    let mut items = Vec::new();
    for c in &all {
        items.push(representation(c).unwrap_or_else(|| representation_as_stored(c)));
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// A bound `ComponentRepresentation`; `Ok(None)` for an empty or `null` body.
fn bind(request: &Request) -> Result<Option<Json>, Response> {
    match crate::json::bind(&request.body, &COMPONENT_REP) {
        Ok(root) => Ok(Some(root)),
        Err((BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

fn member<'a>(rep: &'a Json, name: &str) -> Option<&'a Json> {
    rep.members()?
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

fn text(rep: &Json, name: &str) -> Option<String> {
    match member(rep, name)? {
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.clone()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The representation's `config` as bound: `(key, values)` with `null` lists left out, `null` values as `None`.
fn rep_config(rep: &Json) -> Vec<(String, Option<Vec<Option<String>>>)> {
    let Some(Json::Object(members)) = member(rep, "config") else {
        return Vec::new();
    };
    // A `HashMap`: a repeated key keeps its last value.
    let mut out: Vec<(String, Option<Vec<Option<String>>>)> = Vec::new();
    for (k, v) in members {
        let values = match v {
            Json::Array(items) => Some(
                items
                    .iter()
                    .map(|i| match i {
                        Json::Null => None,
                        Json::String(s) => Some(s.clone()),
                        other => Some(other.to_text()),
                    })
                    .collect(),
            ),
            _ => None,
        };
        match out.iter_mut().find(|(n, _)| n == k) {
            Some((_, slot)) => *slot = values,
            None => out.push((k.clone(), values)),
        }
    }
    out
}

fn blank(v: &Option<String>) -> bool {
    v.as_ref().is_none_or(|v| v.trim().is_empty())
}

/// The admin event's representation of a create: the request's `ComponentRepresentation` as
/// `RepresentationToModel.toModel` left it (blank values removed from each list in place), then stripped.
fn event_representation(rep: &Json, properties: &[Property]) -> String {
    let config = rep_config(rep)
        .into_iter()
        .map(|(k, v)| (k, v.map(|v| v.into_iter().filter(|v| !blank(v)).collect())))
        .collect();
    stripped_event(rep, config, properties)
}

/// The admin event's representation of an update: as `RepresentationToModel.updateComponent` left the request's
/// lists (for the keys the stored component's factory declares, a list whose first value is not blank loses its blank
/// and masked values in place; the others stay as sent), then stripped with the factory the representation names.
fn update_event_representation(
    rep: &Json,
    model_properties: &[Property],
    properties: &[Property],
) -> String {
    let config = rep_config(rep)
        .into_iter()
        .map(|(k, v)| {
            let Some(v) = v else {
                return (k, None);
            };
            let declared = model_properties.iter().any(|p| p.name == k);
            if !declared || v.first().is_none_or(blank) {
                return (k, Some(v));
            }
            let kept = v
                .into_iter()
                .filter(|v| !blank(v) && v.as_deref() != Some(SECRET_VALUE))
                .collect();
            (k, Some(kept))
        })
        .collect();
    stripped_event(rep, config, properties)
}

/// A request representation with its `config` (a `null` list as `None`) stripped as `StripSecretsUtils.stripComponent`
/// does: undeclared keys dropped, secret lists masked. A `null` list does not appear in the stored event (oracle-checked
/// in `tests/postgres_admin.rs`).
fn stripped_event(
    rep: &Json,
    config: Vec<(String, Option<Vec<Option<String>>>)>,
    properties: &[Property],
) -> String {
    let has_config = matches!(member(rep, "config"), Some(Json::Object(_)));
    let config: String = {
        let items: Vec<String> = config
            .into_iter()
            .filter_map(|(k, v)| {
                let stripped = strip(&[(k, v?)], properties);
                let json = optional_config_json(&stripped);
                (json.len() > 2).then(|| json[1..json.len() - 1].to_owned())
            })
            .collect();
        format!("{{{}}}", items.join(","))
    };
    let parts: Vec<String> = [
        optional("id", &text(rep, "id")),
        optional("name", &text(rep, "name")),
        optional("providerId", &text(rep, "providerId")),
        optional("providerType", &text(rep, "providerType")),
        optional("parentId", &text(rep, "parentId")),
        optional("subType", &text(rep, "subType")),
        has_config.then(|| format!("\"config\":{config}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    format!("{{{}}}", parts.join(","))
}

fn invalid_provider(target: &Realm) -> Response {
    error(
        Some(target),
        400,
        r#"{"error":"Invalid provider type or no such provider"}"#,
    )
}

/// `localizedErrorResponse`: a `ComponentValidationException` as `{"errorMessage": ...}` 400; an unsupported
/// configuration as a server error; an `IllegalArgumentException` as an invalid provider.
fn refused(target: &Realm, e: Refused) -> Response {
    match e {
        // A lone surrogate (a user profile attribute's name) is written as Jackson's escape.
        Refused::Invalid(Invalid::Message(m))
            if m.chars()
                .any(|c| crate::user_profile::lone_surrogate(c).is_some()) =>
        {
            error(
                Some(target),
                400,
                format!(
                    r#"{{"errorMessage":{}}}"#,
                    crate::user_profile::json_string(&m)
                ),
            )
        }
        Refused::Invalid(Invalid::Message(m)) => error_message_in(Some(target), 400, &m),
        Refused::Invalid(Invalid::Unsupported(m)) => {
            super::warn(&m);
            error(None, 500, SERVER_ERROR)
        }
        Refused::BadProvider => invalid_provider(target),
    }
}

/// `AuthenticationExecutionModel.Requirement` stable indexes.
const ALTERNATIVE: i64 = 2;
const DISABLED: i64 = 3;

/// `CredentialHelper.setOrReplaceAuthenticationRequirement(session, realm, "kerberos", to, from)`: every execution of
/// the realm whose authenticator's reference category is `kerberos` (of the built-in factories, `auth-spnego`'s) and
/// whose requirement is `from` (any when `None`) switched to `to`.
async fn kerberos_switch(target: &Realm, to: i64, from: Option<i64>) -> Result<Vec<Write>, String> {
    let rows = crate::store::backend()
        .select(
            "authentication_execution",
            &[("realm_id", json!(target.id))],
        )
        .await?
        .0;
    let column = |r: &[Value], c: &str| {
        rows.columns
            .iter()
            .position(|n| n == c)
            .map(|i| r[i].clone())
    };
    Ok(rows
        .rows
        .iter()
        .filter(|r| {
            column(r, "authenticator")
                .and_then(|v| v.as_str().map(str::to_owned))
                .as_deref()
                == Some("auth-spnego")
        })
        .filter(|r| {
            from.is_none_or(|f| column(r, "requirement").and_then(|v| v.as_i64()) == Some(f))
        })
        .filter_map(|r| column(r, "id"))
        .map(|id| Write::Update {
            table: "authentication_execution",
            key: vec![("id", id)],
            set: vec![("requirement", json!(to))],
        })
        .collect())
}

fn is_ldap(provider_type: &str, provider_id: &str) -> bool {
    provider_type == USER_STORAGE && provider_id == ldap::PROVIDER_ID
}

fn is_kerberos(provider_type: &str, provider_id: &str) -> bool {
    provider_type == USER_STORAGE && provider_id == KERBEROS
}

/// The rows of a mapper `onCreate` adds under an LDAP provider.
fn ldap_mapper_rows(target: &Realm, parent: &str, m: &ldap::Mapper) -> Vec<Write> {
    let id = crate::crypto::uuid_v4();
    let mut writes = vec![Write::Insert {
        table: "component",
        values: vec![
            ("id", json!(id)),
            ("name", json!(m.name)),
            ("parent_id", json!(parent)),
            ("provider_id", json!(m.provider_id)),
            ("provider_type", json!(ldap::MAPPER_TYPE)),
            ("realm_id", json!(target.id)),
            ("sub_type", Value::Null),
        ],
    }];
    writes.extend(config_rows(&id, &m.config));
    writes
}

/// The rows of a component: its `COMPONENT` row and one `COMPONENT_CONFIG` row per value (`RealmAdapter.setConfig`).
fn config_rows(id: &str, config: &Config) -> Vec<Write> {
    config
        .iter()
        .flat_map(|(k, values)| {
            values.iter().map(move |v| Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!(k)),
                    ("value", json!(v)),
                ],
            })
        })
        .collect()
}

fn opt_json(v: &Option<String>) -> Value {
    v.clone().map_or(Value::Null, Value::String)
}

/// `POST components`.
async fn create(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let rep = match bind(request) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return super::uncaught_null(
                None,
                "org.keycloak.representations.idm.ComponentRepresentation.getId()",
                "rep",
            );
        }
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    // `RepresentationToModel.toModel`: blank values dropped, keys left without values dropped.
    let mut config: Config = rep_config(&rep)
        .into_iter()
        .filter_map(|(k, v)| {
            let values: Vec<String> = v?.into_iter().filter(|v| !blank(v)).flatten().collect();
            (!values.is_empty()).then_some((k, values))
        })
        .collect();
    let provider_type = text(&rep, "providerType");
    let provider_id = text(&rep, "providerId");
    // `ComponentUtil.getComponentFactory`: an unknown type or id is an `IllegalArgumentException`.
    let (Some(provider_type), Some(provider_id)) = (provider_type, provider_id) else {
        return invalid_provider(target);
    };
    if not_a_component_factory(&provider_type, &provider_id) {
        return server_error(&format!(
            "java.lang.ClassCastException: the {provider_id} factory of {provider_type} is no \
             org.keycloak.component.ComponentFactory"
        ));
    }
    let Some(properties) = config_properties(&provider_type, &provider_id) else {
        super::warn(&format!(
            "keyclaw does not know the component provider {provider_id} of type {provider_type}"
        ));
        return invalid_provider(target);
    };
    // `if (model.getParentId() == null) model.setParentId(realm.getId())`.
    let parent_id = text(&rep, "parentId").unwrap_or_else(|| target.id.clone());
    let outcome = if provider_type == LDAP_MAPPER {
        match validate_ldap_mapper(target, &parent_id, &provider_id, &mut config).await {
            Ok(o) => o,
            Err(r) => return r,
        }
    } else {
        validate(&provider_type, &provider_id, target, &mut config)
    };
    match outcome {
        None => {
            super::warn(&format!(
                "keyclaw does not create {provider_type} components ({provider_id}) yet"
            ));
            return error(None, 500, SERVER_ERROR);
        }
        Some(Err(e)) => return refused(target, e),
        Some(Ok(())) => {}
    }
    let ldap = is_ldap(&provider_type, &provider_id);
    // `LDAPStorageProviderFactory.validateConfiguration` gives a new LDAP provider a short id.
    let id = text(&rep, "id").unwrap_or_else(|| {
        if ldap {
            ldap::short_id()
        } else {
            crate::crypto::uuid_v4()
        }
    });
    // `onCreate`: an LDAP provider's default mappers, and its configuration completed.
    let mappers = if ldap {
        ldap::on_create(&mut config)
    } else {
        Vec::new()
    };
    let mut writes = vec![Write::Insert {
        table: "component",
        values: vec![
            ("id", json!(id)),
            ("name", opt_json(&text(&rep, "name"))),
            ("parent_id", json!(parent_id)),
            ("provider_id", json!(provider_id)),
            ("provider_type", json!(provider_type)),
            ("realm_id", json!(target.id)),
            ("sub_type", opt_json(&text(&rep, "subType"))),
        ],
    }];
    writes.extend(config_rows(&id, &config));
    for m in &mappers {
        writes.extend(ldap_mapper_rows(target, &id, m));
    }
    // `onCreate`: an LDAP provider with Kerberos authentication, or a Kerberos provider, switches the realm's disabled
    // kerberos executions to alternative.
    if (ldap && ldap::kerberos(&config)) || is_kerberos(&provider_type, &provider_id) {
        match kerberos_switch(target, ALTERNATIVE, Some(DISABLED)).await {
            Ok(w) => writes.extend(w),
            Err(e) => return server_error(&e),
        }
    }
    let path = format!("{}/{}", relative_path(request, target), id);
    let ev = event(request, auth, target, "COMPONENT", Operation::Create, &path)
        .representation(event_representation(&rep, properties));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    // `UserStorageManager.onCreate`: `StoreSyncEvent` once the component is committed.
    if provider_type == USER_STORAGE {
        let model = sync_model(&Component {
            id: id.clone(),
            name: text(&rep, "name"),
            provider_id: Some(provider_id.clone()),
            provider_type: Some(provider_type.clone()),
            parent_id: Some(parent_id.clone()),
            sub_type: text(&rep, "subType"),
            config: config.clone(),
            nulls: Vec::new(),
        });
        user_storage_sync::fire(&model, false).await;
    }
    evict_mapped_users(&provider_type, Some(&parent_id));
    let location = super::location::below(request, &id);
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

/// A configuration as a `MultivaluedHashMap<String, String>` built in code holds it: a value may be null.
pub(crate) type NullableConfig = Vec<(String, Vec<Option<String>>)>;

/// `realm.addComponentModel` of an `ldap` `UserStorageProviderModel` built in code (the old suite's
/// `TestLDAPResource.createLDAPProvider`): `validateConfiguration` (which gives it a short id), the rows with the
/// configuration as given (a null value is a `COMPONENT_CONFIG` row with a null `VALUE`, as `RealmAdapter.setConfig`
/// persists it), then `onCreate` (the default mappers, the default `krbPrincipalAttribute`, the realm's kerberos
/// executions). No admin event: no admin resource is involved. `Err` is the uncaught exception's text.
pub(crate) async fn add_ldap_provider(
    target: &Realm,
    name: &str,
    mut config: NullableConfig,
) -> Result<String, String> {
    // What `getFirst` reads: a key whose values are all null reads as absent.
    let readable = |config: &NullableConfig| -> Config {
        config
            .iter()
            .filter_map(|(k, v)| {
                let values: Vec<String> = v.iter().flatten().cloned().collect();
                (!values.is_empty()).then(|| (k.clone(), values))
            })
            .collect()
    };
    let mut view = readable(&config);
    if let Err(e) = ldap::validate(&view) {
        return Err(match e {
            ldap::Refusal::Invalid(Invalid::Message(m)) => {
                format!("org.keycloak.component.ComponentValidationException: {m}")
            }
            ldap::Refusal::Invalid(Invalid::Unsupported(m)) => m,
            ldap::Refusal::IllegalArgument => "java.lang.IllegalArgumentException".to_owned(),
        });
    }
    let id = ldap::short_id();
    let mappers = ldap::on_create(&mut view);
    // `onCreate` writes back only what it set (`putSingle`).
    for (k, values) in &view {
        let current: Vec<String> = config
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.iter().flatten().cloned().collect())
            .unwrap_or_default();
        if &current != values {
            let set: Vec<Option<String>> = values.iter().cloned().map(Some).collect();
            match config.iter_mut().find(|(n, _)| n == k) {
                Some((_, slot)) => *slot = set,
                None => config.push((k.clone(), set)),
            }
        }
    }
    let mut writes = vec![Write::Insert {
        table: "component",
        values: vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("parent_id", json!(target.id)),
            ("provider_id", json!(ldap::PROVIDER_ID)),
            ("provider_type", json!(USER_STORAGE)),
            ("realm_id", json!(target.id)),
            ("sub_type", Value::Null),
        ],
    }];
    for (k, values) in &config {
        for v in values {
            writes.push(Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!(k)),
                    ("value", opt_json(v)),
                ],
            });
        }
    }
    for m in &mappers {
        writes.extend(ldap_mapper_rows(target, &id, m));
    }
    if ldap::kerberos(&view) {
        writes.extend(kerberos_switch(target, ALTERNATIVE, Some(DISABLED)).await?);
    }
    if commit(target, writes, None).await.is_err() {
        return Err(
            "org.keycloak.models.ModelException: the component could not be stored".to_owned(),
        );
    }
    Ok(id)
}

/// `PUT components/{id}`: `RepresentationToModel.updateComponent(session, rep, model, false)`, then
/// `RealmAdapter.updateComponent` (validation, the row, the configuration rewritten).
async fn update(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    let rep = match bind(request) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return super::uncaught_null(
                None,
                "org.keycloak.representations.idm.ComponentRepresentation.getName()",
                "rep",
            );
        }
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let mut c = match find(target, id).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let old_config = c.config.clone();
    let previous = sync_model(&c);
    for (field, slot) in [
        ("name", &mut c.name),
        ("parentId", &mut c.parent_id),
        ("providerType", &mut c.provider_type),
        ("providerId", &mut c.provider_id),
        ("subType", &mut c.sub_type),
    ] {
        if let Some(v) = text(&rep, field) {
            *slot = Some(v);
        }
    }
    let (Some(provider_type), Some(provider_id)) = (c.provider_type.clone(), c.provider_id.clone())
    else {
        return unknown_component(&c);
    };
    let Some(properties) = config_properties(&provider_type, &provider_id) else {
        // `getComponentConfigProperties` wraps the factory lookup failure in a `RuntimeException`.
        return unknown_component(&c);
    };
    for (k, values) in rep_config(&rep) {
        if !properties.iter().any(|p| p.name == k) {
            continue;
        }
        let values = values.unwrap_or_default();
        if values.first().is_none_or(blank) {
            c.config.retain(|(n, _)| *n != k);
            continue;
        }
        let kept: Vec<String> = values
            .into_iter()
            .filter(|v| !blank(v) && v.as_deref() != Some(SECRET_VALUE))
            .flatten()
            .collect();
        if !kept.is_empty() {
            match c.config.iter_mut().find(|(n, _)| *n == k) {
                Some((_, slot)) => *slot = kept,
                None => c.config.push((k, kept)),
            }
        }
    }
    // `AdminEventBuilder.representation` strips the request's representation with the factory its own
    // `providerType`/`providerId` name; a missing or unknown one is a wrapped `RuntimeException`, a server error.
    let Some(event_properties) = text(&rep, "providerType")
        .zip(text(&rep, "providerId"))
        .and_then(|(t, i)| config_properties(&t, &i))
    else {
        super::warn("the component representation names no known providerType and providerId");
        return error(None, 500, SERVER_ERROR);
    };
    let outcome = if provider_type == LDAP_MAPPER {
        let parent_id = c.parent_id.clone().unwrap_or_default();
        match validate_ldap_mapper(target, &parent_id, &provider_id, &mut c.config).await {
            Ok(o) => o,
            Err(r) => return r,
        }
    } else {
        validate(&provider_type, &provider_id, target, &mut c.config)
    };
    match outcome {
        None => {
            super::warn(&format!(
                "keyclaw does not update {provider_type} components ({provider_id}) yet"
            ));
            return error(None, 500, SERVER_ERROR);
        }
        Some(Err(e)) => return refused(target, e),
        Some(Ok(())) => {}
    }
    let ldap = is_ldap(&provider_type, &provider_id);
    // `onUpdate`: Kerberos authentication switched on or off switches the realm's kerberos executions.
    // A Kerberos provider's `onUpdate` switches them to alternative on every update.
    let switch = match (ldap::kerberos(&old_config), ldap::kerberos(&c.config)) {
        _ if is_kerberos(&provider_type, &provider_id) => Some((ALTERNATIVE, DISABLED)),
        (false, true) if ldap => Some((ALTERNATIVE, DISABLED)),
        (true, false) if ldap => Some((DISABLED, ALTERNATIVE)),
        _ => None,
    };
    let mut pre_remove = Vec::new();
    if let Some((to, from)) = switch {
        match kerberos_switch(target, to, Some(from)).await {
            Ok(w) => pre_remove = w,
            Err(e) => return server_error(&e),
        }
    }
    // `onUpdate`: a changed username LDAP attribute goes to the provider's `username` mapper.
    let mut username_mapper = None;
    if ldap && let Some(attribute) = ldap::username_change(&old_config, &c.config) {
        let key = [
            ("parent_id", json!(c.id)),
            ("provider_type", json!(ldap::MAPPER_TYPE)),
            ("name", json!("username")),
        ];
        let all = match components(target, &key).await {
            Ok(all) => all,
            Err(e) => return server_error(&e),
        };
        username_mapper = all.into_iter().next().map(|mut m| {
            keys::put(&mut m.config, "ldap.attribute", attribute);
            m
        });
    }
    let mut writes = vec![
        Write::Delete {
            table: "component_config",
            key: vec![("component_id", json!(c.id))],
        },
        Write::Update {
            table: "component",
            key: vec![("id", json!(c.id))],
            set: vec![
                ("name", opt_json(&c.name)),
                ("provider_id", opt_json(&c.provider_id)),
                ("provider_type", opt_json(&c.provider_type)),
                ("parent_id", opt_json(&c.parent_id)),
                ("sub_type", opt_json(&c.sub_type)),
            ],
        },
    ];
    writes.extend(config_rows(&c.id, &c.config));
    writes.extend(pre_remove);
    if let Some(m) = &username_mapper {
        writes.push(Write::Delete {
            table: "component_config",
            key: vec![("component_id", json!(m.id))],
        });
        writes.extend(config_rows(&m.id, &m.config));
    }
    let ev = event(
        request,
        auth,
        target,
        "COMPONENT",
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(update_event_representation(
        &rep,
        properties,
        event_properties,
    ));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    // `UserStorageManager.onUpdate`: `StoreSyncEvent` when the sync settings changed.
    if provider_type == USER_STORAGE {
        crate::ldap::session::evict_link(&c.id);
        let actual = sync_model(&c);
        if user_storage_sync::sync_settings_updated(&previous, &actual) {
            user_storage_sync::fire(&actual, false).await;
        }
    }
    evict_mapped_users(&provider_type, c.parent_id.as_deref());
    super::no_content(request, Some(target))
}

/// `UserStorageManager.preRemove` of a user storage provider: `JpaUserProvider.removeImportedUsers` (the bulk deletes
/// of the users the provider imported and of their role mappings, required actions, identity provider links,
/// credentials, attributes, group memberships and consents; no `UserRemovedEvent`, so sessions and the rest stay) and
/// `JpaUserFederatedStorageProvider.preRemove` (the federated storage rows of the provider).
async fn user_storage_pre_remove(target: &Realm, provider: &str) -> Result<Vec<Write>, String> {
    let backend = crate::store::backend();
    let fed_consents: Vec<String> = backend
        .select(
            "fed_user_consent",
            &[("storage_provider_id", json!(provider))],
        )
        .await?
        .iter()
        .map(|r| r.str("id").to_owned())
        .collect();
    let by_provider = |table: &'static str| Write::Delete {
        table,
        key: vec![("storage_provider_id", json!(provider))],
    };
    let mut writes = super::user_storage::remove_imported_writes(target, provider).await?;
    writes.extend([
        by_provider("broker_link"),
        by_provider("fed_user_attribute"),
        Write::DeleteIn {
            table: "fed_user_consent_cl_scope",
            column: "user_consent_id",
            values: fed_consents,
        },
        by_provider("fed_user_consent"),
        by_provider("fed_user_credential"),
        by_provider("fed_user_group_membership"),
        by_provider("fed_user_required_action"),
        by_provider("fed_user_role_mapping"),
        by_provider("federated_user"),
    ]);
    Ok(writes)
}

/// The component as `UserStorageProviderModel` reads it.
fn sync_model(c: &Component) -> user_storage_sync::ProviderModel {
    user_storage_sync::ProviderModel {
        id: c.id.clone(),
        name: c.name.clone().unwrap_or_default(),
        parent_id: c.parent_id.clone().unwrap_or_default(),
        provider_id: c.provider_id.clone().unwrap_or_default(),
        config: c.config.clone(),
    }
}

/// `DELETE components/{id}`: `RealmAdapter.removeComponent` (the component and its children, with their
/// configuration).
async fn delete(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let c = match component(target, id).await {
        Ok(Some(c)) => c,
        Ok(None) => return error(Some(target), 404, r#"{"error":"Could not find component"}"#),
        Err(e) => return server_error(&e),
    };
    let mut pre_remove = Vec::new();
    if c.provider_type.as_deref() == Some(USER_STORAGE) {
        // `LDAPStorageProviderFactory.preRemove` (with Kerberos authentication) and
        // `KerberosFederationProviderFactory.preRemove`: the realm's kerberos executions disabled.
        let provider_id = c.provider_id.as_deref().unwrap_or_default();
        if (is_ldap(USER_STORAGE, provider_id) && ldap::kerberos(&c.config))
            || is_kerberos(USER_STORAGE, provider_id)
        {
            match kerberos_switch(target, DISABLED, None).await {
                Ok(w) => pre_remove = w,
                Err(e) => return server_error(&e),
            }
        }
        match user_storage_pre_remove(target, &c.id).await {
            Ok(w) => pre_remove.extend(w),
            Err(e) => return server_error(&e),
        }
        // `UserStorageManager.preRemove`: `StoreSyncEvent` with `removed`, the provider's sync tasks cancelled.
        user_storage_sync::fire(&sync_model(&c), true).await;
    }
    let children = match components(target, &[("parent_id", json!(c.id))]).await {
        Ok(rows) => rows,
        Err(e) => return server_error(&e),
    };
    let mut removed: Vec<String> = children.into_iter().map(|x| x.id).collect();
    removed.push(c.id.clone());
    let mut writes = pre_remove;
    writes.extend([
        Write::DeleteIn {
            table: "component_config",
            column: "component_id",
            values: removed.clone(),
        },
        Write::DeleteIn {
            table: "component",
            column: "id",
            values: removed,
        },
    ]);
    let ev = event(
        request,
        auth,
        target,
        "COMPONENT",
        Operation::Delete,
        &relative_path(request, target),
    );
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    evict_mapped_users(
        c.provider_type.as_deref().unwrap_or_default(),
        c.parent_id.as_deref(),
    );
    super::no_content(request, Some(target))
}

/// A mapper created, updated or removed under an `ldap` provider: the users the provider has cached are loaded and
/// proxied again by their next read, as the oracle's cached users show the mapper's `proxy` (or lack of it) at once.
fn evict_mapped_users(provider_type: &str, parent_id: Option<&str>) {
    if provider_type == LDAP_MAPPER
        && let Some(parent) = parent_id
    {
        crate::ldap::session::evict_link(parent);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stripping_masks_secrets_and_drops_undeclared_keys() {
        let props = keys::properties("rsa").unwrap();
        let config = vec![
            ("privateKey".to_owned(), vec![Some("MII...".to_owned())]),
            ("kid".to_owned(), vec![Some("k".to_owned())]),
            ("priority".to_owned(), vec![Some("5".to_owned())]),
        ];
        assert_eq!(
            optional_config_json(&strip(&config, props)),
            r#"{"privateKey":["**********"],"priority":["5"]}"#
        );
        let vault = vec![(
            "keystorePassword".to_owned(),
            vec![Some("${vault.pw}".to_owned())],
        )];
        assert_eq!(
            optional_config_json(&strip(&vault, keys::properties("java-keystore").unwrap())),
            r#"{"keystorePassword":["${vault.pw}"]}"#
        );
    }

    #[test]
    fn built_in_factories_come_from_the_server_info() {
        let ldap = find_factory(USER_STORAGE, "ldap").expect("ldap");
        assert!(
            ldap.properties
                .iter()
                .any(|p| p.name == "bindCredential" && p.secret)
        );
        // `UserStorageProviderSpi.commonConfig()` joins the factory's own properties.
        assert!(ldap.properties.iter().any(|p| p.name == "cachePolicy"));
        let profile = config_properties(
            "org.keycloak.userprofile.UserProfileProvider",
            "declarative-user-profile",
        );
        assert_eq!(profile.map(|p| p.len()), Some(1));
        let keys = factories_of(keys::KEY_PROVIDER).expect("key providers");
        assert_eq!(keys.first().map(|f| f.id), Some("aes-generated"));
        assert!(
            keys[0]
                .rep
                .to_text()
                .starts_with(r#"{"id":"aes-generated","helpText":"#)
        );
        assert!(factories_of("org.keycloak.testsuite.components.TestComponentProvider").is_none());
        assert!(factories_of("nope").is_none());
        // Configured providers that are no component factories, and component SPIs without built-in factories.
        assert_eq!(
            factories_of("org.keycloak.validate.Validator").map(|f| f.len()),
            Some(0)
        );
        assert_eq!(
            factories_of("org.keycloak.storage.role.RoleStorageProvider").map(|f| f.len()),
            Some(0)
        );
        assert_eq!(
            factories_of("org.keycloak.events.EventListenerProvider").map(|f| f.len()),
            Some(0)
        );
        assert!(not_a_component_factory(
            "org.keycloak.validate.Validator",
            "email"
        ));
        assert!(!not_a_component_factory(
            "org.keycloak.validate.Validator",
            "nope"
        ));
        assert_eq!(factories_of(USER_STORAGE).map(|f| f.len()), Some(2));
    }

    #[test]
    fn message_format_is_the_jdks_without_arguments() {
        let text = |s: &str| Formatted::Text(s.to_owned());
        assert_eq!(
            message_format("[The attribute 'email' can not be removed]"),
            text("[The attribute email can not be removed]")
        );
        assert_eq!(message_format("it''s 'a {b}' x'"), text("it's a {b} x"));
        // Oracle-checked (JDK 21): arguments print as themselves without arguments; a nested open brace truncates.
        assert_eq!(message_format("{0} here x}y"), text("{0} here x}y"));
        assert_eq!(message_format("a{0,number} c"), Formatted::Unknown);
        assert_eq!(
            message_format(r#"field "a{b" (class X, y: "u"]) X["a{b"]"#),
            text(r#"field "a"#)
        );
        assert!(matches!(
            message_format(r#"String "x{y": not one"#),
            Formatted::Refused(_)
        ));
        assert!(matches!(message_format("a{b} c"), Formatted::Refused(_)));
        assert!(matches!(message_format("a{ 0 } c"), Formatted::Refused(_)));
        assert!(matches!(message_format("a{b'}'c"), Formatted::Refused(_)));
    }

    #[test]
    fn test_component_validation_is_the_factorys() {
        let config = |pairs: &[(&str, &[&str])]| -> Config {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.iter().map(|s| (*s).to_owned()).collect()))
                .collect()
        };
        let message = |c: &Config| match validate_test_component(c) {
            Err(Invalid::Message(m)) => m,
            other => format!("{other:?}"),
        };
        assert_eq!(message(&config(&[])), "'Required' is required");
        assert_eq!(
            message(&config(&[
                ("required", &["Required"]),
                ("number", &["invalid"])
            ])),
            "'Number' should be a number"
        );
        assert_eq!(
            message(&config(&[("required", &["x"]), ("number", &["1", "2"])])),
            "'Number' should be a single entry"
        );
        assert_eq!(
            message(&config(&[
                ("required", &["x"]),
                ("number", &["2147483648"])
            ])),
            "'Number' should be a number"
        );
        assert!(
            validate_test_component(&config(&[("required", &["x"]), ("number", &["-42"])])).is_ok()
        );
        let parsed = crate::json::parse(TEST_COMPONENT_TYPE).expect("test component type");
        assert_eq!(parsed.to_text(), TEST_COMPONENT_TYPE);
    }
}
