//! The run-on-server lambdas of upstream's admin, event-store and model tests (`org.keycloak.tests`, keycloak-tests-base
//! and keycloak-tests-utils 26.5.3) that keyclaw runs natively: [`super::run_on_server`] finds them
//! in [`TABLE`] by capturing class and synthetic method name (fixed by the tests JAR, read with `javap -p`; the
//! captured-argument order checked in the bytecode) and [`run`] performs each body over the same model operations,
//! ending as the JVM would: normally, with a `FetchOnServer` result as JSON (`JsonSerialization.writeValueAsString`,
//! null fields left out), or with the `Throwable` the body throws.

use serde_json::{Value, json};

use super::run_on_server::{Answer, Captured, Entry, Kind, Thrown, hamcrest, junit};
use crate::realm::Realm;
use crate::realm::idps::{self, IdentityProvider};
use crate::store::{self, Write};

/// What a recognised lambda does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lambda {
    /// `TimeOffsetTest`: `Assertions.assertEquals(expected, Time.getOffset())`.
    TimeOffset(i64),
    /// `IdentityProviderOidcTest` (`FetchOnServer`): `s.identityProviders().getByAlias(alias).getConfig()
    /// .get("clientSecret")`.
    IdpClientSecret(&'static str),
    /// `IdentityProviderTypeTest`: the aliases of `getAllStream()` (user-authentication providers) are
    /// `containsInAnyOrder("myoidc", "mysaml")`.
    IdpUserAuthentication,
    /// `IdentityProviderTest`: the aliases of `getForLogin(ALL, null)` are `contains(...)` in alias order.
    IdpForLoginOrder,
    /// `GroupTest` (`FetchOnServer`, captured realm name): `realm.createGroup("test-group").getId()`.
    CreateTopGroup,
    /// `GroupTest` (captured realm name): `assertThrows(ModelDuplicateException.class, () ->
    /// realm.createGroup("test-group"))`.
    DuplicateTopGroup,
    /// `AuthenticatorConfigTest` (captured realm id, config id): `realm.removeAuthenticatorConfig(config)`, the
    /// executions' links left as they are.
    RemoveAuthenticatorConfig,
    /// `AdminEventTest.defaultMaxResults` (captured realm id): 110 `CREATE` admin events, no time.
    AdminEventsMax,
    /// `AdminEventTest.adminEventRepresentationLenght` (captured realm id, representation): one `CREATE` admin event
    /// with its representation.
    AdminEventRepresentation,
    /// `AdminEventTest.orderResultsTest` (captured realm id): a `CREATE` a second ago, then a `DELETE` now.
    AdminEventsOrder,
    /// `AdminEventTest.filterByEpochTimeStamp` (captured realm id, time): five `CREATE` events around the time.
    AdminEventsEpoch,
    /// `LoginEventsTest.defaultMaxResults` (captured realm id): 110 `LOGIN` events, no time.
    LoginEventsMax,
    /// `LoginEventsTest.orderResultsTest` (captured realm id): a `LOGIN` a second ago, then a `LOGOUT` now.
    LoginEventsOrder,
    /// `LoginEventsTest.filterByEpochTimeStamp` (captured realm id, time): five `LOGIN` events around the time.
    LoginEventsEpoch,
    /// `RunHelpers.internalRealm()` (`FetchOnServer`): `ModelToRepresentation.toRepresentation(session, realm, true)`.
    InternalRealm,
    /// `RunHelpers.fetchCredentials(username)` (`FetchOnServer`): the user's first stored password credential.
    FetchCredentials,
    /// `UsersTest.testCountUsersByFederatedIdentity`: `user1` and `user2` of realm `default` linked to
    /// `user1Broker` / `user2Broker`.
    LinkBrokerUsers,
    /// `ImpersonationTest.impersonate` (`FetchOnServer`, captured realm name, user id, impersonator username): the
    /// notes of the user's first session whose notes hold the impersonator, as `UserSessionNotesHolder`.
    ImpersonationNotes,
    /// `ConcurrentLoginTest` (`FetchOnServer`, captured `AtomicReference<String>` session id): the number of client
    /// sessions of that user session in realm id `default`.
    ClientSessionCount,
    /// `UserSessionProviderTest.before`: `user1` and `user2` added to realm `test` with their emails.
    AddSessionTestUsers,
    /// `UserSessionProviderTest.after`: the realm's user sessions removed, then `user1` and `user2`.
    RemoveSessionTestUsers,
    /// `UserSessionProviderTest.loginFailures`, its five lambdas in order.
    LoginFailures(u8),
    /// `WelcomePageWithServiceAccountTest.createAdminUser` (`FetchOnServer`, `Boolean`): `new ApplianceBootstrap(session)
    /// .createMasterRealmAdminUser("admin", "admin", true, initialUser)`.
    CreateMasterAdmin { initial_user: bool },
    /// `CacheTest.testStaleCache`: realm `test`'s `test-app` (both `assertTrue`d as cache adapters, the client
    /// enabled), then `setAccessCodeLifespanLogin(200)` and the client disabled.
    StaleCache,
    /// `CacheTest.testAddUserNotAddedToCache`: user `testAddUserNotAddedToCache` in realm `test` with a first name, the
    /// `CONFIGURE_TOTP` required action, a persistent user session (`auth`, 127.0.0.1) and then a last name.
    AddUserNotAddedToCache,
    /// `CacheTest.testRoleMappingsInvalidatedWhenClientRemoved`'s first lambda: user `joel`, client `foo` with role
    /// `foo-role`, granted.
    GrantClientRole,
    /// Its second lambda: `foo` removed; `joel` keeps every mapping but `foo-role`.
    RemoveClientRevokes,
    /// `ImportTest.install2`: realm `demo`'s user-action and implicit-flow lifespans, offline idle timeout and its one
    /// required credential, `password`.
    Install2,
    /// `ImportTest.importAuthorizationSettings`: `appserver`'s resource server in realm `authz-bug` is `AFFIRMATIVE`.
    AuthzDecisionStrategy,
    /// `ImportTest.importAcrToLoaMappingWithDefaultAcrValues`: realm `acr-import-bug`'s ACR-LoA map (never null) and
    /// `client-silver`'s `default.acr.values` `silver`.
    AcrDefaultValues,
    /// `ImportTest.importLdapWithReferenceToGroupBeingImported`: a component named `hard-coded-group` in realm
    /// `ldap-group-import-bug`.
    HardCodedGroupComponent,
    /// `ImportTest.importUserProfile` (captured realm JSON): `ImportUtils.importRealm(OVERWRITE_EXISTING)`, then the
    /// imported realm's user profile holds `email`, `test` and a selector scope `microprofile-jwt`.
    ImportUserProfile,
    /// `ImportTest.importWithoutRequestContext` (captured realm JSON): the realm imported in a session of its own, then
    /// removed.
    ImportAndRemove,
    /// `LoginPageTest.configureBrowserFlowWithClickThroughAuthenticator`'s first lambda:
    /// `FlowUtil.inCurrentRealm(session).copyBrowserFlow("browser - rule")`.
    CopyBrowserFlow,
    /// Its second lambda: the copy's forms sub-flow reduced to a `REQUIRED` `testsuite-dummy-click-through` execution,
    /// and the copy bound as the browser flow.
    ClickThroughBrowserFlow,
    /// `TransactionsTest.testTransactionActive`: the session's transaction is active, committed, begun again and
    /// rolled back, each state asserted; it holds on every server.
    TransactionActive,
    /// `DeclarativeUserTest.testDefaultUserProfileProviderIsActive`: `DeclarativeUserProfileProvider` is the one
    /// `UserProfileProvider` (keyclaw has no other).
    DeclarativeUserProfileProvider,
    /// `RealmAttributesTest.testSetEmptyAttributeValues` (captured realm name): empty attribute values read as the
    /// getters' defaults, through the cache adapter and its JPA delegate.
    EmptyAttributeValues,
    /// `ComponentsTest$TestComponents` (`FetchOnServer`): the context realm's `TestComponentProvider` components, each
    /// provider's `getDetails()` by component name, as `ComponentsDetails`.
    TestComponentsDetails,
    /// `WelcomePageTest.createAdminUser` (`FetchOnServer`): `new ApplianceBootstrap(session)
    /// .createTemporaryMasterRealmAdminService(Config.getAdminClientId(), Config.getAdminClientSecret())`.
    CreateTemporaryAdminService,
    /// `RealmCacheTest.clearRealmCache` (`FetchOnServer`, `Boolean`, captured realm id): `InfinispanConnectionProvider
    /// .getCache("realms").containsKey(realmId)`, the context realm looked up first.
    RealmCached,
    /// `RealmCacheTest.clearUserCache` (`FetchOnServer`, `Boolean`, captured user id): `getCache("users")
    /// .containsKey(userId)`.
    UserCached,
    /// `DbTest.ensurePostgreSQLSettingsAreApplied`: with `db` `postgres` and driver `org.postgresql.Driver`,
    /// `db-postgres-target-server-type` is `primary`, otherwise null (`Configuration.getConfigValue`, read from the
    /// server's resolved options: [`super::server_options`]).
    PostgresTargetServerType,
    /// `admin.tracing.TracingTest.defaultSettingsIsUsed`: `HttpClientProvider`'s `default` factory is a plain
    /// `DefaultHttpClientFactory`, the SPI's default factory an `OTelHttpClientFactory`, and both read the `default`
    /// scope's `connection-ttl-millis` `1` and `socket-timeout-millis` `2222`.
    HttpClientFactories,
    /// `tracing.TracingProviderTest.runOnServerTracing`'s lambda: the captured `TracingConsumer` (named by its
    /// synthetic method) runs over the session's `TracingProvider`, then every span it left open ends
    /// ([`tracing_provider_test`]).
    TracingProviderTest,
}

const fn entry(
    class: &'static str,
    method: &'static str,
    args: &'static [Kind],
    lambda: Lambda,
) -> Entry<Lambda> {
    Entry {
        class,
        method,
        args,
        lambda,
    }
}

use Kind::{Long, Str};

pub const TABLE: &[Entry<Lambda>] = &[
    entry(
        "org.keycloak.tests.admin.TimeOffsetTest",
        "lambda$testOffset$417d1c58$1",
        &[],
        Lambda::TimeOffset(0),
    ),
    entry(
        "org.keycloak.tests.admin.TimeOffsetTest",
        "lambda$testOffset$417d1c58$2",
        &[],
        Lambda::TimeOffset(5),
    ),
    entry(
        "org.keycloak.tests.admin.identityprovider.IdentityProviderOidcTest",
        "lambda$testCreate$401017c9$1",
        &[],
        Lambda::IdpClientSecret("new-identity-provider"),
    ),
    entry(
        "org.keycloak.tests.admin.identityprovider.IdentityProviderOidcTest",
        "lambda$testCreateWithBasicAuth$401017c9$1",
        &[],
        Lambda::IdpClientSecret("new-identity-provider"),
    ),
    entry(
        "org.keycloak.tests.admin.identityprovider.IdentityProviderOidcTest",
        "lambda$testUpdate$401017c9$1",
        &[],
        Lambda::IdpClientSecret("changed-alias"),
    ),
    entry(
        "org.keycloak.tests.admin.identityprovider.IdentityProviderOidcTest",
        "lambda$testUpdate$401017c9$2",
        &[],
        Lambda::IdpClientSecret("changed-alias"),
    ),
    entry(
        "org.keycloak.tests.admin.identityprovider.IdentityProviderTypeTest",
        "lambda$testDefaultsToUserAuthenticationProviders$417d1c58$1",
        &[],
        Lambda::IdpUserAuthentication,
    ),
    entry(
        "org.keycloak.tests.admin.identityprovider.IdentityProviderTest",
        "lambda$testFindForLoginPreservesOrderByAlias$417d1c58$1",
        &[],
        Lambda::IdpForLoginOrder,
    ),
    entry(
        "org.keycloak.tests.admin.group.GroupTest",
        "lambda$doNotAllowSameGroupNameAtTopLevelInDatabase$9b0e550f$1",
        &[Str],
        Lambda::CreateTopGroup,
    ),
    entry(
        "org.keycloak.tests.admin.group.GroupTest",
        "lambda$doNotAllowSameGroupNameAtTopLevelInDatabase$849db330$1",
        &[Str],
        Lambda::DuplicateTopGroup,
    ),
    entry(
        "org.keycloak.tests.admin.authentication.AuthenticatorConfigTest",
        "lambda$testMissingConfig$ce36aae3$1",
        &[Str, Str],
        Lambda::RemoveAuthenticatorConfig,
    ),
    entry(
        "org.keycloak.tests.admin.event.AdminEventTest",
        "lambda$defaultMaxResults$a83ab260$1",
        &[Str],
        Lambda::AdminEventsMax,
    ),
    entry(
        "org.keycloak.tests.admin.event.AdminEventTest",
        "lambda$adminEventRepresentationLenght$edaa6eed$1",
        &[Str, Str],
        Lambda::AdminEventRepresentation,
    ),
    entry(
        "org.keycloak.tests.admin.event.AdminEventTest",
        "lambda$orderResultsTest$a83ab260$1",
        &[Str],
        Lambda::AdminEventsOrder,
    ),
    entry(
        "org.keycloak.tests.admin.event.AdminEventTest",
        "lambda$filterByEpochTimeStamp$6e4dff7c$1",
        &[Str, Long],
        Lambda::AdminEventsEpoch,
    ),
    entry(
        "org.keycloak.tests.admin.event.LoginEventsTest",
        "lambda$defaultMaxResults$a83ab260$1",
        &[Str],
        Lambda::LoginEventsMax,
    ),
    entry(
        "org.keycloak.tests.admin.event.LoginEventsTest",
        "lambda$orderResultsTest$a83ab260$1",
        &[Str],
        Lambda::LoginEventsOrder,
    ),
    entry(
        "org.keycloak.tests.admin.event.LoginEventsTest",
        "lambda$filterByEpochTimeStamp$6e4dff7c$1",
        &[Str, Long],
        Lambda::LoginEventsEpoch,
    ),
    entry(
        "org.keycloak.tests.utils.runonserver.RunHelpers$1",
        "lambda$getRunOnServer$394c6132$1",
        &[],
        Lambda::InternalRealm,
    ),
    entry(
        "org.keycloak.tests.utils.runonserver.RunHelpers$3",
        "lambda$getRunOnServer$4a325eb2$1",
        &[Str],
        Lambda::FetchCredentials,
    ),
    entry(
        "org.keycloak.tests.admin.UsersTest",
        "lambda$testCountUsersByFederatedIdentity$417d1c58$1",
        &[],
        Lambda::LinkBrokerUsers,
    ),
    entry(
        "org.keycloak.tests.admin.ImpersonationTest",
        "lambda$impersonate$548c26e5$1",
        &[Str, Str, Str],
        Lambda::ImpersonationNotes,
    ),
    entry(
        "org.keycloak.tests.admin.concurrency.ConcurrentLoginTest",
        "lambda$concurrentLoginSingleUser$e853440a$1",
        &[Kind::AtomicStr],
        Lambda::ClientSessionCount,
    ),
    entry(
        "org.keycloak.tests.admin.concurrency.ConcurrentLoginTest",
        "lambda$concurrentLoginSingleUserSingleClient$e853440a$1",
        &[Kind::AtomicStr],
        Lambda::ClientSessionCount,
    ),
    entry(
        "org.keycloak.tests.admin.concurrency.ConcurrentLoginTest",
        "lambda$concurrentLoginMultipleUsers$e853440a$1",
        &[Kind::AtomicStr],
        Lambda::ClientSessionCount,
    ),
    entry(
        "org.keycloak.tests.model.UserSessionProviderTest",
        "lambda$before$417d1c58$1",
        &[],
        Lambda::AddSessionTestUsers,
    ),
    entry(
        "org.keycloak.tests.model.UserSessionProviderTest",
        "lambda$after$417d1c58$1",
        &[],
        Lambda::RemoveSessionTestUsers,
    ),
    entry(
        "org.keycloak.tests.model.UserSessionProviderTest",
        "lambda$loginFailures$417d1c58$1",
        &[],
        Lambda::LoginFailures(1),
    ),
    entry(
        "org.keycloak.tests.model.UserSessionProviderTest",
        "lambda$loginFailures$417d1c58$2",
        &[],
        Lambda::LoginFailures(2),
    ),
    entry(
        "org.keycloak.tests.model.UserSessionProviderTest",
        "lambda$loginFailures$417d1c58$3",
        &[],
        Lambda::LoginFailures(3),
    ),
    entry(
        "org.keycloak.tests.model.UserSessionProviderTest",
        "lambda$loginFailures$417d1c58$4",
        &[],
        Lambda::LoginFailures(4),
    ),
    entry(
        "org.keycloak.tests.model.UserSessionProviderTest",
        "lambda$loginFailures$417d1c58$5",
        &[],
        Lambda::LoginFailures(5),
    ),
    entry(
        "org.keycloak.tests.welcomepage.WelcomePageWithServiceAccountTest",
        "lambda$createAdminUser$401017c9$1",
        &[],
        Lambda::CreateMasterAdmin { initial_user: true },
    ),
    entry(
        "org.keycloak.tests.welcomepage.WelcomePageWithServiceAccountTest",
        "lambda$createAdminUser$401017c9$2",
        &[],
        Lambda::CreateMasterAdmin {
            initial_user: false,
        },
    ),
    entry(
        "org.keycloak.tests.model.CacheTest",
        "lambda$testStaleCache$417d1c58$1",
        &[],
        Lambda::StaleCache,
    ),
    entry(
        "org.keycloak.tests.model.CacheTest",
        "lambda$testAddUserNotAddedToCache$417d1c58$1",
        &[],
        Lambda::AddUserNotAddedToCache,
    ),
    entry(
        "org.keycloak.tests.model.CacheTest",
        "lambda$testRoleMappingsInvalidatedWhenClientRemoved$417d1c58$1",
        &[],
        Lambda::GrantClientRole,
    ),
    entry(
        "org.keycloak.tests.model.CacheTest",
        "lambda$testRoleMappingsInvalidatedWhenClientRemoved$417d1c58$2",
        &[],
        Lambda::RemoveClientRevokes,
    ),
    entry(
        T_IMPORT,
        "lambda$install2$417d1c58$1",
        &[],
        Lambda::Install2,
    ),
    entry(
        T_IMPORT,
        "lambda$importAuthorizationSettings$417d1c58$1",
        &[],
        Lambda::AuthzDecisionStrategy,
    ),
    entry(
        T_IMPORT,
        "lambda$importAcrToLoaMappingWithDefaultAcrValues$417d1c58$1",
        &[],
        Lambda::AcrDefaultValues,
    ),
    entry(
        T_IMPORT,
        "lambda$importLdapWithReferenceToGroupBeingImported$417d1c58$1",
        &[],
        Lambda::HardCodedGroupComponent,
    ),
    entry(
        T_IMPORT,
        "lambda$importUserProfile$fd322eaa$1",
        &[Str],
        Lambda::ImportUserProfile,
    ),
    entry(
        T_IMPORT,
        "lambda$importWithoutRequestContext$fd322eaa$1",
        &[Str],
        Lambda::ImportAndRemove,
    ),
    entry(
        "org.keycloak.tests.i18n.LoginPageTest",
        "lambda$configureBrowserFlowWithClickThroughAuthenticator$417d1c58$1",
        &[],
        Lambda::CopyBrowserFlow,
    ),
    entry(
        "org.keycloak.tests.i18n.LoginPageTest",
        "lambda$configureBrowserFlowWithClickThroughAuthenticator$417d1c58$2",
        &[],
        Lambda::ClickThroughBrowserFlow,
    ),
    entry(
        "org.keycloak.tests.transactions.TransactionsTest",
        "lambda$testTransactionActive$417d1c58$1",
        &[],
        Lambda::TransactionActive,
    ),
    entry(
        "org.keycloak.tests.admin.DeclarativeUserTest",
        "lambda$testDefaultUserProfileProviderIsActive$417d1c58$1",
        &[],
        Lambda::DeclarativeUserProfileProvider,
    ),
    entry(
        "org.keycloak.tests.admin.realm.RealmAttributesTest",
        "lambda$testSetEmptyAttributeValues$849db330$1",
        &[Str],
        Lambda::EmptyAttributeValues,
    ),
    entry(
        "org.keycloak.tests.admin.ComponentsTest$TestComponents",
        "lambda$getRunOnServer$394c6132$1",
        &[],
        Lambda::TestComponentsDetails,
    ),
    entry(
        "org.keycloak.tests.welcomepage.WelcomePageTest",
        "lambda$createAdminUser$401017c9$1",
        &[],
        Lambda::CreateTemporaryAdminService,
    ),
    entry(
        T_REALM_CACHE,
        "lambda$clearRealmCache$5ce7184f$1",
        &[Str],
        Lambda::RealmCached,
    ),
    entry(
        T_REALM_CACHE,
        "lambda$clearRealmCache$5ce7184f$2",
        &[Str],
        Lambda::RealmCached,
    ),
    entry(
        T_REALM_CACHE,
        "lambda$clearUserCache$c64f619$1",
        &[Str],
        Lambda::UserCached,
    ),
    entry(
        T_REALM_CACHE,
        "lambda$clearUserCache$c64f619$2",
        &[Str],
        Lambda::UserCached,
    ),
    entry(
        "org.keycloak.tests.db.DbTest",
        "lambda$ensurePostgreSQLSettingsAreApplied$417d1c58$1",
        &[],
        Lambda::PostgresTargetServerType,
    ),
    entry(
        "org.keycloak.tests.admin.tracing.TracingTest",
        "lambda$defaultSettingsIsUsed$417d1c58$1",
        &[],
        Lambda::HttpClientFactories,
    ),
    entry(
        "org.keycloak.tests.tracing.TracingProviderTest",
        "lambda$runOnServerTracing$8b32d2f2$1",
        &[Kind::Field(
            "java.lang.invoke.SerializedLambda",
            "implMethodName",
        )],
        Lambda::TracingProviderTest,
    ),
];

const T_REALM_CACHE: &str = "org.keycloak.tests.admin.realm.RealmCacheTest";

const T_IMPORT: &str = "org.keycloak.tests.model.ImportTest";

/// How a body stops early: a `Throwable` it throws, or a server failure (500).
pub(super) enum Stop {
    Thrown(Thrown),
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

/// A dereferenced model that is null: `NullPointerException`.
fn deref<T>(v: Option<T>) -> Result<T, Stop> {
    v.ok_or(Stop::Thrown(Thrown::NullPointer))
}

pub async fn run(
    realm: &Realm,
    lambda: Lambda,
    captured: &[Captured],
) -> Option<Result<Answer, String>> {
    // A `TracingConsumer` keyclaw does not know is a class the server cannot load.
    if lambda == Lambda::TracingProviderTest
        && tracing_provider_test::consumer(captured[0].str()).is_none()
    {
        return None;
    }
    Some(match body(realm, lambda, captured).await {
        Ok(a) => Ok(a),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

/// A `String` result as Jackson writes it.
fn json_string(s: &str) -> Answer {
    Answer::Json(Value::String(s.to_owned()).to_string())
}

async fn body(realm: &Realm, lambda: Lambda, captured: &[Captured]) -> Result<Answer, Stop> {
    match lambda {
        Lambda::TimeOffset(expected) => {
            junit::assert_equals(expected, i64::from(crate::clock::offset()), None)?;
            Ok(Answer::Nothing)
        }
        Lambda::IdpClientSecret(alias) => {
            let idp = deref(realm.identity_provider(alias))?;
            Ok(idp
                .config("clientSecret")
                .map_or(Answer::Nothing, json_string))
        }
        Lambda::IdpUserAuthentication => {
            let aliases: Vec<String> = sorted_idps(realm)
                .into_iter()
                .filter(user_authentication)
                .filter_map(|i| i.alias)
                .collect();
            hamcrest::contains_in_any_order("", Some(&aliases), &["myoidc", "mysaml"])?;
            Ok(Answer::Nothing)
        }
        Lambda::IdpForLoginOrder => {
            let aliases = for_login(realm);
            hamcrest::contains(
                "",
                &aliases,
                &[
                    "facebook",
                    "github",
                    "google",
                    "linkedin-openid-connect",
                    "openshift-v4",
                    "stackoverflow",
                    "twitter",
                ],
            )?;
            Ok(Answer::Nothing)
        }
        Lambda::CreateTopGroup => {
            let target = deref(crate::realm::realm(captured[0].str()))?;
            if top_group_exists(&target.id, "test-group").await? {
                // `ModelDuplicateException` with its JDBC cause: not reproduced (see `LinkBrokerUsers`).
                return Err(Stop::Server("duplicate top-level group test-group".into()));
            }
            Ok(json_string(
                &create_top_group(&target.id, "test-group").await?,
            ))
        }
        Lambda::DuplicateTopGroup => {
            let target = deref(crate::realm::realm(captured[0].str()))?;
            if top_group_exists(&target.id, "test-group").await? {
                // `ModelDuplicateException` from the flush: caught by `assertThrows`.
                return Ok(Answer::Nothing);
            }
            create_top_group(&target.id, "test-group").await?;
            Err(junit::nothing_thrown("org.keycloak.models.ModelDuplicateException").into())
        }
        Lambda::RemoveAuthenticatorConfig => {
            let realm_id = captured[0].str();
            deref(crate::realm::realm_by_id(realm_id))?;
            // `getAuthenticatorConfigById` of another realm's config is null, and so is a missing one.
            let rows = store::backend()
                .select(
                    "authenticator_config",
                    &[
                        ("id", json!(captured[1].str())),
                        ("realm_id", json!(realm_id)),
                    ],
                )
                .await?;
            let config = deref(rows.first().map(|r| r.str("id").to_owned()))?;
            store::backend()
                .execute(&[
                    Write::Delete {
                        table: "authenticator_config_entry",
                        key: vec![("authenticator_id", json!(config))],
                    },
                    Write::Delete {
                        table: "authenticator_config",
                        key: vec![("id", json!(config))],
                    },
                ])
                .await?;
            Ok(Answer::Nothing)
        }
        Lambda::AdminEventsMax => {
            let writes: Vec<Write> = (0..110)
                .map(|_| admin_event(captured[0].str(), 0, "CREATE", None))
                .collect();
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::AdminEventRepresentation => {
            let w = admin_event(captured[0].str(), 0, "CREATE", Some(captured[1].str()));
            store::backend().execute(&[w]).await?;
            Ok(Answer::Nothing)
        }
        Lambda::AdminEventsOrder => {
            let realm_id = captured[0].str();
            let now = crate::clock::system_millis();
            let writes = [
                admin_event(realm_id, now - 1000, "CREATE", None),
                admin_event(realm_id, crate::clock::system_millis(), "DELETE", None),
            ];
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::AdminEventsEpoch => {
            let (realm_id, time) = (captured[0].str(), captured[1].long());
            let writes: Vec<Write> = around(time)
                .into_iter()
                .map(|t| admin_event(realm_id, t, "CREATE", None))
                .collect();
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::LoginEventsMax => {
            let writes: Vec<Write> = (0..110)
                .map(|_| login_event(captured[0].str(), 0, "LOGIN"))
                .collect();
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::LoginEventsOrder => {
            let realm_id = captured[0].str();
            let now = crate::clock::system_millis();
            let writes = [
                login_event(realm_id, now - 1000, "LOGIN"),
                login_event(realm_id, crate::clock::system_millis(), "LOGOUT"),
            ];
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::LoginEventsEpoch => {
            let (realm_id, time) = (captured[0].str(), captured[1].long());
            let writes: Vec<Write> = around(time)
                .into_iter()
                .map(|t| login_event(realm_id, t, "LOGIN"))
                .collect();
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::InternalRealm => {
            // The realm's own fields, then the flows, required actions and groups the internal representation adds.
            let own = crate::realm::rep::internal(realm);
            let mut rep: serde_json::Map<String, Value> =
                serde_json::from_str(&own).map_err(|e| e.to_string())?;
            let target = crate::realm::realm(&realm.name)
                .ok_or_else(|| format!("realm {} is not loaded", realm.name))?;
            rep.extend(crate::admin::partial_export::internal_members(&target).await?);
            Ok(Answer::Json(Value::Object(rep).to_string()))
        }
        Lambda::FetchCredentials => {
            let user = deref(crate::users::by_username(&realm.id, captured[0].str()).await?)?;
            let passwords: Vec<&crate::users::Credential> = user
                .credentials
                .iter()
                .filter(|c| c.kind == "password")
                .collect();
            let c = passwords.first().ok_or(Thrown::ListIndexOutOfBounds {
                index: 0,
                length: 0,
            })?;
            Ok(Answer::Json(credential_json(c)))
        }
        Lambda::LinkBrokerUsers => {
            let target = deref(crate::realm::realm("default"))?;
            let mut writes = Vec::new();
            for (username, broker) in [("user1", "user1Broker"), ("user2", "user2Broker")] {
                // `getUserById(realm, getUserByUsername(realm, name).getId())`.
                let user = deref(crate::users::by_username(&target.id, username).await?)?;
                let key = [
                    ("identity_provider", json!(broker)),
                    ("user_id", json!(user.id)),
                ];
                if !store::backend()
                    .select("federated_identity", &key)
                    .await?
                    .is_empty()
                {
                    // The flush's `ModelDuplicateException` (a primary key violation) rolls the whole session back;
                    // its serialized chain (Hibernate, the JDBC driver) is not reproduced: a server error instead.
                    return Err(Stop::Server(format!(
                        "duplicate federated identity {broker} of {}",
                        user.id
                    )));
                }
                writes.push(Write::Insert {
                    table: "federated_identity",
                    values: vec![
                        ("identity_provider", json!(broker)),
                        ("realm_id", json!(target.id)),
                        ("federated_user_id", json!(format!("{broker}Id"))),
                        ("federated_username", json!(format!("{broker}Username"))),
                        ("token", Value::Null),
                        ("user_id", json!(user.id)),
                    ],
                });
            }
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::ImpersonationNotes => {
            let target = deref(crate::realm::realm(captured[0].str()))?;
            // `getUserSessionsStream(realm, null)` dereferences the user.
            let user = deref(crate::users::by_id_in(&target.id, captured[1].str()).await?)?;
            let admin = captured[2].str();
            let sessions = crate::oidc::session::user_sessions(&target.id, &user.id, false).await?;
            let session = sessions
                .into_iter()
                .find(|s| s.session.notes.values().any(|v| v.as_str() == Some(admin)))
                .ok_or(Thrown::NoValuePresent)?;
            Ok(Answer::Json(
                json!({ "notes": session.session.notes }).to_string(),
            ))
        }
        Lambda::ClientSessionCount => {
            // `getRealm("default")` by id; `getUserSession(null, id)` dereferences the realm.
            let target = deref(crate::realm::realm_by_id("default"))?;
            let id = captured[0].str();
            let session = crate::oidc::session::load(id, false, "")
                .await?
                .filter(|s| s.realm_id == target.id);
            deref(session)?;
            let count = crate::oidc::session::client_session_count(id, false).await?;
            Ok(Answer::Json(count.to_string()))
        }
        Lambda::AddSessionTestUsers => {
            let target = deref(crate::realm::realm("test"))?;
            for name in ["user1", "user2"] {
                if crate::users::by_username(&target.id, name).await?.is_some() {
                    // `ModelDuplicateException` with its JDBC cause: not reproduced (see `LinkBrokerUsers`).
                    return Err(Stop::Server(format!("duplicate user {name}")));
                }
            }
            for name in ["user1", "user2"] {
                add_user(&target, name, Some(&format!("{name}@localhost"))).await?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::RemoveSessionTestUsers => {
            let target = deref(crate::realm::realm("test"))?;
            store::backend()
                .execute(&remove_online_sessions(&target.id).await?)
                .await?;
            for name in ["user1", "user2"] {
                if let Some(user) = crate::users::by_username(&target.id, name).await? {
                    store::backend()
                        .execute(&crate::admin::users::removal_writes(&user.id).await?)
                        .await?;
                    crate::admin::attack_detection::user_removed(&target, &user.id);
                }
            }
            Ok(Answer::Nothing)
        }
        Lambda::LoginFailures(n) => {
            let target = deref(crate::realm::realm("test"))?;
            login_failures(&target, n)?;
            Ok(Answer::Nothing)
        }
        Lambda::CreateMasterAdmin { initial_user } => {
            // `Config.getAdminUsername()` / `getAdminPassword()` of the test framework, evaluated on the server.
            let created =
                create_master_realm_admin_user("admin", "admin", true, initial_user).await?;
            Ok(Answer::Json(created.to_string()))
        }
        Lambda::StaleCache => {
            stale_cache().await?;
            Ok(Answer::Nothing)
        }
        Lambda::AddUserNotAddedToCache => {
            let mut m = Model::open("test").await?;
            let user = m.add_user_or_duplicate("testAddUserNotAddedToCache")?;
            m.set_user(&user, "first_name", json!("firstName"));
            crate::realm::import::users::add_required_action(&mut m.st, &user, "CONFIGURE_TOTP");
            m.set_user(&user, "last_name", json!("lastName"));
            let realm_id = m.realm.id.clone();
            m.commit().await?;
            // `createUserSession(randomUUID, realm, user, "testAddUserNotAddedToCache", "127.0.0.1", "auth", false,
            // null, null, PERSISTENT)`: an online session without client sessions.
            let session = crate::oidc::session::NewSession {
                broker_session_id: None,
                broker_user_id: None,
                id: crate::crypto::uuid_v4(),
                user_id: user,
                realm_id,
                started: crate::clock::current_time(),
                ip_address: "127.0.0.1".to_owned(),
                auth_method: "auth",
                state: None,
                remember_me: false,
                user_notes: crate::json::JMap::new(),
                client_internal_id: String::new(),
                client_notes: crate::json::JMap::new(),
            };
            let writes: Vec<Write> = session.writes("0").into_iter().take(1).collect();
            store::backend().execute(&writes).await?;
            Ok(Answer::Nothing)
        }
        Lambda::GrantClientRole => {
            let mut m = Model::open("test").await?;
            let user = m.add_user_or_duplicate("joel")?;
            let client = m.add_client("foo")?;
            let realm_id = m.realm.id.clone();
            let role = crate::realm::import::roles::add_client_role(
                &mut m.st, &realm_id, &client, None, "foo-role",
            )
            .map_err(|e| Stop::Server(format!("{e:?}")))?;
            m.grant(&user, Some(role))?;
            m.commit().await?;
            Ok(Answer::Nothing)
        }
        Lambda::RemoveClientRevokes => {
            remove_client_revokes().await?;
            Ok(Answer::Nothing)
        }
        Lambda::Install2 => {
            let realm = deref(crate::realm::realm("demo"))?;
            let rep: Value = serde_json::from_str(&crate::realm::rep::full(&realm))
                .map_err(|e| Stop::Server(e.to_string()))?;
            let int = |k: &str| rep.get(k).and_then(Value::as_i64).unwrap_or(0);
            junit::assert_equals(600, int("accessCodeLifespanUserAction"), None)?;
            // `Constants.DEFAULT_ACCESS_TOKEN_LIFESPAN_FOR_IMPLICIT_FLOW_TIMEOUT`, `DEFAULT_OFFLINE_SESSION_IDLE_TIMEOUT`.
            junit::assert_equals(900, int("accessTokenLifespanForImplicitFlow"), None)?;
            junit::assert_equals(2_592_000, int("offlineSessionIdleTimeout"), None)?;
            let credentials: Vec<&str> = rep
                .get("requiredCredentials")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            junit::assert_equals(1, credentials.len() as i64, None)?;
            let first = credentials.first().ok_or(Thrown::NoValuePresent)?;
            junit::assert_equals_str(Some("password"), Some(first), None)?;
            Ok(Answer::Nothing)
        }
        Lambda::AuthzDecisionStrategy => {
            let realm = deref(crate::realm::realm("authz-bug"))?;
            // `findByClient(null)` and a null resource server both dereference.
            let client = deref(realm.client_by_client_id("appserver"))?;
            let rows = store::backend()
                .select("resource_server", &[("id", json!(client.id))])
                .await?;
            let row = deref(rows.first())?;
            let strategy = row.value("decision_strategy").as_i64().unwrap_or(1);
            let name = usize::try_from(strategy)
                .ok()
                .and_then(|i| crate::authz::resource_server::DECISION_STRATEGIES.get(i))
                .copied();
            junit::assert_equals_str(Some("AFFIRMATIVE"), name, None)?;
            Ok(Answer::Nothing)
        }
        Lambda::AcrDefaultValues => {
            let realm = deref(crate::realm::realm("acr-import-bug"))?;
            // `AcrUtils.getAcrLoaMap` answers an empty map for a missing or unreadable attribute: never null.
            let client = deref(realm.client_by_client_id("client-silver"))?;
            junit::assert_equals_str(Some("silver"), client.attribute("default.acr.values"), None)?;
            Ok(Answer::Nothing)
        }
        Lambda::HardCodedGroupComponent => {
            let realm = deref(crate::realm::realm("ldap-group-import-bug"))?;
            let rows = store::backend()
                .select(
                    "component",
                    &[
                        ("realm_id", json!(realm.id)),
                        ("name", json!("hard-coded-group")),
                    ],
                )
                .await?;
            junit::assert_true(!rows.is_empty(), None)?;
            Ok(Answer::Nothing)
        }
        Lambda::ImportUserProfile => {
            let body = captured[0].str().as_bytes();
            // `OVERWRITE_EXISTING`: a realm of the same name is removed first.
            let name = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| v.get("realm").and_then(Value::as_str).map(str::to_owned));
            if let Some(existing) = name.as_deref().and_then(crate::realm::realm) {
                remove_realm(&existing).await?;
            }
            let name = import_realm(body).await?;
            let realm = deref(crate::realm::realm(&name))?;
            let config = crate::user_profile::Config::of(&realm);
            let attributes = config.attributes.unwrap_or_default();
            let named = |n: &str| attributes.iter().any(|a| a.name.as_deref() == Some(n));
            junit::assert_true(named("email"), None)?;
            junit::assert_true(named("test"), None)?;
            let scoped = attributes
                .iter()
                .filter_map(|a| a.selector.clone().flatten())
                .flatten()
                .any(|s| s == "microprofile-jwt");
            junit::assert_true(scoped, None)?;
            Ok(Answer::Nothing)
        }
        Lambda::ImportAndRemove => {
            // An import that throws ends the helper thread before `err` is set: the lambda still returns normally.
            if let Ok(name) = import_realm(captured[0].str().as_bytes()).await
                && let Some(realm) = crate::realm::realm(&name)
            {
                remove_realm(&realm).await?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::CopyBrowserFlow => {
            let copied =
                crate::admin::authentication::flow_util_copy_browser_flow(realm, BROWSER_RULE)
                    .await?;
            flow_util(copied)
        }
        Lambda::ClickThroughBrowserFlow => {
            // `ClickThroughAuthenticator.PROVIDER_ID` (testsuite providers).
            let done = crate::admin::authentication::flow_util_forms_only(
                realm,
                BROWSER_RULE,
                "REQUIRED",
                "testsuite-dummy-click-through",
            )
            .await?;
            flow_util(done)
        }
        Lambda::TransactionActive | Lambda::DeclarativeUserProfileProvider => Ok(Answer::Nothing),
        Lambda::EmptyAttributeValues => {
            let target = realm_for_instance_of(captured[0].str())?;
            // `RealmAdapter` of the cache, then `getRealmDelegate().getRealm(id)`: one set of stored attributes.
            for _ in 0..2 {
                empty_attribute_defaults(&target.attributes)?;
            }
            Ok(Answer::Nothing)
        }
        Lambda::TestComponentsDetails => test_components_details(realm).await,
        Lambda::CreateTemporaryAdminService => {
            // `Config.getAdminClientId()` / `getAdminClientSecret()` of the test framework, evaluated on the server.
            let created =
                create_temporary_master_realm_admin_service("temp-admin", "mysecret").await?;
            Ok(Answer::Json(created.to_string()))
        }
        Lambda::RealmCached => {
            use crate::admin::cache_residency as residency;
            // The run-on-server request resolved its realm (`getRealmByName`), which caches it.
            residency::realm_loaded(&realm.id);
            Ok(Answer::Json(
                residency::realm_resident(captured[0].str()).to_string(),
            ))
        }
        Lambda::UserCached => Ok(Answer::Json(
            crate::admin::cache_residency::user_resident(captured[0].str()).to_string(),
        )),
        Lambda::PostgresTargetServerType => {
            postgres_target_server_type(super::server_options::get())?;
            Ok(Answer::Nothing)
        }
        Lambda::TracingProviderTest => {
            let consumer = tracing_provider_test::consumer(captured[0].str()).ok_or_else(|| {
                Stop::Server(format!("unknown TracingConsumer {}", captured[0].str()))
            })?;
            Ok(tracing_provider_test::run(consumer).into())
        }
        Lambda::HttpClientFactories => {
            http_client_factories(
                super::server_options::get(),
                crate::realm::features::enabled("opentelemetry"),
            )?;
            Ok(Answer::Nothing)
        }
    }
}

/// `DbTest`'s body over the server's options.
fn postgres_target_server_type(config: &crate::config::Config) -> Result<(), Thrown> {
    use super::server_options as so;
    let target = so::postgres_target_server_type(config);
    if so::db(config) == "postgres"
        && so::db_driver(config).as_deref() == Some("org.postgresql.Driver")
    {
        junit::assert_equals_str(Some("primary"), target.as_deref(), None)
    } else {
        junit::assert_null(target.as_deref(), None)
    }
}

/// `TracingTest`'s body: the `default` factory is always registered and never the OTel one; the SPI's default
/// factory is whichever [`super::server_options::http_client_provider`] names (null for an id no factory has), and
/// `OTelHttpClientFactory.init` reads the `default` scope, never its own.
fn http_client_factories(
    config: &crate::config::Config,
    opentelemetry_feature: bool,
) -> Result<(), Thrown> {
    use super::server_options as so;
    let get =
        |property: &str| so::scope_get(config, "connections-http-client", "default", property);
    let scope_values = || -> Result<(), Thrown> {
        hamcrest::is_str("", get("connection-ttl-millis").as_deref(), "1")?;
        hamcrest::is_str("", get("socket-timeout-millis").as_deref(), "2222")
    };
    hamcrest::not_null_value("", true)?;
    hamcrest::is_bool("", false, false)?;
    hamcrest::is_bool("", true, true)?;
    hamcrest::not_null_value("", true)?;
    scope_values()?;
    let provider = so::http_client_provider(config, opentelemetry_feature);
    let otel = provider == "opentelemetry";
    hamcrest::not_null_value("", otel || provider == "default")?;
    hamcrest::is_bool("", otel, true)?;
    scope_values()
}

/// `session.realms().getRealmByName(name)` that the body hands to `assertInstanceOf`: a missing realm fails that
/// assertion with expected and actual values, which the serialized form here does not carry (a server failure).
fn realm_for_instance_of(name: &str) -> Result<std::sync::Arc<Realm>, Stop> {
    crate::realm::realm(name)
        .ok_or_else(|| Stop::Server(format!("assertInstanceOf: realm {name} is null")))
}

/// `RealmAttributes.ACTION_TOKEN_GENERATED_BY_USER_LIFESPAN`.
const ACTION_TOKEN_LIFESPAN: &str = "actionTokenGeneratedByUserLifespan";

/// `Integer.valueOf` / `Long.valueOf` of a stored attribute: a value that does not parse is the getter's
/// `NumberFormatException`, not reproduced (a server failure).
fn java_number(name: &str, value: &str) -> Result<i64, Stop> {
    // Rust's `i64` grammar is Java's: one optional sign, then ASCII digits.
    value.parse::<i64>().map_err(|_| number_format(name, value))
}

fn number_format(name: &str, value: &str) -> Stop {
    Stop::Server(format!(
        "NumberFormatException: For input string: \"{value}\" (realm attribute {name})"
    ))
}

/// `getAttribute(name, default)` for `Integer`, `Long` and `Boolean`: an absent or empty value is the default.
fn non_empty<'a>(
    attributes: &'a std::collections::HashMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    attributes
        .get(name)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
}

/// `RealmAttributesTest.testSetEmptyAttributeValues`' assertions over one adapter.
fn empty_attribute_defaults(
    attributes: &std::collections::HashMap<String, String>,
) -> Result<(), Stop> {
    // `getUserActionTokenLifespans()`: every non-empty `actionTokenGeneratedByUserLifespan.<action>` as an Integer.
    let prefix = format!("{ACTION_TOKEN_LIFESPAN}.");
    let mut lifespans = std::collections::HashMap::new();
    for (k, v) in attributes {
        if let Some(action) = k.strip_prefix(&prefix)
            && !v.is_empty()
        {
            let n = java_number(k, v)?;
            if i32::try_from(n).is_err() {
                return Err(number_format(k, v));
            }
            lifespans.insert(action.to_owned(), n);
        }
    }
    junit::assert_null(
        lifespans.get("something").map(i64::to_string).as_deref(),
        None,
    )?;
    // `Boolean.valueOf`: "true" in any case, anything else false.
    let boolean =
        non_empty(attributes, "myboolean").map_or(true, |v| v.eq_ignore_ascii_case("true"));
    junit::assert_equals(true, boolean, None)?;
    let long = non_empty(attributes, "mylong").map_or(Ok(123), |v| java_number("mylong", v))?;
    junit::assert_equals(long, 123, None)?;
    let int = match non_empty(attributes, "myint") {
        None => 1234,
        Some(v) => {
            let n = java_number("myint", v)?;
            i32::try_from(n).map_err(|_| number_format("myint", v))?;
            n
        }
    };
    junit::assert_equals(int, 1234, None)?;
    Ok(())
}

/// `TestComponentProvider.class.getName()`.
const TEST_COMPONENT_TYPE: &str = "org.keycloak.testsuite.components.TestComponentProvider";

/// `ComponentsTest$TestComponents`' body: `realm.getComponentsStream(realm.getId(), TestComponentProvider)` collected
/// by name into `TestComponentImplProvider.getDetails()` (the component's whole configuration), wrapped in the
/// `ComponentsDetails` record as Jackson writes it.
async fn test_components_details(realm: &Realm) -> Result<Answer, Stop> {
    let rows = store::backend()
        .select(
            "component",
            &[
                ("realm_id", json!(realm.id)),
                ("parent_id", json!(realm.id)),
                ("provider_type", json!(TEST_COMPONENT_TYPE)),
            ],
        )
        .await?;
    let mut details = serde_json::Map::new();
    for row in rows.iter() {
        // `getProviderFactory(TestComponentProvider, providerId)` is null for any other id: `factory.create` NPE.
        if row.opt("provider_id") != Some("test-component") {
            return Err(Thrown::NullPointer.into());
        }
        let Some(name) = row.opt("name") else {
            return Err(Stop::Server(
                "Null key for a Map not allowed in JSON".into(),
            ));
        };
        if details.contains_key(name) {
            // `Collectors.toMap`'s `IllegalStateException` (duplicate key): not reproduced.
            return Err(Stop::Server(format!("Duplicate key {name}")));
        }
        let rep = crate::admin::components::internal_representation(realm, row.str("id")).await?;
        let config = rep
            .and_then(|r| serde_json::from_str::<Value>(&r).ok())
            .and_then(|mut r| r.get_mut("config").map(Value::take))
            .unwrap_or_else(|| json!({}));
        details.insert(name.to_owned(), json!({ "config": config }));
    }
    Ok(Answer::Json(
        json!({ "componentsDetailsMap": details }).to_string(),
    ))
}

/// `ApplianceBootstrap.createTemporaryMasterRealmAdminService(clientId, clientSecret)`: a confidential client with
/// service accounts and no standard flow (`ClientManager.createClient`, `enableServiceAccount`), its service account
/// granted master's `admin` role, and the lightweight-token and temporary-admin attributes; `false` with
/// `addClientFailedClientExists` when the client id is taken.
async fn create_temporary_master_realm_admin_service(
    client_id: &str,
    secret: &str,
) -> Result<bool, Stop> {
    let master = deref(crate::realm::realm(crate::realm::seed::ADMIN_REALM))?;
    let rep = json!({
        "clientId": client_id,
        "enabled": true,
        "serviceAccountsEnabled": true,
        "standardFlowEnabled": false,
        "publicClient": false,
        "secret": secret,
    });
    let (mut st, created) = match crate::admin::clients::stage_create(&master, &rep).await {
        Ok(c) => c,
        Err(crate::realm::import::Failure::Conflict(_)) => {
            services_log(
                crate::logging::Level::Error,
                &format!(
                    "KC-SERVICES0109: Failed to add client '{client_id}' to realm '{}': client with client ID exists",
                    crate::realm::seed::ADMIN_REALM
                ),
            );
            return Ok(false);
        }
        Err(e) => return Err(Stop::Server(format!("{e:?}"))),
    };
    let account = st
        .find(
            "user_entity",
            &[("service_account_client_link", &created.id)],
        )
        .map(|r| r.str("id").to_owned());
    let account = deref(account)?;
    let roles = store::backend()
        .select(
            "keycloak_role",
            &[
                ("realm_id", json!(master.id)),
                ("client_role", json!(false)),
                ("name", json!("admin")),
            ],
        )
        .await?;
    // `realm.getRole(AdminRoles.ADMIN)`: `grantRole(null)` dereferences it.
    let admin = deref(roles.first().map(|r| r.str("id").to_owned()))?;
    crate::realm::import::users::grant_role(&mut st, &account, &admin);
    let lightweight = "client.use.lightweight.access.token.enabled";
    crate::realm::import::clients::set_attribute(&mut st, &created.id, lightweight, Some("true"));
    crate::realm::import::clients::set_attribute(
        &mut st,
        &created.id,
        "is_temporary_admin",
        Some("true"),
    );
    let (_, writes) = st.finish();
    store::backend().execute(&writes).await?;
    crate::realm::reload().await?;
    services_log(
        crate::logging::Level::Info,
        &format!(
            "KC-SERVICES0078: Created temporary admin service account with client id {client_id}"
        ),
    );
    Ok(true)
}

/// A `ServicesLogger` line from a request thread.
fn services_log(level: crate::logging::Level, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category: "org.keycloak.services",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// `LoginPageTest`'s copy of the browser flow.
const BROWSER_RULE: &str = "browser - rule";

/// A `FlowUtil` step that found no flow throws `FlowUtil.FlowUtilException`, a test class: its serialized form is not
/// reproduced (a server failure).
fn flow_util(done: Option<()>) -> Result<Answer, Stop> {
    done.map(|()| Answer::Nothing)
        .ok_or_else(|| Stop::Server("FlowUtilException: flow does not exist".into()))
}

/// `RealmManager.importRealm` of a representation: a refused one is the model exception the import throws (its
/// serialized form is not reproduced: a server failure).
async fn import_realm(body: &[u8]) -> Result<String, Stop> {
    crate::admin::realms::import(body)
        .await
        .map_err(|r| Stop::Server(format!("realm import refused ({})", r.status)))
}

/// `RealmProvider.removeRealm(id)` (`RealmManager.removeRealm`'s rows).
pub(super) async fn remove_realm(realm: &Realm) -> Result<(), Stop> {
    let backend = store::backend();
    // Boxed: `realm_removal::writes` is a long chain of reads whose futures a debug build keeps in one frame (1413).
    let writes = Box::pin(crate::admin::realm_removal::writes(backend, realm)).await?;
    Box::pin(backend.execute(&writes)).await?;
    crate::admin::attack_detection::realm_removed(realm);
    Box::pin(crate::realm::reload()).await?;
    Ok(())
}

/// `CacheTest.testStaleCache`'s body.
async fn stale_cache() -> Result<(), Stop> {
    // `assertTrue(x instanceof RealmAdapter)` / `ClientAdapter` of a null model: false.
    let Some(realm) = crate::realm::realm("test") else {
        return Err(junit::assert_true(false, None).unwrap_err().into());
    };
    let Some(app) = realm.client_by_client_id("test-app") else {
        return Err(junit::assert_true(false, None).unwrap_err().into());
    };
    junit::assert_true(app.enabled, None)?;
    store::backend()
        .execute(&[
            Write::Update {
                table: "realm",
                key: vec![("id", json!(realm.id))],
                set: vec![("login_lifespan", json!(200))],
            },
            Write::Update {
                table: "client",
                key: vec![("id", json!(app.id))],
                set: vec![("enabled", json!(false))],
            },
        ])
        .await?;
    crate::realm::reload().await?;
    Ok(())
}

/// The ids of a user's direct role mappings (`getRoleMappingsStream`).
async fn role_mappings(user: &str) -> Result<Vec<String>, String> {
    let rows = store::backend()
        .select("user_role_mapping", &[("user_id", json!(user))])
        .await?;
    Ok(rows.iter().map(|r| r.str("role_id").to_owned()).collect())
}

/// `CacheTest.testRoleMappingsInvalidatedWhenClientRemoved`'s second body.
async fn remove_client_revokes() -> Result<(), Stop> {
    let realm = deref(crate::realm::realm("test"))?;
    let user = deref(crate::users::by_username(&realm.id, "joel").await?)?;
    let granted = role_mappings(&user.id).await?.len() as i64;
    let client = deref(realm.client_by_client_id("foo"))?;
    let mut authz = crate::authz::stored::ObjectRemovals::new(&realm);
    // `removeClient(id)` of a realm-internal client is refused (false); `foo` never is one.
    if let Some(mut writes) = crate::admin::clients::removal_writes(&realm, client, &mut authz)
        .await
        .map_err(|_| Stop::Server("client removal failed".into()))?
    {
        writes.extend(authz.finish());
        store::backend().execute(&writes).await?;
        crate::realm::reload().await?;
    }
    let roles = role_mappings(&user.id).await?;
    // `role.getContainer()` of every mapped role: its realm or client still exists.
    let reloaded = deref(crate::realm::realm("test"))?;
    for role in &roles {
        let rows = store::backend()
            .select("keycloak_role", &[("id", json!(role))])
            .await?;
        let container = rows.first().is_some_and(|r| {
            r.opt("client")
                .map_or(true, |c| reloaded.client_by_id(c).is_some())
        });
        junit::assert_not_null(container, None)?;
    }
    junit::assert_equals(roles.len() as i64, granted - 1, None)?;
    Ok(())
}

/// One session's model changes over one realm's rows (`session.realms().getRealmByName(name)`), staged and then
/// written in one transaction, as the session commits them.
struct Model {
    realm: std::sync::Arc<Realm>,
    st: crate::realm::rows::Staging,
}

impl Model {
    /// A missing realm is the body's NPE.
    async fn open(name: &str) -> Result<Model, Stop> {
        let realm = deref(crate::realm::realm(name))?;
        let id = realm.id.clone();
        let by_realm = || vec![("realm_id", json!(id))];
        let tables = crate::admin::clients::stored(&[
            ("realm", vec![("id", json!(id))]),
            ("client", by_realm()),
            ("keycloak_role", by_realm()),
            ("user_entity", by_realm()),
            ("realm_default_groups", by_realm()),
            ("required_action_provider", by_realm()),
        ])
        .await?;
        Ok(Model {
            realm,
            st: crate::realm::rows::Staging::stored(tables),
        })
    }

    /// `UserProvider.addUser(realm, username)` (`JpaUserProvider.addUser` flushes: a duplicate username is a
    /// `ModelDuplicateException` there and then); `None` for the duplicate.
    fn add_user(&mut self, username: &str) -> Option<String> {
        let lower = username.to_lowercase();
        if self
            .st
            .find(
                "user_entity",
                &[("realm_id", &self.realm.id), ("username", &lower)],
            )
            .is_some()
        {
            return None;
        }
        let realm_id = self.realm.id.clone();
        Some(crate::realm::import::users::add_user(
            &mut self.st,
            &realm_id,
            None,
            username,
            true,
        ))
    }

    /// `addUser` whose duplicate is the flush's `ModelDuplicateException`, not reproduced (see `LinkBrokerUsers`).
    fn add_user_or_duplicate(&mut self, username: &str) -> Result<String, Stop> {
        self.add_user(username)
            .ok_or_else(|| Stop::Server(format!("duplicate user {username}")))
    }

    /// `RealmModel.addClient(clientId)` (`JpaRealmProvider.addClient`): a bare entity, enabled with the standard flow,
    /// every other field the entity's default (no protocol, so no default client scopes).
    fn add_client(&mut self, client_id: &str) -> Result<String, Stop> {
        if crate::realm::import::roles::client_by_client_id(&self.st, &self.realm.id, client_id)
            .is_some()
        {
            return Err(Stop::Server(format!("duplicate client {client_id}")));
        }
        let id = crate::crypto::uuid_v4();
        self.st.insert(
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
                ("realm_id", json!(self.realm.id)),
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

    /// A `UserAdapter` setter.
    fn set_user(&mut self, user: &str, column: &'static str, value: Value) {
        if let Some(i) = self.st.position("user_entity", |r| r.str("id") == user) {
            self.st.set("user_entity", i, column, value);
        }
    }

    /// `credentialManager().updateCredential(UserCredentialModel.password(password))` for a new user.
    fn set_password(&mut self, user: &str, password: &str) {
        let policy =
            crate::credential::PasswordPolicy::parse(self.realm.column_str("password_policy"));
        let (secret, data) = crate::credential::encode(&policy, password);
        self.st.insert(
            "credential",
            vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("type", json!("password")),
                ("user_id", json!(user)),
                ("created_date", json!(crate::clock::current_time_millis())),
                ("user_label", Value::Null),
                ("secret_data", json!(secret)),
                ("credential_data", json!(data)),
                ("priority", json!(10)),
                ("version", json!(0)),
            ],
        );
    }

    /// `UserModel.grantRole(role)`: a null role is the adapter's NPE.
    fn grant(&mut self, user: &str, role: Option<String>) -> Result<(), Stop> {
        crate::realm::import::users::grant_role(&mut self.st, user, &deref(role)?);
        Ok(())
    }

    /// The session's commit, then the read model reloaded.
    async fn commit(self) -> Result<(), Stop> {
        let (_, writes) = self.st.finish();
        store::backend().execute(&writes).await?;
        crate::realm::reload().await?;
        Ok(())
    }
}

/// `ApplianceBootstrap.createMasterRealmAdminUser(username, password, isTemporary, initialUser)`: refused (`false`)
/// when `initialUser` and master has any user (service accounts count), or when the username is taken (the caught
/// `ModelDuplicateException`); otherwise an enabled user with the password and master's `admin` role, marked
/// `is_temporary_admin` when temporary.
async fn create_master_realm_admin_user(
    username: &str,
    password: &str,
    temporary: bool,
    initial_user: bool,
) -> Result<bool, Stop> {
    let mut m = Model::open(crate::realm::seed::ADMIN_REALM).await?;
    if initial_user && !m.st.rows("user_entity").is_empty() {
        return Ok(false);
    }
    let Some(user) = m.add_user(username) else {
        return Ok(false);
    };
    m.set_user(&user, "enabled", json!(true));
    if temporary {
        m.st.insert(
            "user_attribute",
            crate::admin::users::attribute_row(&user, "is_temporary_admin", "true"),
        );
    }
    m.set_password(&user, password);
    let admin = crate::realm::import::roles::realm_role(&m.st, &m.realm.id, "admin");
    m.grant(&user, admin)?;
    m.commit().await?;
    Ok(true)
}

/// `UserSessionProviderTest.loginFailures`' lambda `n`. Changes made in one session are read back by the same session
/// and stored at its end.
fn login_failures(realm: &Realm, n: u8) -> Result<(), Stop> {
    use crate::admin::attack_detection::{self as failures, LoginFailure};
    let now = crate::clock::current_time_millis();
    // `assertNull(failure)`: the adapter's `Object.toString()` (its identity hash is not reproduced).
    let present = |f: &Option<LoginFailure>| {
        f.as_ref()
            .map(|_| "org.keycloak.models.sessions.infinispan.UserLoginFailureAdapter".to_owned())
    };
    match n {
        1 => {
            for (user, count) in [("user1", 1), ("user2", 2)] {
                failures::put(realm, user, LoginFailure::new(count, now));
            }
        }
        2 => {
            let mut f1 = deref(failures::get(realm, "user1"))?;
            junit::assert_equals(1, f1.num_failures, None)?;
            let f2 = deref(failures::get(realm, "user2"))?;
            junit::assert_equals(2, f2.num_failures, None)?;
            f1.num_failures += 1;
            junit::assert_equals(2, f1.num_failures, None)?;
            // `clearFailures()`, read back by the same session.
            f1 = LoginFailure::default();
            junit::assert_equals(0, f1.num_failures, None)?;
            failures::put(realm, "user1", f1);
        }
        3 => {
            failures::remove(realm, "user1");
        }
        4 => {
            junit::assert_null(present(&failures::get(realm, "user1")).as_deref(), None)?;
            failures::remove_all(realm);
        }
        _ => {
            junit::assert_null(present(&failures::get(realm, "user1")).as_deref(), None)?;
            junit::assert_null(present(&failures::get(realm, "user2")).as_deref(), None)?;
        }
    }
    Ok(())
}

/// `session.users().addUser(realm, username)` (`JpaUserProvider.addUser`: created now, the default role, default
/// groups and enabled default required actions), then `setEmail(email)`.
pub(super) async fn add_user(
    realm: &Realm,
    username: &str,
    email: Option<&str>,
) -> Result<String, String> {
    let id = crate::crypto::uuid_v4();
    let email = email.map(str::to_lowercase);
    let constraint = match &email {
        Some(e) if !realm.column_bool("duplicate_emails_allowed") => e.clone(),
        _ => crate::crypto::uuid_v4(),
    };
    let mut writes = vec![Write::Insert {
        table: "user_entity",
        values: vec![
            ("id", json!(id)),
            ("email", email.map_or(Value::Null, Value::String)),
            ("email_constraint", json!(constraint)),
            ("email_verified", json!(false)),
            ("enabled", json!(false)),
            ("federation_link", Value::Null),
            ("first_name", Value::Null),
            ("last_name", Value::Null),
            ("realm_id", json!(realm.id)),
            ("username", json!(username.to_lowercase())),
            ("created_timestamp", json!(crate::clock::system_millis())),
            ("service_account_client_link", Value::Null),
            ("not_before", json!(0)),
        ],
    }];
    if let Some(role) = &realm.rows.default_role {
        writes.push(Write::Insert {
            table: "user_role_mapping",
            values: vec![("role_id", json!(role.id)), ("user_id", json!(id))],
        });
    }
    let defaults = store::backend()
        .select("realm_default_groups", &[("realm_id", json!(realm.id))])
        .await?;
    for g in defaults.iter() {
        writes.push(Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(g.str("group_id"))),
                ("user_id", json!(id)),
                ("membership_type", json!("UNMANAGED")),
            ],
        });
    }
    for a in realm
        .required_actions
        .iter()
        .filter(|a| a.enabled && a.default_action)
    {
        writes.push(Write::Insert {
            table: "user_required_action",
            values: vec![("user_id", json!(id)), ("required_action", json!(a.alias))],
        });
    }
    store::backend().execute(&writes).await?;
    Ok(id)
}

/// `removeUserSessions(realm)`: the realm's online user sessions and their client sessions.
async fn remove_online_sessions(realm_id: &str) -> Result<Vec<Write>, String> {
    let rows = store::backend()
        .select(
            "offline_user_session",
            &[("realm_id", json!(realm_id)), ("offline_flag", json!("0"))],
        )
        .await?;
    let mut writes: Vec<Write> = rows
        .iter()
        .map(|r| Write::Delete {
            table: "offline_client_session",
            key: vec![
                ("user_session_id", json!(r.str("user_session_id"))),
                ("offline_flag", json!("0")),
            ],
        })
        .collect();
    writes.push(Write::Delete {
        table: "offline_user_session",
        key: vec![("realm_id", json!(realm_id)), ("offline_flag", json!("0"))],
    });
    Ok(writes)
}

/// `CredentialModel` as Jackson writes it (`NON_NULL`; the `@JsonIgnore`d legacy getters left out): id, type,
/// userLabel, createdDate, secretData, credentialData.
fn credential_json(c: &crate::users::Credential) -> String {
    let mut m = Vec::new();
    m.push(format!("\"id\":{}", Value::String(c.id.clone())));
    m.push(format!("\"type\":{}", Value::String(c.kind.clone())));
    if let Some(l) = &c.user_label {
        m.push(format!("\"userLabel\":{}", Value::String(l.clone())));
    }
    if let Some(d) = c.created_date {
        m.push(format!("\"createdDate\":{d}"));
    }
    m.push(format!(
        "\"secretData\":{}",
        Value::String(c.secret_data.clone())
    ));
    m.push(format!(
        "\"credentialData\":{}",
        Value::String(c.credential_data.clone())
    ));
    format!("{{{}}}", m.join(","))
}

/// `filterByEpochTimeStamp`'s five times: two days and a second either side of `time`, and `time` itself.
fn around(time: i64) -> [i64; 5] {
    let two_days = 2 * 24 * 3600 * 1000;
    [
        time - two_days,
        time - 1000,
        time,
        time + 1000,
        time + two_days,
    ]
}

/// `JpaEventStoreProvider.onEvent(AdminEvent, includeRepresentation)` of an event with empty `AuthDetails`, no
/// resource and no details.
fn admin_event(realm_id: &str, time: i64, operation: &str, representation: Option<&str>) -> Write {
    Write::Insert {
        table: "admin_event_entity",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("admin_event_time", json!(time)),
            ("realm_id", json!(realm_id)),
            ("operation_type", json!(operation)),
            ("auth_realm_id", Value::Null),
            ("auth_client_id", Value::Null),
            ("auth_user_id", Value::Null),
            ("ip_address", Value::Null),
            ("resource_path", Value::Null),
            (
                "representation",
                representation.map_or(Value::Null, |r| json!(r)),
            ),
            ("error", Value::Null),
            ("resource_type", Value::Null),
            ("details_json", Value::Null),
        ],
    }
}

/// `JpaEventStoreProvider.onEvent(Event)` of an event with only realm, type and time.
fn login_event(realm_id: &str, time: i64, event_type: &str) -> Write {
    Write::Insert {
        table: "event_entity",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("client_id", Value::Null),
            ("details_json", Value::Null),
            ("error", Value::Null),
            ("ip_address", Value::Null),
            ("realm_id", json!(realm_id)),
            ("session_id", Value::Null),
            ("event_time", json!(time)),
            ("type", json!(event_type)),
            ("user_id", Value::Null),
            ("details_json_long_value", Value::Null),
        ],
    }
}

async fn top_group_exists(realm_id: &str, name: &str) -> Result<bool, String> {
    let rows = store::backend()
        .select(
            "keycloak_group",
            &[
                ("realm_id", json!(realm_id)),
                ("parent_group", json!(crate::admin::groups::TOP_PARENT)),
                ("name", json!(name)),
                ("type", json!(0)),
            ],
        )
        .await?;
    Ok(!rows.is_empty())
}

/// `realm.createGroup(name)`: a top-level realm group with a new id.
async fn create_top_group(realm_id: &str, name: &str) -> Result<String, String> {
    let id = crate::crypto::uuid_v4();
    store::backend()
        .execute(&[Write::Insert {
            table: "keycloak_group",
            values: vec![
                ("id", json!(id)),
                ("name", json!(name)),
                ("parent_group", json!(crate::admin::groups::TOP_PARENT)),
                ("realm_id", json!(realm_id)),
                ("type", json!(0)),
                ("description", Value::Null),
            ],
        }])
        .await?;
    Ok(id)
}

/// The realm's identity providers `ORDER BY alias`.
pub(super) fn sorted_idps(realm: &Realm) -> Vec<IdentityProvider> {
    let mut all = realm.identity_providers.clone();
    idps::sort_by_alias(&mut all);
    all
}

/// `IdentityProviderQuery.userAuthentication()`: factories of the user-authentication type, social ones included.
pub(super) fn user_authentication(i: &IdentityProvider) -> bool {
    let types = idps::types(&i.provider_id);
    types.contains(&"USER_AUTHENTICATION")
        || (types.is_empty() && idps::known_provider(&i.provider_id))
}

/// `getForLogin(FetchMode.ALL, null)`: the realm-level providers, then the organizations' ones, each enabled, not
/// link-only and not hidden on login (`LoginFilter`), by alias.
fn for_login(realm: &Realm) -> Vec<String> {
    let usable = |i: &IdentityProvider| {
        user_authentication(i)
            && i.enabled
            && i.link_only != Some(true)
            && i.hide_on_login_column != Some(true)
    };
    let all = sorted_idps(realm);
    let realm_level = all
        .iter()
        .filter(|i| usable(i) && i.organization_id.is_none());
    let organizations = all
        .iter()
        .filter(|i| usable(i) && i.organization_id.is_some());
    realm_level
        .chain(organizations)
        .filter_map(|i| i.alias.clone())
        .collect()
}

/// The old suite's `OIDCAdvancedRequestParamsTest` lambdas: a table of their own, run from the old
/// suite's `testing/run-on-server` ([`super::testsuite::run_on_server`]).
pub mod oidc_advanced_request_params_test;

/// `tracing.TracingProviderTest`'s `TracingConsumer`s (keycloak-tests-base 26.5.3; synthetic names from `javap -p`),
/// run over keyclaw's `TracingProvider` ([`crate::tracing_provider`]) inside the run-on-server request's resource
/// method span, as `runOnServerTracing` runs them: provider class asserted, the consumer, then every open span ended.
pub mod tracing_provider_test {
    use opentelemetry::trace::{SpanContext, SpanId, Status, TraceFlags};

    use super::super::run_on_server::{Thrown, hamcrest};
    use crate::tracing_provider::{Session, Throwable};

    const TEST: &str = "org.keycloak.tests.tracing.TracingProviderTest";
    const RESOURCE: &str =
        "org.keycloak.testframework.remote.providers.runonserver.RunOnServerRealmResourceProvider";

    /// One test's consumer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Consumer {
        ParentSpan,
        DifferentTracer,
        SpanInfo,
        ErrorInSpan,
        TraceSuccessful,
        TraceSuccessfulValue,
        TraceWithError,
        TraceNestedSpans,
        TraceNestedSpansNotEnded,
        MultipleNotEnded,
        TraceMultipleAlwaysEnded,
    }

    /// The consumer of the `TracingConsumer` lambda whose synthetic method is `method`.
    pub fn consumer(method: &str) -> Option<Consumer> {
        Some(match method {
            "lambda$parentSpan$bb8877ce$1" => Consumer::ParentSpan,
            "lambda$differentTracer$bb8877ce$1" => Consumer::DifferentTracer,
            "lambda$spanInfo$bb8877ce$1" => Consumer::SpanInfo,
            "lambda$errorInSpan$bb8877ce$1" => Consumer::ErrorInSpan,
            "lambda$traceSuccessful$bb8877ce$1" => Consumer::TraceSuccessful,
            "lambda$traceSuccessfulValue$bb8877ce$1" => Consumer::TraceSuccessfulValue,
            "lambda$traceWithError$bb8877ce$1" => Consumer::TraceWithError,
            "lambda$traceNestedSpans$bb8877ce$1" => Consumer::TraceNestedSpans,
            "lambda$traceNestedSpansNotEnded$bb8877ce$1" => Consumer::TraceNestedSpansNotEnded,
            "lambda$multipleNotEnded$bb8877ce$1" => Consumer::MultipleNotEnded,
            "lambda$traceMultipleAlwaysEnded$bb8877ce$1" => Consumer::TraceMultipleAlwaysEnded,
            _ => return None,
        })
    }

    /// `runOnServerTracing`'s lambda on the running server.
    pub fn run(consumer: Consumer) -> Result<(), Thrown> {
        hamcrest::is_str(
            "",
            Some(crate::tracing_provider::provider_class()),
            "OTelTracingProvider",
        )?;
        let mut s = Session::new().resource_method(RESOURCE, "runOnServer");
        let result = run_in(&mut s, consumer);
        s.finish();
        result
    }

    /// The consumer and the cleanup, over `s`.
    pub fn run_in(s: &mut Session, consumer: Consumer) -> Result<(), Thrown> {
        body(s, consumer)?;
        while !s.validate_all_spans_ended() {
            s.end_span();
        }
        Ok(())
    }

    /// A failure inside `trace(...)`: an assertion, or the `IllegalStateException` `traceWithError` throws.
    enum Fail {
        Thrown(Thrown),
        IllegalState(String),
    }

    impl From<Thrown> for Fail {
        fn from(t: Thrown) -> Fail {
            Fail::Thrown(t)
        }
    }

    /// What `error(e)` records for a failure passing through `trace`.
    fn throwable(f: &Fail) -> Throwable {
        match f {
            Fail::IllegalState(m) => Throwable::new("java.lang.IllegalStateException", m),
            Fail::Thrown(Thrown::Assertion(m)) => Throwable::new("java.lang.AssertionError", m),
            Fail::Thrown(t) => Throwable::new("java.lang.AssertionError", &format!("{t:?}")),
        }
    }

    fn unwrap(r: Result<(), Fail>) -> Result<(), Thrown> {
        r.map_err(|f| match f {
            Fail::Thrown(t) => t,
            // Only `traceWithError` throws it, and catches it.
            Fail::IllegalState(m) => {
                Thrown::Assertion(format!("java.lang.IllegalStateException: {m}"))
            }
        })
    }

    /// `((ReadableSpan) tracing.getCurrentSpan()).toSpanData().getName()` is `name`.
    fn current_named(s: &Session, name: &str) -> Result<(), Thrown> {
        let data = s.span_data(&s.current_context());
        hamcrest::is_str("", data.as_ref().map(|d| d.name.as_ref()), name)
    }

    /// `parent.getSpanContext().getSpanId()` is `((ReadableSpan) child).getParentSpanContext().getSpanId()`.
    fn parent_of(s: &Session, parent: &SpanContext, child: &SpanContext) -> Result<(), Thrown> {
        let actual = s
            .span_data(child)
            .map_or(SpanId::INVALID, |d| d.parent_span_id);
        hamcrest::is_str("", Some(&actual.to_string()), &parent.span_id().to_string())
    }

    fn same(a: &SpanContext, b: &SpanContext) -> bool {
        a.is_valid() && a == b
    }

    fn attribute(s: &Session, key: &str) -> Option<String> {
        let data = s.span_data(&s.current_context())?;
        data.attributes
            .iter()
            .find(|kv| kv.key.as_str() == key)
            .map(|kv| kv.value.to_string())
    }

    fn body(s: &mut Session, consumer: Consumer) -> Result<(), Thrown> {
        match consumer {
            Consumer::ParentSpan => {
                let current = s.current_context();
                hamcrest::not_null_value("", current.is_valid())?;
                hamcrest::is_bool("", s.span_data(&current).is_some(), true)?;
                hamcrest::is_str("", attribute(s, "code.function").as_deref(), "runOnServer")?;
                hamcrest::is_str("", attribute(s, "code.namespace").as_deref(), RESOURCE)?;
                current_named(s, "RunOnServerRealmResourceProvider.runOnServer")
            }
            Consumer::DifferentTracer => {
                let version = crate::tracing_provider::VERSION;
                let (t1, t2, t3) = (
                    s.tracer("tracer1", version),
                    s.tracer("tracer2", version),
                    s.tracer("tracer1", version),
                );
                for _ in 0..3 {
                    hamcrest::not_null_value("", true)?;
                }
                hamcrest::is_bool("", t1 == t2, false)?;
                hamcrest::is_bool("", t2 == t3, false)?;
                hamcrest::is_bool("", t3 == t1, true)?;
                let (old, new) = (s.tracer("tracer1", "25.0.0"), s.tracer("tracer1", "26.0.0"));
                hamcrest::not_null_value("", true)?;
                hamcrest::not_null_value("", true)?;
                hamcrest::is_bool("", old == new, false)
            }
            Consumer::SpanInfo => {
                let span = s.start_span("MyTracer", "sameSpan");
                let inner = (|| {
                    let current = s.current_context();
                    hamcrest::not_null_value("", current.is_valid())?;
                    hamcrest::is_bool("", same(&current, &span), true)?;
                    hamcrest::is_bool("", current == span, true)?;
                    hamcrest::is_bool("", current.trace_flags() == TraceFlags::SAMPLED, true)?;
                    hamcrest::is_bool("", s.is_recording(&current), true)?;
                    hamcrest::is_bool("", s.span_data(&current).is_some(), true)?;
                    current_named(s, "sameSpan")
                })();
                s.end_span();
                inner?;
                hamcrest::is_bool("", s.is_recording(&span), false)?;
                hamcrest::is_bool("", !same(&s.current_context(), &span), true)
            }
            Consumer::ErrorInSpan => {
                let span = s.start_span("MyTracer", "something");
                let inner = (|| {
                    let current = s.current_context();
                    hamcrest::not_null_value("", current.is_valid())?;
                    hamcrest::is_bool("", same(&current, &span), true)?;
                    s.error(&Throwable::new(
                        "java.lang.RuntimeException",
                        "something bad happened",
                    ));
                    let current = s.current_context();
                    hamcrest::is_bool("", same(&current, &span), true)?;
                    let data = s.span_data(&current);
                    hamcrest::is_bool("", data.is_some(), true)?;
                    let data = data.expect("recording");
                    hamcrest::is_bool(
                        "",
                        data.status == Status::error("something bad happened"),
                        true,
                    )?;
                    hamcrest::is_str("", Some(data.name.as_ref()), "something")?;
                    hamcrest::is_long("", data.events.len() as i64, 1)?;
                    let event = data.events.iter().next().expect("one event");
                    hamcrest::is_bool("", event.name == "exception", true)?;
                    let get = |k: &str| {
                        event
                            .attributes
                            .iter()
                            .find(|kv| kv.key.as_str() == k)
                            .map(|kv| kv.value.to_string())
                    };
                    hamcrest::is_str("", get("exception.escaped").as_deref(), "true")?;
                    hamcrest::is_str(
                        "",
                        get("exception.message").as_deref(),
                        "something bad happened",
                    )?;
                    hamcrest::is_bool(
                        "",
                        get("exception.stacktrace").is_some_and(|t| !t.is_empty()),
                        true,
                    )?;
                    hamcrest::is_str(
                        "",
                        get("exception.type").as_deref(),
                        "java.lang.RuntimeException",
                    )
                })();
                s.end_span();
                inner
            }
            Consumer::TraceSuccessful => unwrap(s.trace(
                "io.opentelemetry.api.OpenTelemetry",
                "successful",
                throwable,
                |s, _| Ok(current_named(s, "OpenTelemetry.successful")?),
            )),
            Consumer::TraceSuccessfulValue => {
                let name = s.trace(
                    "io.opentelemetry.api.OpenTelemetry",
                    "successful",
                    throwable,
                    |s, _| {
                        let name = "OpenTelemetry.successful";
                        current_named(s, name)?;
                        Ok(name.to_owned())
                    },
                );
                let name = match name {
                    Ok(n) => n,
                    Err(f) => return unwrap(Err(f)),
                };
                hamcrest::not_null_value("", true)?;
                hamcrest::is_str("", Some(&name), "OpenTelemetry.successful")
            }
            Consumer::TraceWithError => {
                let r = s.trace(TEST, "errorSpan", throwable, |s, _| {
                    current_named(s, "TracingProviderTest.errorSpan")?;
                    Err::<(), _>(Fail::IllegalState("some invalid error".into()))
                });
                match r {
                    Err(Fail::IllegalState(m)) => {
                        hamcrest::is_str("", Some(&m), "some invalid error")
                    }
                    Err(Fail::Thrown(t)) => Err(t),
                    Ok(()) => Err(Thrown::Assertion(
                        "The IllegalStateException was not propagated".into(),
                    )),
                }
            }
            Consumer::TraceNestedSpans => {
                unwrap(s.trace(TEST, "test1", throwable, |s, span| {
                    current_named(s, "TracingProviderTest.test1")?;
                    s.trace(TEST, "test2", throwable, |s, span2| {
                        current_named(s, "TracingProviderTest.test2")?;
                        Ok(parent_of(s, &span, &span2)?)
                    })
                }))?;
                hamcrest::is_bool("", s.validate_all_spans_ended(), true)
            }
            Consumer::TraceNestedSpansNotEnded => {
                unwrap(s.trace(TEST, "test1", throwable, |s, span| {
                    current_named(s, "TracingProviderTest.test1")?;
                    let span2 = s.start_span_of_class(TEST, "test2");
                    hamcrest::not_null_value("", span2.is_valid())?;
                    hamcrest::is_bool("", same(&span2, &s.current_context()), true)?;
                    current_named(s, "TracingProviderTest.test2")?;
                    Ok(parent_of(s, &span, &span2)?)
                }))?;
                hamcrest::is_bool("", s.validate_all_spans_ended(), false)
            }
            Consumer::MultipleNotEnded => {
                let span1 = s.start_span_of_class(TEST, "test1");
                current_named(s, "TracingProviderTest.test1")?;
                let span2 = s.start_span_of_class(TEST, "test2");
                current_named(s, "TracingProviderTest.test2")?;
                parent_of(s, &span1, &span2)?;
                let span3 = s.start_span_of_class(TEST, "test3");
                current_named(s, "TracingProviderTest.test3")?;
                parent_of(s, &span2, &span3)?;
                let span4 = s.start_span_of_class(TEST, "test4");
                current_named(s, "TracingProviderTest.test4")?;
                parent_of(s, &span3, &span4)?;
                s.end_span();
                current_named(s, "TracingProviderTest.test3")?;
                s.start_span_of_class(TEST, "test5");
                current_named(s, "TracingProviderTest.test5")?;
                // The test compares span1 and span2 again here, not span3 and span5.
                parent_of(s, &span1, &span2)?;
                hamcrest::is_bool("", s.validate_all_spans_ended(), false)
            }
            Consumer::TraceMultipleAlwaysEnded => {
                unwrap(s.trace(TEST, "test1", throwable, |s, span| {
                    current_named(s, "TracingProviderTest.test1")?;
                    s.trace(TEST, "test2", throwable, |s, span2| {
                        current_named(s, "TracingProviderTest.test2")?;
                        parent_of(s, &span, &span2)?;
                        s.trace(TEST, "test3", throwable, |s, span3| {
                            current_named(s, "TracingProviderTest.test3")?;
                            Ok(parent_of(s, &span2, &span3)?)
                        })?;
                        s.trace(TEST, "test4", throwable, |s, span4| {
                            current_named(s, "TracingProviderTest.test4")?;
                            Ok(parent_of(s, &span2, &span4)?)
                        })?;
                        s.trace(TEST, "test5", throwable, |s, span5| {
                            current_named(s, "TracingProviderTest.test5")?;
                            parent_of(s, &span2, &span5)?;
                            s.trace(TEST, "test6", throwable, |s, span6| {
                                current_named(s, "TracingProviderTest.test6")?;
                                Ok(parent_of(s, &span5, &span6)?)
                            })
                        })
                    })
                }))?;
                hamcrest::is_bool("", s.validate_all_spans_ended(), true)
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const ALL: [Consumer; 11] = [
            Consumer::ParentSpan,
            Consumer::DifferentTracer,
            Consumer::SpanInfo,
            Consumer::ErrorInSpan,
            Consumer::TraceSuccessful,
            Consumer::TraceSuccessfulValue,
            Consumer::TraceWithError,
            Consumer::TraceNestedSpans,
            Consumer::TraceNestedSpansNotEnded,
            Consumer::MultipleNotEnded,
            Consumer::TraceMultipleAlwaysEnded,
        ];

        fn session() -> Session {
            let config = crate::config::Config::default();
            Session::with_provider(crate::tracing_provider::build(&config))
                .resource_method(RESOURCE, "runOnServer")
        }

        #[test]
        fn every_consumer_passes_on_the_otel_provider_and_leaves_no_span_open() {
            for c in ALL {
                let mut s = session();
                assert_eq!(run_in(&mut s, c), Ok(()), "{c:?}");
                assert!(s.validate_all_spans_ended(), "{c:?}");
            }
        }

        #[test]
        fn consumers_are_named_by_their_synthetic_methods() {
            assert_eq!(
                consumer("lambda$parentSpan$bb8877ce$1"),
                Some(Consumer::ParentSpan)
            );
            assert_eq!(consumer("lambda$traceMultipleAlwaysEnded$11"), None);
        }

        #[test]
        fn without_tracing_enabled_the_provider_is_noop() {
            assert_eq!(
                run(Consumer::ParentSpan),
                Err(Thrown::Assertion(
                    "\nExpected: is \"OTelTracingProvider\"\n     but: was \"NoopTracingProvider\""
                        .into()
                ))
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TESTS: &str = "org.keycloak.tests.";

    #[test]
    fn every_entry_is_an_upstream_test_lambda() {
        for e in TABLE {
            assert!(e.class.starts_with(TESTS), "{}", e.class);
            assert!(e.method.starts_with("lambda$"), "{}", e.method);
        }
        let mut keys: Vec<(&str, &str)> = TABLE.iter().map(|e| (e.class, e.method)).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), TABLE.len());
    }

    /// The second pass's sites: every lambda of these classes that the tests JAR holds (`javap -p`).
    #[test]
    fn the_model_and_welcome_page_lambdas_are_in_the_table() {
        let count = |class: &str| TABLE.iter().filter(|e| e.class == class).count();
        assert_eq!(count("org.keycloak.tests.model.CacheTest"), 4);
        assert_eq!(count("org.keycloak.tests.model.ImportTest"), 6);
        assert_eq!(count("org.keycloak.tests.i18n.LoginPageTest"), 2);
        assert_eq!(
            count("org.keycloak.tests.welcomepage.WelcomePageWithServiceAccountTest"),
            2
        );
    }

    #[test]
    fn credentials_are_written_as_jackson_writes_a_credential_model() {
        let c = crate::users::Credential {
            id: "c1".into(),
            kind: "password".into(),
            secret_data: r#"{"value":"x","salt":"y"}"#.into(),
            credential_data: r#"{"hashIterations":5}"#.into(),
            priority: 10,
            created_date: Some(1700000000000),
            version: 0,
            user_label: None,
        };
        assert_eq!(
            credential_json(&c),
            r#"{"id":"c1","type":"password","createdDate":1700000000000,"secretData":"{\"value\":\"x\",\"salt\":\"y\"}","credentialData":"{\"hashIterations\":5}"}"#
        );
    }

    /// Hamcrest 2.2's own messages for `assertThat(list, contains("a", "b"))`.
    #[test]
    fn hamcrest_contains_messages() {
        let check = |actual: &[&str], but: &str| {
            let actual: Vec<String> = actual.iter().map(|s| s.to_string()).collect();
            let expected =
                format!("\nExpected: iterable containing [\"a\", \"b\"]\n     but: {but}");
            assert_eq!(
                hamcrest::contains("", &actual, &["a", "b"]),
                Err(Thrown::Assertion(expected))
            );
        };
        check(&["a", "x"], "item 1: was \"x\"");
        check(&["a"], "no item was \"b\"");
        check(&["a", "b", "c"], "not matched: \"c\"");
        check(&[], "no item was \"a\"");
        assert_eq!(
            hamcrest::contains("", &["a".into(), "b".into()], &["a", "b"]),
            Ok(())
        );
    }

    /// `ConcurrentLoginTest`'s lambda as Java serializes it (`SerializedLambda`, JDK 25, the tests JAR on the class
    /// path) with `new AtomicReference<>("sid-1")` captured.
    const ATOMIC_CAPTURE: &str = "rO0ABXNyACFqYXZhLmxhbmcuaW52b2tlLlNlcmlhbGl6ZWRMYW1iZGFvYdCULCk2hQIACkkADmltcGxNZXRob2RLaW5kWwAMY2FwdHVyZWRBcmdzdAATW0xqYXZhL2xhbmcvT2JqZWN0O0wADmNhcHR1cmluZ0NsYXNzdAARTGphdmEvbGFuZy9DbGFzcztMABhmdW5jdGlvbmFsSW50ZXJmYWNlQ2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAB1mdW5jdGlvbmFsSW50ZXJmYWNlTWV0aG9kTmFtZXEAfgADTAAiZnVuY3Rpb25hbEludGVyZmFjZU1ldGhvZFNpZ25hdHVyZXEAfgADTAAJaW1wbENsYXNzcQB+AANMAA5pbXBsTWV0aG9kTmFtZXEAfgADTAATaW1wbE1ldGhvZFNpZ25hdHVyZXEAfgADTAAWaW5zdGFudGlhdGVkTWV0aG9kVHlwZXEAfgADeHAAAAAGdXIAE1tMamF2YS5sYW5nLk9iamVjdDuQzlifEHMpbAIAAHhwAAAAAXNyACtqYXZhLnV0aWwuY29uY3VycmVudC5hdG9taWMuQXRvbWljUmVmZXJlbmNl5ldx1FV4VMYCAAFMAAV2YWx1ZXQAEkxqYXZhL2xhbmcvT2JqZWN0O3hwdAAFc2lkLTF2cgA4b3JnLmtleWNsb2FrLnRlc3RzLmFkbWluLmNvbmN1cnJlbmN5LkNvbmN1cnJlbnRMb2dpblRlc3QAAAAAAAAAAAAAAHhwdABFb3JnL2tleWNsb2FrL3Rlc3RmcmFtZXdvcmsvcmVtb3RlL3Byb3ZpZGVycy9ydW5vbnNlcnZlci9GZXRjaE9uU2VydmVydAADcnVudAA5KExvcmcva2V5Y2xvYWsvbW9kZWxzL0tleWNsb2FrU2Vzc2lvbjspTGphdmEvbGFuZy9PYmplY3Q7dAA4b3JnL2tleWNsb2FrL3Rlc3RzL2FkbWluL2NvbmN1cnJlbmN5L0NvbmN1cnJlbnRMb2dpblRlc3R0ACtsYW1iZGEkY29uY3VycmVudExvZ2luU2luZ2xlVXNlciRlODUzNDQwYSQxdABmKExqYXZhL3V0aWwvY29uY3VycmVudC9hdG9taWMvQXRvbWljUmVmZXJlbmNlO0xvcmcva2V5Y2xvYWsvbW9kZWxzL0tleWNsb2FrU2Vzc2lvbjspTGphdmEvbGFuZy9PYmplY3Q7cQB+AA8=";

    #[test]
    fn an_atomic_reference_capture_is_recognised() {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(ATOMIC_CAPTURE)
            .unwrap();
        let stream = crate::java::jser::read(&bytes).unwrap();
        let lambda = &stream.contents[0];
        let class = match lambda.field("capturingClass") {
            Some(crate::java::jser::Value::Class(c)) => c.clone(),
            other => panic!("{other:?}"),
        };
        let method = lambda
            .field("implMethodName")
            .and_then(|m| m.as_str())
            .unwrap();
        let args = match lambda.field("capturedArgs") {
            Some(crate::java::jser::Value::Array { items, .. }) => items.clone(),
            other => panic!("{other:?}"),
        };
        let (l, captured) =
            super::super::run_on_server::recognise(TABLE, &class, method, &args).unwrap();
        assert_eq!(*l, Lambda::ClientSessionCount);
        assert_eq!(captured[0].str(), "sid-1");
    }

    /// The lambdas of measure-27's "no site list" group and `WelcomePageTest` (names from `javap -p` over the tests
    /// JAR): each class's run-on-server lambda, with its captured-argument types.
    #[test]
    fn the_lambdas_3_sites_are_in_the_table() {
        let args = |class: &str| {
            TABLE
                .iter()
                .filter(|e| e.class == class)
                .map(|e| e.args.to_vec())
                .collect::<Vec<_>>()
        };
        let none: Vec<Vec<Kind>> = vec![vec![]];
        assert_eq!(
            args("org.keycloak.tests.transactions.TransactionsTest"),
            none
        );
        assert_eq!(args("org.keycloak.tests.admin.DeclarativeUserTest"), none);
        assert_eq!(
            args("org.keycloak.tests.admin.ComponentsTest$TestComponents"),
            none
        );
        assert_eq!(args("org.keycloak.tests.welcomepage.WelcomePageTest"), none);
        assert_eq!(
            args("org.keycloak.tests.admin.realm.RealmAttributesTest"),
            vec![vec![Kind::Str]]
        );
    }

    #[test]
    fn server_option_lambdas_answer_as_the_oracle() {
        use crate::config::Config;
        let config = |cli: &[(&str, &str)]| Config {
            cli: cli
                .iter()
                .map(|(k, v)| (format!("kc.{k}"), (*v).to_owned()))
                .collect(),
            ..Config::default()
        };
        // DbTest's server (`--db=dev-mem`) and a PostgreSQL one both pass; a custom driver too (null branch).
        assert!(postgres_target_server_type(&config(&[("db", "dev-mem")])).is_ok());
        assert!(postgres_target_server_type(&config(&[("db", "postgres")])).is_ok());
        assert!(
            postgres_target_server_type(&config(&[("db", "postgres"), ("db-driver", "x.Driver")]))
                .is_ok()
        );
        // A targetServerType in the URL leaves the option null while db and driver are PostgreSQL's: the assertion
        // fails as upstream's would.
        let in_url = config(&[
            ("db", "postgres"),
            ("db-url", "jdbc:postgresql://h/k?targetServerType=any"),
        ]);
        assert!(
            matches!(postgres_target_server_type(&in_url), Err(Thrown::AssertionFailed(m))
            if m == "expected: <primary> but was: <null>")
        );

        let tracing = config(&[
            ("tracing-enabled", "true"),
            (
                "spi-connections-http-client-default-connection-ttl-millis",
                "1",
            ),
            (
                "spi-connections-http-client-default-socket-timeout-millis",
                "2222",
            ),
            (
                "spi-connections-http-client-opentelemetry-connection-ttl-millis",
                "2",
            ),
            (
                "spi-connections-http-client-opentelemetry-socket-timeout-millis",
                "3333",
            ),
        ]);
        assert!(http_client_factories(&tracing, true).is_ok());
        assert!(
            matches!(http_client_factories(&tracing, false), Err(Thrown::Assertion(m))
            if m == "\nExpected: is <true>\n     but: was <false>")
        );
        assert!(
            matches!(http_client_factories(&config(&[]), true), Err(Thrown::Assertion(m))
            if m == "\nExpected: is \"1\"\n     but: was null")
        );
    }

    fn attributes(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn failure(r: Result<(), Stop>) -> String {
        match r {
            Err(Stop::Thrown(Thrown::AssertionFailed(m))) => m,
            Err(Stop::Server(m)) => format!("server: {m}"),
            Err(Stop::Thrown(t)) => format!("{t:?}"),
            Ok(()) => "ok".into(),
        }
    }

    /// `RealmModel.getAttribute(name, default)`: empty and absent values are the default; others parse as Java does.
    #[test]
    fn empty_attribute_values_read_as_defaults() {
        let empty = attributes(&[
            ("myboolean", ""),
            ("mylong", ""),
            ("myint", ""),
            ("actionTokenGeneratedByUserLifespan.something", ""),
        ]);
        assert_eq!(failure(empty_attribute_defaults(&empty)), "ok");
        assert_eq!(failure(empty_attribute_defaults(&attributes(&[]))), "ok");
        assert_eq!(
            failure(empty_attribute_defaults(&attributes(&[
                ("myboolean", "TRUE"),
                ("mylong", "+123")
            ]))),
            "ok"
        );
        assert_eq!(
            failure(empty_attribute_defaults(&attributes(&[(
                "myboolean",
                "yes"
            )]))),
            "expected: <true> but was: <false>"
        );
        assert_eq!(
            failure(empty_attribute_defaults(&attributes(&[("mylong", "7")]))),
            "expected: <7> but was: <123>"
        );
        assert_eq!(
            failure(empty_attribute_defaults(&attributes(&[(
                "actionTokenGeneratedByUserLifespan.something",
                "300"
            )]))),
            "expected: <null> but was: <300>"
        );
        assert!(
            failure(empty_attribute_defaults(&attributes(&[(
                "myint",
                "4294967296"
            )])))
            .starts_with("server: ")
        );
        assert!(
            failure(empty_attribute_defaults(&attributes(&[("mylong", "+-1")])))
                .starts_with("server: ")
        );
    }

    #[test]
    fn epoch_times() {
        assert_eq!(
            around(1_000_000_000_000),
            [
                999_827_200_000,
                999_999_999_000,
                1_000_000_000_000,
                1_000_000_001_000,
                1_000_172_800_000
            ]
        );
    }
}
