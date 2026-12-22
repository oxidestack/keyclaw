//! The run-on-server method references to upstream's static Java setup methods, and the fine-grained admin
//! permissions v1 setup lambdas, that keyclaw runs natively: `AuthzCleanupTest::setup`,
//! `FineGrainedAdminDefaultRealmTest::setup5152` / `setupDeleteTest` / `invokeDelete`,
//! `AbstractFineGrainedAdminTest::setupPolices` / `setupUsers` / `setupTokenExchange`,
//! `IllegalAdminUpgradeTest::setupUsers` and `FineGrainedAdminSearchTest`'s five setup lambdas (keycloak-tests-base
//! 26.5.3).
//!
//! A method reference is serialized as a direct method handle: its `implMethodName` is the Java method's own name and
//! its capturing class the class holding the expression (`FineGrainedAdminMasterRealmTest` for its
//! `FineGrainedAdminRestTest::setupPolices`); none captures arguments (`javap -p` over the tests JAR). Each body is
//! ported once over keyclaw's own model: the model operations it calls (`addUser`, `setEmail`, `updateCredential`,
//! `grantRole`, `addRole`, `addClient`, `createGroup`, ...) and `AdminPermissions.management`'s v1 permission setup
//! (`setPermissionsEnabled`, the scope permissions by name, `rolePolicy`, the policy store's `create`,
//! `addAssociatedPolicy`) are staged over the realm's rows and its permissions client's resource server, then written
//! in one transaction, as the session commits them.

use serde_json::{Value, json};

use super::run_on_server::{Answer, Entry, Thrown, junit};
use super::test_on_server::consent_model::{Lifecycle, Variant};
use crate::authz::admin_permissions_v1::{self as v1, Object};
use crate::realm::Realm;
use crate::realm::import::{groups, roles, users};
use crate::realm::rows::Staging;
use crate::store::{self, Write};

/// What a recognised setup does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setup {
    /// `AuthzCleanupTest::setup`: two role policies on `myclient`'s resource server of realm `default`.
    AuthzCleanup,
    /// `FineGrainedAdminDefaultRealmTest::setup5152`: user `realm-admin` with `realm-admin`.
    RealmAdmin5152,
    /// `FineGrainedAdminDefaultRealmTest::setupDeleteTest`: a role, a client with a role, a group, each with
    /// permissions enabled, and the users permissions.
    DeleteTestSetup,
    /// `FineGrainedAdminDefaultRealmTest::invokeDelete`: removes them, checking the permissions client's resources.
    InvokeDelete,
    /// `AbstractFineGrainedAdminTest::setupPolices`.
    Policies,
    /// `AbstractFineGrainedAdminTest::setupUsers`.
    Users,
    /// `AbstractFineGrainedAdminTest::setupTokenExchange` (realm `master`).
    TokenExchange,
    /// `IllegalAdminUpgradeTest::setupUsers` (realms `default` and `master`).
    IllegalUpgradeUsers,
    /// `FineGrainedAdminSearchTest.testUserPagination`'s lambda.
    SearchUserPagination,
    /// `FineGrainedAdminSearchTest.testClientsSearch`'s lambda `n` (1 to 3).
    SearchClients(u8),
    /// `FineGrainedAdminSearchTest.testClientsSearchAfterFirstPage`'s lambda.
    SearchClientsAfterFirstPage,
    /// `UserSessionProviderTest::testGetCountByClient`: `createSessions`, then 3 active sessions of `test-app` and 1
    /// of `third-party`.
    SessionCountByClient,
    /// `UserSessionProviderTest::testOnUserRemoved`: `createSessions`, then 2 and 1 sessions of `user1` and `user2`;
    /// `user1` removed; then 0 and 1.
    SessionsOnUserRemoved,
    /// `UserSessionProviderTest.testOnUserRemovedLazyUserAttributesAreLoaded`'s lambda: `user1`'s
    /// `setSingleAttribute("customAttribute", "value1")`.
    SessionUserAttribute,
    /// `UserSessionProviderTest::testOnUserRemovedLazyUserAttributesAreLoaded`: `user1` removed, the removed user's
    /// `getAttributes()` holding 5 names.
    RemovedUserAttributes,
    /// `UserConsentModelTest` / `UserConsentWithUserStorageModelTest`'s `before` and `after` lambdas.
    Consent(Lifecycle),
    /// `KcOidcBrokerTokenExchangeTest::setupRealm` (realms `consumer` and `provider`).
    BrokerTokenExchange,
}

const fn entry(class: &'static str, method: &'static str, lambda: Setup) -> Entry<Setup> {
    Entry {
        class,
        method,
        args: &[],
        lambda,
    }
}

#[cfg(test)]
const FGAP: &str = "org.keycloak.tests.admin.finegrainedadminv1.";

macro_rules! fgap {
    ($class:literal) => {
        concat!("org.keycloak.tests.admin.finegrainedadminv1.", $class)
    };
}

pub const TABLE: &[Entry<Setup>] = &[
    entry(
        "org.keycloak.testsuite.broker.KcOidcBrokerTokenExchangeTest",
        "setupRealm",
        Setup::BrokerTokenExchange,
    ),
    entry(
        "org.keycloak.tests.admin.AuthzCleanupTest",
        "setup",
        Setup::AuthzCleanup,
    ),
    entry(
        fgap!("FineGrainedAdminDefaultRealmTest"),
        "setup5152",
        Setup::RealmAdmin5152,
    ),
    entry(
        fgap!("FineGrainedAdminDefaultRealmTest"),
        "setupDeleteTest",
        Setup::DeleteTestSetup,
    ),
    entry(
        fgap!("FineGrainedAdminDefaultRealmTest"),
        "invokeDelete",
        Setup::InvokeDelete,
    ),
    entry(
        fgap!("FineGrainedAdminRestTest"),
        "setupPolices",
        Setup::Policies,
    ),
    entry(
        fgap!("FineGrainedAdminRestTest"),
        "setupUsers",
        Setup::Users,
    ),
    entry(
        fgap!("FineGrainedAdminMasterRealmTest"),
        "setupPolices",
        Setup::Policies,
    ),
    entry(
        fgap!("FineGrainedAdminMasterRealmTest"),
        "setupUsers",
        Setup::Users,
    ),
    entry(
        fgap!("AbstractFineGrainedAdminTest"),
        "setupTokenExchange",
        Setup::TokenExchange,
    ),
    entry(
        "org.keycloak.tests.admin.IllegalAdminUpgradeTest",
        "setupUsers",
        Setup::IllegalUpgradeUsers,
    ),
    entry(
        fgap!("FineGrainedAdminSearchTest"),
        "lambda$testUserPagination$417d1c58$1",
        Setup::SearchUserPagination,
    ),
    entry(
        fgap!("FineGrainedAdminSearchTest"),
        "lambda$testClientsSearch$417d1c58$1",
        Setup::SearchClients(1),
    ),
    entry(
        fgap!("FineGrainedAdminSearchTest"),
        "lambda$testClientsSearch$417d1c58$2",
        Setup::SearchClients(2),
    ),
    entry(
        fgap!("FineGrainedAdminSearchTest"),
        "lambda$testClientsSearch$417d1c58$3",
        Setup::SearchClients(3),
    ),
    entry(
        fgap!("FineGrainedAdminSearchTest"),
        "lambda$testClientsSearchAfterFirstPage$417d1c58$1",
        Setup::SearchClientsAfterFirstPage,
    ),
    entry(
        SESSIONS,
        "testGetCountByClient",
        Setup::SessionCountByClient,
    ),
    entry(SESSIONS, "testOnUserRemoved", Setup::SessionsOnUserRemoved),
    entry(
        SESSIONS,
        "lambda$testOnUserRemovedLazyUserAttributesAreLoaded$417d1c58$1",
        Setup::SessionUserAttribute,
    ),
    entry(
        SESSIONS,
        "testOnUserRemovedLazyUserAttributesAreLoaded",
        Setup::RemovedUserAttributes,
    ),
    entry(
        CONSENT,
        "lambda$before$417d1c58$1",
        Setup::Consent(Lifecycle::SetupEnv(Variant::Local)),
    ),
    entry(
        CONSENT,
        "lambda$after$417d1c58$1",
        Setup::Consent(Lifecycle::After(Variant::Local)),
    ),
    entry(
        CONSENT_STORAGE,
        "setupEnv",
        Setup::Consent(Lifecycle::SetupEnv(Variant::Federated)),
    ),
    entry(
        CONSENT_STORAGE,
        "lambda$after$417d1c58$1",
        Setup::Consent(Lifecycle::After(Variant::Federated)),
    ),
];

const CONSENT: &str = "org.keycloak.tests.model.UserConsentModelTest";
const CONSENT_STORAGE: &str = "org.keycloak.tests.model.UserConsentWithUserStorageModelTest";

const SESSIONS: &str = "org.keycloak.tests.model.UserSessionProviderTest";

/// How a body stops early: a `Throwable` the test client reads, or a server-side failure (500).
enum Stop {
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

impl From<crate::realm::import::Failure> for Stop {
    fn from(f: crate::realm::import::Failure) -> Stop {
        Stop::Server(format!("{f:?}"))
    }
}

impl From<crate::authz::resource_server::Error> for Stop {
    fn from(e: crate::authz::resource_server::Error) -> Stop {
        Stop::Server(e.message().to_owned())
    }
}

/// A dereferenced model that is null: `NullPointerException`.
fn deref<T>(v: Option<T>) -> Result<T, Stop> {
    v.ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// `DecisionStrategy` and `Logic` ordinals.
const AFFIRMATIVE: i64 = 0;
const UNANIMOUS: i64 = 1;
const NEGATIVE: i64 = 1;

/// One session's model changes over one realm: its rows and its permissions client's resource server rows (plus the
/// resource servers named when opening), staged, then written together.
struct Tx {
    realm: std::sync::Arc<Realm>,
    st: Staging,
    /// `MgmtPermissions.getRealmPermissionsClient`'s id: the realm's v1 permissions resource server.
    rs: Option<String>,
}

/// `extra`'s rows added to `tables`: a table both hold (one selection each, so the same columns) gets both's rows.
fn append(tables: &mut crate::realm::Tables, extra: crate::realm::Tables) {
    for t in extra.0 {
        match tables.0.iter_mut().find(|x| x.name == t.name) {
            Some(x) if x.columns == t.columns => x.rows.extend(t.rows),
            Some(x) if x.rows.is_empty() => *x = t,
            Some(_) if t.rows.is_empty() => {}
            Some(x) => {
                // Same table, other column order: each row re-ordered to `x`'s columns.
                let at: Vec<Option<usize>> = x
                    .columns
                    .iter()
                    .map(|c| t.columns.iter().position(|y| y == c))
                    .collect();
                for r in t.rows {
                    x.rows.push(
                        at.iter()
                            .map(|i| i.map_or(Value::Null, |i| r[i].clone()))
                            .collect(),
                    );
                }
            }
            None => tables.0.push(t),
        }
    }
}

impl Tx {
    /// `session.realms().getRealmByName(name)` with nothing staged; a missing realm is the body's NPE.
    async fn open(name: &str, servers: &[&str]) -> Result<Tx, Stop> {
        let realm = deref(crate::realm::realm(name))?;
        let id = realm.id.clone();
        let by_realm = || vec![("realm_id", json!(id))];
        let mut tables = crate::admin::clients::stored(&[
            ("realm", vec![("id", json!(id))]),
            ("client", by_realm()),
            ("client_scope", by_realm()),
            ("keycloak_role", by_realm()),
            ("keycloak_group", by_realm()),
            ("user_entity", by_realm()),
            ("realm_default_groups", by_realm()),
            ("default_client_scope", by_realm()),
            ("required_action_provider", by_realm()),
        ])
        .await?;
        let rs = v1::permissions_client(&realm);
        for server in rs.iter().map(String::as_str).chain(servers.iter().copied()) {
            append(
                &mut tables,
                crate::authz::stored::resource_server_rows(server).await?,
            );
        }
        Ok(Tx {
            realm,
            st: Staging::stored(tables),
            rs,
        })
    }

    fn id(&self) -> String {
        self.realm.id.clone()
    }

    /// `RealmModel.getRole(name)`.
    fn realm_role(&self, name: &str) -> Option<String> {
        roles::realm_role(&self.st, &self.realm.id, name)
    }

    /// `RealmModel.getClientByClientId(clientId)`'s id.
    fn client(&self, client_id: &str) -> Option<String> {
        roles::client_by_client_id(&self.st, &self.realm.id, client_id)
    }

    /// `ClientModel.getRole(name)`.
    fn client_role(&self, client: &str, name: &str) -> Option<String> {
        roles::client_role(&self.st, client, name)
    }

    /// `realm.getClientByClientId(clientId).getRole(name)`: the client dereferenced, the role possibly null.
    fn role_of(&self, client_id: &str, name: &str) -> Result<Option<String>, Stop> {
        let client = deref(self.client(client_id))?;
        Ok(self.client_role(&client, name))
    }

    /// `RealmModel.addRole(name)`.
    fn add_role(&mut self, name: &str) -> Result<String, Stop> {
        let id = self.id();
        Ok(roles::add_realm_role(&mut self.st, &id, None, name)?)
    }

    /// `ClientModel.addRole(name)`.
    fn add_client_role(&mut self, client: &str, name: &str) -> Result<String, Stop> {
        let id = self.id();
        Ok(roles::add_client_role(
            &mut self.st,
            &id,
            client,
            None,
            name,
        )?)
    }

    /// `RealmModel.addClient(clientId)` (`JpaRealmProvider.addClient`): a bare entity, enabled with the standard flow,
    /// every other field the entity's default (no protocol, so no default client scopes).
    fn add_client(&mut self, client_id: &str) -> Result<String, Stop> {
        if self.client(client_id).is_some() {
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

    /// A `ClientAdapter` setter.
    fn set_client(&mut self, client: &str, column: &'static str, value: Value) {
        if let Some(i) = self.st.position("client", |r| r.str("id") == client) {
            self.st.set("client", i, column, value);
        }
    }

    /// `RealmModel.addClientScope(name)` (`JpaRealmProvider.addClientScope`: spaces become underscores).
    fn add_client_scope(&mut self, name: &str) {
        self.st.insert(
            "client_scope",
            vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("name", json!(name.replace(' ', "_"))),
                ("realm_id", json!(self.realm.id)),
                ("description", Value::Null),
                ("protocol", Value::Null),
            ],
        );
    }

    /// `RealmModel.createGroup(name)` / `GroupProvider.createGroup(realm, name)`: a top-level group.
    fn create_group(&mut self, name: &str) -> Result<String, Stop> {
        let id = self.id();
        Ok(groups::create_group(&mut self.st, &id, None, name, None)?)
    }

    /// `KeycloakModelUtils.findGroupByPath(session, realm, "/<name>")` of a top-level group.
    fn top_group(&self, name: &str) -> Option<String> {
        self.st
            .find(
                "keycloak_group",
                &[
                    ("realm_id", &self.realm.id),
                    ("parent_group", groups::TOP_PARENT),
                    ("name", name),
                ],
            )
            .map(|r| r.str("id").to_owned())
    }

    /// `UserProvider.addUser(realm, username)`: a duplicate username is a `ModelDuplicateException` (the server's
    /// JDBC cause is not reproduced).
    fn add_user(&mut self, username: &str) -> Result<String, Stop> {
        let lower = username.to_lowercase();
        if self
            .st
            .find(
                "user_entity",
                &[("realm_id", &self.realm.id), ("username", &lower)],
            )
            .is_some()
        {
            return Err(Stop::Server(format!("duplicate user {username}")));
        }
        let id = self.id();
        Ok(users::add_user(&mut self.st, &id, None, username, true))
    }

    /// A `UserAdapter` setter.
    fn set_user(&mut self, user: &str, column: &'static str, value: Value) {
        if let Some(i) = self.st.position("user_entity", |r| r.str("id") == user) {
            self.st.set("user_entity", i, column, value);
        }
    }

    /// `UserAdapter.setEmail`: lower-cased; the constraint is the email unless the realm allows duplicates.
    fn set_email(&mut self, user: &str, email: &str) {
        let email = email.to_lowercase();
        let constraint = if self.realm.column_bool("duplicate_emails_allowed") {
            crate::crypto::uuid_v4()
        } else {
            email.clone()
        };
        self.set_user(user, "email", json!(email));
        self.set_user(user, "email_constraint", json!(constraint));
    }

    /// `user.setFirstName(first)`, `setLastName(last)`, `setEmail(email)`, `setEnabled(true)`.
    fn describe(&mut self, user: &str, first: &str, last: &str, email: &str) {
        self.set_user(user, "first_name", json!(first));
        self.set_user(user, "last_name", json!(last));
        self.set_email(user, email);
        self.set_user(user, "enabled", json!(true));
    }

    /// `credentialManager().updateCredential(UserCredentialModel.password(password))` for a user without credentials.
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
    fn grant(&mut self, user: &str, role: Option<&str>) -> Result<(), Stop> {
        users::grant_role(&mut self.st, user, deref(role)?);
        Ok(())
    }

    /// `UserModel.joinGroup(group)`.
    fn join(&mut self, user: &str, group: &str) {
        users::join_group(&mut self.st, user, group);
    }

    /// The realm's permissions client resource server id (`realmResourceServer()`); its client always exists.
    fn rs(&self) -> Result<String, Stop> {
        deref(self.rs.clone())
    }

    /// `setPermissionsEnabled(object, true)`.
    fn enable(&mut self, object: Object) -> Result<(), Stop> {
        let rs = self.rs()?;
        v1::initialize(&mut self.st, &rs, object);
        Ok(())
    }

    /// `setPermissionsEnabled(object, false)`.
    fn disable(&mut self, object: Object) -> Result<(), Stop> {
        let rs = self.rs()?;
        v1::remove_object(&mut self.st, &rs, object);
        Ok(())
    }

    /// `mapRolePermission(role)`, `viewPermission(group)`, ...: the permission by name (`findByName`), which the test
    /// dereferences.
    fn permission(&self, object: Object, scope: &str) -> Result<String, Stop> {
        deref(v1::permission(&self.st, &self.rs()?, object, scope))
    }

    /// `PolicyStore.findByName(server, name)`.
    fn policy_named(&self, rs: &str, name: &str) -> Option<String> {
        v1::policy_by_name(&self.st, rs, name)
    }

    /// `RolePermissions.rolePolicy(server, role)`: `role.policy.<name>` (`<clientId>.<name>` for a client role), else
    /// `Helper.createRolePolicy`'s generic representation (imported: `onImport`).
    fn role_policy(&mut self, role: &str) -> Result<String, Stop> {
        let rs = self.rs()?;
        let row = deref(self.st.find("keycloak_role", &[("id", role)]))?;
        let name = row.str("name").to_owned();
        let container = row.value("client").as_str().map(str::to_owned);
        let name = match container {
            Some(client) => {
                let client_id = deref(self.st.find("client", &[("id", &client)]))?
                    .str("client_id")
                    .to_owned();
                format!("role.policy.{client_id}.{name}")
            }
            None => format!("role.policy.{name}"),
        };
        if let Some(id) = self.policy_named(&rs, &name) {
            return Ok(id);
        }
        let rep = json!({
            "name": name,
            "type": "role",
            "decisionStrategy": "UNANIMOUS",
            "logic": "POSITIVE",
            "config": {"roles": format!("[{{\"id\":\"{role}\",\"required\": true}}]")},
        });
        self.create_policy(&rs, &rep, crate::authz::resource_server::Mode::Import)
    }

    /// `PolicyStore.create(server, representation)` through `AuthorizationProvider`'s wrapper
    /// (`RepresentationToModel.toModel`: `onImport` for a generic representation, `onCreate` for a typed one).
    fn create_policy(
        &mut self,
        rs: &str,
        rep: &Value,
        mode: crate::authz::resource_server::Mode,
    ) -> Result<String, Stop> {
        use crate::authz::resource_server as server;
        let name = rep["name"].as_str().unwrap_or_default();
        if self.policy_named(rs, name).is_some() {
            // `ModelDuplicateException` (the policy's unique name per resource server).
            return Err(Stop::Server(format!(
                "Policy with name [{name}] already exists"
            )));
        }
        let kind = rep["type"].as_str().unwrap_or_default();
        let id = server::insert_policy(&mut self.st, rs, None, kind, name, None);
        let realm_id = self.id();
        server::policy_to_model(&mut self.st, &realm_id, rs, &id, rep, mode)?;
        Ok(id)
    }

    /// A typed `UserPolicyRepresentation` / `ClientPolicyRepresentation` with its defaults (`UNANIMOUS`, `POSITIVE`).
    fn create_typed(
        &mut self,
        rs: &str,
        kind: &str,
        name: &str,
        members: &str,
        ids: &[&str],
    ) -> Result<String, Stop> {
        let rep = json!({"name": name, "type": kind, "decisionStrategy": "UNANIMOUS", "logic": "POSITIVE", members: ids});
        self.create_policy(rs, &rep, crate::authz::resource_server::Mode::Create)
    }

    /// `Policy.addAssociatedPolicy(policy)` (a set); a null policy is the adapter's NPE.
    fn associate(&mut self, permission: &str, policy: Option<&str>) -> Result<(), Stop> {
        let policy = deref(policy)?;
        if self
            .st
            .find(
                "associated_policy",
                &[("policy_id", permission), ("associated_policy_id", policy)],
            )
            .is_none()
        {
            self.st.insert(
                "associated_policy",
                vec![
                    ("policy_id", json!(permission)),
                    ("associated_policy_id", json!(policy)),
                ],
            );
        }
        Ok(())
    }

    /// `Policy.setDecisionStrategy` / `setLogic`.
    fn set_policy(&mut self, policy: &str, column: &'static str, value: i64) {
        if let Some(i) = self
            .st
            .position("resource_server_policy", |r| r.str("id") == policy)
        {
            self.st
                .set("resource_server_policy", i, column, json!(value));
        }
    }

    /// The session's commit: every staged change in one transaction, then the read model reloaded.
    async fn commit(self) -> Result<(), Stop> {
        let (_, writes) = self.st.finish();
        commit(writes).await
    }
}

async fn commit(writes: Vec<Write>) -> Result<(), Stop> {
    store::backend().execute(&writes).await?;
    crate::realm::reload().await?;
    Ok(())
}

pub async fn run(lambda: Setup) -> Option<Result<Answer, String>> {
    if let Setup::Consent(l) = lambda {
        return Some(super::test_on_server::consent_model::lifecycle(l).await);
    }
    Some(match body(lambda).await {
        Ok(()) => Ok(Answer::Nothing),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    })
}

/// `REALM_NAME` of the fine-grained admin tests and `IllegalAdminUpgradeTest`.
const DEFAULT: &str = "default";
const REALM_MANAGEMENT: &str = "realm-management";

async fn body(lambda: Setup) -> Result<(), Stop> {
    match lambda {
        Setup::AuthzCleanup => authz_cleanup().await,
        Setup::RealmAdmin5152 => {
            let mut tx = Tx::open(DEFAULT, &[]).await?;
            let admin = tx.role_of(REALM_MANAGEMENT, "realm-admin")?;
            let user = tx.add_user("realm-admin")?;
            tx.set_user(&user, "first_name", json!("Realm"));
            tx.set_user(&user, "last_name", json!("Admin"));
            tx.set_email(&user, "realm@admin");
            tx.grant(&user, admin.as_deref())?;
            tx.set_user(&user, "enabled", json!(true));
            tx.set_password(&user, "password");
            tx.commit().await
        }
        Setup::DeleteTestSetup => {
            let mut tx = Tx::open(DEFAULT, &[]).await?;
            let role = tx.add_role("removedRole")?;
            let client = tx.add_client("removedClient")?;
            let client_role = tx.add_client_role(&client, "removedClientRole")?;
            let group = tx.create_group("removedGroup")?;
            tx.enable(Object::Role(&role))?;
            tx.enable(Object::Role(&client_role))?;
            tx.enable(Object::Group(&group))?;
            tx.enable(Object::Client(&client))?;
            tx.enable(Object::Users)?;
            tx.commit().await
        }
        Setup::InvokeDelete => invoke_delete().await,
        Setup::Policies => policies().await,
        Setup::Users => setup_users().await,
        Setup::TokenExchange => token_exchange().await,
        Setup::BrokerTokenExchange => broker_token_exchange().await,
        Setup::IllegalUpgradeUsers => illegal_upgrade_users().await,
        Setup::SearchUserPagination => search_user_pagination().await,
        Setup::SearchClients(n) => search_clients(n).await,
        Setup::SearchClientsAfterFirstPage => search_clients_after_first_page().await,
        Setup::SessionCountByClient => {
            let realm = deref(crate::realm::realm("test"))?;
            create_sessions(&realm).await?;
            for (client_id, expected) in [("test-app", 3), ("third-party", 1)] {
                let client = deref(realm.client_by_client_id(client_id))?;
                let n =
                    crate::oidc::session::client_session_count_of_client(&client.id, false).await?;
                junit::assert_equals(expected, n as i64, None)?;
            }
            Ok(())
        }
        Setup::SessionsOnUserRemoved => {
            let realm = deref(crate::realm::realm("test"))?;
            let user1 = deref(crate::users::by_username(&realm.id, "user1").await?)?;
            let user2 = deref(crate::users::by_username(&realm.id, "user2").await?)?;
            create_sessions(&realm).await?;
            let count = |user: String| {
                let realm_id = realm.id.clone();
                async move {
                    Ok::<i64, String>(
                        crate::oidc::session::user_sessions(&realm_id, &user, false)
                            .await?
                            .len() as i64,
                    )
                }
            };
            junit::assert_equals(2, count(user1.id.clone()).await?, None)?;
            junit::assert_equals(1, count(user2.id.clone()).await?, None)?;
            remove_user(&realm, &user1.id).await?;
            junit::assert_equals(0, count(user1.id.clone()).await?, None)?;
            junit::assert_equals(1, count(user2.id.clone()).await?, None)?;
            Ok(())
        }
        Setup::SessionUserAttribute => {
            let realm = deref(crate::realm::realm("test"))?;
            let user1 = deref(crate::users::by_username(&realm.id, "user1").await?)?;
            commit(vec![
                Write::Delete {
                    table: "user_attribute",
                    key: vec![
                        ("user_id", json!(user1.id)),
                        ("name", json!("customAttribute")),
                    ],
                },
                Write::Insert {
                    table: "user_attribute",
                    values: crate::admin::users::attribute_row(
                        &user1.id,
                        "customAttribute",
                        "value1",
                    ),
                },
            ])
            .await
        }
        // Answered by `run` before `body`.
        Setup::Consent(_) => Ok(()),
        Setup::RemovedUserAttributes => {
            let realm = deref(crate::realm::realm("test"))?;
            let user1 = deref(crate::users::by_username(&realm.id, "user1").await?)?;
            // `UserAdapter.getAttributes()`: firstName, lastName, email and username, then the stored names.
            let rows = store::backend()
                .select("user_attribute", &[("user_id", json!(user1.id))])
                .await?;
            let mut names: Vec<String> = rows.iter().map(|r| r.str("name").to_owned()).collect();
            names.sort();
            names.dedup();
            let core = ["firstName", "lastName", "email", "username"];
            let size = core.len() + names.iter().filter(|n| !core.contains(&n.as_str())).count();
            remove_user(&realm, &user1.id).await?;
            junit::assert_equals(5, size as i64, None)?;
            Ok(())
        }
    }
}

/// `new UserManager(session).removeUser(realm, user)`: the user's rows and sessions, then the synchronizers.
async fn remove_user(realm: &Realm, user: &str) -> Result<(), Stop> {
    let mut writes = crate::admin::users::removal_writes(user).await?;
    writes.extend(
        crate::authz::stored::object_removal_writes(
            realm,
            &[crate::authz::stored::Removed::User(user)],
        )
        .await?,
    );
    store::backend().execute(&writes).await?;
    crate::admin::attack_detection::user_removed(realm, user);
    Ok(())
}

/// `UserSessionProviderTest.createSessions`: persistent user sessions (`form`, remember me) of `user1` from
/// 127.0.0.1 (client sessions of `test-app` and `third-party`) and 127.0.0.2 (`test-app`), and of `user2` from
/// 127.0.0.3 (`test-app`); each client session with redirect `http://redirect` and the `state` note. The session model
/// writes them (`test_on_server::session_model`).
async fn create_sessions(realm: &Realm) -> Result<(), Stop> {
    deref(super::test_on_server::session_model::create_sessions_for(realm).await?)?;
    Ok(())
}

/// `AuthzCleanupTest::setup`: `RolePolicyRepresentation`s named `myclient/client-role-1` and `-2` (`UNANIMOUS`,
/// `POSITIVE`, the role by that name, required) on `myclient`'s resource server.
async fn authz_cleanup() -> Result<(), Stop> {
    let realm = deref(crate::realm::realm(DEFAULT))?;
    let client = deref(realm.client_by_client_id("myclient"))?.id.clone();
    let mut tx = Tx::open(DEFAULT, &[client.as_str()]).await?;
    // `findByClient`: null without a resource server, and `create(null, ...)` dereferences it.
    deref(tx.st.find("resource_server", &[("id", &client)]))?;
    for role in ["client-role-1", "client-role-2"] {
        let name = format!("myclient/{role}");
        let rep = json!({
            "name": name,
            "type": "role",
            "decisionStrategy": "UNANIMOUS",
            "logic": "POSITIVE",
            "roles": [{"id": name, "required": true}],
        });
        tx.create_policy(&client, &rep, crate::authz::resource_server::Mode::Create)?;
    }
    tx.commit().await
}

/// The number of resources of the realm's permissions client resource server (`findByResourceServer`).
async fn resource_count(rs: &str) -> Result<i64, Stop> {
    let rows = store::backend()
        .select(
            "resource_server_resource",
            &[("resource_server_id", json!(rs))],
        )
        .await?;
    Ok(rows.0.rows.len() as i64)
}

/// `FineGrainedAdminDefaultRealmTest::invokeDelete`. Each removal is written before the next step reads the store
/// (the session flushes before each query); an assertion failing after the first leaves the earlier removals written
/// where the oracle rolls the whole session back.
async fn invoke_delete() -> Result<(), Stop> {
    let realm = deref(crate::realm::realm(DEFAULT))?;
    let rs = deref(v1::permissions_client(&realm))?;
    junit::assert_equals(5, resource_count(&rs).await?, None)?;
    // `realm.removeRole(realm.getRole("removedRole"))`.
    let role = deref(crate::admin::roles::named(&realm, None, "removedRole").await?)?;
    remove_role(&realm, &role).await?;
    let client = deref(realm.client_by_client_id("removedClient"))?.clone();
    let client_role =
        deref(crate::admin::roles::named(&realm, Some(&client.id), "removedClientRole").await?)?;
    remove_role(&realm, &client_role).await?;
    let all_groups = crate::admin::groups::load_all(&realm).await?;
    let group = deref(
        all_groups
            .iter()
            .find(|g| g.parent.is_none() && g.name == "removedGroup"),
    )?;
    let mut writes = crate::authz::stored::object_removal_writes(
        &realm,
        &[crate::authz::stored::Removed::Group(&group.id)],
    )
    .await?;
    crate::admin::groups::removal_writes(&all_groups, group, &mut writes);
    commit(writes).await?;
    junit::assert_equals(2, resource_count(&rs).await?, None)?;
    // `realm.removeClient(client.getId())`.
    let realm = deref(crate::realm::realm(DEFAULT))?;
    let mut authz = crate::authz::stored::ObjectRemovals::new(&realm);
    let mut writes = match crate::admin::clients::removal_writes(&realm, &client, &mut authz).await
    {
        Ok(Some(w)) => w,
        Ok(None) => Vec::new(),
        Err(_) => return Err(Stop::Server("client removal failed".into())),
    };
    writes.extend(authz.finish());
    commit(writes).await?;
    junit::assert_equals(1, resource_count(&rs).await?, None)?;
    let mut tx = Tx::open(DEFAULT, &[]).await?;
    tx.disable(Object::Users)?;
    tx.commit().await?;
    let users = store::backend()
        .select(
            "resource_server_resource",
            &[("resource_server_id", json!(rs)), ("name", json!("Users"))],
        )
        .await?;
    // `assertNull(userResource)`: the adapter's `Object.toString()` (its identity hash is not reproduced).
    junit::assert_null(
        (!users.0.rows.is_empty())
            .then_some("org.keycloak.authorization.jpa.store.ResourceAdapter"),
        None,
    )?;
    junit::assert_equals(0, resource_count(&rs).await?, None)?;
    Ok(())
}

/// `RoleContainerModel.removeRole(role)`: the role's rows, then the synchronizers (`RoleRemovedEvent`).
async fn remove_role(realm: &Realm, role: &crate::admin::roles::RoleData) -> Result<(), Stop> {
    let mut writes = crate::admin::roles::removal_writes(role);
    writes.extend(
        crate::authz::stored::object_removal_writes(
            realm,
            &[crate::authz::stored::Removed::Role(&role.id)],
        )
        .await?,
    );
    commit(writes).await
}

/// `AbstractFineGrainedAdminTest::setupPolices`.
async fn policies() -> Result<(), Stop> {
    let mut tx = Tx::open(DEFAULT, &[]).await?;
    let realm_role = tx.add_role("realm-role")?;
    let realm_role2 = tx.add_role("realm-role2")?;
    let client1 = tx.add_client("application")?;
    tx.add_client_scope("scope");
    tx.set_client(&client1, "full_scope_allowed", json!(false));
    let client1_role = tx.add_client_role(&client1, "client-role")?;
    let group = tx.create_group("top")?;
    let mapper = tx.add_role("mapper")?;
    let manager = tx.add_role("manager")?;
    let composite = tx.add_role("composite-role")?;
    roles::add_composite(&mut tx.st, &composite, &mapper);
    roles::add_composite(&mut tx.st, &composite, &manager);
    // realm-role and application.client-role: a role policy on their map-role permission.
    for role in [&client1_role, &realm_role] {
        tx.enable(Object::Role(role))?;
        let permission = tx.permission(Object::Role(role), "map-role")?;
        let policy = tx.role_policy(&mapper)?;
        tx.associate(&permission, Some(&policy))?;
    }
    // realm-role2: an empty map-role permission.
    tx.enable(Object::Role(&realm_role2))?;
    // Users manage permission.
    tx.enable(Object::Users)?;
    let manager_policy = tx.role_policy(&manager)?;
    let permission = tx.permission(Object::Users, "manage")?;
    tx.associate(&permission, Some(&manager_policy))?;
    tx.set_policy(&permission, "decision_strategy", AFFIRMATIVE);
    tx.enable(Object::Group(&group))?;
    tx.enable(Object::Client(&client1))?;
    // Users impersonate permission.
    let admin_role = deref(tx.role_of(REALM_MANAGEMENT, "realm-admin")?)?;
    tx.enable(Object::Users)?;
    let admin_policy = tx.role_policy(&admin_role)?;
    tx.set_policy(&admin_policy, "logic", NEGATIVE);
    let permission = tx.permission(Object::Users, "user-impersonated")?;
    tx.associate(&permission, Some(&admin_policy))?;
    tx.set_policy(&permission, "decision_strategy", UNANIMOUS);
    tx.commit().await
}

/// One user of the setups: `addUser`, then `first`, `last`, `email`, enabled, and the password `password` when given.
fn person(
    tx: &mut Tx,
    username: &str,
    first: &str,
    last: &str,
    email: &str,
    password: bool,
) -> Result<String, Stop> {
    let user = tx.add_user(username)?;
    tx.describe(&user, first, last, email);
    if password {
        tx.set_password(&user, "password");
    }
    Ok(user)
}

/// `AbstractFineGrainedAdminTest::setupUsers` (after `setupPolices`).
async fn setup_users() -> Result<(), Stop> {
    let mut tx = Tx::open(DEFAULT, &[]).await?;
    let client = deref(tx.client("application"))?;
    let mapper = tx.realm_role("mapper");
    let manager = tx.realm_role("manager");
    let composite = tx.realm_role("composite-role");
    let admin_role = tx.role_of(REALM_MANAGEMENT, "realm-admin")?;
    let query_groups = tx.role_of(REALM_MANAGEMENT, "query-groups")?;
    let query_users = tx.role_of(REALM_MANAGEMENT, "query-users")?;
    let query_clients = tx.role_of(REALM_MANAGEMENT, "query-clients")?;

    let u = person(
        &mut tx,
        "nomap-admin",
        "No Map",
        "Admin",
        "nomap@admin",
        true,
    )?;
    tx.grant(&u, admin_role.as_deref())?;
    let u = person(
        &mut tx,
        "anotherAdmin",
        "Another",
        "Admin",
        "another@admin",
        true,
    )?;
    tx.grant(&u, admin_role.as_deref())?;
    let u = person(
        &mut tx,
        "authorized",
        "Authorized",
        "User",
        "authorized@user",
        true,
    )?;
    tx.grant(&u, mapper.as_deref())?;
    tx.grant(&u, manager.as_deref())?;
    let u = person(
        &mut tx,
        "authorizedComposite",
        "Authorized",
        "Composite",
        "authorized@Composite",
        true,
    )?;
    tx.grant(&u, composite.as_deref())?;
    person(
        &mut tx,
        "unauthorized",
        "Unauthorized",
        "User",
        "unauthorized@user",
        true,
    )?;
    let u = person(
        &mut tx,
        "unauthorizedMapper",
        "Unauthorized",
        "Mapper",
        "unauthorized@Mapper",
        true,
    )?;
    tx.grant(&u, manager.as_deref())?;
    person(&mut tx, "user1", "User", "One", "user@one", false)?;

    // Group management.
    let group = tx.top_group("top");
    let member = person(
        &mut tx,
        "groupMember",
        "Group",
        "Member",
        "group@member",
        false,
    )?;
    // `joinGroup(null)`: the adapter's NPE.
    tx.join(&member, &deref(group.clone())?);
    let group = deref(group)?;
    let u = person(
        &mut tx,
        "groupManager",
        "Group",
        "Manager",
        "group@manager",
        false,
    )?;
    tx.grant(&u, query_groups.as_deref())?;
    tx.grant(&u, query_users.as_deref())?;
    tx.grant(&u, mapper.as_deref())?;
    tx.set_password(&u, "password");
    let u = person(
        &mut tx,
        "noMapperGroupManager",
        "No Mapper",
        "Group Manager",
        "nomapper@groupmanager",
        true,
    )?;
    tx.grant(&u, query_groups.as_deref())?;
    tx.grant(&u, query_users.as_deref())?;
    let rs = tx.rs()?;
    let managers = tx.create_typed(
        &rs,
        "user",
        "groupManagers",
        "users",
        &["groupManager", "noMapperGroupManager"],
    )?;
    for scope in ["manage-members", "manage-membership", "view"] {
        let permission = tx.permission(Object::Group(&group), scope)?;
        tx.associate(&permission, Some(&managers))?;
    }

    let u = person(
        &mut tx,
        "clientMapper",
        "Client",
        "Mapper",
        "client@mapper",
        false,
    )?;
    tx.grant(&u, manager.as_deref())?;
    tx.grant(&u, query_users.as_deref())?;
    tx.set_password(&u, "password");
    let permission = tx.permission(Object::Client(&client), "map-roles")?;
    let p = tx.create_typed(&rs, "user", "userClientMapper", "users", &["clientMapper"])?;
    tx.associate(&permission, Some(&p))?;
    for (username, first, last, email, scope, policy) in [
        (
            "clientManager",
            "Client",
            "Manager",
            "client@manager",
            "manage",
            "clientManager",
        ),
        (
            "clientConfigurer",
            "Client",
            "Configurer",
            "client@configurer",
            "configure",
            "clientConfigure",
        ),
    ] {
        let u = person(&mut tx, username, first, last, email, false)?;
        tx.grant(&u, query_clients.as_deref())?;
        tx.set_password(&u, "password");
        let permission = tx.permission(Object::Client(&client), scope)?;
        let p = tx.create_typed(&rs, "user", policy, "users", &[username])?;
        tx.associate(&permission, Some(&p))?;
    }

    let u = person(
        &mut tx,
        "groupViewer",
        "Group",
        "Viewer",
        "group@viewer",
        false,
    )?;
    tx.grant(&u, query_groups.as_deref())?;
    tx.grant(&u, query_users.as_deref())?;
    tx.set_password(&u, "password");
    let viewers = tx.create_typed(&rs, "user", "groupMemberViewers", "users", &["groupViewer"])?;
    let permission = tx.permission(Object::Group(&group), "view-members")?;
    tx.associate(&permission, Some(&viewers))?;
    tx.commit().await
}

/// `AbstractFineGrainedAdminTest::setupTokenExchange` (realm `master`; nothing when `tokenexclient` exists).
async fn token_exchange() -> Result<(), Stop> {
    let mut tx = Tx::open(crate::realm::seed::ADMIN_REALM, &[]).await?;
    if tx.client("tokenexclient").is_some() {
        return Ok(());
    }
    let client = tx.add_client("tokenexclient")?;
    tx.set_client(&client, "enabled", json!(true));
    tx.st.insert(
        "redirect_uris",
        vec![
            ("client_id", json!(client)),
            ("value", json!("http://localhost:*")),
        ],
    );
    tx.set_client(&client, "public_client", json!(false));
    tx.set_client(&client, "secret", json!("password"));
    tx.set_client(&client, "direct_access_grants_enabled", json!(true));
    let admin_cli = deref(tx.client("admin-cli"))?;
    tx.enable(Object::Client(&admin_cli))?;
    let rs = tx.rs()?;
    let policy = tx.create_typed(&rs, "client", "to", "clients", &[client.as_str()])?;
    let permission = tx.permission(Object::Client(&admin_cli), "token-exchange")?;
    tx.associate(&permission, Some(&policy))?;
    tx.commit().await
}

/// `KcOidcBrokerTokenExchangeTest::setupRealm`: in realm `consumer` the client `test-app` (secret `secret`, direct
/// access grants, no full scope, the redirect `<AUTH_SERVER_ROOT>/*`), the identity provider `kc-oidc-idp`'s
/// permissions enabled with a client policy `toIdp` (`test-app` and `broker-app`) on its `token-exchange`
/// permission; in realm `provider` the client `brokerapp` gets the test app's `/auth` redirect and its backchannel
/// logout URL.
async fn broker_token_exchange() -> Result<(), Stop> {
    let root = crate::oidc::ciba::testsuite_server_root(crate::providers::server_options::get());
    let app_root = format!("{root}/realms/master/app");
    let mut tx = Tx::open("consumer", &[]).await?;
    let idp = deref(
        tx.realm
            .identity_providers
            .iter()
            .find(|i| i.alias.as_deref() == Some("kc-oidc-idp")),
    )?
    .internal_id
    .clone();
    let client = tx.add_client("test-app")?;
    tx.set_client(&client, "public_client", json!(false));
    tx.set_client(&client, "direct_access_grants_enabled", json!(true));
    tx.set_client(&client, "enabled", json!(true));
    tx.set_client(&client, "secret", json!("secret"));
    tx.set_client(&client, "protocol", json!("openid-connect"));
    let realm_id = tx.id();
    crate::realm::import::clients::add_default_client_scopes(
        &mut tx.st,
        &realm_id,
        &client,
        "openid-connect",
    );
    tx.set_client(&client, "full_scope_allowed", json!(false));
    tx.st.insert(
        "redirect_uris",
        vec![
            ("client_id", json!(client)),
            ("value", json!(format!("{root}/*"))),
        ],
    );
    let broker_app = deref(tx.client("broker-app"))?;
    tx.enable(Object::IdentityProvider(&idp))?;
    let rs = tx.rs()?;
    let policy = tx.create_typed(
        &rs,
        "client",
        "toIdp",
        "clients",
        &[client.as_str(), broker_app.as_str()],
    )?;
    let permission = tx.permission(Object::IdentityProvider(&idp), "token-exchange")?;
    tx.associate(&permission, Some(&policy))?;
    tx.commit().await?;

    let provider = deref(crate::realm::realm("provider"))?;
    let brokerapp = deref(provider.client_by_client_id("brokerapp"))?.id.clone();
    let redirect = format!("{app_root}/auth");
    let mut writes = Vec::new();
    let known = store::backend()
        .select(
            "redirect_uris",
            &[("client_id", json!(brokerapp)), ("value", json!(redirect))],
        )
        .await?;
    if known.is_empty() {
        writes.push(Write::Insert {
            table: "redirect_uris",
            values: vec![("client_id", json!(brokerapp)), ("value", json!(redirect))],
        });
    }
    writes.push(Write::Delete {
        table: "client_attributes",
        key: vec![
            ("client_id", json!(brokerapp)),
            ("name", json!("backchannel.logout.url")),
        ],
    });
    writes.push(Write::Insert {
        table: "client_attributes",
        values: vec![
            ("client_id", json!(brokerapp)),
            ("name", json!("backchannel.logout.url")),
            (
                "value",
                json!(format!("{app_root}/admin/backchannelLogout")),
            ),
        ],
    });
    commit(writes).await
}

/// `UserStorageFailureTest.addProvidersBeforeTest`'s run-on-server lambda (captured: `OAuthClient.AUTH_SERVER_ROOT`),
/// over realm `test`: the client `offline-client` (secret `secret`, direct access grants, service accounts, full
/// scope, the redirect `<root>/offline-client`), its service account user (`service-account-offline-client` with
/// `offline_access`; `setServiceAccountClientLink(offlineClient.getClientId())` links the client id, not its id), and
/// the local user `localUser`.
pub(super) async fn user_storage_failure_setup(auth_server_root: &str) -> Result<Answer, String> {
    let run = async {
        let mut tx = Tx::open("test", &[]).await?;
        let client = tx.add_client("offline-client")?;
        tx.set_client(&client, "protocol", json!("openid-connect"));
        // `setProtocol` publishes `ClientProtocolUpdatedEvent`: the realm's default and optional scopes of the
        // protocol are attached (`AbstractLoginProtocolFactory.postInit`).
        let realm_id = tx.id();
        crate::realm::import::clients::add_default_client_scopes(
            &mut tx.st,
            &realm_id,
            &client,
            "openid-connect",
        );
        tx.set_client(&client, "enabled", json!(true));
        tx.set_client(&client, "direct_access_grants_enabled", json!(true));
        tx.set_client(&client, "secret", json!("secret"));
        tx.st.insert(
            "redirect_uris",
            vec![
                ("client_id", json!(client)),
                ("value", json!(format!("{auth_server_root}/offline-client"))),
            ],
        );
        tx.set_client(&client, "service_accounts_enabled", json!(true));
        tx.set_client(&client, "full_scope_allowed", json!(true));

        let account = tx.add_user("service-account-offline-client")?;
        tx.set_user(&account, "enabled", json!(true));
        let role = tx.realm_role("offline_access");
        // `Assert.assertNotNull(role)`.
        junit::assert_not_null(role.is_some(), None)?;
        tx.grant(&account, role.as_deref())?;
        tx.set_user(
            &account,
            "service_account_client_link",
            json!("offline-client"),
        );

        let local = tx.add_user("localUser")?;
        tx.set_user(&local, "enabled", json!(true));
        tx.commit().await
    };
    match run.await {
        Ok(()) => Ok(Answer::Nothing),
        Err(Stop::Thrown(t)) => Ok(Answer::Thrown(t)),
        Err(Stop::Server(e)) => Err(e),
    }
}

/// `IllegalAdminUpgradeTest::setupUsers`: `userAdmin` and `user` in `default` (its `manage-users`), and in `master`
/// `userAdmin` and `user` (`default-realm`'s `manage-users`) and `masterAdmin` (`master-realm`'s).
async fn illegal_upgrade_users() -> Result<(), Stop> {
    let master_name = crate::realm::seed::ADMIN_REALM;
    let mut tx = Tx::open(DEFAULT, &[]).await?;
    let mut master = Tx::open(master_name, &[]).await?;
    let realm_manage_users = tx.role_of(REALM_MANAGEMENT, "manage-users")?;
    let master_manage_users = master.role_of(&format!("{DEFAULT}-realm"), "manage-users")?;
    let master_master_manage_users =
        master.role_of(&format!("{master_name}-realm"), "manage-users")?;

    let u = tx.add_user("userAdmin")?;
    tx.set_user(&u, "first_name", json!("User"));
    tx.set_user(&u, "last_name", json!("Admin"));
    tx.set_email(&u, "user@admin");
    tx.grant(&u, realm_manage_users.as_deref())?;
    tx.set_user(&u, "enabled", json!(true));
    tx.set_password(&u, "password");

    for (username, role, first, last, email) in [
        (
            "userAdmin",
            &master_manage_users,
            "User",
            "Admin",
            "user@admin",
        ),
        (
            "masterAdmin",
            &master_master_manage_users,
            "Master",
            "Admin",
            "master@admin",
        ),
        ("user", &master_manage_users, "User", "Foo", "user@foo"),
    ] {
        let u = master.add_user(username)?;
        master.grant(&u, role.as_deref())?;
        master.describe(&u, first, last, email);
        master.set_password(&u, "password");
    }

    let u = tx.add_user("user")?;
    tx.set_user(&u, "first_name", json!("User"));
    tx.set_user(&u, "last_name", json!("Foo"));
    tx.set_email(&u, "user@foo");
    tx.grant(&u, realm_manage_users.as_deref())?;
    tx.set_user(&u, "enabled", json!(true));
    tx.set_password(&u, "password");
    let (_, mut writes) = tx.st.finish();
    writes.extend(master.st.finish().1);
    commit(writes).await
}

/// The setup users of `FineGrainedAdminSearchTest`: first and last name, email, the password `password`, the role,
/// enabled (in the tests' order: the credential before the role).
fn search_user(
    tx: &mut Tx,
    username: &str,
    first: &str,
    last: &str,
    email: &str,
    role: &str,
) -> Result<String, Stop> {
    let user = tx.add_user(username)?;
    tx.set_user(&user, "first_name", json!(first));
    tx.set_user(&user, "last_name", json!(last));
    tx.set_email(&user, email);
    tx.set_password(&user, "password");
    let role = tx.role_of(REALM_MANAGEMENT, role)?;
    tx.grant(&user, role.as_deref())?;
    tx.set_user(&user, "enabled", json!(true));
    Ok(user)
}

/// `FineGrainedAdminSearchTest.testUserPagination`'s lambda.
async fn search_user_pagination() -> Result<(), Stop> {
    let mut tx = Tx::open(DEFAULT, &[]).await?;
    let group = tx.create_group("Customer A")?;
    let manager = search_user(
        &mut tx,
        "customer-a-manager",
        "Customer",
        "A",
        "customer@a",
        "query-users",
    )?;
    search_user(
        &mut tx,
        "regular-admin-user",
        "Regular",
        "Admin",
        "regular@admin",
        "view-users",
    )?;
    tx.enable(Object::Group(&group))?;
    let permission = tx.permission(Object::Group(&group), "view-members")?;
    let rs = tx.rs()?;
    let policy = tx.create_typed(
        &rs,
        "user",
        "Only customer-a-manager",
        "users",
        &[manager.as_str()],
    )?;
    tx.associate(&permission, Some(&policy))?;
    for i in 0..20 {
        let u = tx.add_user(&format!("a{i}"))?;
        tx.set_user(&u, "first_name", json!("test"));
    }
    for i in 20..40 {
        let u = tx.add_user(&format!("b{i}"))?;
        tx.set_user(&u, "first_name", json!("test"));
        tx.join(&u, &group);
    }
    tx.commit().await
}

/// `client-search-NN`.
fn search_client(i: u32) -> String {
    format!("client-search-{i:02}")
}

const ONLY_REGULAR: &str = "Only regular-admin-user";

/// `FineGrainedAdminSearchTest.testClientsSearch`'s lambdas.
async fn search_clients(n: u8) -> Result<(), Stop> {
    let mut tx = Tx::open(DEFAULT, &[]).await?;
    let rs = tx.rs.clone();
    let range = match n {
        1 => {
            let user = search_user(
                &mut tx,
                "regular-admin-user",
                "Regular",
                "Admin",
                "regular@admin",
                "query-clients",
            )?;
            for i in 0..30 {
                tx.add_client(&search_client(i))?;
            }
            let client = deref(tx.client(&search_client(9)))?;
            tx.enable(Object::Client(&client))?;
            let permission = tx.permission(Object::Client(&client), "view")?;
            let rs = tx.rs()?;
            let policy = tx.create_typed(&rs, "user", ONLY_REGULAR, "users", &[user.as_str()])?;
            tx.associate(&permission, Some(&policy))?;
            return tx.commit().await;
        }
        2 => 10..11,
        _ => 11..30,
    };
    for i in range {
        // `getClientByClientId` null: `setPermissionsEnabled(null, true)` dereferences it.
        let client = deref(tx.client(&search_client(i)))?;
        tx.enable(Object::Client(&client))?;
        let permission = tx.permission(Object::Client(&client), "view")?;
        // `findByClient(realm-management)`: the same resource server.
        let policy = rs
            .as_deref()
            .and_then(|rs| tx.policy_named(rs, ONLY_REGULAR));
        tx.associate(&permission, policy.as_deref())?;
    }
    tx.commit().await
}

/// `FineGrainedAdminSearchTest.testClientsSearchAfterFirstPage`'s lambda.
async fn search_clients_after_first_page() -> Result<(), Stop> {
    let mut tx = Tx::open(DEFAULT, &[]).await?;
    let user = search_user(
        &mut tx,
        "regular-admin-user",
        "Regular",
        "Admin",
        "regular@admin",
        "query-clients",
    )?;
    for i in 15..30 {
        let client = tx.add_client(&search_client(i))?;
        tx.enable(Object::Client(&client))?;
        let permission = tx.permission(Object::Client(&client), "view")?;
        let rs = tx.rs()?;
        if i == 15 {
            tx.create_typed(&rs, "user", ONLY_REGULAR, "users", &[user.as_str()])?;
        }
        let policy = tx.policy_named(&rs, ONLY_REGULAR);
        tx.associate(&permission, policy.as_deref())?;
    }
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_is_a_method_of_the_tests_jar_without_captured_arguments() {
        assert_eq!(TABLE.len(), 24);
        for e in TABLE {
            assert!(
                e.class.starts_with("org.keycloak.tests.admin.")
                    || e.class == "org.keycloak.testsuite.broker.KcOidcBrokerTokenExchangeTest"
                    || [SESSIONS, CONSENT, CONSENT_STORAGE].contains(&e.class),
                "{}",
                e.class
            );
            assert!(e.args.is_empty());
        }
        assert!(TABLE.iter().filter(|e| e.class.starts_with(FGAP)).count() == 13);
    }

    #[test]
    fn the_consent_classes_lifecycle_lambdas_are_recognised() {
        let find = |class: &str, method: &str| {
            super::super::run_on_server::recognise(TABLE, class, method, &[]).map(|(l, _)| *l)
        };
        assert_eq!(
            find(CONSENT, "lambda$before$417d1c58$1"),
            Some(Setup::Consent(Lifecycle::SetupEnv(Variant::Local)))
        );
        assert_eq!(
            find(CONSENT_STORAGE, "setupEnv"),
            Some(Setup::Consent(Lifecycle::SetupEnv(Variant::Federated)))
        );
        assert_eq!(
            find(CONSENT_STORAGE, "lambda$after$417d1c58$1"),
            Some(Setup::Consent(Lifecycle::After(Variant::Federated)))
        );
        // `UserConsentModelTest`'s `setupEnv` is called inside its `before` lambda, never sent as a reference.
        assert_eq!(find(CONSENT, "setupEnv"), None);
    }

    #[test]
    fn method_references_are_recognised_by_their_capturing_class() {
        let find = |class: &str, method: &str| {
            super::super::run_on_server::recognise(TABLE, class, method, &[]).map(|(l, _)| *l)
        };
        assert_eq!(
            find(fgap!("FineGrainedAdminMasterRealmTest"), "setupPolices"),
            Some(Setup::Policies)
        );
        assert_eq!(
            find(fgap!("FineGrainedAdminRestTest"), "setupUsers"),
            Some(Setup::Users)
        );
        assert_eq!(
            find(fgap!("AbstractFineGrainedAdminTest"), "setupPolices"),
            None
        );
        assert_eq!(
            find(
                fgap!("FineGrainedAdminSearchTest"),
                "lambda$testClientsSearch$417d1c58$3"
            ),
            Some(Setup::SearchClients(3))
        );
    }

    #[test]
    fn search_clients_are_two_digit() {
        assert_eq!(search_client(9), "client-search-09");
        assert_eq!(search_client(29), "client-search-29");
    }
}
