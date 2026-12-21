//! The storage factories of `keycloak-tests-custom-providers` 26.5.3 (`tests/custom-providers/src/main/java/org/
//! keycloak/testsuite/federation/`), served to keyclaw's own user and client lookups:
//!
//! - `UserMapStorageFactory` (`user-password-map-arq`): one username/password map for the whole server
//!   (`userPasswords`, lower-cased usernames, shared by every component of every realm). With `importEnabled: false`
//!   its users are federated users `f:<component id>:<username>` (`AbstractUserAdapterFederatedStorage`), whose
//!   attributes, required actions, role mappings and credentials live in the `fed_user_*` tables
//!   (`JpaUserFederatedStorageProvider`); `UserStorageManager` lists them after the local users, counts the map's size
//!   (`getUsersCount(realm)`) or its query (`searchForUserStream(realm, params)`, which filters on `username` and
//!   `search` only).
//! - `HardcodedClientStorageProviderFactory` (`hardcoded-client`): one read-only client per component, its
//!   `client_id` config, under the id `f:<component id>:<client id>`; `ClientStorageManager` answers it to `clientId`
//!   lookups (after the local clients), `clientId` searches (`contains`, ignoring case) and its id.
//!
//! The run-on-server bodies (`test_on_server::consent_model`) share this module's map.
//!
//! The old suite's testing providers JAR declares the same two factories from the same sources, so
//! [`deployed`] enables this module for either JAR.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde_json::{Value, json};

use crate::realm::Realm;
use crate::store::{self, Write};
use crate::users::{Credential, User};

pub const USER_MAP: &str = "user-password-map-arq";
pub const HARDCODED_CLIENT: &str = "hardcoded-client";
/// `BackwardsCompatibilityUserStorageFactory.PROVIDER_ID`.
pub const BACKWARDS: &str = "backwards-compatibility-storage";

/// Whether a provider id is one of the users-in-a-name-map factories: `user-password-map-arq` and the old suite's
/// `backwards-compatibility-storage` (`BackwardsCompatibilityUserStorage`: a username map of its own, users as
/// `AbstractUserAdapterFederatedStorage`, so never imported). keyclaw serves both from the one map below
/// ([`USER_PASSWORDS`]); a realm holding components of both sees each other's names.
pub fn is_map(provider_id: &str) -> bool {
    provider_id == USER_MAP || provider_id == BACKWARDS
}
pub const USER_STORAGE: &str = "org.keycloak.storage.UserStorageProvider";
pub const CLIENT_STORAGE: &str = "org.keycloak.storage.client.ClientStorageProvider";

/// Whether a JAR declaring these factories is deployed: `keycloak-tests-custom-providers` or the old suite's
/// `integration-arquillian-testsuite-providers`, whose `org.keycloak.testsuite.federation` `UserMapStorage`,
/// `UserMapStorageFactory`, `HardcodedClientStorageProvider` and `HardcodedClientStorageProviderFactory` are the same
/// sources byte for byte in 26.5.3.
pub fn deployed() -> bool {
    use crate::providers::{Known, enabled};
    enabled(Known::CustomProviders) || enabled(Known::TestsuiteProviders)
}

/// Whether the old suite's testing providers JAR is deployed (its role and group storage factories are in it only).
pub fn old_suite_deployed() -> bool {
    crate::providers::enabled(crate::providers::Known::TestsuiteProviders)
}

pub const ROLE_STORAGE: &str = "org.keycloak.storage.role.RoleStorageProvider";
pub const GROUP_STORAGE: &str = "org.keycloak.storage.group.GroupStorageProvider";
pub const HARDCODED_ROLE: &str = "hardcoded-role";
pub const HARDCODED_GROUP: &str = "hardcoded-group";

/// One `HardcodedRoleStorageProvider` / `HardcodedGroupStorageProvider` component: the single read-only role or group
/// it serves (`role_name` / `gorup_name`, upstream's spelling), under the id `f:<component id>:<name>`.
#[derive(Debug, Clone)]
pub struct HardcodedName {
    pub component: String,
    pub name: String,
    /// `delayed_search`: the provider sleeps five seconds in a search, which the storage manager's timeout drops.
    pub delayed_search: bool,
}

impl HardcodedName {
    pub fn id(&self) -> String {
        keycloak_id(&self.component, &self.name)
    }

    /// The search `contains`, ignoring case, as both providers' searches do.
    pub fn matches(&self, search: &str) -> bool {
        crate::user_profile::java_lower(&self.name)
            .contains(&crate::user_profile::java_lower(search))
    }
}

/// The enabled hardcoded role (`group` false) or group components of a realm, by priority; a component without a
/// name config (a lookup would throw) serves nothing.
pub async fn hardcoded_names(realm_id: &str, group: bool) -> Result<Vec<HardcodedName>, String> {
    if !old_suite_deployed() {
        return Ok(Vec::new());
    }
    let (kind, provider, key) = if group {
        (GROUP_STORAGE, HARDCODED_GROUP, "gorup_name")
    } else {
        (ROLE_STORAGE, HARDCODED_ROLE, "role_name")
    };
    Ok(enabled(realm_id, kind, provider)
        .await?
        .iter()
        .filter_map(|c| {
            Some(HardcodedName {
                component: c.id.clone(),
                name: c.first(key)?.to_owned(),
                delayed_search: c
                    .first("delayed_search")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            })
        })
        .collect())
}

// ---------------------------------------------------------------------------------------------------------------
// The old suite's other user storage factories

/// The `ComponentTypeRepresentation`s of the user storage factories the old suite's testing providers JAR
/// (`integration-arquillian-testsuite-providers` 26.5.3, `META-INF/services/org.keycloak.storage.
/// UserStorageProviderFactory`) declares besides `dummy` and `user-password-map-arq`, in the server info's order, as
/// the oracle's `GET /admin/serverinfo` lists them with that JAR in `providers/` (`metadata.synchronizable` for the
/// `ImportSynchronization` ones). Sources: `testsuite/integration-arquillian/servers/auth-server/services/
/// testsuite-providers/src/main/java/org/keycloak/testsuite/federation/`.
const OLD_SUITE_USER_STORAGE_TYPES: &[&str] = &[
    // `BackwardsCompatibilityUserStorageFactory`: no properties.
    r#"{"id":"backwards-compatibility-storage","helpText":"","properties":[],"metadata":{}}"#,
    // `FailableHardcodedStorageProviderFactory.OPTIONS`.
    concat!(
        r#"{"id":"failable-hardcoded-storage","helpText":"","properties":["#,
        r#"{"name":"fail","label":"fail","helpText":"If on, provider will throw exception","type":"boolean","defaultValue":"false","secret":false,"required":false,"readOnly":false}"#,
        r#"],"metadata":{"synchronizable":true}}"#
    ),
    // `FailingUserStorageProviderFactory`: its help text and two boolean properties (`defaultValue(false)`, a boolean).
    concat!(
        r#"{"id":"failing-user-storage","helpText":"Test user storage provider that can be configured to fail for testing graceful degradation","properties":["#,
        r#"{"name":"failOnSearch","label":"Fail on Search","helpText":"If enabled, this provider will throw exceptions during user search operations","type":"boolean","defaultValue":false,"secret":false,"required":false,"readOnly":false},"#,
        r#"{"name":"failOnCount","label":"Fail on Count","helpText":"If enabled, this provider will throw exceptions during user count operations","type":"boolean","defaultValue":false,"secret":false,"required":false,"readOnly":false}"#,
        r#"],"metadata":{}}"#
    ),
    // `sync.IgnoredDummyUserFederationProviderFactory`: `DummyUserFederationProviderFactory`'s property.
    concat!(
        r#"{"id":"ignored-dummy","helpText":"","properties":["#,
        r#"{"name":"important.config","type":"String","secret":false,"required":false,"readOnly":false}"#,
        r#"],"metadata":{"synchronizable":true}}"#
    ),
    // `PassThroughFederatedUserStorageProviderFactory`: no properties.
    r#"{"id":"pass-through-federated","helpText":"","properties":[],"metadata":{}}"#,
    // `sync.SyncDummyUserFederationProviderFactory`.
    concat!(
        r#"{"id":"sync-dummy","helpText":"","properties":["#,
        r#"{"name":"important.config","type":"String","secret":false,"required":false,"readOnly":false},"#,
        r#"{"name":"wait-time","type":"String","secret":false,"required":false,"readOnly":false}"#,
        r#"],"metadata":{"synchronizable":true}}"#
    ),
    // `UserPropertyFileStorageFactory.CONFIG_PROPERTIES` (`defaultValue(null)`: no default).
    concat!(
        r#"{"id":"user-password-props-arq","helpText":"","properties":["#,
        r#"{"name":"propertyFile","label":"Property File","helpText":"File that contains name value pairs","type":"String","secret":false,"required":false,"readOnly":false},"#,
        r#"{"name":"federatedStorage","label":"User Federated Storage","helpText":"User Federated Storage","type":"boolean","secret":false,"required":false,"readOnly":false}"#,
        r#"],"metadata":{"synchronizable":true}}"#
    ),
];

/// `UserPropertyFileStorageFactory.PROVIDER_ID`.
pub const USER_PROPS: &str = "user-password-props-arq";

/// The old suite's user storage factories besides the two of [`deployed`]: their `ComponentTypeRepresentation`s
/// (JSON) when the old suite's testing providers JAR is deployed, none otherwise (`keycloak-tests-custom-providers`
/// declares only `dummy` and `user-password-map-arq`).
pub fn old_suite_user_storage_types() -> &'static [&'static str] {
    use crate::providers::{Known, enabled};
    if enabled(Known::TestsuiteProviders) {
        OLD_SUITE_USER_STORAGE_TYPES
    } else {
        &[]
    }
}

/// `validateConfiguration` of an old-suite user storage factory: `Some` for those of
/// [`old_suite_user_storage_types`] (only `UserPropertyFileStorageFactory` overrides the no-op default;
/// `FailingUserStorageProviderFactory`'s override does nothing), `None` for any other provider id.
pub fn validate_old_suite_user_storage(
    provider_id: &str,
    config: &crate::realm::keys::Config,
) -> Option<Result<(), crate::realm::keys::Invalid>> {
    let known = old_suite_user_storage_types()
        .iter()
        .any(|t| t.starts_with(&format!(r#"{{"id":"{provider_id}","#)));
    if !known {
        return None;
    }
    Some(if provider_id == USER_PROPS {
        validate_user_props(config)
    } else {
        Ok(())
    })
}

/// `FailingUserStorageProviderFactory.PROVIDER_ID`.
pub const FAILING: &str = "failing-user-storage";

/// `FailingUserStorageProvider`'s message when `failOnSearch` holds (`searchForUserStream`).
pub const FAILING_SEARCH: &str = "Simulated user search failure - LDAP connection timeout";

/// `FailingUserStorageProvider`'s message when `failOnCount` holds (`getUsersCount(realm, params)`).
pub const FAILING_COUNT: &str = "Simulated user count failure - LDAP connection timeout";

/// The realm's enabled `failing-user-storage` components in priority order, when the old suite's testing providers
/// JAR is deployed.
pub async fn failing_user_storages(realm_id: &str) -> Result<Vec<StorageComponent>, String> {
    use crate::providers::Known;
    if !crate::providers::enabled(Known::TestsuiteProviders) {
        return Ok(Vec::new());
    }
    enabled(realm_id, USER_STORAGE, FAILING).await
}

impl StorageComponent {
    /// `Boolean.parseBoolean(model.getConfig().getFirst(key))`.
    fn flag(&self, key: &str) -> bool {
        self.first(key)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }

    /// `FailingUserStorageProvider.searchForUserStream(realm, params, first, max)`: no users, or the
    /// `RuntimeException` message it throws when `failOnSearch` holds.
    pub fn failing_search(&self) -> Result<(), &'static str> {
        if self.flag("failOnSearch") {
            Err(FAILING_SEARCH)
        } else {
            Ok(())
        }
    }

    /// `FailingUserStorageProvider.getUsersCount(realm, params)`: 0, or the `RuntimeException` message it throws when
    /// `failOnCount` holds.
    pub fn failing_count(&self) -> Result<usize, &'static str> {
        if self.flag("failOnCount") {
            Err(FAILING_COUNT)
        } else {
            Ok(0)
        }
    }
}

/// `UserPropertyFileStorageFactory.validateConfiguration`: the first `propertyFile` value, `EnvUtil.replace`d, must
/// name an existing file or directory (`File.exists`).
fn validate_user_props(
    config: &crate::realm::keys::Config,
) -> Result<(), crate::realm::keys::Invalid> {
    use crate::realm::keys::{Invalid, get};
    let Some(path) = get(config, "propertyFile") else {
        return Err(Invalid::Message(
            "user property file is not configured".into(),
        ));
    };
    if !std::path::Path::new(&env_util_replace(path)).exists() {
        return Err(Invalid::Message("user property file does not exist".into()));
    }
    Ok(())
}

/// `kc.home.dir`: the directory of the binary, textually followed by `/..`.
fn kc_home_dir() -> &'static str {
    static DIR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .unwrap_or_else(|_| std::path::PathBuf::from("/opt/keycloak/bin/kc.sh"));
        let bin = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        format!("{}/..", bin.display())
    })
}

/// `EnvUtil.replace`: every `${name}` becomes the Java system property `name`, `NOT-SPECIFIED` when unset. Of the
/// JVM's properties keyclaw knows those a path can sensibly name: `user.home`, `user.dir`, `java.io.tmpdir`.
fn env_util_replace(value: &str) -> String {
    static PATTERN: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let pattern = PATTERN.get_or_init(|| regex::Regex::new(r"[$][{]([^}]+)[}]").unwrap());
    pattern
        .replace_all(value, |c: &regex::Captures| {
            let property = match &c[1] {
                "user.home" => std::env::var("HOME").ok(),
                "user.dir" => std::env::current_dir()
                    .ok()
                    .map(|d| d.to_string_lossy().into_owned()),
                "java.io.tmpdir" => Some("/tmp".to_owned()),
                // The server home, `<bin>/..` as the launcher sets it (the old suite's `${kc.home.dir}/conf/...`).
                "kc.home.dir" => Some(kc_home_dir().to_owned()),
                _ => None,
            };
            property.unwrap_or_else(|| "NOT-SPECIFIED".to_owned())
        })
        .into_owned()
}

// ---------------------------------------------------------------------------------------------------------------
// `UserMapStorageFactory.userPasswords`

/// Lower-cased username -> password (`""` until a password is set, as `addUser` puts it).
static USER_PASSWORDS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// `translateUserName`.
fn translate(username: &str) -> String {
    crate::user_profile::java_lower(username)
}

pub fn map_contains(username: &str) -> bool {
    USER_PASSWORDS
        .lock()
        .unwrap()
        .contains_key(&translate(username))
}

/// `UserMapStorage.addUser`: the name with an empty password.
pub fn map_add(username: &str) {
    USER_PASSWORDS
        .lock()
        .unwrap()
        .insert(translate(username), String::new());
}

/// `UserMapStorage.updateCredential` of a password.
pub fn map_set_password(username: &str, password: &str) {
    USER_PASSWORDS
        .lock()
        .unwrap()
        .insert(translate(username), password.to_owned());
}

pub fn map_password(username: &str) -> Option<String> {
    USER_PASSWORDS
        .lock()
        .unwrap()
        .get(&translate(username))
        .cloned()
}

/// The system property `component.provider.exists.disabled` (`RealmAdapter.COMPONENT_PROVIDER_EXISTS_DISABLED`), which
/// the old suite's `BrokenUserStorageTest` sets so that a component of a provider id no factory has can be imported
/// and listed. The flag itself lives in `users` (model layer).
pub fn set_component_provider_exists_disabled(on: bool) {
    crate::users::set_component_provider_exists_disabled(on);
}

pub fn component_provider_exists_disabled() -> bool {
    crate::users::component_provider_exists_disabled()
}

/// `UserMapStorageFactory.clear()`: every name and every group membership of the shared maps dropped.
pub fn map_clear() {
    USER_PASSWORDS.lock().unwrap().clear();
    USER_GROUPS.lock().unwrap().clear();
}

/// `UserMapStorage.validate(realm, local)` for an imported user of the component `link`: `true` when the component is an
/// enabled `user-password-map-arq` one whose map no longer holds the name (the user is to be removed; its group
/// memberships in the map go too).
pub async fn imported_user_gone(
    link: &str,
    realm_id: &str,
    username: &str,
) -> Result<bool, String> {
    let Some(c) = component(link).await? else {
        return Ok(false);
    };
    if c.provider_id != USER_MAP || !c.enabled() || map_contains(username) {
        return Ok(false);
    }
    USER_GROUPS
        .lock()
        .unwrap()
        .remove(&format!("{realm_id}/{username}"));
    Ok(true)
}

/// `UserMapStorage.removeUser` / `removeUserByName`: whether the map held the name.
pub fn map_remove(username: &str) -> bool {
    USER_PASSWORDS
        .lock()
        .unwrap()
        .remove(&translate(username))
        .is_some()
}

// ---------------------------------------------------------------------------------------------------------------
// `FailableHardcodedStorageProviderFactory`

/// `FailableHardcodedStorageProviderFactory.PROVIDER_ID`.
pub const FAILABLE: &str = "failable-hardcoded-storage";

/// `FailableHardcodedStorageProvider`'s statics: `username`, `password`, `email`, `first`, `last` (`billb`), shared by
/// every component of every realm.
struct Failable {
    username: String,
    password: String,
    email: String,
    first: String,
    last: String,
}

static FAILABLE_USER: Mutex<Option<Failable>> = Mutex::new(None);

/// `FailableHardcodedStorageProvider.fail`.
static FAILABLE_FAIL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn failable<T>(f: impl FnOnce(&mut Failable) -> T) -> T {
    let mut guard = FAILABLE_USER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(guard.get_or_insert_with(|| Failable {
        username: "billb".to_owned(),
        password: "password".to_owned(),
        email: "billb@nowhere.com".to_owned(),
        first: "Bill".to_owned(),
        last: "Burke".to_owned(),
    }))
}

/// `FailableHardcodedStorageProvider.username`.
pub fn failable_username() -> String {
    failable(|f| f.username.clone())
}

/// `FailableHardcodedStorageProvider.email`.
pub fn failable_email() -> String {
    failable(|f| f.email.clone())
}

/// `FailableHardcodedStorageProvider.isInFailMode(model)`: the component's `fail` is `true` (ignoring case).
pub fn failable_in_fail_mode(c: &StorageComponent) -> bool {
    c.flag("fail")
}

/// `checkForceFail()`: the `RuntimeException` every call of the provider throws while the static `fail` or the
/// component's `fail` holds (the component's is read when the provider is created, i.e. per request here).
pub fn failable_check(c: &StorageComponent) -> Result<(), String> {
    if FAILABLE_FAIL.load(std::sync::atomic::Ordering::SeqCst) || failable_in_fail_mode(c) {
        return Err(FORCED_FAILURE.to_owned());
    }
    Ok(())
}

/// `FailableHardcodedStorageProvider.throwFailure`.
pub const FORCED_FAILURE: &str = "java.lang.RuntimeException: FORCED FAILURE";

/// `FailableHardcodedStorageProvider.isValid` for a password: the static password equals the input.
fn failable_valid(c: &StorageComponent, username: &str, password: &str) -> Result<bool, String> {
    failable_check(c)?;
    if username != "billb" {
        return Err("java.lang.RuntimeException: UNKNOWN USER!".to_owned());
    }
    Ok(failable(|f| f.password == password))
}

/// `FailableHardcodedStorageProvider.getUserByUsername`: `billb`'s local user, created with the statics' first name,
/// last name and email and linked to the component when there is none. A local copy linked to another component is the
/// provider's `RuntimeException`.
async fn failable_lookup(c: &StorageComponent, username: &str) -> Result<Option<User>, String> {
    // A provider that throws is skipped (`UserStorageManager` logs and asks the next one).
    if failable_check(c).is_err() {
        return Ok(None);
    }
    let (name, first, last, email) = failable(|f| {
        (
            f.username.clone(),
            f.first.clone(),
            f.last.clone(),
            f.email.clone(),
        )
    });
    if name != username {
        return Ok(None);
    }
    let Some(target) = crate::realm::realm_by_id(&c.realm_id) else {
        return Ok(None);
    };
    let local = store::backend()
        .select(
            "user_entity",
            &[
                ("realm_id", json!(c.realm_id)),
                ("username", json!(username.to_lowercase())),
            ],
        )
        .await?;
    if let Some(r) = local.first() {
        if r.opt("federation_link") != Some(c.id.as_str()) {
            return Err(
                "java.lang.RuntimeException: local storage has wrong federation link".to_owned(),
            );
        }
        return crate::users::local_by_id(r.str("id")).await;
    }
    let id = crate::crypto::uuid_v4();
    let writes = crate::admin::users::import_profile_writes(
        &target,
        &id,
        username,
        &c.id,
        [Some(first), Some(last), Some(email)],
    )
    .await?;
    store::backend().execute(&writes).await.map_err(|e| {
        if crate::admin::unique_violation(&e) {
            DUPLICATE.to_owned()
        } else {
            e
        }
    })?;
    crate::users::local_by_id(&id).await
}

/// `searchForUserStream(realm, params)` of the realm's `failable-hardcoded-storage` components (`params.get("username")`
/// equal to `billb`; the `search` parameter is not looked at), with the priority of each: the provider answers the
/// local copy again after the local users listed it (oracle-recorded).
async fn failable_listed(
    realm_id: &str,
    params: &[(String, String)],
) -> Result<Vec<(i64, Vec<Listed>)>, String> {
    let mut out = Vec::new();
    for c in enabled(realm_id, USER_STORAGE, FAILABLE).await? {
        if failable_check(&c).is_err() {
            continue;
        }
        let wanted = params
            .iter()
            .rev()
            .find(|(k, _)| k == "username")
            .map(|(_, v)| v.as_str());
        let mut users = Vec::new();
        if let Some(name) = wanted
            && let Some(u) = failable_lookup(&c, name).await?
        {
            users.push(Listed {
                id: u.id,
                username: u.username,
                email: u.email,
                first_name: u.first_name,
                last_name: u.last_name,
                enabled: u.enabled,
                email_verified: u.email_verified,
            });
        }
        out.push((c.priority(), users));
    }
    Ok(out)
}

/// `UserStorageManager.importValidation` for a user of a `failable-hardcoded-storage` component of `realm`: whether the
/// user is served as it is. `false` when the component is disabled (`ReadOnlyUserModelDelegate` with `isEnabled()`
/// false, the provider not asked) or when its `validate` throws `FORCED FAILURE` (the same delegate, oracle-recorded in
/// scenario `testsuite_providers_failable_storage`).
pub fn failable_validate(realm: &Realm, link: &str) -> bool {
    let Some(c) = failable_component(realm, link) else {
        return true;
    };
    failable_flag(c, "enabled", true)
        && !FAILABLE_FAIL.load(std::sync::atomic::Ordering::SeqCst)
        && !failable_flag(c, "fail", false)
}

/// The `failable-hardcoded-storage` component `link` names in `realm`, when the testing providers are deployed.
fn failable_component<'a>(
    realm: &'a Realm,
    link: &str,
) -> Option<&'a crate::realm::model::Component> {
    if !deployed() {
        return None;
    }
    realm.components.iter().find(|c| {
        c.id == link
            && c.provider_type.as_deref() == Some(USER_STORAGE)
            && c.provider_id.as_deref() == Some(FAILABLE)
    })
}

fn failable_flag(c: &crate::realm::model::Component, key: &str, default: bool) -> bool {
    crate::realm::keys::get(&c.config, key).map_or(default, |v| v.eq_ignore_ascii_case("true"))
}

/// Whether `link` names a `failable-hardcoded-storage` component: a provider that is no
/// `UserRegistrationProvider`, so `UserStorageManager.removeUser` answers false for its users (oracle-recorded in
/// scenario `testsuite_providers_failable_storage`).
pub fn is_failable(realm: &Realm, link: &str) -> bool {
    failable_component(realm, link).is_some()
}

/// Whether a read of a user of `link` asks a failing provider: an enabled `failable-hardcoded-storage` component whose
/// `fail` holds. The admin read asks the provider for the credential types, so `FORCED FAILURE` escapes as a 500
/// (`validate` already fell back to the read-only delegate; oracle-recorded).
pub fn failable_fails_on_read(realm: &Realm, link: &str) -> bool {
    failable_component(realm, link).is_some_and(|c| {
        failable_flag(c, "enabled", true)
            && (FAILABLE_FAIL.load(std::sync::atomic::Ordering::SeqCst)
                || failable_flag(c, "fail", false))
    })
}

/// `FailableHardcodedStorageProvider.Delegate.setUsername/setFirstName/setLastName/setEmail`: a write through an
/// enabled provider's user also lands in the provider's static fields, which the next import copies.
pub fn failable_write_through(realm: &Realm, user: &User) {
    let Some(link) = user.federation_link.as_deref() else {
        return;
    };
    if !failable_component(realm, link).is_some_and(|c| failable_flag(c, "enabled", true)) {
        return;
    }
    failable(|f| {
        f.username.clone_from(&user.username);
        if let Some(v) = &user.first_name {
            f.first.clone_from(v);
        }
        if let Some(v) = &user.last_name {
            f.last.clone_from(v);
        }
        if let Some(v) = &user.email {
            f.email.clone_from(v);
        }
    });
}

/// `UserStorageFailureTest.toggleForceFail`'s counterpart for the static: `FailableHardcodedStorageProvider.fail`
/// stays as the server started it (false); nothing in the old suite sets it.
#[cfg(test)]
pub fn failable_set_static_fail(on: bool) {
    FAILABLE_FAIL.store(on, std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------------------------------------------
// `DummyUserFederationProviderFactory.users`

/// `DummyUserFederationProviderFactory.PROVIDER_NAME`.
pub const DUMMY: &str = "dummy";

/// The factory's one `HashMap<String, UserModel>` for every component of every realm: the username `addUser` was
/// given -> the local user it created (realm id, user id). An entry outlives its user when the user leaves the local
/// store only (a delete-user workflow step without `propagate-to-provider`, a removed component's imported users).
static DUMMY_USERS: Mutex<BTreeMap<String, (String, String)>> = Mutex::new(BTreeMap::new());

/// `DummyUserFederationProvider.addUser`: `users.put(username, local)`.
pub fn dummy_put(username: &str, realm_id: &str, user_id: &str) {
    DUMMY_USERS.lock().unwrap().insert(
        username.to_owned(),
        (realm_id.to_owned(), user_id.to_owned()),
    );
}

/// `DummyUserFederationProvider.removeUser`: `users.remove(user.getUsername()) != null`.
pub fn dummy_remove(username: &str) -> bool {
    DUMMY_USERS.lock().unwrap().remove(username).is_some()
}

/// `DummyUserFederationProvider.getUserByUsername`: the entry's user id.
pub fn dummy_get(username: &str) -> Option<String> {
    DUMMY_USERS
        .lock()
        .unwrap()
        .get(username)
        .map(|(_, id)| id.clone())
}

/// Every entry: (name, user id).
pub fn dummy_entries() -> Vec<(String, String)> {
    DUMMY_USERS
        .lock()
        .unwrap()
        .iter()
        .map(|(name, (_, id))| (name.clone(), id.clone()))
        .collect()
}

/// The model's answer for an entry whose local user is gone: the JPA adapter the map holds fails on first use, and
/// no resource catches it (`KeycloakErrorHandler`'s 500, oracle-verified on `POST users` and the password grant).
pub fn dummy_stale(user_id: &str) -> String {
    format!(
        "jakarta.persistence.EntityNotFoundException: Unable to find org.keycloak.models.jpa.entities.UserEntity with id {user_id}"
    )
}

/// `DummyUserFederationProvider.isValid`: `test-user`'s password is `secret` (`HARDCODED_PASSWORD`), whatever is
/// stored; every other user and input is not valid there (and goes on to the stored credentials).
pub fn dummy_validates(username: &str, password: &str) -> bool {
    username == "test-user" && password == "secret"
}

/// `DummyUserFederationProvider.HARDCODED_OTP`: `test-user`'s one-time code, valid whatever is stored.
pub const DUMMY_OTP: &str = "123456";

/// The credential types `DummyUserFederationProvider.getSupportedCredentialTypes` names, in the order
/// `UserCredentialManager.getConfiguredUserStorageCredentialTypesStream` answers them (the credential providers'
/// order, oracle-recorded in scenario `dummy_federation_login`).
pub const DUMMY_CREDENTIAL_TYPES: [&str; 2] = ["otp", "password"];

/// Whether `user`'s federation link names an enabled `dummy` component of `realm` (the realm's own component list,
/// for the synchronous callers; [`is_dummy`] asks the store).
pub fn linked_to_dummy(realm: &Realm, user: &User) -> bool {
    if !deployed() || storage_id(&user.id).is_some() {
        return false;
    }
    let Some(link) = user.federation_link.as_deref() else {
        return false;
    };
    realm.components.iter().any(|c| {
        c.id == link
            && c.provider_type.as_deref() == Some(USER_STORAGE)
            && c.provider_id.as_deref() == Some(DUMMY)
            && crate::realm::keys::get(&c.config, "enabled")
                .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    })
}

/// `UserCredentialManager.isConfiguredThroughUserStorage(...) == CONFIGURED`: a `dummy`-linked user
/// (`DummyUserFederationProvider.isConfiguredFor`: `password` and `otp` for `test-user`, nothing for anyone else) or
/// a user linked to an enabled `user-password-map-arq` component (`UserMapStorage.isConfiguredFor`: `password`,
/// whoever the user is), or to an enabled `ldap` component (`LDAPStorageProvider.isConfiguredFor`:
/// `password`, `kerberos` too with Kerberos authentication allowed).
pub fn storage_configured(realm: &Realm, user: &User, credential_type: &str) -> bool {
    configured_through_storage(realm, user, credential_type) == Some(true)
}

/// `UserCredentialManager.isConfiguredFor(type)`: `configured_locally` (the stored credentials) unless the user's
/// storage decides: true when its provider configures the type, false when the user is linked to a disabled or
/// missing component (`USER_STORAGE_DISABLED`).
pub fn is_configured_for(
    realm: &Realm,
    user: &User,
    credential_type: &str,
    configured_locally: bool,
) -> bool {
    configured_through_storage(realm, user, credential_type).unwrap_or(configured_locally)
}

/// `UserCredentialManager.isConfiguredThroughUserStorage`: `Some(true)` for CONFIGURED, `Some(false)` for
/// USER_STORAGE_DISABLED (a federation link naming no component of the realm, or a disabled one:
/// `getStorageProviderModel` null or `!isEnabled()`), `None` for NOT_CONFIGURED (no link, or the linked provider does
/// not configure the type).
fn configured_through_storage(realm: &Realm, user: &User, credential_type: &str) -> Option<bool> {
    let link = user.federation_link.as_deref().filter(|l| !l.is_empty())?;
    let Some(c) = realm.components.iter().find(|c| c.id == link) else {
        return Some(false);
    };
    if !crate::realm::keys::get(&c.config, "enabled").is_none_or(|v| v.eq_ignore_ascii_case("true"))
    {
        return Some(false);
    }
    if c.provider_type.as_deref() != Some(USER_STORAGE) {
        return None;
    }
    if c.provider_id.as_deref() == Some(crate::ldap::PROVIDER_ID) {
        // `LDAPStorageProvider.supportsCredentialType` / `isConfiguredFor`: its `supportedCredentialTypes`,
        // `password` and, with `allowKerberosAuthentication`, `kerberos`; whoever the user is.
        let kerberos = || {
            crate::realm::keys::get(&c.config, "allowKerberosAuthentication")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        };
        let configured =
            credential_type == "password" || (credential_type == "kerberos" && kerberos());
        return configured.then_some(true);
    }
    if !deployed() {
        return None;
    }
    let configured = match c.provider_id.as_deref() {
        Some(DUMMY) => {
            DUMMY_CREDENTIAL_TYPES.contains(&credential_type) && user.username == "test-user"
        }
        Some(USER_MAP | FAILABLE) => credential_type == "password",
        // `BackwardsCompatibilityUserStorage.isConfiguredFor`: a password always, an OTP type or the recovery codes
        // when the user holds one. keyclaw keeps those two in the federated storage, where the provider's own map
        // would hold them; the answers are the same.
        Some(BACKWARDS) => {
            credential_type == "password"
                || (["otp", "hotp", "totp"].contains(&credential_type)
                    && user.credentials.iter().any(|c| c.kind == "otp"))
                || (credential_type == "recovery-authn-codes"
                    && user
                        .credentials
                        .iter()
                        .any(|c| c.kind == "recovery-authn-codes"))
        }
        Some(USER_PROPS) => props_configured(
            crate::realm::keys::get(&c.config, "propertyFile").unwrap_or_default(),
            &user.username,
            credential_type,
        ),
        _ => false,
    };
    configured.then_some(true)
}

/// `DummyUserFederationProvider.isValid` for an `otp` input: `test-user`'s [`DUMMY_OTP`]. `UserCredentialManager`
/// asks the linked provider before the stored credentials, so a false answer goes on to them.
pub fn dummy_validates_otp(realm: &Realm, user: &User, code: &str) -> bool {
    code == DUMMY_OTP && storage_configured(realm, user, "otp")
}

/// `UserMapStorage.getUsersCount(realm)`: the map's size, whatever the realm.
pub fn map_size() -> usize {
    USER_PASSWORDS.lock().unwrap().len()
}

/// The map's usernames, `sorted()` as Java sorts strings (UTF-16 code units).
pub fn map_usernames() -> Vec<String> {
    let mut names: Vec<String> = USER_PASSWORDS.lock().unwrap().keys().cloned().collect();
    names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    names
}

/// `UserMapStorageFactory.userGroups`: `<realm id>/<username>` -> group ids (`joinGroup` of a federated user; the
/// user's own `getGroupsStream` reads the federated storage, not this).
static USER_GROUPS: Mutex<BTreeMap<String, Vec<String>>> = Mutex::new(BTreeMap::new());

/// `UserMapStorage.joinGroup(realm, username, group)`.
pub fn map_join_group(realm_id: &str, username: &str, group_id: &str) {
    let mut groups = USER_GROUPS.lock().unwrap();
    let set = groups.entry(format!("{realm_id}/{username}")).or_default();
    if !set.iter().any(|g| g == group_id) {
        set.push(group_id.to_owned());
        set.sort();
    }
}

/// `UserMapStorage.getMembershipStream(realm, group)`: the usernames of the realm whose set holds the group.
pub fn map_group_members(realm_id: &str, group_id: &str) -> Vec<String> {
    let prefix = format!("{realm_id}/");
    USER_GROUPS
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, v)| k.starts_with(&prefix) && v.iter().any(|g| g == group_id))
        .map(|(k, _)| k[prefix.len()..].to_owned())
        .collect()
}

/// `UserModel.SEARCH` and `UserModel.EXACT` as keyclaw's admin users query names them.
const SEARCH: &str = "keycloak.session.realm.users.query.search";
const EXACT: [&str; 2] = ["exact", "keycloak.session.realm.users.query.exact"];

/// Whether a user's federation link names a `backwards-compatibility-storage` component of its realm (any state).
fn linked_to_backwards(user: &User) -> bool {
    let (Some(link), Some(realm)) = (
        user.federation_link.as_deref(),
        crate::realm::realm_by_id(&user.realm_id),
    ) else {
        return false;
    };
    deployed()
        && realm.components.iter().any(|c| {
            c.id == link
                && c.provider_type.as_deref() == Some(USER_STORAGE)
                && c.provider_id.as_deref() == Some(BACKWARDS)
        })
}

/// `getDisableableCredentialTypesStream` of the backwards-compatible storage: `otp` while the user holds one.
pub fn backwards_disableable(user: &User) -> Vec<String> {
    if linked_to_backwards(user) && user.credentials.iter().any(|c| c.kind == "otp") {
        vec!["otp".to_owned()]
    } else {
        Vec::new()
    }
}

/// `disableCredentialType` of the backwards-compatible storage for the types given: for an OTP type (`otp`, `hotp`,
/// `totp`) the deletes of the user's OTP credentials; `None` for a user of any other storage or no matching type.
pub async fn backwards_disable<'a>(
    user: &User,
    types: impl Iterator<Item = &'a str>,
) -> Result<Option<Vec<Write>>, String> {
    if !linked_to_backwards(user)
        || !types
            .into_iter()
            .any(|t| ["otp", "hotp", "totp"].contains(&t))
    {
        return Ok(None);
    }
    Ok(Some(
        user.credentials
            .iter()
            .filter(|c| c.kind == "otp")
            .map(|c| Write::Delete {
                table: "fed_user_credential",
                key: vec![("id", json!(c.id))],
            })
            .collect(),
    ))
}

/// `BackwardsCompatibilityUserStorage.searchForUserStream(realm, params)`: the one user `getUserByUsername(
/// params.get("search"))` finds, nothing without a `search` parameter.
pub fn backwards_query(params: &[(String, String)]) -> Vec<String> {
    params
        .iter()
        .rev()
        .find(|(k, _)| k == SEARCH)
        .filter(|(_, v)| map_contains(v))
        .map(|(_, v)| vec![translate(v)])
        .unwrap_or_default()
}

/// `UserMapStorage.searchForUserStream(realm, params, null, null)`: the sorted names, filtered by each `username` or
/// `search` parameter (equal ignoring case with `exact: true`, else contained ignoring case); other parameters are
/// not looked at.
pub fn map_query(params: &[(String, String)]) -> Vec<String> {
    let exact = params
        .iter()
        .rev()
        .find(|(k, _)| EXACT.contains(&k.as_str()))
        .is_some_and(|(_, v)| v.eq_ignore_ascii_case("true"));
    let mut names = map_usernames();
    for (key, value) in params {
        if key == "username" || key == SEARCH {
            let value = translate(value);
            names.retain(|n| {
                let n = translate(n);
                if exact {
                    n == value
                } else {
                    n.contains(&value)
                }
            });
        }
    }
    names
}

// ---------------------------------------------------------------------------------------------------------------
// Storage ids and components

/// `StorageId(id)`: `(provider id, external id)` of an `f:<provider>:<external>` id, `None` for a local one.
pub fn storage_id(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix("f:")?;
    let i = rest.find(':')?;
    Some((&rest[..i], &rest[i + 1..]))
}

/// `StorageId.keycloakId(model, externalId)`.
pub fn keycloak_id(component: &str, external: &str) -> String {
    format!("f:{component}:{external}")
}

/// A stored storage provider component.
#[derive(Debug, Clone)]
pub struct StorageComponent {
    pub id: String,
    pub realm_id: String,
    pub provider_type: String,
    pub provider_id: String,
    pub config: Vec<(String, Vec<String>)>,
}

impl StorageComponent {
    pub fn first(&self, key: &str) -> Option<&str> {
        self.config
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v.first())
            .map(String::as_str)
    }

    /// `CacheableStorageProviderModel.isEnabled`: `enabled` absent or `Boolean.valueOf`.
    pub fn enabled(&self) -> bool {
        self.first("enabled")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }

    /// `PrioritizedComponentModel.getPriority`: `priority` parsed, 0 when absent.
    pub fn priority(&self) -> i64 {
        self.first("priority")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    }

    /// `UserMapStorage.isImportEnabled`: `importEnabled` absent or `Boolean.valueOf`; the backwards-compatible
    /// storage never imports.
    pub fn import_enabled(&self) -> bool {
        self.provider_id != BACKWARDS
            && self
                .first("importEnabled")
                .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }
}

async fn with_config(rows: &store::Rows) -> Result<Vec<StorageComponent>, String> {
    let mut out = Vec::new();
    for r in rows.iter() {
        let id = r.str("id").to_owned();
        let mut config: Vec<(String, Vec<String>)> = Vec::new();
        for c in store::backend()
            .select("component_config", &[("component_id", json!(id))])
            .await?
            .iter()
        {
            let name = c.str("name").to_owned();
            let value = c.opt("value").unwrap_or_default().to_owned();
            match config.iter_mut().find(|(k, _)| *k == name) {
                Some((_, values)) => values.push(value),
                None => config.push((name, vec![value])),
            }
        }
        out.push(StorageComponent {
            id,
            realm_id: r.str("realm_id").to_owned(),
            provider_type: r.opt("provider_type").unwrap_or_default().to_owned(),
            provider_id: r.opt("provider_id").unwrap_or_default().to_owned(),
            config,
        });
    }
    Ok(out)
}

/// The component of an id, with its configuration.
pub async fn component(id: &str) -> Result<Option<StorageComponent>, String> {
    let rows = store::backend()
        .select("component", &[("id", json!(id))])
        .await?;
    Ok(with_config(&rows).await?.into_iter().next())
}

/// `getEnabledStorageProviders`: a realm's enabled components of one factory, by priority (stable).
pub async fn enabled(
    realm_id: &str,
    provider_type: &str,
    provider_id: &str,
) -> Result<Vec<StorageComponent>, String> {
    if !deployed() {
        return Ok(Vec::new());
    }
    let rows = store::backend()
        .select(
            "component",
            &[
                ("realm_id", json!(realm_id)),
                ("provider_type", json!(provider_type)),
                ("provider_id", json!(provider_id)),
            ],
        )
        .await?;
    let mut found: Vec<StorageComponent> = with_config(&rows)
        .await?
        .into_iter()
        .filter(StorageComponent::enabled)
        .collect();
    found.sort_by_key(StorageComponent::priority);
    Ok(found)
}

/// The realm's enabled map components ([`is_map`]) by priority.
async fn enabled_maps(realm_id: &str) -> Result<Vec<StorageComponent>, String> {
    let mut found = enabled(realm_id, USER_STORAGE, USER_MAP).await?;
    found.extend(enabled(realm_id, USER_STORAGE, BACKWARDS).await?);
    found.sort_by_key(StorageComponent::priority);
    Ok(found)
}

/// The realm's enabled `user-password-map-arq` components whose users are federated (import disabled).
pub async fn federating_user_maps(realm_id: &str) -> Result<Vec<StorageComponent>, String> {
    Ok(enabled_maps(realm_id)
        .await?
        .into_iter()
        .filter(|c| !c.import_enabled())
        .collect())
}

/// `getEnabledStorageProviders(realm, UserRegistrationProvider.class | UserLookupProvider.class)` over this module's
/// user storage factories (`user-password-map-arq`, `dummy`): the enabled components by priority (stable).
pub async fn enabled_user_storages(realm_id: &str) -> Result<Vec<StorageComponent>, String> {
    let mut found = enabled_maps(realm_id).await?;
    found.extend(enabled(realm_id, USER_STORAGE, DUMMY).await?);
    found.sort_by_key(StorageComponent::priority);
    Ok(found)
}

/// `getEnabledStorageProviders(realm, UserLookupProvider.class)` over this module's factories: [`enabled_user_storages`]
/// and the `failable-hardcoded-storage` ones (a lookup provider that does not register users), by priority (stable).
async fn enabled_lookup_storages(realm_id: &str) -> Result<Vec<StorageComponent>, String> {
    let mut found = enabled_user_storages(realm_id).await?;
    found.extend(enabled(realm_id, USER_STORAGE, FAILABLE).await?);
    found.sort_by_key(StorageComponent::priority);
    Ok(found)
}

/// `UserStorageManager.removeUser`'s `linkRemoved` for a local user: its linked provider's `removeUser` when the link
/// names an enabled `dummy` (the name leaves the factory's map) or `user-password-map-arq` component; true without a
/// link, and for other links (whose providers keyclaw models elsewhere). Called where the user's removal goes through the storage manager (`UserManager.
/// removeUser(realm, user)`), not for `userLocalStorage` removals.
pub async fn linked_removal(user: &User) -> Result<bool, String> {
    let Some(link) = user
        .federation_link
        .as_deref()
        .filter(|l| !l.trim().is_empty())
    else {
        return Ok(true);
    };
    if storage_id(&user.id).is_some() {
        return Ok(true);
    }
    if is_dummy(link).await? {
        return Ok(dummy_remove(&user.username));
    }
    if is_user_map(link).await? {
        return Ok(map_remove(&user.username));
    }
    Ok(true)
}

/// Whether `link` names an enabled `dummy` component (`getStorageProviderInstance(realm, link, ...)` answers it).
pub async fn is_dummy(link: &str) -> Result<bool, String> {
    if !deployed() {
        return Ok(false);
    }
    Ok(component(link)
        .await?
        .is_some_and(|c| c.provider_type == USER_STORAGE && c.provider_id == DUMMY && c.enabled()))
}

// ---------------------------------------------------------------------------------------------------------------
// Federated users (`AbstractUserAdapterFederatedStorage` over `JpaUserFederatedStorageProvider`)

/// The attribute names `AbstractUserAdapterFederatedStorage` stores its own properties under.
pub const FIRST_NAME: &str = "FIRST_NAME";
pub const LAST_NAME: &str = "LAST_NAME";
pub const EMAIL: &str = "EMAIL";
pub const EMAIL_VERIFIED: &str = "EMAIL_VERIFIED";
pub const ENABLED: &str = "ENABLED";
pub const CREATED_TIMESTAMP: &str = "CREATED_TIMESTAMP";

/// `UserStorageManager.getUserById` for an `f:` id: the `user-password-map-arq` component's federated user while the
/// map holds the name (`UserMapStorage.getUserById`), `None` otherwise (an unknown or disabled provider:
/// `getStorageProviderInstance` answers null).
pub async fn user_by_storage_id(provider: &str, external: &str) -> Result<Option<User>, String> {
    if !deployed() {
        return Ok(None);
    }
    let Some(c) = component(provider).await? else {
        return Ok(None);
    };
    if c.provider_type == USER_STORAGE && c.provider_id == USER_PROPS && c.enabled() {
        return props_by_storage_id(&c, external).await;
    }
    if c.provider_type != USER_STORAGE
        || !is_map(&c.provider_id)
        || !c.enabled()
        || c.import_enabled()
        || !map_contains(external)
    {
        return Ok(None);
    }
    Ok(Some(federated_user(&c, external).await?))
}

/// `UserStorageManager.getUserByUsername` past the local users: the first enabled `user-password-map-arq` component
/// (by priority) whose (server-wide) map holds the name answers (`UserMapStorage.getUserByUsername`): its federated
/// user without import, else the user it imports into the local store ([`import_user`]).
///
/// A `dummy` component answers the user its factory's map holds under the name, as stored (another
/// realm's, or renamed since); an entry whose user left the local store fails ([`dummy_stale`]).
pub async fn user_by_username(realm_id: &str, username: &str) -> Result<Option<User>, String> {
    for c in enabled_lookup_storages(realm_id).await? {
        if c.provider_id == FAILABLE {
            if let Some(user) = failable_lookup(&c, username).await? {
                return Ok(Some(user));
            }
            continue;
        }
        if c.provider_id == DUMMY {
            let Some(id) = dummy_get(username) else {
                continue;
            };
            return match crate::users::by_id(&id).await? {
                Some(user) => Ok(Some(user)),
                None => Err(dummy_stale(&id)),
            };
        }
        if !map_contains(username) {
            continue;
        }
        return if c.import_enabled() {
            import_user(&c, username).await
        } else {
            Ok(Some(federated_user(&c, username).await?))
        };
    }
    props_by_username(realm_id, username).await
}

/// `UserMapStorage.createUser` with import: the name becomes a local user linked to the component
/// (`crate::admin::users::import_writes`). An already imported name fails as `ModelDuplicateException` does
/// ([`DUPLICATE`]).
pub async fn import_user(c: &StorageComponent, username: &str) -> Result<Option<User>, String> {
    let Some(target) = crate::realm::realm_by_id(&c.realm_id) else {
        return Ok(None);
    };
    let id = crate::crypto::uuid_v4();
    let writes = crate::admin::users::import_writes(&target, &id, username, &c.id).await?;
    store::backend().execute(&writes).await.map_err(|e| {
        if crate::admin::unique_violation(&e) {
            DUPLICATE.to_owned()
        } else {
            e
        }
    })?;
    crate::users::by_id(&id).await
}

/// The error an import of an already imported name answers with (`ModelDuplicateException`, which
/// `KeycloakErrorHandler` turns into 400 `conflict` / `Cannot parse the JSON`).
pub const DUPLICATE: &str = "ModelDuplicateException: user exists";

/// `UserMapStorage.getGroupMembersStream(realm, group)` through `UserStorageManager`: the realm's map users whose
/// `userGroups` set holds the group, as federated users, listed after the local members.
pub async fn group_members(realm_id: &str, group_id: &str) -> Result<Vec<User>, String> {
    let mut users = Vec::new();
    for username in map_group_members(realm_id, group_id) {
        if let Some(u) = user_by_username(realm_id, &username).await? {
            users.push(u);
        }
    }
    Ok(users)
}

/// `UserCredentialManager.isValid` asks the user's enabled storage provider first: a `user-password-map-arq`
/// component validates a password against the map (`UserMapStorage.isValid`: the stored value equals the input), a
/// `dummy` one only `test-user`'s hardcoded password ([`dummy_validates`]), a `user-password-props-arq` one the
/// properties file's ([`props_valid`]).
pub async fn map_validates(user: &User, password: Option<&str>) -> Result<bool, String> {
    let (Some(link), Some(password)) = (user.federation_link.as_deref(), password) else {
        return Ok(false);
    };
    if is_dummy(link).await? {
        return Ok(dummy_validates(&user.username, password));
    }
    if let Some(c) = component(link).await?
        && c.provider_type == USER_STORAGE
        && c.provider_id == FAILABLE
        && c.enabled()
        && deployed()
    {
        return failable_valid(&c, &user.username, password);
    }
    if let Some(c) = component(link).await?
        && c.provider_type == USER_STORAGE
        && c.provider_id == USER_PROPS
        && c.enabled()
        && deployed()
    {
        return props_valid(
            c.first("propertyFile").unwrap_or_default(),
            &user.username,
            password,
        );
    }
    if !is_user_map(link).await? {
        return Ok(false);
    }
    Ok(map_password(&user.username).is_some_and(|p| p == password))
}

/// Whether `link` names an enabled `user-password-map-arq` component (the provider `UserCredentialManager` asks
/// first for a user linked to it).
pub async fn is_user_map(link: &str) -> Result<bool, String> {
    if !deployed() {
        return Ok(false);
    }
    Ok(component(link)
        .await?
        .is_some_and(|c| c.provider_type == USER_STORAGE && is_map(&c.provider_id) && c.enabled()))
}

/// The federated user `username` of a `user-password-map-arq` component (`createUser` without import).
pub async fn federated_user(c: &StorageComponent, username: &str) -> Result<User, String> {
    let username = translate(username);
    let id = keycloak_id(&c.id, &username);
    let backend = store::backend();
    let key = [("user_id", json!(id)), ("realm_id", json!(c.realm_id))];
    let mut user = User {
        id: id.clone(),
        realm_id: c.realm_id.clone(),
        username,
        enabled: true,
        federation_link: Some(c.id.clone()),
        ..User::default()
    };
    for a in backend.select("fed_user_attribute", &key).await?.iter() {
        let value = a
            .opt("value")
            .or(a.value("long_value").as_str())
            .unwrap_or_default()
            .to_owned();
        let first = |slot: &mut Option<String>| {
            if slot.is_none() {
                *slot = Some(value.clone());
            }
        };
        match a.str("name") {
            FIRST_NAME => first(&mut user.first_name),
            LAST_NAME => first(&mut user.last_name),
            EMAIL => first(&mut user.email),
            // `getAttributes` keeps these two federated attributes beside the fields they back (the admin
            // members listing shows them).
            EMAIL_VERIFIED => {
                user.email_verified = value.eq_ignore_ascii_case("true");
                user.attributes.push((EMAIL_VERIFIED.to_owned(), value));
            }
            ENABLED => {
                user.enabled = value.eq_ignore_ascii_case("true");
                user.attributes.push((ENABLED.to_owned(), value));
            }
            CREATED_TIMESTAMP => user.created_timestamp = value.parse().ok(),
            // `getNotBeforeOfUser`; the attribute is listed as well.
            "fedNotBefore" => {
                user.not_before = value.parse().unwrap_or(0);
                user.attributes.push(("fedNotBefore".to_owned(), value));
            }
            name => user.attributes.push((name.to_owned(), value)),
        }
    }
    user.required_actions = backend
        .select("fed_user_required_action", &key)
        .await?
        .iter()
        .map(|r| r.str("required_action").to_owned())
        .collect();
    // `getRoleMappingsStream`: the federated mappings, then the default role's composites
    // (`appendDefaultRolesToRoleMappings`).
    user.role_ids = backend
        .select("fed_user_role_mapping", &key)
        .await?
        .iter()
        .map(|r| r.str("role_id").to_owned())
        .collect();
    if let Some(realm) = crate::realm::realm_by_id(&c.realm_id)
        && let Some(default_role) = realm.column_str("default_role")
    {
        for r in backend
            .select("composite_role", &[("composite", json!(default_role))])
            .await?
            .iter()
        {
            let child = r.str("child_role").to_owned();
            if !user.role_ids.contains(&child) {
                user.role_ids.push(child);
            }
        }
    }
    (user.groups, user.group_attributes) = crate::users::federated_groups(&key).await?;
    let mut credentials: Vec<Credential> = backend
        .select("fed_user_credential", &key)
        .await?
        .iter()
        .map(|r| Credential {
            id: r.str("id").to_owned(),
            kind: r.opt("type").unwrap_or_default().to_owned(),
            secret_data: r.opt("secret_data").unwrap_or_default().to_owned(),
            credential_data: r.opt("credential_data").unwrap_or_default().to_owned(),
            priority: r.value("priority").as_i64().unwrap_or(0),
            created_date: r.value("created_date").as_i64(),
            version: 0,
            user_label: r.value("user_label").as_str().map(str::to_owned),
        })
        .collect();
    credentials.sort_by_key(|c| c.priority);
    user.credentials = credentials;
    Ok(user)
}

/// A federated user as the admin users query lists it: (id, username, email, first name, last name, enabled,
/// email verified).
pub struct Listed {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub enabled: bool,
    pub email_verified: bool,
}

/// `searchForUserStream(realm, params)` of the realm's `user-password-map-arq` components, in provider order: each
/// component answers every name the (server-wide) map's query holds, as its federated user, or with `importEnabled`
/// as the user `createUser` imports ([`import_user`]; a name the realm already holds fails with [`DUPLICATE`]).
pub async fn listed(realm_id: &str, params: &[(String, String)]) -> Result<Vec<Listed>, String> {
    Ok(listed_by_component(realm_id, params)
        .await?
        .into_iter()
        .flat_map(|(_, users)| users)
        .collect())
}

/// [`listed`] and the props components' users per component, each with its `PrioritizedComponentModel` priority, in the
/// order `UserStorageManager.getEnabledStorageProviders` yields them: stable by priority, the map's components before
/// the props ones on a tie (the order of equal-priority components is the realm's component order
/// upstream, which keyclaw does not model).
pub async fn listed_by_component(
    realm_id: &str,
    params: &[(String, String)],
) -> Result<Vec<(i64, Vec<Listed>)>, String> {
    let mut out = Vec::new();
    for c in enabled_maps(realm_id).await? {
        let mut users = Vec::new();
        let names = if c.provider_id == BACKWARDS {
            backwards_query(params)
        } else {
            map_query(params)
        };
        for name in names {
            let u = if c.import_enabled() {
                match import_user(&c, &name).await? {
                    Some(u) => u,
                    None => continue,
                }
            } else {
                federated_user(&c, &name).await?
            };
            users.push(Listed {
                id: u.id,
                username: u.username,
                email: u.email,
                first_name: u.first_name,
                last_name: u.last_name,
                enabled: u.enabled,
                email_verified: u.email_verified,
            });
        }
        out.push((c.priority(), users));
    }
    for c in enabled(realm_id, USER_STORAGE, USER_PROPS).await? {
        let users = props_query(props_names(&c)?, params)
            .iter()
            .map(|name| props_listed(&c, name))
            .collect();
        out.push((c.priority(), users));
    }
    out.extend(failable_listed(realm_id, params).await?);
    out.sort_by_key(|(priority, _)| *priority);
    Ok(out)
}

/// What the realm's enabled `user-password-map-arq` components add to `getUsersCount(realm, params)` (the admin API
/// always passes parameters): the map's query each (`UserCountMethodsProvider`'s default, over
/// `searchForUserStream(realm, params)`).
pub async fn counted(realm_id: &str, params: &[(String, String)]) -> Result<usize, String> {
    let mut n = 0;
    for c in enabled_maps(realm_id).await? {
        n += if c.provider_id == BACKWARDS {
            backwards_query(params).len()
        } else {
            map_query(params).len()
        };
    }
    let failable: usize = failable_listed(realm_id, params)
        .await?
        .iter()
        .map(|(_, users)| users.len())
        .sum();
    Ok(n + props_count(realm_id, params).await? + failable)
}

// ---------------------------------------------------------------------------------------------------------------
// `user-password-props-arq` (`UserPropertyFileStorage`)

/// The names of a `user-password-props-arq` component's property file (`UserPropertyFileStorageFactory.create`:
/// `Properties.load` of `propertyFile` through `EnvUtil.replace`, ISO-8859-1), sorted. `Properties`' own iteration
/// order is a `ConcurrentHashMap`'s and is not contract (user decision 2026-10-03): a page that cuts the key set
/// holds an unspecified subset. An unreadable file is the factory's `RuntimeException`.
fn props_names(c: &StorageComponent) -> Result<Vec<String>, String> {
    Ok(props_entries(c.first("propertyFile").unwrap_or_default())?
        .into_keys()
        .collect())
}

/// The name/password pairs of a property file (`propertyFile` through `EnvUtil.replace`, ISO-8859-1).
fn props_entries(
    property_file: &str,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let path = env_util_replace(property_file);
    let bytes =
        std::fs::read(&path).map_err(|e| format!("java.lang.RuntimeException: {path}: {e}"))?;
    let text: String = bytes.iter().map(|&b| b as char).collect();
    Ok(crate::config::properties::parse(&text))
}

/// `UserPropertyFileStorage.isValid` for a password: the file's value for the user's name (`uppercase`, in any
/// case, read as `uppercase`) equals the input.
fn props_valid(property_file: &str, username: &str, password: &str) -> Result<bool, String> {
    let name = if username.eq_ignore_ascii_case("uppercase") {
        username.to_lowercase()
    } else {
        username.to_owned()
    };
    Ok(props_entries(property_file)?
        .get(&name)
        .is_some_and(|p| p == password))
}

/// `UserPropertyFileStorage.isConfiguredFor`: `password` and the file holds the user's name as it is (no case
/// folding, unlike `isValid`). An unreadable file counts as not configured.
fn props_configured(property_file: &str, username: &str, credential_type: &str) -> bool {
    credential_type == "password"
        && props_entries(property_file).is_ok_and(|m| m.contains_key(username))
}

/// `UserPropertyFileStorage.createUser(realm, name)` as the admin users query lists it: `getUsername` upper-cases
/// the name `uppercase`; the adapter carries nothing else.
fn props_listed(c: &StorageComponent, name: &str) -> Listed {
    // `AbstractUserAdapter.getId` is the storage id of `getUsername()`: `f:<component>:UPPERCASE` for the name
    // `uppercase`.
    let username = if name.eq_ignore_ascii_case("uppercase") {
        name.to_uppercase()
    } else {
        name.to_owned()
    };
    Listed {
        id: keycloak_id(&c.id, &username),
        username,
        email: None,
        first_name: None,
        last_name: None,
        enabled: true,
        email_verified: false,
    }
}

/// `UserPropertyFileStorage.searchForUserStream(realm, params, null, null)`: the names the `username` (else
/// `search`) parameter selects, equal with `exact: true`, else containing it (case-sensitive, as `String.contains`).
/// Boundary: the provider's own pagination (it cuts its key set before filtering) is not modelled; the admin list
/// paginates the whole result.
fn props_query(names: Vec<String>, params: &[(String, String)]) -> Vec<String> {
    let find = |key: &str| {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    let Some(search) = find("username").or_else(|| find(SEARCH)) else {
        return names;
    };
    let exact = EXACT
        .iter()
        .find_map(|k| find(k))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    names
        .into_iter()
        .filter(|n| {
            if exact {
                n == search
            } else {
                n.contains(search)
            }
        })
        .collect()
}

/// `UserPropertyFileStorage.getUsersCount(realm, params)`: the names containing `search` (`username` is not read),
/// all of them without it, added over the realm's enabled components.
pub async fn props_count(realm_id: &str, params: &[(String, String)]) -> Result<usize, String> {
    let search = params
        .iter()
        .find(|(k, _)| k == SEARCH)
        .map(|(_, v)| v.as_str());
    let mut n = 0;
    for c in enabled(realm_id, USER_STORAGE, USER_PROPS).await? {
        n += props_names(&c)?
            .iter()
            .filter(|name| search.is_none_or(|s| name.contains(s)))
            .count();
    }
    Ok(n)
}

/// The user a `user-password-props-arq` component serves under `name` (`getUserById` / `getUserByUsername`):
/// without `federatedStorage` the bare adapter, with it the federated user over the stored attributes.
async fn props_user(c: &StorageComponent, name: &str) -> Result<User, String> {
    let listed = props_listed(c, name);
    let federated = c
        .first("federatedStorage")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if federated {
        let mut user = federated_user(c, name).await?;
        user.id = listed.id;
        user.username = listed.username;
        return Ok(user);
    }
    Ok(User {
        id: listed.id,
        realm_id: c.realm_id.clone(),
        username: listed.username,
        enabled: true,
        federation_link: Some(c.id.clone()),
        // `AbstractUserAdapter.created`: the adapter's construction time.
        created_timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_millis()).ok()),
        ..User::default()
    })
}

/// `UserPropertyFileStorage.getUserById`: the name when the file holds it (`uppercase` is looked up lower-cased).
async fn props_by_storage_id(c: &StorageComponent, external: &str) -> Result<Option<User>, String> {
    let name = if external.eq_ignore_ascii_case("uppercase") {
        external.to_lowercase()
    } else {
        external.to_owned()
    };
    if !props_names(c)?.contains(&name) {
        return Ok(None);
    }
    Ok(Some(props_user(c, &name).await?))
}

/// `UserPropertyFileStorage.getUserByUsername` over the realm's enabled components by priority.
///
/// The name is looked up lower-cased: the oracle answers a grant for `UPPERCASE` with the file's `uppercase`, as it does for a local user's name.
async fn props_by_username(realm_id: &str, username: &str) -> Result<Option<User>, String> {
    let username = username.to_lowercase();
    let username = username.as_str();
    for c in enabled(realm_id, USER_STORAGE, USER_PROPS).await? {
        if props_names(&c)?.iter().any(|n| n == username) {
            return Ok(Some(props_user(&c, username).await?));
        }
    }
    Ok(None)
}

/// `JpaUserFederatedStorageProvider.createIndex`: the `federated_user` row of a user, once.
pub async fn index_write(realm_id: &str, user_id: &str) -> Result<Option<Write>, String> {
    let existing = store::backend()
        .select("federated_user", &[("id", json!(user_id))])
        .await?;
    if !existing.is_empty() {
        return Ok(None);
    }
    Ok(Some(Write::Insert {
        table: "federated_user",
        values: vec![
            ("id", json!(user_id)),
            (
                "storage_provider_id",
                json!(storage_id(user_id).map(|(p, _)| p)),
            ),
            ("realm_id", json!(realm_id)),
        ],
    }))
}

/// `UserStorageManager.removeUser` of a federated user: `JpaUserFederatedStorageProvider.preRemove(realm, user)` (its
/// `fed_user_*` rows and index row) and the offline sessions; the provider drops the name from the map once the
/// removal commits ([`map_remove`]).
pub async fn removal_writes(user_id: &str) -> Result<Vec<Write>, String> {
    let backend = store::backend();
    let key = |t: &'static str| Write::Delete {
        table: t,
        key: vec![("user_id", json!(user_id))],
    };
    let consents: Vec<String> = backend
        .select("fed_user_consent", &[("user_id", json!(user_id))])
        .await?
        .iter()
        .map(|r| r.str("id").to_owned())
        .collect();
    let sessions: Vec<String> = backend
        .select("offline_user_session", &[("user_id", json!(user_id))])
        .await?
        .iter()
        .map(|r| r.str("user_session_id").to_owned())
        .collect();
    Ok(vec![
        key("fed_user_attribute"),
        Write::DeleteIn {
            table: "fed_user_consent_cl_scope",
            column: "user_consent_id",
            values: consents,
        },
        key("fed_user_consent"),
        key("fed_user_credential"),
        key("fed_user_group_membership"),
        key("fed_user_required_action"),
        key("fed_user_role_mapping"),
        Write::Delete {
            table: "federated_user",
            key: vec![("id", json!(user_id))],
        },
        Write::DeleteIn {
            table: "offline_client_session",
            column: "user_session_id",
            values: sessions,
        },
        key("offline_user_session"),
        crate::workflows::engine::user_removed(user_id),
    ])
}

/// A `fed_user_attribute` row (long values as `user_attribute` keeps them).
pub fn attribute_row(realm_id: &str, user_id: &str, name: &str, value: &str) -> Write {
    let mut values = crate::admin::users::attribute_row(user_id, name, value);
    values.push(("realm_id", json!(realm_id)));
    values.push((
        "storage_provider_id",
        json!(storage_id(user_id).map(|(p, _)| p)),
    ));
    Write::Insert {
        table: "fed_user_attribute",
        values,
    }
}

/// The local stores' writes of a user operation, as `JpaUserFederatedStorageProvider` makes them for a federated
/// user: credentials, required actions, role mappings and attributes go to the `fed_user_*` tables (with the realm
/// and storage provider), which keep no credential `version`; the `user_entity` columns become attributes.
pub fn federate(realm_id: &str, user_id: &str, writes: Vec<Write>) -> Vec<Write> {
    let provider = json!(storage_id(user_id).map(|(p, _)| p));
    let table_of = |t: &'static str| match t {
        "credential" => Some("fed_user_credential"),
        "user_required_action" => Some("fed_user_required_action"),
        "user_role_mapping" => Some("fed_user_role_mapping"),
        "user_group_membership" => Some("fed_user_group_membership"),
        "user_attribute" => Some("fed_user_attribute"),
        _ => None,
    };
    writes
        .into_iter()
        .flat_map(|w| match w {
            // `AbstractUserAdapterFederatedStorage`'s setters: the user's own properties as attributes
            // (`setSingleAttribute`, a null value removes it); the username is fixed (`setUsername` throws on another).
            Write::Update {
                table: "user_entity",
                set,
                ..
            } => {
                let mut out = Vec::new();
                for (column, value) in set {
                    let name = match column {
                        "email" => EMAIL,
                        "first_name" => FIRST_NAME,
                        "last_name" => LAST_NAME,
                        "enabled" => ENABLED,
                        "email_verified" => EMAIL_VERIFIED,
                        _ => continue,
                    };
                    out.push(Write::Delete {
                        table: "fed_user_attribute",
                        key: vec![("user_id", json!(user_id)), ("name", json!(name))],
                    });
                    let text = match value {
                        Value::Null => continue,
                        Value::String(v) => v,
                        other => other.to_string(),
                    };
                    out.push(attribute_row(realm_id, user_id, name, &text));
                }
                out
            }
            w => vec![w],
        })
        .map(|w| match w {
            Write::Insert { table, mut values } => match table_of(table) {
                Some(fed) => {
                    values.retain(|(k, _)| *k != "version" && *k != "membership_type");
                    values.push(("realm_id", json!(realm_id)));
                    values.push(("storage_provider_id", provider.clone()));
                    Write::Insert { table: fed, values }
                }
                None => Write::Insert { table, values },
            },
            Write::Update {
                table,
                key,
                mut set,
            } => match table_of(table) {
                Some(fed) => {
                    set.retain(|(k, _)| *k != "version");
                    Write::Update {
                        table: fed,
                        key,
                        set,
                    }
                }
                None => Write::Update { table, key, set },
            },
            Write::Delete { table, key } => match table_of(table) {
                Some(fed) => Write::Delete { table: fed, key },
                None => Write::Delete { table, key },
            },
            other => other,
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// `hardcoded-client`

/// A `hardcoded-client` component's client (`HardcodedClientStorageProvider.ClientAdapter`).
#[derive(Debug, Clone)]
pub struct HardcodedClient {
    /// The component id (`origin`).
    pub component: String,
    /// `client_id` (the factory's default value is not applied to a stored component: absent is null).
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub consent: bool,
    /// `delayed_search`: the provider's search sleeps five seconds, past `ClientStorageManager`'s search timeout, so
    /// its clients are left out of every search (`ClientStorageTest.testSearchTimeout`).
    pub delayed_search: bool,
}

impl HardcodedClient {
    fn of(c: &StorageComponent) -> HardcodedClient {
        HardcodedClient {
            component: c.id.clone(),
            client_id: c.first("client_id").map(str::to_owned),
            redirect_uri: c.first("redirect_uri").map(str::to_owned),
            consent: c.first("consent") == Some("true"),
            delayed_search: c
                .first("delayed_search")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        }
    }

    /// `StorageId.keycloakId(component, clientId)`.
    pub fn id(&self) -> String {
        keycloak_id(&self.component, self.client_id.as_deref().unwrap_or("null"))
    }

    /// The `ClientAdapter` as keyclaw's client model: confidential with the secret `password`, no client
    /// authenticator type, no attributes, protocol mappers or flow overrides, full scope off; `getClientScopes`
    /// (`web-origins`, `roles` and `basic` by default, `offline_access` optional, as the realm has them) and
    /// `getScopeMappingsStream` (the realm's `offline_access` role).
    pub fn model(&self, target: &Realm) -> crate::realm::model::Client {
        let mut scopes: Vec<(String, bool)> = Vec::new();
        for (name, default) in [
            ("web-origins", true),
            ("roles", true),
            ("basic", true),
            ("offline_access", false),
        ] {
            if let Some(scope) = target.client_scope_by_name(name) {
                scopes.push((scope.id.clone(), default));
            }
        }
        let scope_mappings = target
            .roles
            .values()
            .filter(|r| r.client.is_none() && r.name == "offline_access")
            .map(|r| r.id.clone())
            .collect();
        let id = self.id();
        let client_id = self.client_id.clone().unwrap_or_default();
        let columns = [
            ("id", json!(id)),
            ("client_id", json!(client_id)),
            ("realm_id", json!(target.id)),
            ("name", json!("Federated Client")),
            (
                "description",
                json!("Pulled in from client storage provider"),
            ),
            ("enabled", json!(true)),
            ("always_display_in_console", json!(false)),
            ("secret", json!("password")),
            ("protocol", json!("openid-connect")),
            ("public_client", json!(false)),
            ("bearer_only", json!(false)),
            ("consent_required", json!(self.consent)),
            ("standard_flow_enabled", json!(true)),
            ("implicit_flow_enabled", json!(true)),
            ("direct_access_grants_enabled", json!(true)),
            ("service_accounts_enabled", json!(false)),
            ("frontchannel_logout", json!(false)),
            ("full_scope_allowed", json!(false)),
            ("surrogate_auth_required", json!(false)),
            ("not_before", json!(0)),
            ("node_rereg_timeout", json!(0)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect();
        crate::realm::model::Client {
            id,
            client_id,
            enabled: true,
            public_client: false,
            bearer_only: false,
            secret: Some("password".to_owned()),
            protocol: Some("openid-connect".to_owned()),
            full_scope_allowed: false,
            consent_required: self.consent,
            direct_access_grants_enabled: true,
            service_accounts_enabled: false,
            client_authenticator_type: None,
            surrogate_auth_required: false,
            not_before: 0,
            attributes: Default::default(),
            web_origins: Vec::new(),
            redirect_uris: self.redirect_uri.iter().cloned().collect(),
            scopes,
            mappers: Vec::new(),
            scope_mappings,
            columns,
            flow_bindings: Vec::new(),
        }
    }
}

/// The client models of a realm's `hardcoded-client` components, from the component rows the realm cache loaded
/// (`components`: the realm's `ClientStorageProvider` components of that factory): enabled ones by priority, as
/// `ClientStorageManager` asks them past the local clients. Held apart from the realm's own clients.
pub fn storage_clients(
    components: Vec<StorageComponent>,
    target: &Realm,
) -> Vec<crate::realm::model::Client> {
    if !deployed() {
        return Vec::new();
    }
    let mut found: Vec<StorageComponent> = components
        .into_iter()
        .filter(StorageComponent::enabled)
        .collect();
    found.sort_by_key(StorageComponent::priority);
    found
        .iter()
        // A component without `client_id` throws on every lookup (`NO_CLIENT_ID`); it never resolves a client.
        .filter(|c| c.first("client_id").is_some())
        .map(|c| HardcodedClient::of(c).model(target))
        .collect()
}

/// The realm's enabled `hardcoded-client` components' clients, by priority.
pub async fn hardcoded_clients(realm_id: &str) -> Result<Vec<HardcodedClient>, String> {
    Ok(enabled(realm_id, CLIENT_STORAGE, HARDCODED_CLIENT)
        .await?
        .iter()
        .map(HardcodedClient::of)
        .collect())
}

/// What a lookup of a `hardcoded-client` throws when its component has no `client_id` (`this.clientId.equals`).
pub const NO_CLIENT_ID: &str = "java.lang.NullPointerException: Cannot invoke \"String.equals(Object)\" because \
                                \"this.clientId\" is null";

/// `ClientStorageManager.getClientByClientId` past the local clients: the first provider whose client it is.
pub async fn hardcoded_by_client_id(
    realm_id: &str,
    client_id: &str,
) -> Result<Result<Option<HardcodedClient>, &'static str>, String> {
    for c in hardcoded_clients(realm_id).await? {
        match c.client_id.as_deref() {
            None => return Ok(Err(NO_CLIENT_ID)),
            Some(id) if id == client_id => return Ok(Ok(Some(c))),
            Some(_) => {}
        }
    }
    Ok(Ok(None))
}

/// `searchClientsByClientIdStream` of the providers: each client whose id contains the search, ignoring case.
pub async fn hardcoded_search(
    realm_id: &str,
    search: &str,
) -> Result<Vec<HardcodedClient>, String> {
    let needle = crate::user_profile::java_lower(search);
    Ok(hardcoded_clients(realm_id)
        .await?
        .into_iter()
        .filter(|c| {
            !c.delayed_search
                && c.client_id
                    .as_deref()
                    .is_some_and(|id| crate::user_profile::java_lower(id).contains(&needle))
        })
        .collect())
}

/// `ClientStorageManager.getClientById` for an `f:` id: the component's client when the external id is its
/// `client_id`.
pub async fn hardcoded_by_id(realm_id: &str, id: &str) -> Result<Option<HardcodedClient>, String> {
    let Some((provider, external)) = storage_id(id) else {
        return Ok(None);
    };
    Ok(hardcoded_clients(realm_id)
        .await?
        .into_iter()
        .find(|c| c.component == provider && c.client_id.as_deref() == Some(external)))
}

/// `ModelToRepresentation.toRepresentation(client)` of a hardcoded client, with the admin's `access` (`view`; a
/// storage client is neither configurable nor manageable) and `origin`. `getClientScopes(true)`: `roles`,
/// `web-origins` and `basic` as the realm has them, in the `HashMap`'s order; `getClientScopes(false)`:
/// `offline_access`.
pub fn hardcoded_representation(target: &Realm, c: &HardcodedClient, view: bool) -> String {
    let s = |v: &str| Value::String(v.to_owned()).to_string();
    let opt = |v: &Option<String>| v.as_deref().map_or("null".to_owned(), s);
    let names: Vec<&str> = ["web-origins", "roles", "basic"]
        .into_iter()
        .filter(|n| target.client_scope_by_name(n).is_some())
        .collect();
    let list = |items: &[&str]| {
        format!(
            "[{}]",
            items.iter().map(|n| s(n)).collect::<Vec<_>>().join(",")
        )
    };
    let redirect = match &c.redirect_uri {
        Some(u) => format!("[{}]", s(u)),
        None => "[null]".to_owned(),
    };
    format!(
        concat!(
            r#"{{"id":{},"clientId":{},"name":"Federated Client","description":"Pulled in from client storage provider","#,
            r#""surrogateAuthRequired":false,"enabled":true,"alwaysDisplayInConsole":false,"secret":"password","#,
            r#""redirectUris":{},"webOrigins":[],"notBefore":0,"bearerOnly":false,"consentRequired":{},"#,
            r#""standardFlowEnabled":true,"implicitFlowEnabled":true,"directAccessGrantsEnabled":true,"#,
            r#""serviceAccountsEnabled":false,"publicClient":false,"frontchannelLogout":false,"protocol":"openid-connect","#,
            r#""attributes":{{"realm_client":"false"}},"authenticationFlowBindingOverrides":{{}},"fullScopeAllowed":false,"#,
            r#""nodeReRegistrationTimeout":0,"defaultClientScopes":{},"optionalClientScopes":["offline_access"],"#,
            r#""access":{{"view":{},"configure":false,"manage":false}},"origin":{}}}"#
        ),
        s(&c.id()),
        opt(&c.client_id),
        redirect,
        c.consent,
        list(&names),
        view,
        s(&c.component),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failing_user_storage_fails_as_configured() {
        let component = |config: &[(&str, &str)]| StorageComponent {
            id: "c".into(),
            realm_id: "r".into(),
            provider_type: USER_STORAGE.into(),
            provider_id: FAILING.into(),
            config: config
                .iter()
                .map(|(k, v)| ((*k).to_owned(), vec![(*v).to_owned()]))
                .collect(),
        };
        let both = component(&[("failOnSearch", "TRUE"), ("failOnCount", "true")]);
        assert_eq!(both.failing_search(), Err(FAILING_SEARCH));
        assert_eq!(both.failing_count(), Err(FAILING_COUNT));
        let neither = component(&[("failOnSearch", "yes")]);
        assert_eq!(neither.failing_search(), Ok(()));
        assert_eq!(neither.failing_count(), Ok(0));
    }

    #[test]
    fn old_suite_types_are_json_in_id_order() {
        let ids: Vec<String> = OLD_SUITE_USER_STORAGE_TYPES
            .iter()
            .map(|t| {
                serde_json::from_str::<Value>(t).unwrap()["id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted);
        assert_eq!(ids.len(), 7);
        assert!(ids.iter().any(|i| i == USER_PROPS));
    }

    #[test]
    fn user_props_validation_matches_the_oracle_messages() {
        use crate::realm::keys::Invalid;
        let message = |config: Vec<(String, Vec<String>)>| match validate_user_props(&config) {
            Ok(()) => None,
            Err(Invalid::Message(m)) => Some(m),
            Err(Invalid::Unsupported(m)) => panic!("{m}"),
        };
        let file = |v: &str| vec![("propertyFile".to_owned(), vec![v.to_owned()])];
        assert_eq!(
            message(vec![]).as_deref(),
            Some("user property file is not configured")
        );
        assert_eq!(
            message(file("/nope/none")).as_deref(),
            Some("user property file does not exist")
        );
        // An unknown system property is `NOT-SPECIFIED`, as on the oracle (`${jboss.home.dir}/conf/keycloak.conf`).
        assert_eq!(
            message(file("${jboss.home.dir}/Cargo.toml")).as_deref(),
            Some("user property file does not exist")
        );
        assert_eq!(message(file(env!("CARGO_MANIFEST_DIR"))), None);
        assert_eq!(
            env_util_replace("${a}/${b}x"),
            "NOT-SPECIFIED/NOT-SPECIFIEDx"
        );
    }

    #[test]
    fn hardcoded_names_match_by_containment_ignoring_case() {
        let n = HardcodedName {
            component: "c1".into(),
            name: "Hardcoded-Role".into(),
            delayed_search: false,
        };
        assert!(n.matches("role"));
        assert!(!n.matches("group"));
        assert_eq!(n.id(), "f:c1:Hardcoded-Role");
    }

    #[test]
    fn the_backwards_storage_answers_the_search_parameter_only() {
        map_add("bc-unit-user");
        let search = |k: &str| vec![(k.to_owned(), "BC-unit-user".to_owned())];
        assert_eq!(backwards_query(&search(SEARCH)), vec!["bc-unit-user"]);
        assert!(backwards_query(&search("username")).is_empty());
        map_remove("bc-unit-user");
        assert!(backwards_query(&search(SEARCH)).is_empty());
        assert!(is_map(BACKWARDS) && is_map(USER_MAP) && !is_map(DUMMY));
    }

    #[test]
    fn storage_ids() {
        assert_eq!(storage_id("f:abc:user"), Some(("abc", "user")));
        assert_eq!(storage_id("f:abc:a:b"), Some(("abc", "a:b")));
        assert_eq!(storage_id("local-id"), None);
        assert_eq!(keycloak_id("abc", "user"), "f:abc:user");
    }
}
