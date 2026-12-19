//! The `migrateImport` steps of `MigrateTo1_2_0` .. `MigrateTo9_0_0`, which a representation older than 9.0.0 runs
//! (`DefaultMigrationManager.migrate(realm, rep, skipUserDependent)`), on the imported realm's rows.
//!
//! Several steps repeat a setup `RealmManager.importRealm` has already done for the imported realm, so they find what
//! they would add and change nothing; each says so where it is left out:
//! - the default flows and required actions (`DefaultAuthenticationFlows.migrateFlows`, `DefaultRequiredActions
//!   .addActions`; `MigrateTo1_4_0`, `1_5_0`, `1_7_0`, `3_2_0`'s docker flow): the import adds every default
//!   top-level flow whose alias is missing and binds the docker flow;
//! - the broker and `admin-cli` clients, the impersonation, offline-access and admin roles and the console's `locale`
//!   mapper (`1_2_0`, `1_4_0`, `1_6_0`, `1_7_0`, `2_0_0`, `3_2_0`): `importRealm` sets each one up the representation
//!   lacks, and `checkRealmAdminManagementRoles` adds every missing admin role with the query composites;
//! - the realm's master admin client (`1_6_0`, `2_0_0`, `3_2_0`): created at the import with every admin role;
//! - lower-casing users' emails (`1_4_0`): `UserAdapter.setEmail` stored them lower-cased.
//!
//!
//! The LDAP steps (`1_3_0` configuration and default mappers, `1_4_0` mandatory mappers, `1_8_0` MSAD mapper) rewrite
//! stored components only; none of them talks to the directory.

use serde_json::{Value, json};

use super::{Ctx, Failed};
use crate::admin::components::ldap;
use crate::realm::import::components::{Component, insert_component, staged_config};
use crate::realm::import::federation::{ldap_on_create, rewrite_config, validate_staged};
use crate::realm::import::{clients, realm_settings, roles, set_realm_attribute};
use crate::realm::keys::Config;
use crate::realm::rows::Staging;

const ADMIN_CONSOLE: &str = "security-admin-console";
const ADMIN_CLI: &str = "admin-cli";
const ACCOUNT: &str = "account";
const ACCOUNT_CONSOLE: &str = "account-console";
const REALM_MANAGEMENT: &str = "realm-management";

/// `AuthenticationExecutionModel.Requirement` ordinals.
const REQUIRED: i64 = 0;
const CONDITIONAL: i64 = 1;
const ALTERNATIVE: i64 = 2;

fn realm_index(st: &Staging, realm_id: &str) -> Option<usize> {
    st.position("realm", |r| r.str("id") == realm_id)
}

fn realm_name(st: &Staging, realm_id: &str) -> String {
    st.find("realm", &[("id", realm_id)])
        .map(|r| r.str("name").to_owned())
        .unwrap_or_default()
}

fn set_realm_column(st: &mut Staging, realm_id: &str, column: &'static str, value: Value) {
    if let Some(i) = realm_index(st, realm_id) {
        st.set("realm", i, column, value);
    }
}

fn set_client_column(st: &mut Staging, client: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("client", |r| r.str("id") == client) {
        st.set("client", i, column, value);
    }
}

/// The realm's clients' internal ids, in stored order (`RealmModel.getClientsStream`).
fn client_ids(st: &Staging, realm_id: &str) -> Vec<String> {
    st.rows("client")
        .iter()
        .filter(|c| c.str("realm_id") == realm_id)
        .map(|c| c.str("id").to_owned())
        .collect()
}

/// `MigrationUtils.isOIDCNonBearerOnlyClient`.
fn oidc_non_bearer_only(st: &Staging, client: &str) -> bool {
    st.find("client", &[("id", client)]).is_some_and(|c| {
        matches!(c.opt("protocol"), None | Some("openid-connect"))
            && c.value("bearer_only").as_bool() != Some(true)
    })
}

/// `RealmModel.getBrowserSecurityHeaders()` is never null; it is empty only when the realm has no attribute at all.
fn has_attributes(st: &Staging, realm_id: &str) -> bool {
    st.rows("realm_attribute")
        .iter()
        .any(|r| r.str("realm_id") == realm_id)
}

/// `RealmAdapter.setBrowserSecurityHeaders(map)` with one header put: sets that attribute only (absent headers are not
/// removed).
fn put_header(st: &mut Staging, realm_id: &str, header: &str, value: &str) {
    set_realm_attribute(st, realm_id, &format!("_browser_header.{header}"), value);
}

/// `ClientModel.addClientScope(scope, default)` (`JpaRealmProvider.addClientScopes` of one scope).
fn add_client_scope(st: &mut Staging, client: &str, scope: &str, default: bool) {
    let protocol = st
        .find("client", &[("id", client)])
        .and_then(|c| c.opt("protocol").map(str::to_owned))
        .unwrap_or_else(|| "openid-connect".to_owned());
    let scope_protocol = st
        .find("client_scope", &[("id", scope)])
        .and_then(|s| s.opt("protocol").map(str::to_owned));
    // Already attached by name, as default or optional.
    let name = st
        .find("client_scope", &[("id", scope)])
        .map(|s| s.str("name").to_owned());
    let attached = clients::attached(st, client).into_iter().any(|(id, _)| {
        id == scope
            || st
                .find("client_scope", &[("id", &id)])
                .is_some_and(|s| Some(s.str("name")) == name.as_deref())
    });
    if attached {
        return;
    }
    clients::add_client_scopes(
        st,
        client,
        &protocol,
        &[(scope.to_owned(), scope_protocol)],
        default,
    );
}

const USER_STORAGE: &str = "org.keycloak.storage.UserStorageProvider";

/// `realm.getUserStorageProvidersStream()` of provider `ldap`: the realm's user storage components sorted by
/// `priority` (`UserStorageProviderModel.comparator`, a stable sort over the stored order).
fn ldap_providers(st: &Staging, realm_id: &str) -> Vec<String> {
    let mut providers: Vec<(i32, String)> = st
        .rows("component")
        .iter()
        .filter(|c| {
            c.str("realm_id") == realm_id
                && c.str("parent_id") == realm_id
                && c.str("provider_type") == USER_STORAGE
                && c.opt("provider_id") == Some(ldap::PROVIDER_ID)
        })
        .map(|c| c.str("id").to_owned())
        .map(|id| {
            // `UserStorageProviderModel.getPriority`: `Integer.valueOf` of the stored value, 0 when unset.
            let priority = staged_config(st, &id)
                .and_then(|c| first(&c, "priority").and_then(|p| p.parse::<i32>().ok()))
                .unwrap_or(0);
            (priority, id)
        })
        .collect();
    providers.sort_by_key(|(p, _)| *p);
    providers.into_iter().map(|(_, id)| id).collect()
}

/// `MultivaluedHashMap.getFirst`.
fn first<'a>(config: &'a Config, key: &str) -> Option<&'a str> {
    config
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| v.first())
        .map(String::as_str)
}

fn put_single(config: &mut Config, key: &str, value: &str) {
    match config.iter_mut().find(|(k, _)| k == key) {
        Some((_, values)) => *values = vec![value.to_owned()],
        None => config.push((key.to_owned(), vec![value.to_owned()])),
    }
}

/// The components whose parent is `parent`, in stored order (`realm.getComponentsStream(parentId)`), as
/// (id, name, provider id, provider type).
fn children(st: &Staging, parent: &str) -> Vec<(String, Option<String>, String, String)> {
    st.rows("component")
        .iter()
        .filter(|c| c.str("parent_id") == parent)
        .map(|c| {
            (
                c.str("id").to_owned(),
                c.opt("name").map(str::to_owned),
                c.str("provider_id").to_owned(),
                c.str("provider_type").to_owned(),
            )
        })
        .collect()
}

/// `RealmAdapter.updateComponent` of an LDAP provider or mapper with a changed configuration: the factory's
/// `validateConfiguration` (a refusal fails the migration), the rows, then `onUpdate`, which for these changes is
/// `LDAPStorageProviderFactory.onUpdate` with Kerberos and the username attribute unchanged (nothing) or an LDAP
/// mapper factory's (`ldap::mapper_on_save`).
fn update_component(
    st: &mut Staging,
    realm_id: &str,
    id: &str,
    before: &Config,
    mut after: Config,
) -> Result<(), Failed> {
    let Some(row) = st.find("component", &[("id", id)]) else {
        return Ok(());
    };
    let (provider_type, provider_id, parent) = (
        row.str("provider_type").to_owned(),
        row.str("provider_id").to_owned(),
        row.str("parent_id").to_owned(),
    );
    validate_staged(
        st,
        realm_id,
        &provider_type,
        &provider_id,
        &parent,
        &mut after,
    )
    .map_err(|_| Failed)?;
    if provider_type == ldap::MAPPER_TYPE {
        let parent_config = staged_config(st, &parent).unwrap_or_default();
        ldap::mapper_on_save(&provider_id, &mut after, &parent_config).map_err(|_| Failed)?;
    }
    rewrite_config(st, id, before, &after);
    Ok(())
}

/// `MigrateTo1_3_0.migrateLDAPProviders`: each LDAP provider's search scope (subtree), `userDnSuffix` as `usersDn`,
/// RDN attribute (the username attribute, `cn` for `sAMAccountName`) and the vendor's UUID attribute where unset; a
/// provider without any subcomponent then gets `LDAPStorageProviderFactory.onCreate`'s default mappers.
pub fn to_1_3_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    for id in ldap_providers(st, realm_id) {
        let before = staged_config(st, &id).unwrap_or_default();
        let mut config = before.clone();
        if !config.iter().any(|(k, _)| k == "searchScope") {
            // `SearchControls.SUBTREE_SCOPE`.
            put_single(&mut config, "searchScope", "2");
        }
        let suffix = config
            .iter()
            .position(|(k, _)| k == "userDnSuffix")
            .map(|i| config.remove(i).1);
        if let Some(values) = suffix
            && !values.is_empty()
            && first(&config, "usersDn").is_none()
        {
            config.retain(|(k, _)| k != "usersDn");
            config.push(("usersDn".into(), values));
        }
        if let Some(username) = first(&config, "usernameLDAPAttribute").map(str::to_owned)
            && first(&config, "rdnLDAPAttribute").is_none()
        {
            let rdn = if username.eq_ignore_ascii_case("sAMAccountName") {
                "cn".to_owned()
            } else {
                username
            };
            put_single(&mut config, "rdnLDAPAttribute", &rdn);
        }
        if first(&config, "uuidLDAPAttribute").is_none() {
            // `LDAPConstants.getUuidAttributeName(vendor)`.
            let uuid = match first(&config, "vendor") {
                Some("rhds") => "nsuniqueid",
                Some("tivoli") => "uniqueidentifier",
                Some("edirectory") => "guid",
                Some("ad") => "objectGUID",
                _ => "entryUUID",
            };
            put_single(&mut config, "uuidLDAPAttribute", uuid);
        }
        update_component(st, realm_id, &id, &before, config)?;
        if children(st, &id).is_empty() {
            ldap_on_create(st, realm_id, &id);
        }
    }
    Ok(())
}

/// `MigrateTo1_4_0.migrateLDAPMappers`: the `username`, `username-cn`, `first name` and `last name` subcomponents of
/// each LDAP provider become mandatory in LDAP.
fn to_1_4_0_ldap(st: &mut Staging, realm_id: &str) -> Result<(), Failed> {
    const MANDATORY: [&str; 4] = ["username", "username-cn", "first name", "last name"];
    for provider in ldap_providers(st, realm_id) {
        for (id, name, ..) in children(st, &provider) {
            if !name.as_deref().is_some_and(|n| MANDATORY.contains(&n)) {
                continue;
            }
            let before = staged_config(st, &id).unwrap_or_default();
            let mut config = before.clone();
            put_single(&mut config, "is.mandatory.in.ldap", "true");
            update_component(st, realm_id, &id, &before, config)?;
        }
    }
    Ok(())
}

/// `MigrateTo1_4_0.migrateImport` (`migrateRealm`): of its steps only the LDAP mappers change an imported realm.
pub fn to_1_4_0(cx: &mut Ctx) -> Result<(), Failed> {
    to_1_4_0_ldap(cx.st, cx.realm_id)
}

/// `MigrateTo1_8_0`: an Active Directory LDAP provider without an LDAP mapper named `MSAD account controls` gets one
/// (`realm.addComponentModel`, an empty configuration).
pub fn to_1_8_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    for provider in ldap_providers(st, realm_id) {
        let config = staged_config(st, &provider).unwrap_or_default();
        if first(&config, "vendor") != Some("ad") {
            continue;
        }
        let has = children(st, &provider).iter().any(|(_, n, _, t)| {
            t == ldap::MAPPER_TYPE && n.as_deref() == Some("MSAD account controls")
        });
        if has {
            continue;
        }
        let id = crate::crypto::uuid_v4();
        let mut mapper: Config = Vec::new();
        validate_staged(
            st,
            realm_id,
            ldap::MAPPER_TYPE,
            "msad-user-account-control-mapper",
            &provider,
            &mut mapper,
        )
        .map_err(|_| Failed)?;
        let c = Component {
            id: &id,
            name: Some("MSAD account controls"),
            parent: &provider,
            provider_id: "msad-user-account-control-mapper",
            provider_type: ldap::MAPPER_TYPE,
            realm_id,
            sub_type: None,
        };
        insert_component(st, &c, &mapper).map_err(|_| Failed)?;
    }
    Ok(())
}

/// `MigrateTo1_2_0.setupClientNames`: the built-in clients without a name get `${client_<clientId>}`.
pub fn to_1_2_0(cx: &mut Ctx) -> Result<(), Failed> {
    for client_id in [ACCOUNT, ADMIN_CONSOLE, REALM_MANAGEMENT] {
        if let Some(c) = roles::client_by_client_id(cx.st, cx.realm_id, client_id)
            && st_client_null(cx.st, &c, "name")
        {
            set_client_column(cx.st, &c, "name", json!(format!("${{client_{client_id}}}")));
        }
    }
    Ok(())
}

fn st_client_null(st: &Staging, client: &str, column: &str) -> bool {
    st.find("client", &[("id", client)])
        .is_some_and(|c| c.value(column).is_null())
}

/// `MigrateTo1_5_0.migrateRealm`: the default OTP policy, the flow bindings by alias, every client's authenticator
/// `client-secret`. A missing `browser`, `registration` or `direct grant` flow is a `NullPointerException` in its
/// setter, which ends the migration there.
pub fn to_1_5_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    for (column, value) in [
        ("otp_policy_alg", json!("HmacSHA1")),
        ("otp_policy_digits", json!(6)),
        ("otp_policy_counter", json!(0)),
        ("otp_policy_window", json!(1)),
        ("otp_policy_type", json!("totp")),
        ("otp_policy_period", json!(30)),
    ] {
        set_realm_column(st, realm_id, column, value);
    }
    set_realm_attribute(st, realm_id, "realmReusableOtpCode", "false");
    for (column, alias) in [
        ("browser_flow", "browser"),
        ("registration_flow", "registration"),
        ("direct_grant_flow", "direct grant"),
    ] {
        let flow = realm_settings::flow_by_alias(st, realm_id, alias).ok_or(Failed)?;
        set_realm_column(st, realm_id, column, json!(flow));
    }
    // `resetCredentialsFlow` / `clientAuthFlow` when missing: the import added both.
    for (column, alias) in [
        ("reset_credentials_flow", "reset credentials"),
        ("client_auth_flow", "clients"),
    ] {
        if let Some(flow) = realm_settings::flow_by_alias(st, realm_id, alias) {
            set_realm_column(st, realm_id, column, json!(flow));
        }
    }
    for c in client_ids(st, realm_id) {
        set_client_column(st, &c, "client_authenticator_type", json!("client-secret"));
    }
    Ok(())
}

/// `MigrateTo1_6_0.migrateRealm`: the default offline session idle timeout (the rest is set up by the import).
pub fn to_1_6_0(cx: &mut Ctx) -> Result<(), Failed> {
    set_realm_column(
        cx.st,
        cx.realm_id,
        "offline_session_idle_timeout",
        json!(2_592_000),
    );
    Ok(())
}

/// `MigrateTo1_7_0.migrateRealm`: the default implicit-flow access token lifespan, and the first broker login flow for
/// every identity provider without one.
pub fn to_1_7_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    set_realm_column(st, realm_id, "access_token_life_implicit", json!(900));
    let flow = realm_settings::flow_by_alias(st, realm_id, "first broker login");
    let idps: Vec<usize> = st
        .rows("identity_provider")
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            p.str("realm_id") == realm_id
                && p.value("first_broker_login_flow_id")
                    .as_str()
                    .is_none_or(str::is_empty)
        })
        .map(|(i, _)| i)
        .collect();
    if !idps.is_empty() {
        let flow = flow.ok_or(Failed)?;
        for i in idps {
            st.set(
                "identity_provider",
                i,
                "first_broker_login_flow_id",
                json!(flow),
            );
        }
    }
    Ok(())
}

/// `MigrateTo1_9_2.migrateRealm`.
pub fn to_1_9_2(cx: &mut Ctx) -> Result<(), Failed> {
    if has_attributes(cx.st, cx.realm_id) {
        put_header(cx.st, cx.realm_id, "xContentTypeOptions", "nosniff");
    }
    Ok(())
}

/// `MigrateTo2_1_0`: `Configure Totp` renamed (a missing `CONFIGURE_TOTP` action is a `NullPointerException` in
/// `updateRequiredActionProvider`), then the role policies' role ids as `{"id": ...}` objects.
pub fn to_2_1_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let i = st
        .position("required_action_provider", |r| {
            r.str("realm_id") == realm_id && r.str("alias") == "CONFIGURE_TOTP"
        })
        .ok_or(Failed)?;
    let action = &st.rows("required_action_provider")[i];
    if action.opt("provider_id") == Some("CONFIGURE_TOTP")
        && action.opt("name") == Some("Configure Totp")
    {
        st.set(
            "required_action_provider",
            i,
            "name",
            json!("Configure OTP"),
        );
    }
    let servers = client_ids(st, realm_id);
    let policies: Vec<String> = st
        .rows("resource_server_policy")
        .iter()
        .filter(|p| {
            p.opt("type") == Some("role")
                && servers
                    .iter()
                    .any(|s| Some(s.as_str()) == p.opt("resource_server_id"))
        })
        .map(|p| p.str("id").to_owned())
        .collect();
    for p in policies {
        let Some(j) = st.position("policy_config", |c| {
            c.str("policy_id") == p && c.str("name") == "roles"
        }) else {
            // `JsonSerialization.readValue(null)`: a malformed configuration.
            return Err(Failed);
        };
        let roles = st.rows("policy_config")[j]
            .opt("value")
            .unwrap_or_default()
            .to_owned();
        let list: Vec<Value> = serde_json::from_str(&roles).map_err(|_| Failed)?;
        if let Some(Value::String(_)) = list.first() {
            let converted: Vec<Value> = list
                .iter()
                .map(|r| json!({ "id": r.as_str().map_or(Value::Null, |s| json!(s)) }))
                .collect();
            st.set(
                "policy_config",
                j,
                "value",
                json!(Value::Array(converted).to_string()),
            );
        }
    }
    Ok(())
}

/// `DefaultAuthenticationFlows.addIdentityProviderAuthenticator`: `identity-provider-redirector` (ALTERNATIVE, 25)
/// in the `browser` flow unless it has one, configured with the first enabled identity provider that authenticates
/// by default.
pub fn to_2_2_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let Some(browser) = realm_settings::flow_by_alias(st, realm_id, "browser") else {
        return Ok(());
    };
    if st.rows("authentication_execution").iter().any(|e| {
        e.opt("flow_id") == Some(browser.as_str())
            && e.opt("authenticator") == Some("identity-provider-redirector")
    }) {
        return Ok(());
    }
    let default_provider = st
        .rows("identity_provider")
        .iter()
        .filter(|p| p.str("realm_id") == realm_id)
        .find(|p| {
            p.value("enabled").as_bool() == Some(true)
                && p.value("authenticate_by_default").as_bool() == Some(true)
        })
        .map(|p| p.str("provider_alias").to_owned());
    let config = default_provider.map(|alias| {
        let id = crate::crypto::uuid_v4();
        st.insert(
            "authenticator_config",
            vec![
                ("id", json!(id)),
                ("alias", json!(alias)),
                ("realm_id", json!(realm_id)),
            ],
        );
        st.insert(
            "authenticator_config_entry",
            vec![
                ("authenticator_id", json!(id)),
                ("value", json!(alias)),
                ("name", json!("defaultProvider")),
            ],
        );
        id
    });
    add_execution(
        st,
        realm_id,
        &browser,
        Some("identity-provider-redirector"),
        ALTERNATIVE,
        25,
        None,
        config.as_deref(),
    );
    Ok(())
}

/// `MigrateTo2_3_0`: every protocol mapper of the realm's clients and client scopes with `id.token.claim` but no
/// `userinfo.token.claim` gets the latter with the former's value; on a template scope's mapper the builtin it was
/// created from gains it too ([`crate::realm::template::mutate_builtin`]).
pub fn to_2_3_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let clients = client_ids(st, realm_id);
    let scopes: Vec<String> = st
        .rows("client_scope")
        .iter()
        .filter(|s| s.str("realm_id") == realm_id)
        .map(|s| s.str("id").to_owned())
        .collect();
    let mappers: Vec<String> = st
        .rows("protocol_mapper")
        .iter()
        .filter(|m| {
            m.opt("client_id")
                .is_some_and(|c| clients.iter().any(|x| x == c))
                || m.opt("client_scope_id")
                    .is_some_and(|s| scopes.iter().any(|x| x == s))
        })
        .map(|m| m.str("id").to_owned())
        .collect();
    for m in mappers {
        let config = |name: &str| {
            st.find(
                "protocol_mapper_config",
                &[("protocol_mapper_id", &m), ("name", name)],
            )
            .map(|r| r.value("value").clone())
        };
        if config("userinfo.token.claim").is_some() {
            continue;
        }
        let Some(id_token) = config("id.token.claim") else {
            continue;
        };
        // A template mapper still shares its builtin's config map: the builtin keeps the entry.
        if cx.snapshot.builtin_mapper(&m)
            && let Some(name) = st
                .find("protocol_mapper", &[("id", &m)])
                .map(|r| r.str("name").to_owned())
        {
            crate::realm::template::mutate_builtin(&name, "userinfo.token.claim", id_token.clone());
        }
        st.insert(
            "protocol_mapper_config",
            vec![
                ("protocol_mapper_id", json!(m)),
                ("value", id_token),
                ("name", json!("userinfo.token.claim")),
            ],
        );
    }
    Ok(())
}

/// `MigrateTo2_5_0`: `DefaultKeyProviders.createSecretProvider`.
pub fn to_2_5_0(cx: &mut Ctx) -> Result<(), Failed> {
    super::generated_key_provider(
        cx.st,
        cx.realm_id,
        "hmac-generated",
        "hmac-generated-hs512",
        Some("HS512"),
    );
    Ok(())
}

/// `MigrateTo3_0_0`: `manage-account-links` in the account client, a composite of `manage-account`. (Its protocol
/// fix compares `Constants.defaultClients`, which are client ids, with internal ids, so it changes nothing.)
pub fn to_3_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let Some(account) = roles::client_by_client_id(st, realm_id, ACCOUNT) else {
        return Ok(());
    };
    let links = match roles::client_role(st, &account, "manage-account-links") {
        Some(r) => r,
        None => roles::add_client_role(st, realm_id, &account, None, "manage-account-links")
            .map_err(|_| Failed)?,
    };
    if let Some(manage) = roles::client_role(st, &account, "manage-account") {
        roles::add_composite(st, &manage, &links);
    }
    Ok(())
}

/// `MigrateTo3_1_0`.
pub fn to_3_1_0(cx: &mut Ctx) -> Result<(), Failed> {
    if has_attributes(cx.st, cx.realm_id) {
        put_header(cx.st, cx.realm_id, "xRobotsTag", "none");
        put_header(cx.st, cx.realm_id, "xXSSProtection", "1; mode=block");
    }
    Ok(())
}

/// `MigrateTo3_2_0`: `hashIterations(20000)` without `hashAlgorithm` dropped from the password policy.
pub fn to_3_2_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let Some(policy) = st
        .find("realm", &[("id", realm_id)])
        .and_then(|r| r.opt("password_policy").map(str::to_owned))
    else {
        return Ok(());
    };
    let entries = password_policy_entries(&policy);
    let has = |id: &str| entries.iter().any(|(k, _)| k == id);
    let iterations = entries
        .iter()
        .find(|(k, _)| k == "hashIterations")
        .and_then(|(_, v)| v.clone());
    if !has("hashAlgorithm") && iterations.as_deref() == Some("20000") {
        // `Builder.asString`: `id(value)` (a blank value as `id`), none at all null.
        let rest: Vec<String> = entries
            .iter()
            .filter(|(k, _)| k != "hashIterations")
            .map(|(k, v)| match v {
                Some(v) if !v.trim().is_empty() => format!("{k}({v})"),
                _ => k.clone(),
            })
            .collect();
        let value = if rest.is_empty() {
            Value::Null
        } else {
            json!(rest.join(" and "))
        };
        set_realm_column(st, realm_id, "password_policy", value);
    }
    Ok(())
}

/// `PasswordPolicy.Builder(String)`: `id(value)` entries split on ` and `, in order, a later id replacing an earlier
/// one in place (a `LinkedHashMap`).
fn password_policy_entries(policy: &str) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for part in policy.split(" and ") {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = match part.find('(') {
            Some(i) => (
                part[..i].trim().to_owned(),
                Some(
                    part.get(i + 1..part.len() - 1)
                        .unwrap_or_default()
                        .to_owned(),
                ),
            ),
            None => (part.to_owned(), None),
        };
        match out.iter_mut().find(|(k, _)| *k == key) {
            Some(e) => e.1 = value,
            None => out.push((key, value)),
        }
    }
    out
}

/// `MigrateTo3_4_0`: the AES provider unless one exists, and the HSTS header.
pub fn to_3_4_0(cx: &mut Ctx) -> Result<(), Failed> {
    super::generated_key_provider(cx.st, cx.realm_id, "aes-generated", "aes-generated", None);
    if has_attributes(cx.st, cx.realm_id) {
        put_header(
            cx.st,
            cx.realm_id,
            "strictTransportSecurity",
            "max-age=31536000; includeSubDomains",
        );
    }
    Ok(())
}

/// `MigrateTo3_4_1`: headers whose value is `frame-src 'self'` get `frame-ancestors` and `object-src`.
pub fn to_3_4_1(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let rows: Vec<usize> = st
        .rows("realm_attribute")
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            r.str("realm_id") == realm_id
                && r.str("name").starts_with("_browser_header.")
                && r.opt("value") == Some("frame-src 'self'")
        })
        .map(|(i, _)| i)
        .collect();
    for i in rows {
        st.set(
            "realm_attribute",
            i,
            "value",
            json!("frame-src 'self'; frame-ancestors 'self'; object-src 'none';"),
        );
    }
    Ok(())
}

/// `MigrateTo3_4_2`: `admin-cli` and the admin console lose full scope and their scope mappings (a missing client is
/// a `NullPointerException`).
pub fn to_3_4_2(cx: &mut Ctx) -> Result<(), Failed> {
    for client_id in [ADMIN_CLI, ADMIN_CONSOLE] {
        let c = roles::client_by_client_id(cx.st, cx.realm_id, client_id).ok_or(Failed)?;
        set_client_column(cx.st, &c, "full_scope_allowed", json!(false));
        while let Some(i) = cx.st.position("scope_mapping", |r| r.str("client_id") == c) {
            cx.st.remove("scope_mapping", i);
        }
    }
    Ok(())
}

/// `ClientModel.hasScope(role)`: full scope, or the role among the client's scope mappings or its own roles (with
/// their composites).
fn has_scope(st: &Staging, client: &str, role: &str) -> bool {
    let full = st
        .find("client", &[("id", client)])
        .is_some_and(|c| c.value("full_scope_allowed").as_bool() == Some(true));
    if full {
        return true;
    }
    let mut roots: Vec<String> = st
        .rows("scope_mapping")
        .iter()
        .filter(|r| r.str("client_id") == client)
        .map(|r| r.str("role_id").to_owned())
        .collect();
    roots.extend(
        st.rows("keycloak_role")
            .iter()
            .filter(|r| r.value("client").as_str() == Some(client))
            .map(|r| r.str("id").to_owned()),
    );
    // `RoleUtils.hasRole`: the role itself or reachable through composites.
    let mut seen: Vec<String> = Vec::new();
    while let Some(r) = roots.pop() {
        if r == role {
            return true;
        }
        if seen.contains(&r) {
            continue;
        }
        for c in st
            .rows("composite_role")
            .iter()
            .filter(|c| c.str("composite") == r)
        {
            roots.push(c.str("child_role").to_owned());
        }
        seen.push(r);
    }
    false
}

/// `ClientModel.getClientScopes(default)`: the attached scopes of that kind the client's protocol accepts.
fn client_scopes(st: &Staging, client: &str, default: bool) -> Vec<String> {
    let protocol = st
        .find("client", &[("id", client)])
        .and_then(|c| c.opt("protocol").map(str::to_owned))
        .unwrap_or_else(|| "openid-connect".to_owned());
    clients::attached(st, client)
        .into_iter()
        .filter(|(_, d)| *d == default)
        .filter_map(|(id, _)| {
            let s = st.find("client_scope", &[("id", &id)])?;
            clients::accepts(&protocol, s.opt("protocol")).then(|| s.str("name").to_owned())
        })
        .collect()
}

/// `MigrateTo4_0_0.migrateRealm(json = true)`.
pub fn to_4_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    // Spaces in client scope names become underscores.
    let renamed: Vec<usize> = st
        .rows("client_scope")
        .iter()
        .enumerate()
        .filter(|(_, s)| s.str("realm_id") == realm_id && s.str("name").contains(' '))
        .map(|(i, _)| i)
        .collect();
    for i in renamed {
        let name = st.rows("client_scope")[i].str("name").replace(' ', "_");
        st.set("client_scope", i, "name", json!(name));
    }
    // Client registration policies: `allowed-client-templates` becomes `allowed-client-scopes`, with
    // `allow-default-scopes`.
    let policies: Vec<String> = st
        .rows("component")
        .iter()
        .filter(|c| {
            c.str("realm_id") == realm_id
                && c.opt("parent_id") == Some(realm_id)
                && c.str("provider_type")
                    == "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy"
                && c.opt("provider_id") == Some("allowed-client-templates")
        })
        .map(|c| c.str("id").to_owned())
        .collect();
    for p in policies {
        let rows: Vec<usize> = st
            .rows("component_config")
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.str("component_id") == p && r.str("name") == "allowed-client-templates"
            })
            .map(|(i, _)| i)
            .collect();
        for i in rows {
            st.set(
                "component_config",
                i,
                "name",
                json!("allowed-client-scopes"),
            );
        }
        while let Some(i) = st.position("component_config", |r| {
            r.str("component_id") == p && r.str("name") == "allow-default-scopes"
        }) {
            st.remove("component_config", i);
        }
        st.insert(
            "component_config",
            vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("component_id", json!(p)),
                ("name", json!("allow-default-scopes")),
                ("value", json!("true")),
            ],
        );
    }
    // `offline_access`: an optional scope of each OIDC client that has the role in scope, instead of the role's scope
    // mapping.
    let offline_role = roles::realm_role(st, realm_id, "offline_access");
    let offline_scope =
        clients::client_scope_by_name(st, realm_id, "offline_access").map(|(id, _)| id);
    if let (Some(role), Some(scope)) = (offline_role, offline_scope) {
        for c in client_ids(st, realm_id) {
            if !oidc_non_bearer_only(st, &c) || !has_scope(st, &c, &role) {
                continue;
            }
            let attached = client_scopes(st, &c, true)
                .into_iter()
                .chain(client_scopes(st, &c, false))
                .any(|n| n == "offline_access");
            if attached {
                continue;
            }
            add_client_scope(st, &c, &scope, false);
            let full = st
                .find("client", &[("id", &c)])
                .is_some_and(|r| r.value("full_scope_allowed").as_bool() == Some(true));
            if !full {
                while let Some(i) = st.position("scope_mapping", |r| {
                    r.str("client_id") == c && r.str("role_id") == role
                }) {
                    st.remove("scope_mapping", i);
                }
            }
        }
    }
    // Consent-required clients without default scopes show themselves on the consent screen.
    for c in client_ids(st, realm_id) {
        let Some(row) = st.find("client", &[("id", &c)]) else {
            continue;
        };
        if row.value("consent_required").as_bool() != Some(true)
            || !client_scopes(st, &c, true).is_empty()
        {
            continue;
        }
        let text_value = row
            .opt("name")
            .map(str::to_owned)
            .unwrap_or_else(|| row.str("client_id").to_owned());
        clients::set_attribute(st, &c, "display.on.consent.screen", Some("true"));
        clients::set_attribute(st, &c, "consent.screen.text", Some(&text_value));
    }
    Ok(())
}

/// `MigrateTo4_2_0`: the required actions' priorities 10, 20, ... in the order of their names.
pub fn to_4_2_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let mut actions: Vec<(String, String)> = st
        .rows("required_action_provider")
        .iter()
        .filter(|r| r.str("realm_id") == realm_id)
        .map(|r| {
            (
                r.opt("name").unwrap_or_default().to_owned(),
                r.str("id").to_owned(),
            )
        })
        .collect();
    // `Comparator.comparing(getName)`: `String.compareTo`, UTF-16 code units; a stable sort.
    actions.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    for (n, (_, id)) in actions.iter().enumerate() {
        if let Some(i) = st.position("required_action_provider", |r| r.str("id") == id) {
            st.set(
                "required_action_provider",
                i,
                "priority",
                json!(10 * (n as i64 + 1)),
            );
        }
    }
    Ok(())
}

/// `MigrateTo4_6_0`: the `roles` and `web-origins` scopes (realm defaults when created) as default scopes of every
/// OIDC client.
pub fn to_4_6_0(cx: &mut Ctx) -> Result<(), Failed> {
    let roles_scope = super::template_scope_or_existing(cx, "roles", Some(true));
    let origins = super::template_scope_or_existing(cx, "web-origins", Some(true));
    for c in client_ids(cx.st, cx.realm_id) {
        if !oidc_non_bearer_only(cx.st, &c) {
            continue;
        }
        if let Some(s) = &roles_scope {
            add_client_scope(cx.st, &c, s, true);
        }
        if let Some(s) = &origins {
            add_client_scope(cx.st, &c, s, true);
        }
    }
    Ok(())
}

/// `MigrateTo6_0_0`: the `microprofile-jwt` scope (a realm optional scope when created) as optional scope of every
/// OIDC client.
pub fn to_6_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let Some(scope) = super::template_scope_or_existing(cx, "microprofile-jwt", Some(false)) else {
        return Ok(());
    };
    for c in client_ids(cx.st, cx.realm_id) {
        if oidc_non_bearer_only(cx.st, &c) {
            add_client_scope(cx.st, &c, &scope, false);
        }
    }
    Ok(())
}

fn replace_uris(st: &mut Staging, table: &'static str, client: &str, value: &str) {
    while let Some(i) = st.position(table, |r| r.str("client_id") == client) {
        st.remove(table, i);
    }
    st.insert(
        table,
        vec![("client_id", json!(client)), ("value", json!(value))],
    );
}

/// `MigrateTo8_0_0.migrateRealmCommon`: the admin console's and the account client's URLs.
pub fn to_8_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let name = realm_name(st, realm_id);
    if let Some(c) = roles::client_by_client_id(st, realm_id, ADMIN_CONSOLE) {
        let base = format!("/admin/{name}/console/");
        set_client_column(st, &c, "root_url", json!("${authAdminUrl}"));
        set_client_column(st, &c, "base_url", json!(base));
        replace_uris(st, "redirect_uris", &c, &format!("{base}*"));
        replace_uris(st, "web_origins", &c, "+");
    }
    if let Some(c) = roles::client_by_client_id(st, realm_id, ACCOUNT) {
        let base = format!("/realms/{name}/account/");
        set_client_column(st, &c, "root_url", json!("${authBaseUrl}"));
        set_client_column(st, &c, "base_url", json!(base));
        replace_uris(st, "redirect_uris", &c, &format!("{base}*"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add_execution(
    st: &mut Staging,
    realm_id: &str,
    flow: &str,
    authenticator: Option<&str>,
    requirement: i64,
    priority: i64,
    sub_flow: Option<&str>,
    config: Option<&str>,
) {
    st.insert(
        "authentication_execution",
        vec![
            ("id", json!(crate::crypto::uuid_v4())),
            (
                "authenticator",
                authenticator.map_or(Value::Null, |a| json!(a)),
            ),
            ("realm_id", json!(realm_id)),
            ("flow_id", json!(flow)),
            ("requirement", json!(requirement)),
            ("priority", json!(priority)),
            ("authenticator_flow", json!(sub_flow.is_some())),
            ("auth_flow_id", sub_flow.map_or(Value::Null, |f| json!(f))),
            ("auth_config", config.map_or(Value::Null, |c| json!(c))),
        ],
    );
}

/// `MigrateTo8_0_2`: in every flow with a REQUIRED execution (or a CONDITIONAL and an ALTERNATIVE one), each run of
/// ALTERNATIVE executions before a REQUIRED or CONDITIONAL one, and the run at the end, moves into a REQUIRED sub-flow
/// `<alias> - Alternatives - <n>` at the first one's priority.
pub fn to_8_0_2(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let flows: Vec<(String, String, bool)> = st
        .rows("authentication_flow")
        .iter()
        .filter(|f| f.str("realm_id") == realm_id)
        .map(|f| {
            (
                f.str("id").to_owned(),
                f.opt("alias").unwrap_or("null").to_owned(),
                f.value("built_in").as_bool().unwrap_or(false),
            )
        })
        .collect();
    for (flow, alias, built_in) in flows {
        // `getAuthenticationExecutionsStream(flowId)`: by priority, a stable sort.
        let mut executions: Vec<(String, i64, i64)> = st
            .rows("authentication_execution")
            .iter()
            .filter(|e| e.opt("flow_id") == Some(flow.as_str()))
            .map(|e| {
                (
                    e.str("id").to_owned(),
                    e.value("priority").as_i64().unwrap_or(0),
                    e.value("requirement").as_i64().unwrap_or(-1),
                )
            })
            .collect();
        executions.sort_by_key(|e| e.1);
        let has = |r: i64| executions.iter().any(|e| e.2 == r);
        if !(has(REQUIRED) || (has(CONDITIONAL) && has(ALTERNATIVE))) {
            continue;
        }
        let mut suffix = 0;
        let mut run: Vec<(String, i64)> = Vec::new();
        for (id, priority, requirement) in &executions {
            if *requirement == ALTERNATIVE {
                run.push((id.clone(), *priority));
            }
            if (*requirement == REQUIRED || *requirement == CONDITIONAL) && !run.is_empty() {
                alternatives_subflow(st, realm_id, &flow, &alias, built_in, &run, suffix);
                suffix += 1;
                run.clear();
            }
        }
        if !run.is_empty() {
            alternatives_subflow(st, realm_id, &flow, &alias, built_in, &run, suffix);
        }
    }
    Ok(())
}

fn alternatives_subflow(
    st: &mut Staging,
    realm_id: &str,
    parent: &str,
    alias: &str,
    built_in: bool,
    run: &[(String, i64)],
    suffix: i32,
) {
    let sub = crate::crypto::uuid_v4();
    st.insert(
        "authentication_flow",
        vec![
            ("id", json!(sub)),
            ("alias", json!(format!("{alias} - Alternatives - {suffix}"))),
            (
                "description",
                json!(format!("Subflow of {alias} with alternative executions")),
            ),
            ("realm_id", json!(realm_id)),
            ("provider_id", json!("basic-flow")),
            ("top_level", json!(false)),
            ("built_in", json!(built_in)),
        ],
    );
    add_execution(
        st,
        realm_id,
        parent,
        None,
        REQUIRED,
        run[0].1,
        Some(&sub),
        None,
    );
    for (n, (id, _)) in run.iter().enumerate() {
        move_execution(st, id, &sub, 10 * (n as i64 + 1));
    }
}

/// `setParentFlow(flow)`, `setPriority(priority)`, `updateAuthenticatorExecution`: the row is staged again after the
/// sub-flow it now belongs to, so its insert follows the flow's.
fn move_execution(st: &mut Staging, id: &str, flow: &str, priority: i64) {
    let Some(i) = st.position("authentication_execution", |e| e.str("id") == id) else {
        return;
    };
    let t = st.tables.table("authentication_execution").expect("table");
    let row: Vec<(String, Value)> = t
        .columns
        .iter()
        .cloned()
        .zip(t.rows[i].iter().cloned())
        .collect();
    st.remove("authentication_execution", i);
    let row = row
        .into_iter()
        .map(|(k, v)| match k.as_str() {
            "flow_id" => ("flow_id", json!(flow)),
            "priority" => ("priority", json!(priority)),
            _ => (super::intern(&k), v),
        })
        .collect();
    st.insert("authentication_execution", row);
}

/// `MigrateTo9_0_0.migrateRealmCommon`: the `account-console` client unless it exists, the account API roles (an
/// existing one is a `ModelDuplicateException`, which ends the migration there), PKCE for both consoles, the
/// `update_user_locale` required action.
pub fn to_9_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let account = roles::client_by_client_id(st, realm_id, ACCOUNT);
    if roles::client_by_client_id(st, realm_id, ACCOUNT_CONSOLE).is_none() {
        let account = account.clone().ok_or(Failed)?;
        add_account_console(st, realm_id, &account);
    }
    // `addAccountApiRoles`: a missing account client is a `NullPointerException`.
    let account = account.ok_or(Failed)?;
    let add = |st: &mut Staging, name: &str| -> Result<String, Failed> {
        let id = roles::add_client_role(st, realm_id, &account, None, name).map_err(|_| Failed)?;
        roles::set_description(st, &id, Some(format!("${{role_{name}}}")));
        Ok(id)
    };
    add(st, "view-applications")?;
    let view_consent = add(st, "view-consent")?;
    let manage_consent = add(st, "manage-consent")?;
    roles::add_composite(st, &manage_consent, &view_consent);
    for client_id in [ADMIN_CONSOLE, ACCOUNT_CONSOLE] {
        if let Some(c) = roles::client_by_client_id(st, realm_id, client_id) {
            clients::set_attribute(st, &c, "pkce.code.challenge.method", Some("S256"));
        }
    }
    super::add_required_action(
        st,
        realm_id,
        "update_user_locale",
        "Update User Locale",
        1000,
    );
    Ok(())
}

/// `addAccountConsoleClient`: `createPublicClient` (`JpaRealmProvider.addClient`'s defaults), then its setters; the
/// protocol set gives it the realm's default scopes.
fn add_account_console(st: &mut Staging, realm_id: &str, account: &str) {
    let id = crate::crypto::uuid_v4();
    let base = format!("/realms/{}/account/", realm_name(st, realm_id));
    st.insert(
        "client",
        vec![
            ("id", json!(id)),
            ("enabled", json!(true)),
            ("full_scope_allowed", json!(false)),
            ("client_id", json!(ACCOUNT_CONSOLE)),
            ("not_before", json!(0)),
            ("public_client", json!(true)),
            ("secret", Value::Null),
            ("base_url", json!(base)),
            ("bearer_only", json!(false)),
            ("management_url", Value::Null),
            ("surrogate_auth_required", json!(false)),
            ("realm_id", json!(realm_id)),
            ("protocol", json!("openid-connect")),
            ("node_rereg_timeout", json!(0)),
            ("frontchannel_logout", json!(false)),
            ("consent_required", json!(false)),
            ("name", json!("${client_account-console}")),
            ("service_accounts_enabled", json!(false)),
            ("client_authenticator_type", json!("client-secret")),
            ("root_url", json!("${authBaseUrl}")),
            ("description", Value::Null),
            ("registration_token", Value::Null),
            ("standard_flow_enabled", json!(true)),
            ("implicit_flow_enabled", json!(false)),
            ("direct_access_grants_enabled", json!(false)),
            ("always_display_in_console", json!(false)),
        ],
    );
    clients::add_default_client_scopes(st, realm_id, &id, "openid-connect");
    st.insert(
        "redirect_uris",
        vec![
            ("client_id", json!(id)),
            ("value", json!(format!("{base}*"))),
        ],
    );
    if let Some(role) = roles::client_role(st, account, "manage-account") {
        st.insert(
            "scope_mapping",
            vec![("client_id", json!(id)), ("role_id", json!(role))],
        );
    }
    let mapper = json!({
        "name": "audience resolve",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-resolve-mapper",
    });
    clients::add_protocol_mapper_plain(st, "client_id", &id, &mapper);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_policy_entries_keep_order() {
        assert_eq!(
            password_policy_entries("length(8) and hashIterations(20000)"),
            vec![
                ("length".into(), Some("8".into())),
                ("hashIterations".into(), Some("20000".into()))
            ]
        );
    }
}
