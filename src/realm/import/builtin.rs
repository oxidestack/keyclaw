//! The built-in clients a representation may give itself (`account`, `account-console`, `admin-cli`, `broker`,
//! `realm-management`, `security-admin-console`): `RealmManager.importRealm` skips the setup step of each one the
//! representation has (`hasAccountManagementClient`, `hasRealmAdminManagementClient`, ...), postpones `admin-cli` and
//! the impersonation role when it has `realm-management`, and after the import runs `setupAdminConsoleLocaleMapper`,
//! `checkRealmAdminManagementRoles`, the postponed steps and `setupDeleteAccount`.
//!
//! [`prepare`] takes the skipped setup steps' clients out of the template; [`finish`] runs the late steps.

use serde_json::{Value, json};

use super::{Failure, clients, field, remove_template_client, roles, text};
use crate::realm::rows::Staging;

const ACCOUNT: &str = "account";
const ACCOUNT_CONSOLE: &str = "account-console";
const ADMIN_CLI: &str = "admin-cli";
const BROKER: &str = "broker";
const REALM_MANAGEMENT: &str = "realm-management";
const ADMIN_CONSOLE: &str = "security-admin-console";

/// `AdminRoles.ALL_REALM_ROLES`.
const ALL_REALM_ROLES: [&str; 17] = [
    "create-client",
    "view-realm",
    "view-users",
    "view-clients",
    "view-events",
    "view-identity-providers",
    "view-authorization",
    "manage-realm",
    "manage-users",
    "manage-clients",
    "manage-events",
    "manage-identity-providers",
    "manage-authorization",
    "query-users",
    "query-clients",
    "query-realms",
    "query-groups",
];

/// `KeycloakModelUtils.getMasterRealmAdminManagementClientId(Config.getAdminRealm())`.
const MASTER_REALM_CLIENT: &str = "master-realm";

/// Which setup steps the representation's clients changed.
#[derive(Debug, Clone, Default)]
pub struct Builtins {
    /// The realm is the admin realm (`master`), whose management client is its own `master-realm` and which has no
    /// `realm-management`.
    admin_realm: bool,
    /// `hasRealmAdminManagementClient`: the admin roles are checked and impersonation is set up after the import; for
    /// the admin realm (`master-realm` given) `setupMasterAdminManagement` is postponed too (`postponeMasterClientSetup`).
    realm_management: bool,
    /// `setupAdminCli` postponed (realm-management given, admin-cli not): `admin-cli` takes the realm's default client
    /// scopes as they are after the import.
    admin_cli_postponed: bool,
}

/// `hasClient(rep, clientId)` before `importRealm` converts the deprecated collections: a client by `clientId`, then
/// an application or OAuth client by `name`.
fn has_client(rep: &Value, client_id: &str) -> bool {
    let named = |list: &str, key: &str| {
        field(rep, list)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|c| text(field(c, key)).as_deref() == Some(client_id))
    };
    named("clients", "clientId") || named("applications", "name") || named("oauthClients", "name")
}

/// `hasRealmAdminManagementClient(rep)` after `importRealm` converted the deprecated collections, which left each
/// application's and OAuth client's `name` null: a converted client counts, else reading the first application's
/// name is a `NullPointerException`.
fn has_management_client_after_import(rep: &Value, b: &Builtins) -> Result<bool, Failure> {
    if b.realm_management {
        return Ok(true);
    }
    let converted = ["applications", "oauthClients"].iter().any(|k| {
        field(rep, k)
            .and_then(Value::as_array)
            .is_some_and(|l| !l.is_empty())
    });
    if converted {
        return Err(Failure::Server(
            "java.lang.NullPointerException: Cannot invoke \"String.equals(Object)\" because the return value of \
             \"org.keycloak.representations.idm.ApplicationRepresentation.getName()\" is null"
                .into(),
        ));
    }
    Ok(false)
}

/// The template's built-in clients whose setup step the representation's own client replaces, removed.
pub fn prepare(st: &mut Staging, realm_id: &str, rep: &Value) -> Builtins {
    let has = |c: &str| has_client(rep, c);
    let admin_realm = st
        .find("realm", &[("id", realm_id)])
        .is_some_and(|r| r.opt("name") == Some(crate::realm::seed::ADMIN_REALM));
    // `hasRealmAdminManagementClient`: `master-realm` for the admin realm, `realm-management` for the others.
    let management = if admin_realm {
        MASTER_REALM_CLIENT
    } else {
        REALM_MANAGEMENT
    };
    // `setupAccountManagement` creates `account-console` too.
    if has(ACCOUNT) {
        remove_template_client(st, realm_id, ACCOUNT);
        remove_template_client(st, realm_id, ACCOUNT_CONSOLE);
    }
    for (client, given) in [
        (management, has(management)),
        (BROKER, has(BROKER)),
        (ADMIN_CONSOLE, has(ADMIN_CONSOLE)),
        (ADMIN_CLI, has(ADMIN_CLI)),
    ] {
        if given {
            remove_template_client(st, realm_id, client);
        }
    }
    if admin_realm && has(management) {
        // `postponeMasterClientSetup`: `createMasterAdminManagement` (the `admin` and `create-realm` roles with the
        // client) does not run before the import; the representation brings them.
        for name in ["admin", "create-realm"] {
            if let Some(id) = roles::realm_role(st, realm_id, name) {
                super::remove_role(st, &id);
            }
        }
        if let Some(i) = st.position("realm", |r| r.str("id") == realm_id) {
            st.set("realm", i, "master_admin_client", Value::Null);
        }
    }
    Builtins {
        admin_realm,
        realm_management: has(management),
        admin_cli_postponed: has(management) && !has(ADMIN_CLI),
    }
}

/// `ClientModel.addRole` with `setDescription("${role_<name>}")`.
fn add_described_role(
    st: &mut Staging,
    realm_id: &str,
    client: &str,
    name: &str,
) -> Result<String, Failure> {
    let id = roles::add_client_role(st, realm_id, client, None, name)?;
    roles::set_description(st, &id, Some(format!("${{role_{name}}}")));
    Ok(id)
}

/// `setupAdminConsoleLocaleMapper`: the console client gets the OIDC `locale` builtin mapper unless it has one.
fn locale_mapper(st: &mut Staging, realm_id: &str) {
    let Some(console) = roles::client_by_client_id(st, realm_id, ADMIN_CONSOLE) else {
        return;
    };
    let present = st.rows("protocol_mapper").iter().any(|m| {
        m.opt("client_id") == Some(console.as_str())
            && m.opt("name") == Some("locale")
            && m.opt("protocol") == Some("openid-connect")
    });
    if present {
        return;
    }
    // `OIDCLoginProtocolFactory`'s builtin `locale` mapper (`UserAttributeMapper.createClaimMapper`).
    let rep = json!({
        "name": "locale",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usermodel-attribute-mapper",
        "config": {
            "introspection.token.claim": "true",
            "userinfo.token.claim": "true",
            "user.attribute": "locale",
            "id.token.claim": "true",
            "access.token.claim": "true",
            "claim.name": "locale",
            "jsonType.label": "String"
        }
    });
    clients::add_protocol_mapper_plain(st, "client_id", &console, &rep);
}

/// `checkRealmAdminManagementRoles`: `realm-admin` and each admin role the import left out (described, under
/// `realm-admin`), then `addQueryCompositeRoles`.
fn check_realm_admin_roles(st: &mut Staging, realm_id: &str) -> Result<(), Failure> {
    let Some(client) = roles::client_by_client_id(st, realm_id, REALM_MANAGEMENT) else {
        return Err(Failure::Server(
            "java.lang.NullPointerException: no realm-management client".into(),
        ));
    };
    let admin = match roles::client_role(st, &client, "realm-admin") {
        Some(id) => id,
        None => add_described_role(st, realm_id, &client, "realm-admin")?,
    };
    for name in ALL_REALM_ROLES {
        if roles::client_role(st, &client, name).is_none() {
            let id = add_described_role(st, realm_id, &client, name)?;
            roles::add_composite(st, &admin, &id);
        }
    }
    let role = |st: &Staging, n: &str| roles::client_role(st, &client, n);
    for (parent, child) in [
        ("view-clients", "query-clients"),
        ("view-users", "query-users"),
        ("view-users", "query-groups"),
    ] {
        if let (Some(p), Some(c)) = (role(st, parent), role(st, child)) {
            roles::add_composite(st, &p, &c);
        }
    }
    Ok(())
}

/// `ImpersonationConstants.setupRealmRole` (the master realm's side exists since the realm's master client was set
/// up as usual).
fn impersonation(st: &mut Staging, realm_id: &str) -> Result<(), Failure> {
    let Some(client) = roles::client_by_client_id(st, realm_id, REALM_MANAGEMENT) else {
        return Ok(());
    };
    if roles::client_role(st, &client, "impersonation").is_some() {
        return Ok(());
    }
    let id = add_described_role(st, realm_id, &client, "impersonation")?;
    if let Some(admin) = roles::client_role(st, &client, "realm-admin") {
        roles::add_composite(st, &admin, &id);
    }
    Ok(())
}

/// The admin realm's postponed `setupMasterAdminManagement`: the representation's `master-realm` becomes the realm's
/// master admin client.
fn master_admin_client(st: &mut Staging, realm_id: &str) {
    let client = roles::client_by_client_id(st, realm_id, MASTER_REALM_CLIENT);
    if let (Some(client), Some(i)) = (client, st.position("realm", |r| r.str("id") == realm_id)) {
        st.set("realm", i, "master_admin_client", json!(client));
    }
}

/// `checkMasterAdminManagementRoles` for the admin realm: each admin role its `master-realm` client lacks, described
/// and under the realm's `admin` role, then `addQueryCompositeRoles`.
fn check_master_admin_roles(st: &mut Staging, realm_id: &str) -> Result<(), Failure> {
    let npe = || Failure::Server("java.lang.NullPointerException".into());
    let admin = roles::realm_role(st, realm_id, "admin").ok_or_else(npe)?;
    let client = st
        .find("realm", &[("id", realm_id)])
        .and_then(|r| r.opt("master_admin_client").map(str::to_owned))
        .ok_or_else(npe)?;
    for name in ALL_REALM_ROLES {
        if roles::client_role(st, &client, name).is_none() {
            let id = add_described_role(st, realm_id, &client, name)?;
            roles::add_composite(st, &admin, &id);
        }
    }
    query_composites(st, &client);
    Ok(())
}

/// `ImpersonationConstants.setupMasterRealmRole` for the admin realm: `impersonation` on `master-realm`, under `admin`.
fn master_impersonation(st: &mut Staging, realm_id: &str) -> Result<(), Failure> {
    let Some(client) = roles::client_by_client_id(st, realm_id, MASTER_REALM_CLIENT) else {
        return Err(Failure::Server("java.lang.NullPointerException".into()));
    };
    if roles::client_role(st, &client, "impersonation").is_some() {
        return Ok(());
    }
    let id = add_described_role(st, realm_id, &client, "impersonation")?;
    if let Some(admin) = roles::realm_role(st, realm_id, "admin") {
        roles::add_composite(st, &admin, &id);
    }
    Ok(())
}

/// `addQueryCompositeRoles` on a management client.
fn query_composites(st: &mut Staging, client: &str) {
    let role = |st: &Staging, n: &str| roles::client_role(st, client, n);
    for (parent, child) in [
        ("view-clients", "query-clients"),
        ("view-users", "query-users"),
        ("view-users", "query-groups"),
    ] {
        if let (Some(p), Some(c)) = (role(st, parent), role(st, child)) {
            roles::add_composite(st, &p, &c);
        }
    }
}

/// The late setup steps of `RealmManager.importRealm` that touch the built-in clients.
pub fn finish(st: &mut Staging, realm_id: &str, rep: &Value, b: &Builtins) -> Result<(), Failure> {
    locale_mapper(st, realm_id);
    if b.admin_realm && b.realm_management {
        master_admin_client(st, realm_id);
    }
    if field(rep, "roles").is_some() || has_management_client_after_import(rep, b)? {
        // `checkMasterAdminManagementRoles` (the other realms' management clients in master keep the roles the
        // template gave them), then `checkRealmAdminManagementRoles`, which returns for the admin realm.
        if b.admin_realm {
            check_master_admin_roles(st, realm_id)?;
        } else {
            check_realm_admin_roles(st, realm_id)?;
        }
    }
    if b.realm_management {
        if b.admin_realm {
            master_impersonation(st, realm_id)?;
        } else {
            impersonation(st, realm_id)?;
        }
    }
    if b.admin_cli_postponed
        && let Some(cli) = roles::client_by_client_id(st, realm_id, ADMIN_CLI)
    {
        clients::add_default_client_scopes(st, realm_id, &cli, "openid-connect");
    }
    // `KeycloakModelUtils.setupDeleteAccount` unless the representation has a realm role named `delete-account`.
    if !super::client_scopes::has_realm_role(rep, "delete-account")
        && let Some(account) = roles::client_by_client_id(st, realm_id, ACCOUNT)
    {
        let id = match roles::client_role(st, &account, "delete-account") {
            Some(id) => id,
            None => roles::add_client_role(st, realm_id, &account, None, "delete-account")?,
        };
        roles::set_description(st, &id, Some("${role_delete-account}".into()));
    }
    Ok(())
}
