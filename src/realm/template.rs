//! The rows `POST /admin/realms` writes for a new realm (`RealmManager.importRealm` with a representation that only
//! names the realm): the oracle's own rows, recorded into `golden/new_realm.json` by
//! `tests/postgres_admin.rs record_new_realm_golden`, replayed with
//!
//! - the recorded realm name replaced by the requested one, and its lowercase form (`default-roles-<name>`) by the
//!   requested name lowercased;
//! - the realm's id replaced by the requested id, every other UUID by a fresh one, consistently;
//! - references to rows that existed before (`{{realm:<name>}}`, `{{realm-role:<realm>:<role>}}`) resolved against
//!   the realms the server holds;
//! - fresh key material where the golden says `{{generated}}`, as for the master realm.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::OnceLock;

use super::{Table, Tables, seed};
use crate::crypto;

const GOLDEN: &str = include_str!("golden/new_realm.json");

fn golden() -> &'static Value {
    static G: OnceLock<Value> = OnceLock::new();
    G.get_or_init(|| serde_json::from_str(GOLDEN).expect("new realm golden"))
}

/// The RSA key sizes the server was started with, for the generated key providers of new realms.
static RSA_SIZES: OnceLock<HashMap<String, usize>> = OnceLock::new();

pub fn set_rsa_sizes(sizes: HashMap<String, usize>) {
    let _ = RSA_SIZES.set(sizes);
}

/// The default `keySize` of a generated RSA provider (`spi-keys-<provider>-key-size`, else 2048).
pub fn rsa_size(provider_id: &str) -> usize {
    RSA_SIZES
        .get()
        .and_then(|s| s.get(provider_id).copied())
        .unwrap_or(2048)
}

/// The client scopes `OIDCLoginProtocolFactory` fills with its builtin mappers (`createDefaultClientScopesImpl`,
/// `addMicroprofileJWTClientScope`, `addAcrClientScope`, `addBasicClientScope`); `service_account`'s and
/// `organization`'s mappers are created per realm.
pub const BUILTIN_MAPPER_SCOPES: [&str; 9] = [
    "profile",
    "email",
    "address",
    "phone",
    "roles",
    "web-origins",
    "microprofile-jwt",
    "acr",
    "basic",
];

/// The config entries the process has added to `OIDCLoginProtocolFactory`'s builtin mappers, by mapper name.
///
/// `ClientScopeAdapter.addProtocolMapper` (`model/jpa/.../ClientScopeAdapter.java:134`) stores the builtin model's own
/// config map in the new entity, so the entity and the builtin share one map for the rest of the transaction. An
/// import older than 2.3.0 runs `MigrateTo2_3_0.migrateImport` (`MigrationUtils.updateProtocolMappers`,
/// `server-spi-private/.../MigrationUtils.java:71`), whose `updateProtocolMapper` clears and refills that map
/// (`ClientScopeAdapter.java:183-184`) with `userinfo.token.claim` added: every template scope the server creates after
/// it, in any realm, carries the entry, until the server restarts. Realms stored before keep their rows.
static BUILTIN_CONFIG: std::sync::Mutex<Vec<(String, String, Value)>> =
    std::sync::Mutex::new(Vec::new());

/// `updateProtocolMapper` on a mapper that still shares the builtin `mapper`'s config: the builtin gains `name`.
pub fn mutate_builtin(mapper: &str, name: &str, value: Value) {
    let mut config = BUILTIN_CONFIG.lock().unwrap_or_else(|e| e.into_inner());
    if !config.iter().any(|(m, n, _)| m == mapper && n == name) {
        config.push((mapper.to_owned(), name.to_owned(), value));
    }
}

/// The template's builtin mappers with the entries [`mutate_builtin`] added (mapper, entry name, value); an entry the
/// mapper has is left alone.
fn builtin_config(tables: &mut Tables, added: &[(String, String, Value)]) {
    use std::collections::HashMap as Map;
    if added.is_empty() {
        return;
    }
    let scopes: Vec<String> = tables
        .rows("client_scope")
        .iter()
        .filter(|s| {
            s.opt("protocol") == Some("openid-connect")
                && s.opt("name")
                    .is_some_and(|n| BUILTIN_MAPPER_SCOPES.contains(&n))
        })
        .map(|s| s.str("id").to_owned())
        .collect();
    let mappers: Map<String, String> = tables
        .rows("protocol_mapper")
        .iter()
        .filter(|m| {
            m.opt("client_scope_id")
                .is_some_and(|s| scopes.iter().any(|x| x == s))
        })
        .map(|m| (m.str("id").to_owned(), m.str("name").to_owned()))
        .collect();
    let Some(t) = tables.table_mut("protocol_mapper_config") else {
        return;
    };
    let (mapper_id, name, value) = (
        t.column("protocol_mapper_id"),
        t.column("name"),
        t.column("value"),
    );
    for (id, mapper) in &mappers {
        for (m, key, v) in added {
            if m != mapper {
                continue;
            }
            let rows: Vec<usize> = (0..t.rows.len())
                .filter(|&i| t.rows[i][mapper_id].as_str() == Some(id.as_str()))
                .collect();
            if rows
                .iter()
                .any(|&i| t.rows[i][name].as_str() == Some(key.as_str()))
            {
                continue;
            }
            let mut row = vec![Value::Null; t.columns.len()];
            row[mapper_id] = Value::String(id.clone());
            row[name] = Value::String(key.clone());
            row[value] = v.clone();
            let at = rows.last().map_or(t.rows.len(), |i| i + 1);
            t.rows.insert(at, row);
        }
    }
}

/// Resolves a `{{...}}` reference to an existing row's id.
pub type Resolve<'a> = dyn Fn(&str) -> Option<String> + 'a;

/// The new realm's rows, ready to insert in table order.
pub fn new_realm(name: &str, id: &str, resolve: &Resolve) -> Result<Tables, String> {
    let golden = golden();
    let template_name = golden["name"].as_str().expect("template name");
    let template_lower = template_name.to_lowercase();
    let (name_lower, mut ids) = (name.to_lowercase(), HashMap::new());
    // The account and admin console URLs carry `Encode.encodePathAsIs(realm.getName())`.
    let name_path = encode_path_as_is(name);
    let template_id = golden["tables"]
        .as_array()
        .and_then(|t| t.iter().find(|t| t["name"] == "realm"))
        .and_then(|t| t["rows"][0][0].as_str())
        .expect("template realm id")
        .to_owned();
    ids.insert(template_id, id.to_owned());
    let mut tables = Vec::new();
    for t in golden["tables"].as_array().expect("tables") {
        let columns: Vec<String> = t["columns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_owned())
            .collect();
        let mut rows = Vec::new();
        for r in t["rows"].as_array().unwrap() {
            let mut row = Vec::new();
            for v in r.as_array().unwrap() {
                row.push(match v {
                    Value::String(s) if seed::is_uuid(s) || ids.contains_key(s) => {
                        Value::String(ids.entry(s.clone()).or_insert_with(crypto::uuid_v4).clone())
                    }
                    Value::String(s)
                        if s.starts_with("{{") && s.ends_with("}}") && s != "{{generated}}" =>
                    {
                        Value::String(
                            resolve(s)
                                .ok_or_else(|| format!("unresolved template reference {s}"))?,
                        )
                    }
                    Value::String(s) => Value::String(
                        s.replace(
                            &format!("/realms/{template_name}/"),
                            &format!("/realms/{name_path}/"),
                        )
                        .replace(
                            &format!("/admin/{template_name}/"),
                            &format!("/admin/{name_path}/"),
                        )
                        .replace(template_name, name)
                        .replace(&template_lower, &name_lower),
                    ),
                    other => other.clone(),
                });
            }
            rows.push(row);
        }
        tables.push(Table {
            name: t["name"].as_str().unwrap().to_owned(),
            columns,
            rows,
        });
    }
    let mut tables = Tables(tables);
    feature_executions(&mut tables);
    let added = BUILTIN_CONFIG
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    builtin_config(&mut tables, &added);
    let default = HashMap::new();
    seed::generate_keys(&mut tables, RSA_SIZES.get().unwrap_or(&default))?;
    Ok(tables)
}

/// The rows `RealmManager.importRealm` writes for the admin realm (`master`, imported by `kc.sh import` or
/// `--import-realm` on a new install, or over the existing one with `OVERWRITE_EXISTING`): the template replayed as for
/// any realm, then reshaped where `importRealm` treats the admin realm apart:
///
/// - `createMasterAdminManagement` on the admin realm itself: the `admin` and `create-realm` realm roles (described,
///   `admin` a composite of `create-realm`) right after the default role, and the `master-realm` management client
///   inside the realm, its roles composites of that `admin` (the template's `{{realm:master}}` and
///   `{{realm-role:master:admin}}` are the new realm and its new role);
/// - `setupRealmAdminManagement` returns for the admin realm: no `realm-management` client.
pub fn new_admin_realm(id: &str) -> Result<Tables, String> {
    use std::collections::HashSet;
    let admin_role = crypto::uuid_v4();
    let resolve = |reference: &str| match reference {
        "{{realm:master}}" => Some(id.to_owned()),
        "{{realm-role:master:admin}}" => Some(admin_role.clone()),
        _ => None,
    };
    let mut tables = new_realm(seed::ADMIN_REALM, id, &resolve)?;
    // No `realm-management`: the client and every row that hangs off it.
    let clients: HashSet<String> = tables
        .rows("client")
        .iter()
        .filter(|c| c.opt("client_id") == Some("realm-management") && c.str("realm_id") == id)
        .map(|c| c.str("id").to_owned())
        .collect();
    let roles: HashSet<String> = tables
        .rows("keycloak_role")
        .iter()
        .filter(|r| r.opt("client").is_some_and(|c| clients.contains(c)))
        .map(|r| r.str("id").to_owned())
        .collect();
    let mappers: HashSet<String> = tables
        .rows("protocol_mapper")
        .iter()
        .filter(|m| m.opt("client_id").is_some_and(|c| clients.contains(c)))
        .map(|m| m.str("id").to_owned())
        .collect();
    let drop = |tables: &mut Tables, table: &str, column: &str, ids: &HashSet<String>| {
        if let Some(t) = tables.table_mut(table) {
            let c = t.column(column);
            t.rows
                .retain(|r| !r[c].as_str().is_some_and(|v| ids.contains(v)));
        }
    };
    drop(
        &mut tables,
        "protocol_mapper_config",
        "protocol_mapper_id",
        &mappers,
    );
    drop(&mut tables, "protocol_mapper", "id", &mappers);
    for (table, column) in [
        ("composite_role", "composite"),
        ("composite_role", "child_role"),
        ("role_attribute", "role_id"),
        ("client_scope_role_mapping", "role_id"),
        ("scope_mapping", "role_id"),
        ("keycloak_role", "id"),
    ] {
        drop(&mut tables, table, column, &roles);
    }
    for (table, column) in [
        ("client_attributes", "client_id"),
        ("client_scope_client", "client_id"),
        ("redirect_uris", "client_id"),
        ("web_origins", "client_id"),
        ("scope_mapping", "client_id"),
        ("client", "id"),
    ] {
        drop(&mut tables, table, column, &clients);
    }
    // `admin` and `create-realm`, after the default role.
    let create_realm = crypto::uuid_v4();
    let default_role = tables
        .rows("realm")
        .first()
        .and_then(|r| r.opt("default_role").map(str::to_owned))
        .unwrap_or_default();
    if let Some(t) = tables.table_mut("keycloak_role") {
        let row = |role: &str, name: &str| -> Vec<Value> {
            t.columns
                .iter()
                .map(|c| match c.as_str() {
                    "id" => Value::String(role.to_owned()),
                    "client_realm_constraint" | "realm_id" => Value::String(id.to_owned()),
                    "client_role" => Value::Bool(false),
                    "description" => Value::String(format!("${{role_{name}}}")),
                    "name" => Value::String(name.to_owned()),
                    _ => Value::Null,
                })
                .collect()
        };
        let (admin, create) = (
            row(&admin_role, "admin"),
            row(&create_realm, "create-realm"),
        );
        let ids = t.column("id");
        let at = t
            .rows
            .iter()
            .position(|r| r[ids].as_str() == Some(default_role.as_str()))
            .map_or(0, |i| i + 1);
        t.rows.insert(at, create);
        t.rows.insert(at, admin);
    }
    if let Some(t) = tables.table_mut("composite_role") {
        let (composite, child) = (t.column("composite"), t.column("child_role"));
        let at = t
            .rows
            .iter()
            .position(|r| r[composite].as_str() == Some(admin_role.as_str()))
            .unwrap_or(t.rows.len());
        let mut row = vec![Value::Null; t.columns.len()];
        row[composite] = Value::String(admin_role.clone());
        row[child] = Value::String(create_realm);
        t.rows.insert(at, row);
    }
    Ok(tables)
}

/// The rows Keycloak writes for a realm (new or master) only under a feature. The goldens were recorded on the default
/// profile; this adds what a disabled-by-default feature adds and removes what a disabled default feature leaves out:
///
/// - `federated-jwt` (`ALTERNATIVE`, priority 50) in the `clients` flow under `client-auth-federated`, inserted right
///   after `client-x509` as `DefaultAuthenticationFlows.clientAuthFlow` adds it;
/// - without `passkeys`, `web-authn` or `recovery-codes`: the `conditional-credential` executions (and their
///   `*-conditional-credential` configs), `webauthn-authenticator` and `auth-recovery-authn-code-form` of the
///   conditional 2FA flows (`DefaultAuthenticationFlows.browserFlow` / `firstBrokerLoginFlow`);
/// - without `organization`: the organization flows and their executions (`addOrganizationBrowserFlowStep`,
///   `addOrganizationFirstBrokerFlowStep`) and the `organization` / `saml_organization` client scopes
///   (`OIDCLoginProtocolFactory`, `SamlProtocolFactory`);
/// - without `step-up-authentication`: the `acr` client scope (`OIDCLoginProtocolFactory.addDefaults`);
/// - the required actions `DefaultRequiredActions.Action` gates: `UPDATE_EMAIL` (`update-email`),
///   `CONFIGURE_RECOVERY_AUTHN_CODES` (`recovery-codes`), `webauthn-register` and `webauthn-register-passwordless`
///   (`web-authn`);
/// - with `oid4vc-vci`: the `credential-offer-create` realm role ([`credential_offer_create_role`]) and the
///   `oid4vc_natural_person` default client scope ([`natural_person_scope`]).
pub fn feature_executions(tables: &mut Tables) {
    feature_omissions(tables);
    if super::features::enabled("oid4vc-vci") {
        credential_offer_create_role(tables);
        natural_person_scope(tables);
    }
    if !super::features::enabled("client-auth-federated") {
        return;
    }
    let flows: Vec<String> = tables
        .rows("authentication_flow")
        .iter()
        .filter(|f| f.opt("alias") == Some("clients"))
        .map(|f| f.str("id").to_owned())
        .collect();
    let Some(t) = tables.table_mut("authentication_execution") else {
        return;
    };
    let (authenticator, flow_id, priority, id) = (
        t.column("authenticator"),
        t.column("flow_id"),
        t.column("priority"),
        t.column("id"),
    );
    for flow in flows {
        let Some(x509) = t.rows.iter().position(|r| {
            r[flow_id].as_str() == Some(flow.as_str())
                && r[authenticator].as_str() == Some("client-x509")
        }) else {
            continue;
        };
        let mut row = t.rows[x509].clone();
        row[id] = Value::String(crypto::uuid_v4());
        row[authenticator] = Value::String("federated-jwt".into());
        row[priority] = Value::from(50);
        t.rows.insert(x509 + 1, row);
    }
}

/// `RealmManager.setupRealmDefaults` under `oid4vc-vci` (`RealmManager.java:277-282`): the realm role
/// `OID4VCIConstants.CREDENTIAL_OFFER_CREATE` (`credential-offer-create`, "Allow credential offer creation"), added
/// before `setupDefaultRole`, so it comes first among the realm's roles and is not a composite of the default role.
fn credential_offer_create_role(tables: &mut Tables) {
    const NAME: &str = "credential-offer-create";
    let Some(realm) = tables.rows("realm").first().map(|r| r.str("id").to_owned()) else {
        return;
    };
    let Some(t) = tables.table_mut("keycloak_role") else {
        return;
    };
    let (name, realm_id, client_role) = (
        t.column("name"),
        t.column("realm_id"),
        t.column("client_role"),
    );
    let realm_role = |r: &Vec<Value>| {
        r[realm_id].as_str() == Some(realm.as_str()) && r[client_role] != Value::Bool(true)
    };
    if t.rows
        .iter()
        .any(|r| realm_role(r) && r[name].as_str() == Some(NAME))
    {
        return;
    }
    let row: Vec<Value> = t
        .columns
        .iter()
        .map(|c| match c.as_str() {
            "id" => Value::String(crypto::uuid_v4()),
            "client_realm_constraint" | "realm_id" => Value::String(realm.clone()),
            "client_role" => Value::Bool(false),
            "description" => Value::String("Allow credential offer creation".into()),
            "name" => Value::String(NAME.into()),
            _ => Value::Null,
        })
        .collect();
    let at = t.rows.iter().position(realm_role).unwrap_or(t.rows.len());
    t.rows.insert(at, row);
}

/// The name of the client scope [`natural_person_scope`] adds.
pub const NATURAL_PERSON_SCOPE: &str = "oid4vc_natural_person";

/// `OID4VCLoginProtocolFactory.createDefaultClientScopes` under `oid4vc-vci`
/// (`services/.../protocol/oid4vc/OID4VCLoginProtocolFactory.java:120-136`): the default client scope
/// `oid4vc_natural_person` (protocol `oid4vc`) with the factory's builtin `subject id`, `email`, `first-name` and
/// `last-name` mappers (`init`, :91-97) and the `addClientScopeDefaults` attributes (:144-169), unless the realm
/// already has a scope named `natural_person` (the factory looks up that name, not the one it creates). Not added to
/// the realm's existing clients (`addScopesToExistingClients` is ignored), and a new client only takes realm default
/// scopes of its own protocol.
///
/// `DefaultClientScopes.createDefaultClientScopes` runs the protocol factories in the order the session factory streams
/// them, `oid4vc` before `saml` and `openid-connect` on the oracle: the rows come right after `offline_access`'s
/// (`setupOfflineTokens`), so the scope comes first in `GET default-default-client-scopes`. Attribute and mapper config
/// rows are in the oracle's `HashMap` order.
fn natural_person_scope(tables: &mut Tables) {
    const ATTRIBUTES: [(&str, &str); 14] = [
        ("vc.credential_configuration_id", NATURAL_PERSON_SCOPE),
        (
            "vc.credential_build_config.sd_jwt.visible_claims",
            "id,iat,nbf,exp,jti",
        ),
        ("vc.credential_contexts", NATURAL_PERSON_SCOPE),
        ("vc.credential_build_config.hash_algorithm", "SHA-256"),
        ("vc.supported_credential_types", NATURAL_PERSON_SCOPE),
        ("vc.format", "dc+sd-jwt"),
        ("include.in.token.scope", "true"),
        ("vc.cryptographic_binding_methods_supported", "jwk"),
        ("vc.expiry_in_seconds", "31536000"),
        ("vc.verifiable_credential_type", NATURAL_PERSON_SCOPE),
        ("vc.include_in_metadata", "true"),
        ("vc.credential_build_config.token_jws_type", "JWS"),
        ("vc.sd_jwt.number_of_decoys", "10"),
        ("vc.credential_identifier", NATURAL_PERSON_SCOPE),
    ];
    // OID4VCSubjectIdMapper.create("subject id", "id"), OID4VCUserAttributeMapper.create(name, attribute, claim, false).
    let user_attribute =
        |attribute: &'static str, claim: &'static str| -> Vec<(&'static str, &'static str)> {
            vec![
                ("claim.name", claim),
                ("userAttribute", attribute),
                ("aggregateAttributes", "false"),
            ]
        };
    let mappers: [(&str, &str, Vec<(&str, &str)>); 4] = [
        (
            "subject id",
            "oid4vc-subject-id-mapper",
            vec![("claim.name", "id")],
        ),
        (
            "email",
            "oid4vc-user-attribute-mapper",
            user_attribute("email", "email"),
        ),
        (
            "first-name",
            "oid4vc-user-attribute-mapper",
            user_attribute("firstName", "firstName"),
        ),
        (
            "last-name",
            "oid4vc-user-attribute-mapper",
            user_attribute("lastName", "familyName"),
        ),
    ];
    let Some(realm) = tables.rows("realm").first().map(|r| r.str("id").to_owned()) else {
        return;
    };
    let in_realm = |s: &super::Row<'_>| s.opt("realm_id") == Some(realm.as_str());
    let scopes = tables.rows("client_scope");
    if scopes
        .iter()
        .filter(|s| in_realm(s))
        .any(|s| matches!(s.opt("name"), Some("natural_person" | NATURAL_PERSON_SCOPE)))
    {
        return;
    }
    let offline = scopes
        .iter()
        .filter(|s| in_realm(s))
        .find(|s| s.opt("name") == Some("offline_access"))
        .map(|s| s.str("id").to_owned());
    let scope_mappers: std::collections::HashSet<String> = tables
        .rows("protocol_mapper")
        .iter()
        .filter(|m| m.opt("client_scope_id").is_some())
        .map(|m| m.str("id").to_owned())
        .collect();
    let scope = crypto::uuid_v4();
    let row = |t: &Table, values: &[(&str, Value)]| -> Vec<Value> {
        t.columns
            .iter()
            .map(|c| {
                values
                    .iter()
                    .find(|(n, _)| n == c)
                    .map_or(Value::Null, |(_, v)| v.clone())
            })
            .collect()
    };
    // Rows go after offline_access's last row in `column`, else at the end.
    let insert = |tables: &mut Tables, table: &str, column: &str, rows: Vec<Vec<(&str, Value)>>| {
        let Some(t) = tables.table_mut(table) else {
            return;
        };
        let c = t.column(column);
        let after_offline = offline
            .as_deref()
            .and_then(|o| t.rows.iter().rposition(|r| r[c].as_str() == Some(o)))
            .map(|i| i + 1);
        let at = after_offline.unwrap_or(t.rows.len());
        let built: Vec<Vec<Value>> = rows.iter().map(|r| row(t, r)).collect();
        t.rows.splice(at..at, built);
    };
    let s = |v: &str| Value::String(v.to_owned());
    insert(
        tables,
        "client_scope",
        "id",
        vec![vec![
            ("id", s(&scope)),
            ("name", s(NATURAL_PERSON_SCOPE)),
            ("realm_id", s(&realm)),
            (
                "description",
                s("OID4VCI Scope, that adds properties required for a natural person."),
            ),
            ("protocol", s("oid4vc")),
        ]],
    );
    insert(
        tables,
        "client_scope_attributes",
        "scope_id",
        ATTRIBUTES
            .iter()
            .map(|(name, value)| {
                vec![
                    ("scope_id", s(&scope)),
                    ("name", s(name)),
                    ("value", s(value)),
                ]
            })
            .collect(),
    );
    insert(
        tables,
        "default_client_scope",
        "scope_id",
        vec![vec![
            ("realm_id", s(&realm)),
            ("scope_id", s(&scope)),
            ("default_scope", Value::Bool(true)),
        ]],
    );
    // Mappers before the first client scope's mappers (the `saml` and `openid-connect` factories run after).
    let mut mapper_rows = Vec::new();
    let mut config_rows = Vec::new();
    for (name, mapper, config) in &mappers {
        let id = crypto::uuid_v4();
        mapper_rows.push(vec![
            ("id", s(&id)),
            ("name", s(name)),
            ("protocol", s("oid4vc")),
            ("protocol_mapper_name", s(mapper)),
            ("client_scope_id", s(&scope)),
        ]);
        for (key, value) in config {
            config_rows.push(vec![
                ("protocol_mapper_id", s(&id)),
                ("name", s(key)),
                ("value", s(value)),
            ]);
        }
    }
    for (table, column, rows) in [
        ("protocol_mapper", "id", mapper_rows),
        ("protocol_mapper_config", "protocol_mapper_id", config_rows),
    ] {
        let Some(t) = tables.table_mut(table) else {
            continue;
        };
        let c = t.column(column);
        let at = t
            .rows
            .iter()
            .position(|r| r[c].as_str().is_some_and(|m| scope_mappers.contains(m)))
            .unwrap_or(t.rows.len());
        let built: Vec<Vec<Value>> = rows.iter().map(|r| row(t, r)).collect();
        t.rows.splice(at..at, built);
    }
}

/// The default-feature rows of [`feature_executions`] removed when their feature is off.
fn feature_omissions(tables: &mut Tables) {
    use super::features::enabled;
    use std::collections::HashSet;
    let off = |feature: &str| !enabled(feature);
    // Executions by authenticator, and the configs they name.
    let mut authenticators = Vec::new();
    if off("passkeys") {
        authenticators.push("conditional-credential");
    }
    if off("web-authn") {
        authenticators.push("webauthn-authenticator");
    }
    if off("recovery-codes") {
        authenticators.push("auth-recovery-authn-code-form");
    }
    let mut configs: HashSet<String> = HashSet::new();
    let mut executions: HashSet<String> = HashSet::new();
    for e in tables.rows("authentication_execution") {
        if e.opt("authenticator")
            .is_some_and(|a| authenticators.contains(&a))
        {
            executions.insert(e.str("id").to_owned());
            if let Some(c) = e.opt("auth_config") {
                configs.insert(c.to_owned());
            }
        }
    }
    // Organization flows: their executions and the executions that enter them.
    let mut flows: HashSet<String> = HashSet::new();
    if off("organization") {
        for f in tables.rows("authentication_flow") {
            if matches!(
                f.opt("alias"),
                Some(
                    "Organization"
                        | "Browser - Conditional Organization"
                        | "First Broker Login - Conditional Organization"
                )
            ) {
                flows.insert(f.str("id").to_owned());
            }
        }
        for e in tables.rows("authentication_execution") {
            let inside = e.opt("flow_id").is_some_and(|f| flows.contains(f));
            let enters = e.opt("auth_flow_id").is_some_and(|f| flows.contains(f));
            if inside || enters {
                executions.insert(e.str("id").to_owned());
                if let Some(c) = e.opt("auth_config") {
                    configs.insert(c.to_owned());
                }
            }
        }
    }
    let mut scope_names = Vec::new();
    if off("organization") {
        scope_names.extend(["organization", "saml_organization"]);
    }
    if off("step-up-authentication") {
        scope_names.push("acr");
    }
    let scopes: HashSet<String> = tables
        .rows("client_scope")
        .iter()
        .filter(|s| s.opt("name").is_some_and(|n| scope_names.contains(&n)))
        .map(|s| s.str("id").to_owned())
        .collect();
    let mappers: HashSet<String> = tables
        .rows("protocol_mapper")
        .iter()
        .filter(|m| m.opt("client_scope_id").is_some_and(|s| scopes.contains(s)))
        .map(|m| m.str("id").to_owned())
        .collect();
    let mut actions = Vec::new();
    if off("update-email") {
        actions.push("UPDATE_EMAIL");
    }
    if off("recovery-codes") {
        actions.push("CONFIGURE_RECOVERY_AUTHN_CODES");
    }
    if off("web-authn") {
        actions.extend(["webauthn-register", "webauthn-register-passwordless"]);
    }
    let actions: HashSet<String> = actions.into_iter().map(str::to_owned).collect();
    let drop = |tables: &mut Tables, table: &str, column: &str, ids: &HashSet<String>| {
        if ids.is_empty() {
            return;
        }
        if let Some(t) = tables.table_mut(table) {
            let c = t.column(column);
            t.rows
                .retain(|r| !r[c].as_str().is_some_and(|v| ids.contains(v)));
        }
    };
    drop(tables, "authentication_execution", "id", &executions);
    drop(tables, "authentication_flow", "id", &flows);
    drop(
        tables,
        "authenticator_config_entry",
        "authenticator_id",
        &configs,
    );
    drop(tables, "authenticator_config", "id", &configs);
    drop(
        tables,
        "protocol_mapper_config",
        "protocol_mapper_id",
        &mappers,
    );
    drop(tables, "protocol_mapper", "id", &mappers);
    for (table, column) in [
        ("client_scope_attributes", "scope_id"),
        ("client_scope_client", "scope_id"),
        ("client_scope_role_mapping", "scope_id"),
        ("default_client_scope", "scope_id"),
        ("client_scope", "id"),
    ] {
        drop(tables, table, column, &scopes);
    }
    drop(tables, "required_action_provider", "alias", &actions);
}

/// `org.keycloak.common.util.Encode.encodePathAsIs`: RFC 3986 pchar and `/` kept, `%` encoded too; every other UTF-16
/// unit through `URLEncoder.encode` on its own (a lone surrogate comes out as `?`, `%3F`).
pub fn encode_path_as_is(s: &str) -> String {
    let mut out = String::new();
    for unit in s.encode_utf16() {
        if unit < 128 {
            let c = unit as u8 as char;
            if c.is_ascii_alphanumeric() || "-._~!$&'()*+,/;=:@".contains(c) {
                out.push(c);
            } else {
                out.push_str(&format!("%{unit:02X}"));
            }
        } else if (0xD800..0xE000).contains(&unit) {
            out.push_str("%3F");
        } else {
            let c = char::from_u32(u32::from(unit)).unwrap_or('?');
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(s: &str) -> Option<String> {
        Some(format!("resolved-{}", s.len()))
    }

    #[test]
    fn builtin_config_entries_land_on_the_builtin_scopes_mappers_only() {
        let mut tables = new_realm("b", "b-id", &resolve).unwrap();
        let userinfo = |tables: &Tables, mapper: &str| -> Vec<Option<String>> {
            let ids: Vec<String> = tables
                .rows("protocol_mapper")
                .iter()
                .filter(|m| m.str("name") == mapper)
                .map(|m| m.str("id").to_owned())
                .collect();
            ids.iter()
                .map(|id| {
                    tables
                        .rows("protocol_mapper_config")
                        .iter()
                        .find(|c| {
                            c.str("protocol_mapper_id") == id
                                && c.str("name") == "userinfo.token.claim"
                        })
                        .map(|c| c.str("value").to_owned())
                })
                .collect()
        };
        assert_eq!(userinfo(&tables, "auth_time"), [None]);
        assert_eq!(userinfo(&tables, "Client ID"), [None]);
        let added: Vec<(String, String, Value)> = ["auth_time", "groups", "Client ID", "upn"]
            .into_iter()
            .map(|m| {
                (
                    m.to_owned(),
                    "userinfo.token.claim".to_owned(),
                    Value::String("x".into()),
                )
            })
            .collect();
        builtin_config(&mut tables, &added);
        assert_eq!(userinfo(&tables, "auth_time"), [Some("x".to_owned())]);
        assert_eq!(userinfo(&tables, "groups"), [Some("x".to_owned())]);
        // `service_account`'s mappers are the realm's own; `upn` keeps its entry.
        assert_eq!(userinfo(&tables, "Client ID"), [None]);
        assert_eq!(userinfo(&tables, "upn"), [Some("true".to_owned())]);
    }

    #[test]
    fn path_encoding_follows_encode_path_as_is() {
        assert_eq!(encode_path_as_is("Swap Two"), "Swap%20Two");
        assert_eq!(encode_path_as_is("a%b\"c~*"), "a%25b%22c~*");
        assert_eq!(encode_path_as_is("é😀"), "%C3%A9%3F%3F");
    }

    #[test]
    fn urls_carry_the_encoded_name() {
        let tables = new_realm("Swap Two", "id", &resolve).unwrap();
        let uris: Vec<String> = tables
            .rows("redirect_uris")
            .iter()
            .map(|r| r.str("value").to_owned())
            .collect();
        assert!(
            uris.contains(&"/realms/Swap%20Two/account/*".to_owned()),
            "{uris:?}"
        );
        assert!(
            uris.contains(&"/admin/Swap%20Two/console/*".to_owned()),
            "{uris:?}"
        );
    }

    #[test]
    fn the_oid4vc_role_comes_first_among_the_realm_roles_once() {
        let mut tables = new_realm("vci", "vci-id", &|_| Some("ref".into())).unwrap();
        credential_offer_create_role(&mut tables);
        credential_offer_create_role(&mut tables);
        let roles = tables.rows("keycloak_role");
        let realm_roles: Vec<&str> = roles
            .iter()
            .filter(|r| r.opt("client").is_none())
            .map(|r| r.str("name"))
            .collect();
        assert_eq!(
            realm_roles,
            [
                "credential-offer-create",
                "default-roles-vci",
                "offline_access",
                "uma_authorization"
            ]
        );
        let role = roles
            .iter()
            .find(|r| r.str("name") == "credential-offer-create")
            .unwrap();
        assert_eq!(role.str("realm_id"), "vci-id");
        assert_eq!(
            role.opt("description"),
            Some("Allow credential offer creation")
        );
        assert!(
            !tables
                .rows("composite_role")
                .iter()
                .any(|c| c.str("child_role") == role.str("id"))
        );
    }

    #[test]
    fn the_natural_person_scope_is_the_first_realm_default_scope_once() {
        let mut tables = new_realm("vci", "vci-id", &|_| Some("ref".into())).unwrap();
        natural_person_scope(&mut tables);
        natural_person_scope(&mut tables);
        let scopes = tables.rows("client_scope");
        let named: Vec<_> = scopes
            .iter()
            .filter(|s| s.str("name") == NATURAL_PERSON_SCOPE)
            .collect();
        assert_eq!(named.len(), 1);
        let id = named[0].str("id").to_owned();
        assert_eq!(named[0].opt("protocol"), Some("oid4vc"));
        let defaults: Vec<(String, Value)> = tables
            .rows("default_client_scope")
            .iter()
            .map(|d| (d.str("scope_id").to_owned(), d.get("default_scope").clone()))
            .collect();
        // offline_access (optional) first, then this one, before every other default scope.
        assert_eq!(defaults[1], (id.clone(), Value::Bool(true)));
        let attributes = tables
            .rows("client_scope_attributes")
            .iter()
            .filter(|a| a.str("scope_id") == id)
            .count();
        assert_eq!(attributes, 14);
        let mappers: Vec<&str> = tables
            .rows("protocol_mapper")
            .iter()
            .filter(|m| m.opt("client_scope_id") == Some(id.as_str()))
            .map(|m| m.str("name"))
            .collect();
        assert_eq!(mappers, ["subject id", "email", "first-name", "last-name"]);
        // No client gets it.
        assert!(
            !tables
                .rows("client_scope_client")
                .iter()
                .any(|c| c.str("scope_id") == id)
        );
    }

    #[test]
    fn the_admin_realm_holds_its_own_management_client_and_admin_role() {
        let tables = new_admin_realm("m-id").unwrap();
        let clients: Vec<(String, String)> = tables
            .rows("client")
            .iter()
            .map(|c| (c.str("client_id").to_owned(), c.str("realm_id").to_owned()))
            .collect();
        assert!(
            clients.iter().all(|(_, realm)| realm == "m-id"),
            "{clients:?}"
        );
        assert!(clients.iter().any(|(c, _)| c == "master-realm"));
        assert!(!clients.iter().any(|(c, _)| c == "realm-management"));
        let realm = &tables.rows("realm")[0];
        let master_client = realm.str("master_admin_client").to_owned();
        assert!(
            tables
                .rows("client")
                .iter()
                .any(|c| c.str("id") == master_client && c.str("client_id") == "master-realm")
        );
        let roles = tables.rows("keycloak_role");
        let realm_roles: Vec<&str> = roles
            .iter()
            .filter(|r| r.opt("client").is_none())
            .map(|r| r.str("name"))
            .collect();
        assert_eq!(
            &realm_roles[..3],
            ["default-roles-master", "admin", "create-realm"]
        );
        let admin = roles
            .iter()
            .find(|r| r.str("name") == "admin")
            .unwrap()
            .str("id")
            .to_owned();
        let children: Vec<String> = tables
            .rows("composite_role")
            .iter()
            .filter(|c| c.str("composite") == admin)
            .map(|c| c.str("child_role").to_owned())
            .collect();
        // create-realm and the 17 admin roles plus impersonation of `master-realm`.
        assert_eq!(children.len(), 19);
        let text =
            serde_json::to_string(&tables.0.iter().map(|t| &t.rows).collect::<Vec<_>>()).unwrap();
        assert!(!text.contains("{{realm"));
    }

    #[test]
    fn replay_names_the_realm_remaps_ids_and_resolves_references() {
        let tables = new_realm("My-Realm", "my-id", &resolve).unwrap();
        let realm = &tables.rows("realm")[0];
        assert_eq!(realm.str("id"), "my-id");
        assert_eq!(realm.str("name"), "My-Realm");
        let text =
            serde_json::to_string(&tables.0.iter().map(|t| &t.rows).collect::<Vec<_>>()).unwrap();
        let template = golden()["name"].as_str().unwrap();
        assert!(!text.contains(template));
        assert!(!text.contains(&template.to_lowercase()));
        assert!(!text.contains("{{"));
        assert!(text.contains("default-roles-my-realm"));
        assert!(
            tables
                .rows("keycloak_role")
                .iter()
                .filter(|r| r.opt("client").is_none())
                .any(|r| r.str("realm_id") == "my-id")
        );
        // Two replays share no generated id.
        let again = new_realm("Other", "other-id", &resolve).unwrap();
        let ids = |t: &Tables| -> Vec<String> {
            t.rows("client")
                .iter()
                .map(|c| c.str("id").to_owned())
                .collect()
        };
        assert!(ids(&tables).iter().all(|i| !ids(&again).contains(i)));
    }
}
