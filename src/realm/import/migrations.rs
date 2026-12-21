//! `StoreMigrateRepresentationEvent` for a representation with `keycloakVersion`: `DefaultMigrationManager.migrate(realm,
//! rep, skipUserDependent)` runs `migrateImport` of every migration newer than that version on the imported realm, in
//! order; one that throws is logged (`Failed to migrate json representation for version: X`) and the next runs, with
//! what it changed before throwing kept. [`legacy`] holds `MigrateTo1_2_0` .. `MigrateTo9_0_0`; `MigrateTo9_0_4`,
//! `12_0_0` and `14_0_0` change nothing on import.
//!
//! The client scopes the migrations add when missing (`roles`, `web-origins`, `microprofile-jwt`, `acr`, `basic`,
//! `service_account`) are created as `OIDCLoginProtocolFactory` creates them, which is how the new-realm template
//! recorded them: [`Snapshot`] keeps the template's rows of those scopes from before the import replaced them.

mod legacy;

use serde_json::{Value, json};

use super::{field, remove_rows, set_realm_attribute, text};
use crate::realm::rows::Staging;

/// `ModelVersion`: major.minor.micro, a `-` suffix dropped, a fourth dotted part kept as qualifier (`redhat*` none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelVersion {
    parts: (u32, u32, u32),
    qualifier: Option<String>,
}

impl ModelVersion {
    /// `new ModelVersion(version)`: a part that is not a number is logged (`failed to parse version: ...`) and it and
    /// the parts after it stay zero.
    pub fn parse(version: &str) -> ModelVersion {
        Self::parse_with(version, true)
    }

    fn parse_with(version: &str, log: bool) -> ModelVersion {
        let version = version.split('-').next().unwrap_or_default();
        // `String.split("\\.")`: trailing empty parts are dropped.
        let mut split: Vec<&str> = version.split('.').collect();
        while split.len() > 1 && split.last() == Some(&"") {
            split.pop();
        }
        let mut n = [0u32; 3];
        let mut qualifier = None;
        for (i, p) in split.iter().enumerate().take(4) {
            if i == 3 {
                qualifier = (!p.starts_with("redhat")).then(|| (*p).to_owned());
                break;
            }
            // `Integer.parseInt`: an optional sign, decimal digits, within `int`.
            match p.parse::<i32>() {
                Ok(v) => n[i] = v as u32,
                Err(_) => {
                    if log {
                        crate::admin::warn(&format!("failed to parse version: {version}"));
                    }
                    break;
                }
            }
        }
        ModelVersion {
            parts: (n[0], n[1], n[2]),
            qualifier,
        }
    }

    const fn of(major: u32, minor: u32, micro: u32) -> ModelVersion {
        ModelVersion {
            parts: (major, minor, micro),
            qualifier: None,
        }
    }

    fn signed(&self) -> (i32, i32, i32) {
        (
            self.parts.0 as i32,
            self.parts.1 as i32,
            self.parts.2 as i32,
        )
    }

    /// `ModelVersion.lessThan`.
    pub fn less_than(&self, other: &ModelVersion) -> bool {
        if self.signed() != other.signed() {
            return self.signed() < other.signed();
        }
        match (&self.qualifier, &other.qualifier) {
            (None, _) => false,
            (Some(a), Some(b)) if a == b => false,
            (Some(_), None) => true,
            // `String.compareTo`: UTF-16 code units.
            (Some(a), Some(b)) => a.encode_utf16().lt(b.encode_utf16()),
        }
    }
}

impl std::fmt::Display for ModelVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (a, b, c) = self.signed();
        write!(f, "{a}.{b}.{c}")
    }
}

/// `DefaultMigrationManager.convertRHSSOVersionToKeycloakVersion`: an RH-SSO `7.<n>.<m>.GA` version as the Keycloak
/// version it was built on, a bare number `N` (a CD release) as `N.0.0`.
fn convert_rhsso(version: &str) -> Option<ModelVersion> {
    const RHSSO: [(&str, (u32, u32, u32)); 5] = [
        ("0", (1, 9, 8)),
        ("1", (2, 5, 5)),
        ("2", (3, 4, 3)),
        ("3", (4, 8, 3)),
        ("4", (9, 0, 3)),
    ];
    // `Matcher.find` of `^7\\.<n>\\.\\d+\\.GA$`.
    if let Some(rest) = version.strip_prefix("7.")
        && let Some((minor, tail)) = rest.split_once('.')
        && let Some(micro) = tail.strip_suffix(".GA")
        && !micro.is_empty()
        && micro.chars().all(|c| c.is_ascii_digit())
        && let Some((_, (a, b, c))) = RHSSO.iter().find(|(m, _)| *m == minor)
    {
        return Some(ModelVersion::of(*a, *b, *c));
    }
    // `^[0-9]*$`, then `Integer.parseInt` (the empty string or one beyond `int` throws).
    if version.chars().all(|c| c.is_ascii_digit()) {
        return version
            .parse::<i32>()
            .ok()
            .map(|n| ModelVersion::of(n as u32, 0, 0));
    }
    None
}

/// The representation's version (`getModelVersionFromRep`), `None` without `keycloakVersion`.
fn version(rep: &Value) -> Option<ModelVersion> {
    let v = text(field(rep, "keycloakVersion"))?;
    Some(convert_rhsso(&v).unwrap_or_else(|| ModelVersion::parse(&v)))
}

/// `getModelVersionFromRep(rep)` is not null and less than `major.minor.micro`.
pub fn older_than(rep: &Value, major: u32, minor: u32, micro: u32) -> bool {
    version(rep).is_some_and(|v| v.less_than(&ModelVersion::of(major, minor, micro)))
}

/// One template client scope: its row, attributes and mappers (each with its configuration), as column/value pairs.
#[derive(Debug, Clone, Default)]
struct TemplateScope {
    row: Vec<(String, Value)>,
    attributes: Vec<Vec<(String, Value)>>,
    mappers: Vec<(Vec<(String, Value)>, Vec<Vec<(String, Value)>>)>,
}

/// The template's client scopes a migration adds when missing.
#[derive(Debug, Clone, Default)]
pub struct Snapshot(Vec<(String, TemplateScope)>);

impl Snapshot {
    /// The template mapper `id` came from an `OIDCLoginProtocolFactory` builtin (its scope is one the factory fills with
    /// builtins), so it shares the builtin's config map ([`crate::realm::template::mutate_builtin`]).
    pub fn builtin_mapper(&self, id: &str) -> bool {
        self.0.iter().any(|(name, scope)| {
            crate::realm::template::BUILTIN_MAPPER_SCOPES.contains(&name.as_str())
                && scope
                    .mappers
                    .iter()
                    .any(|(row, _)| row.iter().any(|(k, v)| k == "id" && v.as_str() == Some(id)))
        })
    }
}

fn pairs(st: &Staging, table: &str, index: usize) -> Vec<(String, Value)> {
    let t = st.tables.table(table).expect("table");
    t.columns
        .iter()
        .cloned()
        .zip(t.rows[index].iter().cloned())
        .collect()
}

fn indexes(st: &Staging, table: &str, matches: impl Fn(&crate::realm::Row) -> bool) -> Vec<usize> {
    st.rows(table)
        .iter()
        .enumerate()
        .filter(|(_, r)| matches(r))
        .map(|(i, _)| i)
        .collect()
}

/// Takes the template's scopes before the import changes them.
pub fn snapshot(st: &Staging, realm_id: &str) -> Snapshot {
    let mut out = Vec::new();
    for name in [
        "roles",
        "web-origins",
        "microprofile-jwt",
        "acr",
        "basic",
        "service_account",
    ] {
        let Some(i) = st.position("client_scope", |r| {
            r.str("realm_id") == realm_id && r.str("name") == name
        }) else {
            continue;
        };
        let id = st.rows("client_scope")[i].str("id").to_owned();
        let attributes = indexes(st, "client_scope_attributes", |r| r.str("scope_id") == id)
            .into_iter()
            .map(|j| pairs(st, "client_scope_attributes", j))
            .collect();
        let mappers = indexes(st, "protocol_mapper", |r| {
            r.opt("client_scope_id") == Some(id.as_str())
        })
        .into_iter()
        .map(|j| {
            let mapper = pairs(st, "protocol_mapper", j);
            let mapper_id = st.rows("protocol_mapper")[j].str("id").to_owned();
            let config = indexes(st, "protocol_mapper_config", |r| {
                r.str("protocol_mapper_id") == mapper_id
            })
            .into_iter()
            .map(|k| pairs(st, "protocol_mapper_config", k))
            .collect();
            (mapper, config)
        })
        .collect();
        out.push((
            name.to_owned(),
            TemplateScope {
                row: pairs(st, "client_scope", i),
                attributes,
                mappers,
            },
        ));
    }
    Snapshot(out)
}

fn intern(name: &str) -> &'static str {
    // The schema's column names are a bounded set; `Staging` interns them the same way.
    static NAMES: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());
    let mut names = NAMES.lock().unwrap();
    if let Some(n) = names.iter().find(|n| **n == name) {
        return n;
    }
    let n: &'static str = Box::leak(name.to_owned().into_boxed_str());
    names.push(n);
    n
}

fn insert_pairs(st: &mut Staging, table: &'static str, row: Vec<(String, Value)>) {
    st.insert(
        table,
        row.into_iter().map(|(k, v)| (intern(&k), v)).collect(),
    );
}

/// `KeycloakModelUtils.getClientScopeByName` (which also finds a client of that `clientId`).
fn scope_or_client_exists(st: &Staging, realm_id: &str, name: &str) -> bool {
    st.find("client_scope", &[("realm_id", realm_id), ("name", name)])
        .is_some()
        || super::roles::client_by_client_id(st, realm_id, name).is_some()
}

/// The template's scope `name` re-created with fresh ids (`addAcrClientScope`, `addBasicClientScope`,
/// `addServiceAccountClientScope`); `realm_default`: `addDefaultClientScope(scope, true)`. Returns the scope's id.
fn add_template_scope(
    st: &mut Staging,
    realm_id: &str,
    snapshot: &Snapshot,
    name: &str,
    realm_default: Option<bool>,
) -> Option<String> {
    let (_, scope) = snapshot.0.iter().find(|(n, _)| n == name)?;
    let id = crate::crypto::uuid_v4();
    let with = |row: &[(String, Value)], column: &str, value: &str| -> Vec<(String, Value)> {
        row.iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    if k == column { json!(value) } else { v.clone() },
                )
            })
            .collect()
    };
    insert_pairs(
        st,
        "client_scope",
        with(&with(&scope.row, "id", &id), "realm_id", realm_id),
    );
    for (mapper, config) in &scope.mappers {
        let mapper_id = crate::crypto::uuid_v4();
        insert_pairs(
            st,
            "protocol_mapper",
            with(&with(mapper, "id", &mapper_id), "client_scope_id", &id),
        );
        for c in config {
            insert_pairs(
                st,
                "protocol_mapper_config",
                with(c, "protocol_mapper_id", &mapper_id),
            );
        }
    }
    for a in &scope.attributes {
        insert_pairs(st, "client_scope_attributes", with(a, "scope_id", &id));
    }
    if let Some(default) = realm_default {
        st.insert(
            "default_client_scope",
            vec![
                ("realm_id", json!(realm_id)),
                ("scope_id", json!(id)),
                ("default_scope", json!(default)),
            ],
        );
    }
    Some(id)
}

/// `JpaRealmProvider.addClientScopeToAllClients(realm, scope, true)`: every client of the scope's protocol that is not
/// bearer-only.
fn add_to_all_clients(st: &mut Staging, realm_id: &str, scope: &str) {
    let protocol = st
        .find("client_scope", &[("id", scope)])
        .and_then(|r| r.opt("protocol").map(str::to_owned));
    let clients: Vec<String> = st
        .rows("client")
        .iter()
        .filter(|c| {
            c.str("realm_id") == realm_id
                && c.value("bearer_only").as_bool() != Some(true)
                && c.opt("protocol") == protocol.as_deref()
        })
        .map(|c| c.str("id").to_owned())
        .collect();
    for c in clients {
        st.insert(
            "client_scope_client",
            vec![
                ("client_id", json!(c)),
                ("scope_id", json!(scope)),
                ("default_scope", json!(true)),
            ],
        );
    }
}

fn realm_index(st: &Staging, realm_id: &str) -> Option<usize> {
    st.position("realm", |r| r.str("id") == realm_id)
}

/// `RealmModel.setXxxTheme` when the current theme is one of `from`.
fn replace_theme(
    st: &mut Staging,
    realm_id: &str,
    column: &'static str,
    from: &[&str],
    to: Option<&str>,
) {
    let Some(i) = realm_index(st, realm_id) else {
        return;
    };
    if st.rows("realm")[i]
        .opt(column)
        .is_some_and(|t| from.contains(&t))
    {
        st.set("realm", i, column, to.map_or(Value::Null, |t| json!(t)));
    }
}

/// `ClientModel.setAttribute(name, value)` on a stored client (a null value removes the attribute).
fn set_client_attribute(st: &mut Staging, client: &str, name: &str, value: Option<&str>) {
    remove_rows_where(st, "client_attributes", |r| {
        r.str("client_id") == client && r.str("name") == name
    });
    if let Some(v) = value {
        st.insert(
            "client_attributes",
            vec![
                ("client_id", json!(client)),
                ("name", json!(name)),
                ("value", json!(v)),
            ],
        );
    }
}

fn remove_rows_where(
    st: &mut Staging,
    table: &'static str,
    matches: impl Fn(&crate::realm::Row) -> bool,
) {
    while let Some(i) = st.position(table, |r| matches(r)) {
        st.remove(table, i);
    }
}

/// `DefaultRequiredActions.add*Action` for an action added by a migration: only when its alias is missing.
pub(super) fn add_required_action(
    st: &mut Staging,
    realm_id: &str,
    alias: &str,
    name: &str,
    priority: i64,
) {
    if st
        .find(
            "required_action_provider",
            &[("realm_id", realm_id), ("alias", alias)],
        )
        .is_some()
    {
        return;
    }
    st.insert(
        "required_action_provider",
        vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("alias", json!(alias)),
            ("name", json!(name)),
            ("realm_id", json!(realm_id)),
            ("enabled", json!(true)),
            ("default_action", json!(false)),
            ("provider_id", json!(alias)),
            ("priority", json!(priority)),
        ],
    );
}

/// `KeycloakModelUtils.deepDeleteAuthenticationFlow`: the flow's executions (sub-flows first, then a realm
/// configuration they use), then the flow.
fn deep_delete_flow(st: &mut Staging, flow: &str) {
    let executions: Vec<(String, Option<String>, Option<String>)> = st
        .rows("authentication_execution")
        .iter()
        .filter(|r| r.opt("flow_id") == Some(flow))
        .map(|r| {
            (
                r.str("id").to_owned(),
                r.opt("auth_flow_id").map(str::to_owned),
                r.opt("auth_config").map(str::to_owned),
            )
        })
        .collect();
    for (id, sub, config) in executions {
        if let Some(sub) = sub {
            deep_delete_flow(st, &sub);
        }
        if let Some(config) = config {
            remove_rows(
                st,
                "authenticator_config_entry",
                "authenticator_id",
                &config,
            );
            remove_rows(st, "authenticator_config", "id", &config);
        }
        remove_rows(st, "authentication_execution", "id", &id);
    }
    remove_rows(st, "authentication_flow", "id", flow);
}

/// `KeycloakModelUtils.isFlowUsed` for a top-level flow: a realm binding or a client's flow binding override.
fn flow_used(st: &Staging, realm_id: &str, flow: &str) -> bool {
    let realm = st
        .rows("realm")
        .into_iter()
        .find(|r| r.str("id") == realm_id);
    let bound = realm.is_some_and(|r| {
        [
            "browser_flow",
            "registration_flow",
            "direct_grant_flow",
            "reset_credentials_flow",
            "client_auth_flow",
            "docker_auth_flow",
        ]
        .iter()
        .any(|c| r.opt(c) == Some(flow))
    });
    bound
        || st
            .find(
                "realm_attribute",
                &[
                    ("realm_id", realm_id),
                    ("name", "firstBrokerLoginFlowId"),
                    ("value", flow),
                ],
            )
            .is_some()
        || st
            .rows("authentication_flow_binding_override")
            .iter()
            .any(|r| r.opt("flow_id") == Some(flow))
}

/// A migration that threw: `migrateImport` stopped there.
#[derive(Debug, Clone, Copy)]
pub struct Failed;

/// What a migration works on.
pub struct Ctx<'a> {
    pub st: &'a mut Staging,
    pub realm_id: &'a str,
    pub rep: &'a Value,
    pub snapshot: &'a Snapshot,
}

type Step = fn(&mut Ctx) -> Result<(), Failed>;

/// `DefaultMigrationManager.migrations` that change an imported realm, in order.
const MIGRATIONS: [((u32, u32, u32), Step); 39] = [
    ((1, 2, 0), legacy::to_1_2_0),
    ((1, 3, 0), legacy::to_1_3_0),
    ((1, 4, 0), legacy::to_1_4_0),
    ((1, 5, 0), legacy::to_1_5_0),
    ((1, 6, 0), legacy::to_1_6_0),
    ((1, 7, 0), legacy::to_1_7_0),
    ((1, 8, 0), legacy::to_1_8_0),
    ((1, 9, 2), legacy::to_1_9_2),
    ((2, 1, 0), legacy::to_2_1_0),
    ((2, 2, 0), legacy::to_2_2_0),
    ((2, 3, 0), legacy::to_2_3_0),
    ((2, 5, 0), legacy::to_2_5_0),
    ((3, 0, 0), legacy::to_3_0_0),
    ((3, 1, 0), legacy::to_3_1_0),
    ((3, 2, 0), legacy::to_3_2_0),
    ((3, 4, 0), legacy::to_3_4_0),
    ((3, 4, 1), legacy::to_3_4_1),
    ((3, 4, 2), legacy::to_3_4_2),
    ((4, 0, 0), legacy::to_4_0_0),
    ((4, 2, 0), legacy::to_4_2_0),
    ((4, 6, 0), legacy::to_4_6_0),
    ((6, 0, 0), legacy::to_6_0_0),
    ((8, 0, 0), legacy::to_8_0_0),
    ((8, 0, 2), legacy::to_8_0_2),
    ((9, 0, 0), legacy::to_9_0_0),
    ((18, 0, 0), to_18_0_0),
    ((20, 0, 0), to_20_0_0),
    ((21, 0, 0), to_21_0_0),
    ((22, 0, 0), to_22_0_0),
    ((23, 0, 0), to_23_0_0),
    ((24, 0, 0), to_24_0_0),
    ((24, 0, 3), to_24_0_3),
    ((25, 0, 0), to_25_0_0),
    ((26, 0, 0), to_26_0_0),
    ((26, 1, 0), to_26_1_0),
    ((26, 2, 0), to_26_2_0),
    ((26, 3, 0), to_26_3_0),
    ((26, 4, 0), no_op),
    ((26, 4, 3), no_op),
];

/// The migrations newer than the representation's `keycloakVersion`, in order.
pub fn run(st: &mut Staging, realm_id: &str, rep: &Value, snapshot: &Snapshot) {
    let Some(stored) = version(rep) else {
        return;
    };
    let current = ModelVersion::parse(crate::storage::postgres::VERSION);
    if current.less_than(&stored) {
        crate::admin::warn(&format!(
            "Possibly incorrect state of migration during realm import. You are running server version '{current}' when importing JSON file, which was created in the newer version '{stored}'."
        ));
    }
    let mut cx = Ctx {
        st,
        realm_id,
        rep,
        snapshot,
    };
    for ((a, b, c), step) in MIGRATIONS {
        let v = ModelVersion::of(a, b, c);
        if stored.less_than(&v) && step(&mut cx).is_err() {
            crate::admin::log_error(&format!(
                "Failed to migrate json representation for version: {v}"
            ));
        }
    }
}

fn no_op(_: &mut Ctx) -> Result<(), Failed> {
    // `MigrateTo26_4_0` changes nothing on import; `MigrateTo26_4_3` adds the reset-password scope to an admin
    // permissions client imported by an older export, which the import creates at the current version with it.
    Ok(())
}

/// `MigrateTo18_0_0`: the `acr` scope (step-up authentication is on by default) for every OIDC client.
fn to_18_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    if crate::realm::features::default_enabled("step-up-authentication")
        && !scope_or_client_exists(st, realm_id, "acr")
        && let Some(id) = add_template_scope(st, realm_id, cx.snapshot, "acr", Some(true))
    {
        add_to_all_clients(st, realm_id, &id);
    }
    Ok(())
}

/// `MigrateTo20_0_0`: the account client's `view-groups` role, scope-mapped to the account console.
fn to_20_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    if let Some(account) = super::roles::client_by_client_id(st, realm_id, "account")
        && super::roles::client_role(st, &account, "view-groups").is_none()
        && let Ok(role) = super::roles::add_client_role(st, realm_id, &account, None, "view-groups")
    {
        super::roles::set_description(st, &role, Some("${role_view-groups}".into()));
        if let Some(console) = super::roles::client_by_client_id(st, realm_id, "account-console") {
            st.insert(
                "scope_mapping",
                vec![("client_id", json!(console)), ("role_id", json!(role))],
            );
        }
    }
    Ok(())
}

fn to_21_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    replace_theme(
        cx.st,
        cx.realm_id,
        "admin_theme",
        &["keycloak", "rh-sso"],
        Some("keycloak.v2"),
    );
    Ok(())
}

/// `MigrateTo22_0_0`: the `http challenge` flow removed (a flow in use fails this migration), themes and `login_theme`.
fn to_22_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let flow = super::realm_settings::flow_by_alias(st, realm_id, "http challenge");
    if flow.as_deref().is_some_and(|f| flow_used(st, realm_id, f)) {
        return Err(Failed);
    }
    if let Some(f) = flow {
        deep_delete_flow(st, &f);
    }
    replace_theme(st, realm_id, "login_theme", &["rh-sso"], None);
    replace_theme(
        st,
        realm_id,
        "account_theme",
        &["keycloak", "rh-sso", "rh-sso.v2"],
        Some("keycloak.v2"),
    );
    replace_theme(st, realm_id, "email_theme", &["rh-sso"], None);
    let clients: Vec<String> = st
        .rows("client_attributes")
        .iter()
        .filter(|a| a.str("name") == "login_theme" && a.opt("value") == Some("rh-sso"))
        .map(|a| a.str("client_id").to_owned())
        .collect();
    for c in clients {
        set_client_attribute(st, &c, "login_theme", None);
    }
    Ok(())
}

/// `MigrateTo23_0_0`: (the pieces of a legacy user profile component are not imported) and the
/// `registration-profile-action` executions of form flows.
fn to_23_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let forms: Vec<String> = st
        .rows("authentication_flow")
        .iter()
        .filter(|f| f.str("realm_id") == realm_id && f.opt("provider_id") == Some("form-flow"))
        .map(|f| f.str("id").to_owned())
        .collect();
    merge_user_profile_pieces(st, realm_id);
    remove_rows_where(st, "authentication_execution", |e| {
        e.opt("authenticator") == Some("registration-profile-action")
            && e.opt("flow_id")
                .is_some_and(|f| forms.iter().any(|x| x == f))
    });
    Ok(())
}

/// `MigrateTo23_0_0.updateUserProfileConfig`: with `userProfileEnabled` set, the realm's user profile component
/// holds its configuration as `config-pieces-count` pieces `config-piece-<i>`; they become the one
/// `kc.user.profile.config` (a component with no pieces is removed).
fn merge_user_profile_pieces(st: &mut Staging, realm_id: &str) {
    use crate::user_profile::{COMPONENT_TYPE, CONFIG_KEY};
    const COUNT: &str = "config-pieces-count";
    const PIECE: &str = "config-piece-";
    let enabled = st
        .find(
            "realm_attribute",
            &[("realm_id", realm_id), ("name", "userProfileEnabled")],
        )
        .is_some_and(|r| {
            r.opt("value")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        });
    if !enabled {
        return;
    }
    let Some(id) = st
        .rows("component")
        .iter()
        .find(|c| c.str("realm_id") == realm_id && c.str("provider_type") == COMPONENT_TYPE)
        .map(|c| c.str("id").to_owned())
    else {
        return;
    };
    let value = |st: &Staging, name: &str| {
        st.find("component_config", &[("component_id", &id), ("name", name)])
            .and_then(|r| r.opt("value").map(str::to_owned))
    };
    let count = value(st, COUNT)
        .and_then(|v| v.trim().parse::<i32>().ok())
        .unwrap_or(0);
    if count < 1 {
        remove_rows_where(st, "component_config", |r| r.str("component_id") == id);
        remove_rows_where(st, "component", |r| r.str("id") == id);
        return;
    }
    let configuration: String = (0..count)
        .filter_map(|i| value(st, &format!("{PIECE}{i}")))
        .collect();
    remove_rows_where(st, "component_config", |r| {
        r.str("component_id") == id && (r.str("name") == COUNT || r.str("name").starts_with(PIECE))
    });
    st.insert(
        "component_config",
        vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("component_id", json!(id)),
            ("name", json!(CONFIG_KEY)),
            ("value", json!(configuration)),
        ],
    );
}

/// `MigrateTo24_0_0`: the declarative user profile with unmanaged attributes enabled (unless `userProfileEnabled`),
/// LDAP truststore setting, the HS512 secret provider, the first broker login flow binding.
fn to_24_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    let enabled = st
        .find(
            "realm_attribute",
            &[("realm_id", realm_id), ("name", "userProfileEnabled")],
        )
        .is_some_and(|r| {
            r.opt("value")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        });
    remove_rows_where(st, "realm_attribute", |r| {
        r.str("realm_id") == realm_id && r.str("name") == "userProfileEnabled"
    });
    if !enabled {
        user_profile_unmanaged_enabled(st, realm_id);
    }
    let ldap: Vec<String> = st
        .rows("component")
        .iter()
        .filter(|c| {
            c.str("realm_id") == realm_id
                && c.str("provider_type") == "org.keycloak.storage.UserStorageProvider"
        })
        .map(|c| c.str("id").to_owned())
        .collect();
    for c in ldap {
        if let Some(i) = st.position("component_config", |r| {
            r.str("component_id") == c
                && r.str("name") == "useTruststoreSpi"
                && r.opt("value") == Some("ldapsOnly")
        }) {
            st.set("component_config", i, "value", json!("always"));
        }
    }
    generated_key_provider(
        st,
        realm_id,
        "hmac-generated",
        "hmac-generated-hs512",
        Some("HS512"),
    );
    if let Some(f) = super::realm_settings::flow_by_alias(st, realm_id, "first broker login") {
        set_realm_attribute(st, realm_id, "firstBrokerLoginFlowId", &f);
    }
    Ok(())
}

fn to_24_0_3(cx: &mut Ctx) -> Result<(), Failed> {
    add_required_action(
        cx.st,
        cx.realm_id,
        "delete_credential",
        "Delete Credential",
        110,
    );
    Ok(())
}

/// `MigrateTo25_0_0`: the `basic` scope for every OIDC client.
fn to_25_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    if scope_or_client_exists(st, realm_id, "basic") {
        let realm = text(field(cx.rep, "realm")).unwrap_or_default();
        crate::admin::warn(&format!(
            "Client scope 'basic' already exists in the realm '{realm}'. Please migrate this realm manually if you need basic claims in your tokens."
        ));
    } else if let Some(id) = add_template_scope(st, realm_id, cx.snapshot, "basic", Some(true)) {
        add_to_all_clients(st, realm_id, &id);
    }
    Ok(())
}

/// `MigrateTo26_0_0`: the admin console and admin CLI get full scope and lightweight access tokens.
fn to_26_0_0(cx: &mut Ctx) -> Result<(), Failed> {
    let (st, realm_id) = (&mut *cx.st, cx.realm_id);
    for client_id in ["security-admin-console", "admin-cli"] {
        if let Some(c) = super::roles::client_by_client_id(st, realm_id, client_id) {
            if let Some(i) = st.position("client", |r| r.str("id") == c) {
                st.set("client", i, "full_scope_allowed", json!(true));
            }
            set_client_attribute(
                st,
                &c,
                "client.use.lightweight.access.token.enabled",
                Some("true"),
            );
        }
    }
    Ok(())
}

/// `MigrateTo26_1_0`: the `service_account` scope (not a realm default).
fn to_26_1_0(cx: &mut Ctx) -> Result<(), Failed> {
    if !scope_or_client_exists(cx.st, cx.realm_id, "service_account") {
        add_template_scope(cx.st, cx.realm_id, cx.snapshot, "service_account", None);
    }
    Ok(())
}

/// `MigrateTo26_2_0` removes `xXSSProtection` from the headers it passes to `RealmAdapter.setBrowserSecurityHeaders`,
/// which only sets the headers it is given: the stored attribute stays.
fn to_26_2_0(_: &mut Ctx) -> Result<(), Failed> {
    Ok(())
}

fn to_26_3_0(cx: &mut Ctx) -> Result<(), Failed> {
    add_required_action(
        cx.st,
        cx.realm_id,
        "idp_link",
        "Linking Identity Provider",
        120,
    );
    Ok(())
}

/// `OIDCLoginProtocolFactory.add<Name>ClientScope` for a migration: the existing scope of that name, else the
/// template's, as a realm default (`Some(true)`) or optional (`Some(false)`) scope. A client of that `clientId`
/// (`getClientScopeByName` finds it too) is no scope to attach: `None`.
fn template_scope_or_existing(
    cx: &mut Ctx,
    name: &str,
    realm_default: Option<bool>,
) -> Option<String> {
    if let Some((id, _)) = super::clients::client_scope_by_name(cx.st, cx.realm_id, name) {
        return Some(id);
    }
    if super::roles::client_by_client_id(cx.st, cx.realm_id, name).is_some() {
        return None;
    }
    add_template_scope(cx.st, cx.realm_id, cx.snapshot, name, realm_default)
}

/// `DeclarativeUserProfileProvider.setConfiguration` of the default configuration with `unmanagedAttributePolicy`
/// `ENABLED`: the realm's `declarative-user-profile` component.
fn user_profile_unmanaged_enabled(st: &mut Staging, realm_id: &str) {
    use crate::user_profile::{COMPONENT_TYPE, CONFIG_KEY, Config, PROVIDER_ID, Unmanaged};
    let mut config = Config::default_config();
    config.unmanaged = Some(Unmanaged::Enabled);
    let json = config.to_json(false);
    let existing = st
        .rows("component")
        .iter()
        .find(|c| {
            c.str("realm_id") == realm_id
                && c.opt("parent_id") == Some(realm_id)
                && c.str("provider_type") == COMPONENT_TYPE
        })
        .map(|c| c.str("id").to_owned());
    let id = match existing {
        Some(id) => {
            remove_rows(st, "component_config", "component_id", &id);
            id
        }
        None => {
            let id = crate::crypto::uuid_v4();
            st.insert(
                "component",
                vec![
                    ("id", json!(id)),
                    ("name", Value::Null),
                    ("parent_id", json!(realm_id)),
                    ("provider_id", json!(PROVIDER_ID)),
                    ("provider_type", json!(COMPONENT_TYPE)),
                    ("realm_id", json!(realm_id)),
                    ("sub_type", Value::Null),
                ],
            );
            id
        }
    };
    st.insert(
        "component_config",
        vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("component_id", json!(id)),
            ("name", json!(CONFIG_KEY)),
            ("value", json!(json)),
        ],
    );
}

/// `DefaultKeyProviders.createSecretProvider` (`hmac-generated`, `HS512`) and `createAesProvider` (`aes-generated`):
/// the provider unless the realm has one of that provider id (and algorithm), through `addComponentModel` (its secret
/// generated by `validateConfiguration`).
fn generated_key_provider(
    st: &mut Staging,
    realm_id: &str,
    provider: &str,
    name: &str,
    algorithm: Option<&str>,
) {
    const KEY_PROVIDER: &str = "org.keycloak.keys.KeyProvider";
    let exists = st.rows("component").iter().any(|c| {
        c.str("realm_id") == realm_id
            && c.opt("parent_id") == Some(realm_id)
            && c.str("provider_type") == KEY_PROVIDER
            && c.opt("provider_id") == Some(provider)
            && algorithm.is_none_or(|alg| {
                st.find(
                    "component_config",
                    &[("component_id", c.str("id")), ("name", "algorithm")],
                )
                .is_some_and(|a| a.opt("value") == Some(alg))
            })
    });
    if exists {
        return;
    }
    let mut config: crate::realm::keys::Config = vec![("priority".into(), vec!["100".into()])];
    if let Some(alg) = algorithm {
        config.push(("algorithm".into(), vec![alg.into()]));
    }
    let realm_name = st
        .find("realm", &[("id", realm_id)])
        .map(|r| r.str("name").to_owned())
        .unwrap_or_default();
    if crate::realm::keys::validate(
        provider,
        &realm_name,
        &mut config,
        crate::realm::seed::now_millis(),
    )
    .is_err()
    {
        return;
    }
    let id = crate::crypto::uuid_v4();
    st.insert(
        "component",
        vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("parent_id", json!(realm_id)),
            ("provider_id", json!(provider)),
            ("provider_type", json!(KEY_PROVIDER)),
            ("realm_id", json!(realm_id)),
            ("sub_type", Value::Null),
        ],
    );
    for (k, values) in config {
        for v in values {
            st.insert(
                "component_config",
                vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!(k)),
                    ("value", json!(v)),
                ],
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_model_version_does() {
        let v = ModelVersion::parse;
        assert!(v("9.0.0-SNAPSHOT").less_than(&v("9.0.4")));
        assert!(!v("9.0.0-SNAPSHOT").less_than(&v("9.0.0")));
        assert!(v("26.4.2").less_than(&v("26.4.3")));
        assert!(!v("26.5.3").less_than(&v("26.4.3")));
        assert!(v("26.4.3.a").less_than(&v("26.4.3")));
        assert!(!v("2.5.5.Final").less_than(&v("2.5.0")));
        assert!(v("2.5.5.Final").less_than(&v("3.0.0")));
        // A part that is not a number stays zero, with the parts after it.
        assert_eq!(v("x.y"), ModelVersion::of(0, 0, 0));
        assert_eq!(v("4.x.2"), ModelVersion::of(4, 0, 0));
        assert_eq!(v("1."), ModelVersion::of(1, 0, 0));
    }

    #[test]
    fn rh_sso_and_bare_versions_convert_as_keycloak_does() {
        let rep = |v: &str| json!({ "keycloakVersion": v });
        assert_eq!(version(&rep("7.0.0.GA")), Some(ModelVersion::of(1, 9, 8)));
        assert_eq!(version(&rep("7.2.5.GA")), Some(ModelVersion::of(3, 4, 3)));
        assert_eq!(version(&rep("7.4.10.GA")), Some(ModelVersion::of(9, 0, 3)));
        assert_eq!(version(&rep("6")), Some(ModelVersion::of(6, 0, 0)));
        assert_eq!(version(&rep("8.0.2")), Some(ModelVersion::parse("8.0.2")));
        assert_eq!(version(&json!({})), None);
        assert!(older_than(&rep("26.3.0"), 26, 4, 0));
        assert!(!older_than(&json!({}), 26, 4, 0));
    }
}
