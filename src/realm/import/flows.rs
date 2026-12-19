//! `DefaultExportImportManager.importAuthenticationFlows` and the required actions of `importRealm`, on the new
//! realm's template rows (which hold what `DefaultAuthenticationFlows.migrateFlows` and `DefaultRequiredActions
//! .addActions` write for a representation without them).
//!
//! - `authenticatorConfig`: each config is added (its id kept), next to the template's.
//! - `authenticationFlows`: the representation's flows (ids kept) and executions replace the template's; then
//!   `migrateFlows` adds back each default top-level flow whose alias is missing, as the template's tree of that flow
//!   (sub-flows, executions, the configs they reference).
//! - `requiredActions`: the representation's actions replace the template's, then `addDeleteAccountAction`.
//!
//! The admin resources write the same tables (`admin::authentication`), but from their loaded models as
//! `store::Write`s; the import stages rows, so the writers here are its own.

use serde_json::{Value, json};

use super::{Failure, boolean, field, int, string_map, text};
use crate::realm::rows::Staging;

/// `DefaultAuthenticationFlows.migrateFlows`: the top-level aliases it creates when missing, in its order.
const DEFAULT_FLOWS: [&str; 8] = [
    "browser",
    "direct grant",
    "registration",
    "reset credentials",
    "clients",
    "first broker login",
    "saml ecp",
    "docker auth",
];

/// `AuthenticationExecutionModel.Requirement`, stored by ordinal.
fn requirement(name: &str) -> Option<i64> {
    ["REQUIRED", "CONDITIONAL", "ALTERNATIVE", "DISABLED"]
        .iter()
        .position(|r| *r == name)
        .map(|i| i as i64)
}

/// `Requirement.REQUIRED`'s ordinal.
const REQUIRED: i64 = 0;
/// `Requirement.CONDITIONAL`'s ordinal.
const CONDITIONAL: i64 = 1;

/// `MigrateTo8_0_0.migrateOptionalAuthenticationExecution(realm, parentFlow, execution, false)` for an imported
/// `OPTIONAL` execution: a conditional sub-flow `<parent alias> - <authenticator> - Conditional` at the execution's
/// priority, holding `conditional-user-configured` (REQUIRED, 10); returns the sub-flow, where the execution goes as
/// REQUIRED at 20.
fn optional_subflow(
    st: &mut Staging,
    realm_id: &str,
    parent: &str,
    authenticator: Option<&str>,
    priority: i32,
) -> String {
    let (alias, built_in) = st
        .find("authentication_flow", &[("id", parent)])
        .map(|r| {
            (
                r.opt("alias").unwrap_or("null").to_owned(),
                r.value("built_in").as_bool().unwrap_or(false),
            )
        })
        .unwrap_or_else(|| ("null".into(), false));
    let authenticator = authenticator.unwrap_or("null");
    let sub = crate::crypto::uuid_v4();
    st.insert(
        "authentication_flow",
        vec![
            ("id", json!(sub)),
            (
                "alias",
                json!(format!("{alias} - {authenticator} - Conditional")),
            ),
            (
                "description",
                json!(format!(
                    "Flow to determine if the {authenticator} authenticator should be used or not."
                )),
            ),
            ("realm_id", json!(realm_id)),
            ("provider_id", json!("basic-flow")),
            ("top_level", json!(false)),
            ("built_in", json!(built_in)),
        ],
    );
    for (flow, authenticator, requirement, priority, authenticator_flow, sub_flow) in [
        (
            parent,
            None,
            CONDITIONAL,
            priority,
            true,
            Some(sub.as_str()),
        ),
        (
            sub.as_str(),
            Some("conditional-user-configured"),
            REQUIRED,
            10,
            false,
            None,
        ),
    ] {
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
                ("authenticator_flow", json!(authenticator_flow)),
                ("auth_flow_id", sub_flow.map_or(Value::Null, |f| json!(f))),
                ("auth_config", Value::Null),
            ],
        );
    }
    sub
}

/// Every row of `table` matching `pred`, as (columns, values) pairs, removed from the staging.
fn take(
    st: &mut Staging,
    table: &'static str,
    pred: impl Fn(&crate::realm::Row) -> bool,
) -> Vec<Vec<(String, Value)>> {
    let mut out = Vec::new();
    while let Some(i) = st.position(table, &pred) {
        if let Some(t) = st.tables.table(table) {
            out.push(
                t.columns
                    .iter()
                    .cloned()
                    .zip(t.rows[i].iter().cloned())
                    .collect(),
            );
        }
        st.remove(table, i);
    }
    out
}

/// `RepresentationToModel.removeEmptyString` over a config map.
fn config_entries(v: Option<&Value>) -> Vec<(String, String)> {
    string_map(v)
        .into_iter()
        .filter_map(|(k, v)| v.filter(|v| !v.is_empty()).map(|v| (k, v)))
        .collect()
}

fn add_config(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    let Some(alias) = text(field(rep, "alias")) else {
        return Err(Failure::Server(
            "Provided realm contains authenticator config with null alias. It should be resolved by adding alias to the authenticator config before exporting the realm."
                .into(),
        ));
    };
    let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    st.insert(
        "authenticator_config",
        vec![
            ("id", json!(id)),
            ("alias", json!(alias)),
            ("realm_id", json!(realm_id)),
        ],
    );
    for (name, value) in config_entries(field(rep, "config")) {
        st.insert(
            "authenticator_config_entry",
            vec![
                ("authenticator_id", json!(id)),
                ("value", json!(value)),
                ("name", json!(name)),
            ],
        );
    }
    Ok(())
}

/// A flow's id by alias, top-level or not (`RealmModel.getFlowByAlias`).
fn flow_by_alias(st: &Staging, realm_id: &str, alias: &str) -> Option<String> {
    super::realm_settings::flow_by_alias(st, realm_id, alias)
}

/// The template's rows of one default flow tree: flows, executions, and the configs its executions reference.
#[derive(Default)]
struct Tree {
    flows: Vec<Vec<(String, Value)>>,
    executions: Vec<Vec<(String, Value)>>,
    configs: Vec<Vec<(String, Value)>>,
    entries: Vec<Vec<(String, Value)>>,
}

fn get<'a>(row: &'a [(String, Value)], column: &str) -> Option<&'a str> {
    row.iter()
        .find(|(c, _)| c == column)
        .and_then(|(_, v)| v.as_str())
}

/// Removes the template's flows, executions and authenticator configs; returns each default top-level flow's tree.
fn take_template(st: &mut Staging, realm_id: &str) -> Vec<(String, Tree)> {
    let flows = take(st, "authentication_flow", |r| r.str("realm_id") == realm_id);
    let executions = take(st, "authentication_execution", |r| {
        r.str("realm_id") == realm_id
    });
    let configs = take(st, "authenticator_config", |r| {
        r.str("realm_id") == realm_id
    });
    let config_ids: Vec<String> = configs
        .iter()
        .filter_map(|c| get(c, "id").map(str::to_owned))
        .collect();
    let entries = take(st, "authenticator_config_entry", |r| {
        config_ids.iter().any(|c| c == r.str("authenticator_id"))
    });
    let mut trees = Vec::new();
    for alias in DEFAULT_FLOWS {
        let Some(top) = flows.iter().find(|f| {
            get(f, "alias") == Some(alias)
                && f.iter().any(|(c, v)| c == "top_level" && v == &json!(true))
        }) else {
            continue;
        };
        let mut tree = Tree::default();
        let mut pending = vec![get(top, "id").unwrap_or_default().to_owned()];
        while let Some(id) = pending.pop() {
            if let Some(f) = flows.iter().find(|f| get(f, "id") == Some(&id)) {
                tree.flows.push(f.clone());
            }
            for e in executions.iter().filter(|e| get(e, "flow_id") == Some(&id)) {
                tree.executions.push(e.clone());
                if let Some(sub) = get(e, "auth_flow_id") {
                    pending.push(sub.to_owned());
                }
                if let Some(cfg) = get(e, "auth_config")
                    && let Some(c) = configs.iter().find(|c| get(c, "id") == Some(cfg))
                {
                    tree.configs.push(c.clone());
                    tree.entries.extend(
                        entries
                            .iter()
                            .filter(|x| get(x, "authenticator_id") == Some(cfg))
                            .cloned(),
                    );
                }
            }
        }
        trees.push((alias.to_owned(), tree));
    }
    trees
}

fn insert_pairs(st: &mut Staging, table: &'static str, row: Vec<(String, Value)>) {
    let values = row.into_iter().map(|(c, v)| (intern(&c), v)).collect();
    st.insert(table, values);
}

/// The template's column names are the schema's; [`Staging::insert`] wants them `'static`.
fn intern(name: &str) -> &'static str {
    const COLUMNS: [&str; 16] = [
        "id",
        "alias",
        "description",
        "realm_id",
        "provider_id",
        "top_level",
        "built_in",
        "authenticator",
        "flow_id",
        "requirement",
        "priority",
        "authenticator_flow",
        "auth_flow_id",
        "auth_config",
        "authenticator_id",
        "value",
    ];
    COLUMNS
        .iter()
        .find(|c| **c == name)
        .copied()
        .unwrap_or(if name == "name" { "name" } else { "" })
}

/// `importAuthenticationFlows` up to the flow bindings (`realm_settings::flow_bindings` sets those, defaults by alias).
pub fn import_flows(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    let flows = field(rep, "authenticationFlows").and_then(Value::as_array);
    let trees = if flows.is_some() {
        take_template(st, realm_id)
    } else {
        Vec::new()
    };
    for c in field(rep, "authenticatorConfig")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        add_config(st, realm_id, c)?;
    }
    let Some(flows) = flows else {
        return Ok(());
    };
    for f in flows {
        let id = text(field(f, "id")).unwrap_or_else(crate::crypto::uuid_v4);
        st.insert(
            "authentication_flow",
            vec![
                ("id", json!(id)),
                (
                    "alias",
                    text(field(f, "alias")).map_or(Value::Null, Value::String),
                ),
                (
                    "description",
                    text(field(f, "description")).map_or(Value::Null, Value::String),
                ),
                ("realm_id", json!(realm_id)),
                (
                    "provider_id",
                    text(field(f, "providerId")).map_or(Value::Null, Value::String),
                ),
                (
                    "top_level",
                    json!(boolean(field(f, "topLevel")).unwrap_or(false)),
                ),
                (
                    "built_in",
                    json!(boolean(field(f, "builtIn")).unwrap_or(false)),
                ),
            ],
        );
    }
    let npe = |what: &str| Failure::Server(format!("NullPointerException: {what}"));
    for f in flows {
        // `newRealm.getFlowByAlias(flowRep.getAlias())`: the first flow with that alias.
        let alias = text(field(f, "alias")).unwrap_or_default();
        let parent = flow_by_alias(st, realm_id, &alias).ok_or_else(|| npe("flow by alias"))?;
        let Some(executions) = field(f, "authenticationExecutions").and_then(Value::as_array)
        else {
            return Err(npe("authenticationExecutions"));
        };
        for e in executions {
            let config = match text(field(e, "authenticatorConfig")) {
                Some(a) => Some(
                    st.find(
                        "authenticator_config",
                        &[("realm_id", realm_id), ("alias", &a)],
                    )
                    .map(|r| r.str("id").to_owned())
                    .ok_or_else(|| npe("authenticator config by alias"))?,
                ),
                None => None,
            };
            let sub = match text(field(e, "flowAlias")) {
                Some(a) => {
                    Some(flow_by_alias(st, realm_id, &a).ok_or_else(|| npe("flow by alias"))?)
                }
                None => None,
            };
            let req = text(field(e, "requirement")).ok_or_else(|| npe("requirement"))?;
            let priority = int(field(e, "priority")).map_or(0, |n| n as i32);
            let authenticator = text(field(e, "authenticator"));
            let (flow, req, priority) = match requirement(&req) {
                Some(req) => (parent.clone(), req, priority),
                // `OPTIONAL` (before 8.0.0) goes through `MigrateTo8_0_0.migrateOptionalAuthenticationExecution`.
                None if req == "OPTIONAL" => {
                    let sub =
                        optional_subflow(st, realm_id, &parent, authenticator.as_deref(), priority);
                    (sub, REQUIRED, 20)
                }
                // Anything else leaves the parent unset (`em.find(null)`).
                None => {
                    return Err(Failure::Server(format!(
                        "No enum constant AuthenticationExecutionModel.Requirement.{req}"
                    )));
                }
            };
            let authenticator_flow = boolean(field(e, "authenticatorFlow"))
                .or_else(|| boolean(field(e, "autheticatorFlow")))
                .unwrap_or(false);
            st.insert(
                "authentication_execution",
                vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    (
                        "authenticator",
                        authenticator.map_or(Value::Null, Value::String),
                    ),
                    ("realm_id", json!(realm_id)),
                    ("flow_id", json!(flow)),
                    ("requirement", json!(req)),
                    ("priority", json!(priority)),
                    ("authenticator_flow", json!(authenticator_flow)),
                    ("auth_flow_id", sub.map_or(Value::Null, Value::String)),
                    ("auth_config", config.map_or(Value::Null, Value::String)),
                ],
            );
        }
    }
    // `migrateFlows`: the default flows the representation lacks.
    for (alias, tree) in trees {
        if flow_by_alias(st, realm_id, &alias).is_some() {
            continue;
        }
        for r in tree.flows {
            insert_pairs(st, "authentication_flow", r);
        }
        for r in tree.configs {
            insert_pairs(st, "authenticator_config", r);
        }
        for r in tree.entries {
            insert_pairs(st, "authenticator_config_entry", r);
        }
        for r in tree.executions {
            insert_pairs(st, "authentication_execution", r);
        }
    }
    Ok(())
}

/// `DefaultRequiredActions.getDefaultRequiredActionCaseInsensitively`.
fn default_case(id: Option<String>) -> Option<String> {
    const ACTIONS: [&str; 8] = [
        "VERIFY_EMAIL",
        "UPDATE_PROFILE",
        "CONFIGURE_TOTP",
        "CONFIGURE_RECOVERY_AUTHN_CODES",
        "UPDATE_PASSWORD",
        "TERMS_AND_CONDITIONS",
        "VERIFY_PROFILE",
        "UPDATE_EMAIL",
    ];
    id.map(|id| {
        let upper = id.to_uppercase();
        if ACTIONS.contains(&upper.as_str()) {
            upper
        } else {
            id
        }
    })
}

fn add_required_action(
    st: &mut Staging,
    realm_id: &str,
    alias: Option<String>,
    name: Option<String>,
    provider: Option<String>,
    flags: (bool, bool, i64),
    config: Vec<(String, String)>,
) -> Result<(), Failure> {
    // `getRequiredActionProviderByAlias(null)` finds nothing.
    if let Some(a) = &alias
        && st
            .find(
                "required_action_provider",
                &[("realm_id", realm_id), ("alias", a)],
            )
            .is_some()
    {
        return Err(Failure::Conflict(Some(
            "A Required Action Provider with given alias already exists.".into(),
        )));
    }
    let id = crate::crypto::uuid_v4();
    let (enabled, default_action, priority) = flags;
    st.insert(
        "required_action_provider",
        vec![
            ("id", json!(id)),
            ("alias", alias.map_or(Value::Null, Value::String)),
            ("name", name.map_or(Value::Null, Value::String)),
            ("realm_id", json!(realm_id)),
            ("enabled", json!(enabled)),
            ("default_action", json!(default_action)),
            ("provider_id", provider.map_or(Value::Null, Value::String)),
            ("priority", json!(priority)),
        ],
    );
    for (k, v) in config {
        st.insert(
            "required_action_config",
            vec![
                ("required_action_id", json!(id)),
                ("value", json!(v)),
                ("name", json!(k)),
            ],
        );
    }
    Ok(())
}

/// `importRealm`'s required actions: the representation's (then `addDeleteAccountAction`) instead of the defaults.
pub fn import_required_actions(
    st: &mut Staging,
    realm_id: &str,
    rep: &Value,
) -> Result<(), Failure> {
    let Some(actions) = field(rep, "requiredActions").and_then(Value::as_array) else {
        return Ok(());
    };
    let old: Vec<String> = st
        .rows("required_action_provider")
        .iter()
        .filter(|r| r.str("realm_id") == realm_id)
        .map(|r| r.str("id").to_owned())
        .collect();
    take(st, "required_action_config", |r| {
        old.iter().any(|o| o == r.str("required_action_id"))
    });
    take(st, "required_action_provider", |r| {
        r.str("realm_id") == realm_id
    });
    for a in actions {
        let provider = default_case(text(field(a, "providerId")));
        let mut name = text(field(a, "name"));
        // `MigrationUtils.updateOTPRequiredAction`.
        if provider.as_deref() == Some("CONFIGURE_TOTP")
            && name.as_deref() == Some("Configure Totp")
        {
            name = Some("Configure OTP".into());
        }
        let flags = (
            boolean(field(a, "enabled")).unwrap_or(false),
            boolean(field(a, "defaultAction")).unwrap_or(false),
            int(field(a, "priority")).map_or(0, |n| i64::from(n as i32)),
        );
        let alias = default_case(text(field(a, "alias")));
        add_required_action(
            st,
            realm_id,
            alias,
            name,
            provider,
            flags,
            config_entries(field(a, "config")),
        )?;
    }
    if st
        .find(
            "required_action_provider",
            &[("realm_id", realm_id), ("alias", "delete_account")],
        )
        .is_none()
    {
        add_required_action(
            st,
            realm_id,
            Some("delete_account".into()),
            Some("Delete Account".into()),
            Some("delete_account".into()),
            (false, false, 60),
            Vec::new(),
        )?;
    }
    Ok(())
}
