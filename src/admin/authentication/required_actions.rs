//! The required-action half of `AuthenticationManagementResource`: `required-actions` (listing, read,
//! update, delete, `raise-priority` / `lower-priority`, `config-description`, `config`), `unregistered-required-actions`
//! and `register-required-action`, over `REQUIRED_ACTION_PROVIDER` / `REQUIRED_ACTION_CONFIG` rows.
//!
//! Lookups by alias behave as the realm cache answers them (`CachedRealm.requiredActionProvidersByAlias`, a map filled
//! in list order, so the last of equal aliases wins and a `null` alias is a key like any other); the config writes go
//! through `RealmAdapter` (JPA), whose `req.getAlias().equals(...)` throws on an action of the same provider without
//! alias. The factories (display texts, config descriptions) are recorded from the 26.5.3 oracle in
//! `required_actions.json` by `record-required-actions.sh`; the custom-providers test JAR adds its two.

use std::sync::OnceLock;

use serde_json::{Value, json};

use super::super::auth::AdminAuth;
use super::super::clients::commit;
use super::super::events::Operation;
use super::super::users::{jtext, server_error};
use super::super::{entity, error};
use super::{
    P, bean, bind_bean, bind_map, event, event_path, fail, fits, internal_error, map_with_id,
    member, not_allowed, opt_value,
};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{Class, Json, Shape};
use crate::providers::{self, Known};
use crate::realm::Realm;
use crate::store::{self, Write};

const CATALOG: &str = include_str!("required_actions.json");

/// `Constants.MAX_AUTH_AGE_KEY`.
const MAX_AUTH_AGE: &str = "max_auth_age";
/// `RecoveryAuthnCodesAction.WARNING_THRESHOLD`.
const WARNING_THRESHOLD: &str = "warning_threshold";

/// A `RequiredActionFactory`.
#[derive(Debug)]
pub(crate) struct Factory {
    id: String,
    display_text: String,
    /// `RequiredActionConfigInfoRepresentation` as the oracle writes it; `None`: no config metadata.
    description: Option<String>,
    /// The names of `getConfigMetadata()`, in order.
    properties: Vec<String>,
}

fn factory_of(id: &str, display_text: &str, description: Option<String>) -> Factory {
    let properties = description
        .as_deref()
        .and_then(|d| serde_json::from_str::<Value>(d).ok())
        .and_then(|v| {
            v["properties"].as_array().map(|ps| {
                ps.iter()
                    .filter_map(|p| p["name"].as_str().map(str::to_owned))
                    .collect()
            })
        })
        .unwrap_or_default();
    Factory {
        id: id.to_owned(),
        display_text: display_text.to_owned(),
        description,
        properties,
    }
}

/// The distribution's factories, in the order the oracle lists unregistered ones.
fn builtin() -> &'static [Factory] {
    static F: OnceLock<Vec<Factory>> = OnceLock::new();
    F.get_or_init(|| {
        let v: Value = serde_json::from_str(CATALOG).expect("required action catalog");
        v.as_array()
            .map(|a| {
                a.iter()
                    .map(|f| {
                        factory_of(
                            f["id"].as_str().unwrap_or_default(),
                            f["name"].as_str().unwrap_or_default(),
                            f["configDescription"].as_str().map(str::to_owned),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    })
}

/// `keycloak-tests-custom-providers`: `DummyRequiredActionFactory` and `DummyConfigurableRequiredActionFactory`
/// (`setting1`, `setting2`, then the inherited `max_auth_age`).
fn custom() -> &'static [Factory] {
    static F: OnceLock<Vec<Factory>> = OnceLock::new();
    F.get_or_init(|| {
        let max_auth_age = builtin()
            .iter()
            .find(|f| f.id == "UPDATE_PASSWORD")
            .and_then(|f| f.description.as_deref())
            .and_then(|d| serde_json::from_str::<Value>(d).ok())
            .and_then(|v| v["properties"].get(0).map(Value::to_string))
            .unwrap_or_default();
        let property = |name: &str, label: &str, help: &str, kind: &str, default: &str| {
            format!(
                r#"{{"name":{},"label":{},"helpText":{},"type":{},"defaultValue":{},"secret":false,"required":false,"readOnly":false}}"#,
                json_string(name),
                json_string(label),
                json_string(help),
                json_string(kind),
                json_string(default)
            )
        };
        vec![
            factory_of(
                "dummy-action",
                "Dummy Action",
                Some(format!(r#"{{"properties":[{max_auth_age}]}}"#)),
            ),
            factory_of(
                "configurable-test-action",
                "Configurable Test Action",
                Some(format!(
                    r#"{{"properties":[{},{},{max_auth_age}]}}"#,
                    property("setting1", "Setting 1", "Setting 1 Help Text", "String", "setting1Default"),
                    property("setting2", "Setting 2", "Setting 2 Help Text", "boolean", "true"),
                )),
            ),
        ]
    })
}

/// Every deployed factory.
fn factories() -> impl Iterator<Item = &'static Factory> {
    let custom: &[Factory] = if providers::enabled(Known::CustomProviders) {
        custom()
    } else {
        &[]
    };
    builtin()
        .iter()
        .filter(|f| supported(&f.id))
        .chain(custom.iter())
}

/// `isSupported` of the feature-dependent factories: `UpdateEmail` (`update-email`), `RecoveryAuthnCodesAction`
/// (`recovery-codes`), `WebAuthnRegisterFactory` and its passwordless subclass (`web-authn`).
fn supported(id: &str) -> bool {
    let feature = match id {
        "UPDATE_EMAIL" => "update-email",
        "CONFIGURE_RECOVERY_AUTHN_CODES" => "recovery-codes",
        "webauthn-register" | "webauthn-register-passwordless" => "web-authn",
        _ => return true,
    };
    crate::realm::features::enabled(feature)
}

pub(crate) fn factory(id: &str) -> Option<&'static Factory> {
    factories().find(|f| f.id == id)
}

/// `RequiredActionHelper.getConfigurableRequiredActionFactory`.
pub(crate) fn configurable(id: &str) -> Option<&'static Factory> {
    factory(id).filter(|f| !f.properties.is_empty())
}

/// `RequiredActionHelper.lookupConfigurableRequiredActionFactory`: the id, or else its `Base32.decode` read as UTF-8;
/// `Err` when the decoding overruns its buffer (`ArrayIndexOutOfBoundsException`).
fn lookup_configurable(alias: &str) -> Result<Option<&'static Factory>, ()> {
    if let Some(f) = configurable(alias) {
        return Ok(Some(f));
    }
    let decoded = base32_decode(alias)?;
    Ok(configurable(&String::from_utf8_lossy(&decoded)))
}

/// `org.keycloak.models.utils.Base32.decode`, characters outside the alphabet skipped.
fn base32_decode(s: &str) -> Result<Vec<u8>, ()> {
    const LOOKUP: [u8; 80] = [
        0xFF, 0xFF, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
        0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
        0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    let units: Vec<u16> = s.encode_utf16().collect();
    let mut bytes = vec![0u8; units.len() * 5 / 8];
    let (mut index, mut offset) = (0u32, 0usize);
    for u in units {
        let lookup = i32::from(u) - i32::from(b'0');
        if lookup < 0 || lookup as usize >= LOOKUP.len() {
            continue;
        }
        let digit = u32::from(LOOKUP[lookup as usize]);
        if digit == 0xFF {
            continue;
        }
        if index <= 3 {
            index = (index + 5) % 8;
            if index == 0 {
                *bytes.get_mut(offset).ok_or(())? |= digit as u8;
                offset += 1;
                if offset >= bytes.len() {
                    break;
                }
            } else {
                *bytes.get_mut(offset).ok_or(())? |= (digit << (8 - index)) as u8;
            }
        } else {
            index = (index + 5) % 8;
            *bytes.get_mut(offset).ok_or(())? |= (digit >> index) as u8;
            offset += 1;
            if offset >= bytes.len() {
                break;
            }
            *bytes.get_mut(offset).ok_or(())? |= (digit << (8 - index)) as u8;
        }
    }
    Ok(bytes)
}

// ---------------------------------------------------------------------------------------------------------------
// Rows.

#[derive(Debug, Clone)]
pub(crate) struct Action {
    id: String,
    pub(crate) alias: Option<String>,
    name: Option<String>,
    pub(crate) provider_id: Option<String>,
    enabled: bool,
    default_action: bool,
    priority: i32,
    config: Vec<(String, Option<String>)>,
}

/// `String.CASE_INSENSITIVE_ORDER`: UTF-16 units compared upper-cased, then lower-cased.
fn case_insensitive(a: &str, b: &str) -> std::cmp::Ordering {
    fn fold(u: u16, upper: bool) -> u32 {
        let Some(c) = char::from_u32(u32::from(u)) else {
            return u32::from(u);
        };
        let mut m = if upper {
            c.to_uppercase().collect::<Vec<_>>()
        } else {
            c.to_lowercase().collect::<Vec<_>>()
        };
        if m.len() == 1 {
            m.pop().map_or(u32::from(u), u32::from)
        } else {
            u32::from(u)
        }
    }
    let (x, y): (Vec<u16>, Vec<u16>) = (a.encode_utf16().collect(), b.encode_utf16().collect());
    for (c1, c2) in x.iter().zip(y.iter()) {
        if c1 == c2 {
            continue;
        }
        let (u1, u2) = (fold(*c1, true), fold(*c2, true));
        if u1 != u2 {
            let (l1, l2) = (fold(u1 as u16, false), fold(u2 as u16, false));
            if l1 != l2 {
                return l1.cmp(&l2);
            }
        }
    }
    x.len().cmp(&y.len())
}

/// A realm's required actions sorted by `RequiredActionComparator` (priority, then name, nulls first, ignoring case).
pub(crate) async fn load(realm_id: &str) -> Result<Vec<Action>, String> {
    let backend = store::backend();
    let rows = backend
        .select("required_action_provider", &[("realm_id", json!(realm_id))])
        .await?;
    let mut actions: Vec<Action> = rows
        .iter()
        .map(|r| Action {
            id: r.str("id").to_owned(),
            alias: r.opt("alias").map(str::to_owned),
            name: r.opt("name").map(str::to_owned),
            provider_id: r.opt("provider_id").map(str::to_owned),
            enabled: r.get("enabled").as_bool().unwrap_or(false),
            default_action: r.get("default_action").as_bool().unwrap_or(false),
            priority: r.get("priority").as_i64().unwrap_or(0) as i32,
            config: Vec::new(),
        })
        .collect();
    // Each action's own config, not the whole table.
    for a in &mut actions {
        let entries = backend
            .select(
                "required_action_config",
                &[("required_action_id", json!(a.id))],
            )
            .await?;
        a.config = entries
            .iter()
            .map(|e| (e.str("name").to_owned(), e.opt("value").map(str::to_owned)))
            .collect();
    }
    actions.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| match (&a.name, &b.name) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
                (Some(x), Some(y)) => case_insensitive(x, y),
            })
    });
    Ok(actions)
}

/// `getRequiredActionProviderByAlias` through the realm cache: the last action of that alias in list order.
fn by_alias<'a>(actions: &'a [Action], alias: &str) -> Option<&'a Action> {
    actions
        .iter()
        .rev()
        .find(|a| a.alias.as_deref() == Some(alias))
}

fn config_json(entries: &[(String, Option<String>)]) -> String {
    let parts: Vec<String> = entries
        .iter()
        .map(|(k, v)| {
            format!(
                "{}:{}",
                json_string(k),
                v.as_deref().map_or_else(|| "null".into(), json_string)
            )
        })
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// `toRepresentation(RequiredActionProviderModel)` (`NON_NULL`).
pub(crate) fn rep(a: &Action) -> String {
    let mut parts = Vec::new();
    if let Some(alias) = &a.alias {
        parts.push(format!(r#""alias":{}"#, json_string(alias)));
    }
    if let Some(name) = &a.name {
        parts.push(format!(r#""name":{}"#, json_string(name)));
    }
    if let Some(p) = &a.provider_id {
        parts.push(format!(r#""providerId":{}"#, json_string(p)));
    }
    parts.push(format!(r#""enabled":{}"#, a.enabled));
    parts.push(format!(r#""defaultAction":{}"#, a.default_action));
    parts.push(format!(r#""priority":{}"#, a.priority));
    parts.push(format!(r#""config":{}"#, config_json(&a.config)));
    format!("{{{}}}", parts.join(","))
}

/// `updateRequiredActionProvider`: every column, and the config replaced (null values are not stored).
fn update_writes(a: &Action) -> Vec<Write> {
    let mut out = vec![
        Write::Update {
            table: "required_action_provider",
            key: vec![("id", json!(a.id))],
            set: vec![
                ("alias", opt_value(&a.alias)),
                ("provider_id", opt_value(&a.provider_id)),
                ("enabled", json!(a.enabled)),
                ("default_action", json!(a.default_action)),
                ("priority", json!(a.priority)),
                ("name", opt_value(&a.name)),
            ],
        },
        Write::Delete {
            table: "required_action_config",
            key: vec![("required_action_id", json!(a.id))],
        },
    ];
    out.extend(config_inserts(a));
    out
}

fn config_inserts(a: &Action) -> Vec<Write> {
    a.config
        .iter()
        .filter_map(|(name, value)| {
            value.as_ref().map(|v| Write::Insert {
                table: "required_action_config",
                values: vec![
                    ("required_action_id", json!(a.id)),
                    ("value", json!(v)),
                    ("name", json!(name)),
                ],
            })
        })
        .collect()
}

fn priority_writes(a: &Action) -> Write {
    Write::Update {
        table: "required_action_provider",
        key: vec![("id", json!(a.id))],
        set: vec![("priority", json!(a.priority))],
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Bodies.

pub(crate) static PROVIDER_REP: Class = Class {
    name: "RequiredActionProviderRepresentation",
    properties: &[
        ("alias", Shape::Str),
        ("name", Shape::Str),
        ("providerId", Shape::Str),
        ("enabled", Shape::Bool),
        ("defaultAction", Shape::Bool),
        ("priority", Shape::Int),
        ("config", Shape::Map(&Shape::Str)),
    ],
};

const PROVIDER_PROPS: &[(&str, P)] = &[
    ("alias", P::Str),
    ("name", P::Str),
    ("providerId", P::Str),
    ("enabled", P::Bool),
    ("defaultAction", P::Bool),
    ("priority", P::Int),
    ("config", P::StrMap),
];

static CONFIG_REP: Class = Class {
    name: "RequiredActionConfigRepresentation",
    properties: &[("config", Shape::Map(&Shape::Str))],
};

/// A bound `Map<String, String>` member as the map Jackson builds (later duplicates win, first position kept).
fn string_map(v: Option<&Json>) -> Option<Vec<(String, Option<String>)>> {
    let Some(Json::Object(members)) = v else {
        return None;
    };
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for (k, v) in members {
        let value = jtext(v);
        match out.iter_mut().find(|(n, _)| n == k) {
            Some(e) => e.1 = value,
            None => out.push((k.clone(), value)),
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Dispatch.

/// The required-action paths, or `None` for a path this module does not serve.
pub(super) async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    segs: &[&str],
    method: &str,
) -> Option<Response> {
    let p = auth.on(target);
    macro_rules! require {
        ($allowed:expr) => {
            if let Err(r) = p.require($allowed) {
                return Some(r);
            }
        };
    }
    macro_rules! load {
        () => {
            match load(&target.id).await {
                Ok(a) => a,
                Err(e) => return Some(server_error(&e)),
            }
        };
    }
    let response = match (segs, method) {
        (["unregistered-required-actions"], "GET") => {
            require!(p.can_view_realm());
            let actions = load!();
            let items: Vec<String> = factories()
                .filter(|f| {
                    !actions
                        .iter()
                        .any(|a| a.provider_id.as_deref() == Some(f.id.as_str()))
                })
                .map(|f| {
                    format!(
                        r#"{{"providerId":{},"name":{}}}"#,
                        json_string(&f.id),
                        json_string(&f.display_text)
                    )
                })
                .collect();
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        (["unregistered-required-actions"], _) => not_allowed(target, method),
        (["register-required-action"], "POST") => register(request, auth, target).await,
        (["register-required-action"], _) => not_allowed(target, method),
        (["required-actions"], "GET") => {
            require!(p.can_view_realm() || auth.has_one_admin_role(target, &["query-users"]));
            let actions = load!();
            let items: Vec<String> = actions.iter().map(rep).collect();
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        (["required-actions"], _) => not_allowed(target, method),
        (["required-actions", alias], "GET") => {
            require!(p.can_view_realm());
            let actions = load!();
            match by_alias(&actions, alias) {
                Some(a) => entity(Some(target), rep(a)),
                None => fail(target, 404, "Failed to find required action"),
            }
        }
        (["required-actions", alias], "PUT") => update(request, auth, target, alias).await,
        (["required-actions", alias], "DELETE") => {
            require!(p.can_manage_realm());
            let actions = load!();
            let Some(a) = by_alias(&actions, alias) else {
                return Some(fail(target, 404, "Failed to find required action."));
            };
            let writes = vec![
                Write::Delete {
                    table: "required_action_config",
                    key: vec![("required_action_id", json!(a.id))],
                },
                Write::Delete {
                    table: "required_action_provider",
                    key: vec![("id", json!(a.id))],
                },
            ];
            let ev = event(
                request,
                auth,
                target,
                "REQUIRED_ACTION",
                Operation::Delete,
                &event_path(request, target),
            );
            match commit(target, writes, Some(&ev)).await {
                Err(r) => r,
                Ok(()) => super::super::no_content(request, Some(target)),
            }
        }
        (["required-actions", _], _) => not_allowed(target, method),
        (
            [
                "required-actions",
                alias,
                dir @ ("raise-priority" | "lower-priority"),
            ],
            "POST",
        ) => {
            require!(p.can_manage_realm());
            shift(request, auth, target, alias, *dir == "raise-priority").await
        }
        (["required-actions", alias, "config-description"], "GET") => {
            require!(p.can_view_realm());
            match lookup_configurable(alias) {
                Err(()) => internal_error("Base32.decode: index out of bounds"),
                Ok(None) => fail(
                    target,
                    404,
                    "Could not find configurable RequiredAction provider",
                ),
                Ok(Some(f)) => entity(Some(target), f.description.clone().unwrap_or_default()),
            }
        }
        (["required-actions", alias, "config"], "GET" | "PUT" | "DELETE") => {
            config(request, auth, target, alias, method).await
        }
        (
            [
                "required-actions",
                _,
                "raise-priority" | "lower-priority" | "config-description" | "config",
            ],
            _,
        ) => not_allowed(target, method),
        _ => return None,
    };
    Some(response)
}

async fn register(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let body = match bind_map(request, true) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let Some(data) = body else {
        return internal_error(&super::super::null_pointer(
            "java.util.Map.get(Object)",
            "data",
        ));
    };
    let text = |k: &str| member(&data, k).and_then(jtext);
    let Some(f) = text("providerId").and_then(|id| factory(&id)) else {
        return fail(
            target,
            400,
            "Required Action Provider with given providerId not found",
        );
    };
    let actions = match load(&target.id).await {
        Ok(a) => a,
        Err(e) => return server_error(&e),
    };
    if actions
        .iter()
        .any(|a| a.alias.as_deref() == Some(f.id.as_str()))
    {
        return error(
            Some(target),
            409,
            format!(
                r#"{{"error":"conflict","error_description":{}}}"#,
                json_string("A Required Action Provider with given alias already exists.")
            ),
        );
    }
    let action = Action {
        id: crate::crypto::uuid_v4(),
        alias: Some(f.id.clone()),
        name: text("name"),
        provider_id: Some(f.id.clone()),
        enabled: true,
        default_action: false,
        priority: actions.last().map_or(0, |a| a.priority.wrapping_add(1)),
        config: Vec::new(),
    };
    if !fits(&action.name) {
        return internal_error(super::TOO_LONG);
    }
    let writes = vec![Write::Insert {
        table: "required_action_provider",
        values: vec![
            ("id", json!(action.id)),
            ("alias", opt_value(&action.alias)),
            ("name", opt_value(&action.name)),
            ("realm_id", json!(target.id)),
            ("enabled", json!(true)),
            ("default_action", json!(false)),
            ("provider_id", opt_value(&action.provider_id)),
            ("priority", json!(action.priority)),
        ],
    }];
    let ev = event(
        request,
        auth,
        target,
        "REQUIRED_ACTION",
        Operation::Create,
        &event_path(request, target),
    )
    .representation(map_with_id(&data, &action.id, true));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::super::no_content_with(request, Some(target), true)
}

async fn update(request: &Request, auth: &AdminAuth, target: &Realm, alias: &str) -> Response {
    let body = match bind_bean(request, &PROVIDER_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let actions = match load(&target.id).await {
        Ok(a) => a,
        Err(e) => return server_error(&e),
    };
    let Some(model) = by_alias(&actions, alias) else {
        return fail(target, 404, "Failed to find required action");
    };
    let Some(rep) = body else {
        return internal_error(&super::super::null_pointer(
            "org.keycloak.representations.idm.RequiredActionProviderRepresentation.getName()",
            "rep",
        ));
    };
    let text = |k: &str| member(&rep, k).and_then(jtext);
    let flag = |k: &str| {
        member(&rep, k)
            .and_then(super::super::users::jbool)
            .unwrap_or(false)
    };
    let priority = member(&rep, "priority")
        .and_then(super::int_text)
        .and_then(|s| s.parse::<i64>().ok())
        .map_or(0, |n| n as i32);
    let updated = Action {
        id: model.id.clone(),
        alias: text("alias"),
        name: text("name"),
        provider_id: model.provider_id.clone(),
        enabled: flag("enabled"),
        default_action: flag("defaultAction"),
        priority,
        config: string_map(member(&rep, "config")).unwrap_or_default(),
    };
    if !fits(&updated.alias)
        || !fits(&updated.name)
        || updated
            .config
            .iter()
            .any(|(k, _)| k.encode_utf16().count() > 255)
    {
        return internal_error(super::TOO_LONG);
    }
    let ev = event(
        request,
        auth,
        target,
        "REQUIRED_ACTION",
        Operation::Update,
        &event_path(request, target),
    )
    .representation(bean(&rep, PROVIDER_PROPS, &[]));
    match commit(target, update_writes(&updated), Some(&ev)).await {
        Err(r) => r,
        Ok(()) => super::super::no_content(request, Some(target)),
    }
}

async fn shift(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    alias: &str,
    up: bool,
) -> Response {
    let actions = match load(&target.id).await {
        Ok(a) => a,
        Err(e) => return server_error(&e),
    };
    let Some(model) = by_alias(&actions, alias) else {
        return fail(target, 404, "Failed to find required action.");
    };
    let i = actions
        .iter()
        .position(|a| a.id == model.id)
        .unwrap_or(actions.len());
    let other = if up {
        i.checked_sub(1).and_then(|j| actions.get(j))
    } else {
        actions.get(i + 1)
    };
    let Some(other) = other else {
        return super::super::no_content_with(request, Some(target), true);
    };
    let (mut a, mut b) = (model.clone(), other.clone());
    std::mem::swap(&mut a.priority, &mut b.priority);
    let writes = if up {
        vec![priority_writes(&b), priority_writes(&a)]
    } else {
        vec![priority_writes(&a), priority_writes(&b)]
    };
    let ev = event(
        request,
        auth,
        target,
        "REQUIRED_ACTION",
        Operation::Update,
        &event_path(request, target),
    );
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::super::no_content_with(request, Some(target), true)
}

/// `Integer.parseInt`: an optional sign and ASCII digits within `int`.
fn parse_int(s: Option<&str>) -> Option<i64> {
    let s = s?;
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i32>().ok().map(i64::from)
}

/// A `ValidationException` of `validateConfig` as `ErrorResponse.errors` writes its one error.
fn invalid(target: &Realm, field: &str, message: &str, bound: bool) -> Response {
    let params = if bound {
        format!("[{},0]", json_string(field))
    } else {
        format!("[{}]", json_string(field))
    };
    error(
        Some(target),
        400,
        format!(
            r#"{{"field":{},"errorMessage":{},"params":{params}}}"#,
            json_string(field),
            json_string(message)
        ),
    )
}

/// `RequiredActionFactory.validateConfig` (and `RecoveryAuthnCodesAction`'s warning threshold).
fn validate(
    target: &Realm,
    f: &Factory,
    config: Option<&[(String, Option<String>)]>,
) -> Result<(), Response> {
    let value = |k: &str| {
        config
            .and_then(|c| c.iter().find(|(n, _)| n == k))
            .and_then(|(_, v)| v.as_deref())
    };
    if let Some(v) = value(MAX_AUTH_AGE) {
        match parse_int(Some(v)) {
            None => return Err(invalid(target, MAX_AUTH_AGE, "error-invalid-value", false)),
            Some(n) if n < 0 => {
                return Err(invalid(
                    target,
                    MAX_AUTH_AGE,
                    "error-number-out-of-range-too-small",
                    true,
                ));
            }
            Some(_) => {}
        }
    }
    if f.id == "CONFIGURE_RECOVERY_AUTHN_CODES" {
        match parse_int(value(WARNING_THRESHOLD)) {
            None => {
                return Err(invalid(
                    target,
                    WARNING_THRESHOLD,
                    "error-invalid-value",
                    false,
                ));
            }
            Some(n) if n < 0 => {
                return Err(invalid(
                    target,
                    WARNING_THRESHOLD,
                    "error-number-out-of-range-too-small",
                    true,
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// `required-actions/{alias}/config`: GET, PUT and DELETE.
async fn config(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    alias: &str,
    method: &str,
) -> Response {
    let body = if method == "PUT" {
        match bind_bean(request, &CONFIG_REP) {
            Ok(b) => Some(b),
            Err(r) => return r,
        }
    } else {
        None
    };
    let p = auth.on(target);
    let allowed = if method == "GET" {
        p.can_view_realm()
    } else {
        p.can_manage_realm()
    };
    if let Err(r) = p.require(allowed) {
        return r;
    }
    let f = match lookup_configurable(alias) {
        Err(()) => return internal_error("Base32.decode: index out of bounds"),
        Ok(None) => return fail(target, 400, "RequiredAction is not configurable"),
        Ok(Some(f)) => f,
    };
    let actions = match load(&target.id).await {
        Ok(a) => a,
        Err(e) => return server_error(&e),
    };
    let Some(existing) = by_alias(&actions, alias) else {
        return fail(target, 404, "Could not find RequiredAction config");
    };
    // `RealmAdapter` (JPA) finds the action to change by provider id, then alias (`req.getAlias().equals`).
    let jpa_target = || -> Result<Option<&Action>, Response> {
        for a in &actions {
            if a.provider_id == existing.provider_id {
                match &a.alias {
                    None => {
                        return Err(internal_error(
                            "NullPointerException: required action without alias",
                        ));
                    }
                    Some(x) if Some(x) == existing.alias.as_ref() => return Ok(Some(a)),
                    Some(_) => {}
                }
            }
        }
        Ok(None)
    };
    match method {
        "GET" => entity(
            Some(target),
            format!(r#"{{"config":{}}}"#, config_json(&existing.config)),
        ),
        "DELETE" => {
            let mut writes = Vec::new();
            match jpa_target() {
                Err(r) => return r,
                Ok(Some(a)) => {
                    let mut cleared = a.clone();
                    cleared.config.clear();
                    writes = update_writes(&cleared);
                }
                Ok(None) => {}
            }
            let ev = event(
                request,
                auth,
                target,
                "REQUIRED_ACTION_CONFIG",
                Operation::Delete,
                &event_path(request, target),
            );
            match commit(target, writes, Some(&ev)).await {
                Err(r) => r,
                Ok(()) => super::super::no_content_with(request, Some(target), true),
            }
        }
        _ => {
            let Some(Some(rep)) = body else {
                return internal_error("updateRequiredActionConfig: null representation");
            };
            // `RequiredActionConfigRepresentation.config` starts as an empty map; an explicit null stays null.
            let incoming: Option<Vec<(String, Option<String>)>> =
                match rep.iter().rev().find(|(k, _)| k == "config") {
                    None => Some(Vec::new()),
                    Some((_, Json::Null)) => None,
                    Some((_, v)) => string_map(Some(v)),
                }
                // `RepresentationToModel.removeEmptyString`.
                .map(|c| {
                    c.into_iter()
                        .filter(|(_, v)| v.as_deref().is_some_and(|s| !s.is_empty()))
                        .collect()
                });
            let mut writes = Vec::new();
            match jpa_target() {
                Err(r) => return r,
                Ok(None) => {}
                Ok(Some(a)) => {
                    if let Err(r) = validate(target, f, incoming.as_deref()) {
                        return r;
                    }
                    let mut updated = a.clone();
                    if let Some(c) = &incoming {
                        for name in &factory(a.provider_id.as_deref().unwrap_or_default())
                            .map(|f| f.properties.clone())
                            .unwrap_or_default()
                        {
                            let value = c
                                .iter()
                                .find(|(n, _)| n == name)
                                .and_then(|(_, v)| v.clone());
                            match updated.config.iter_mut().find(|(n, _)| n == name) {
                                Some(e) => e.1 = value,
                                None => updated.config.push((name.clone(), value)),
                            }
                        }
                    }
                    updated.config.retain(|(_, v)| v.is_some());
                    writes = update_writes(&updated);
                }
            }
            // `JsonSerialization` writes `NON_NULL`, map values included.
            let representation = match rep
                .iter()
                .rev()
                .find(|(k, _)| k == "config")
                .map(|(_, v)| v)
            {
                None => r#"{"config":{}}"#.to_owned(),
                Some(Json::Null) => "{}".to_owned(),
                Some(v) => {
                    let mut c = string_map(Some(v)).unwrap_or_default();
                    c.retain(|(_, v)| v.is_some());
                    format!(r#"{{"config":{}}}"#, config_json(&c))
                }
            };
            let ev = event(
                request,
                auth,
                target,
                "REQUIRED_ACTION_CONFIG",
                Operation::Update,
                &event_path(request, target),
            )
            .representation(representation);
            match commit(target, writes, Some(&ev)).await {
                Err(r) => r,
                Ok(()) => super::super::no_content_with(request, Some(target), true),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_follows_keycloaks_decoder() {
        assert_eq!(
            base32_decode("KVIEIQKUIVPVAQKTKNLU6USE").unwrap(),
            b"UPDATE_PASSWORD"
        );
        assert_eq!(
            base32_decode("kvieiqkuivpvaqktknlu6use").unwrap(),
            b"UPDATE_PASSWORD"
        );
        // One character decodes into a zero-length buffer: the oracle's ArrayIndexOutOfBoundsException.
        assert!(base32_decode("a").is_err());
        assert!(base32_decode("1").unwrap().is_empty());
        assert_eq!(base32_decode("x9").unwrap().len(), 1);
    }

    #[test]
    fn names_compare_as_case_insensitive_order() {
        use std::cmp::Ordering::*;
        assert_eq!(case_insensitive("abc", "ABD"), Less);
        assert_eq!(case_insensitive("Update", "update"), Equal);
        assert_eq!(case_insensitive("a", "ab"), Less);
        assert_eq!(case_insensitive("_", "a"), Less);
    }

    #[test]
    fn parse_int_is_integer_parse_int() {
        assert_eq!(parse_int(Some("+7")), Some(7));
        assert_eq!(parse_int(Some("-1")), Some(-1));
        assert_eq!(parse_int(Some("2147483648")), None);
        assert_eq!(parse_int(Some(" 5")), None);
        assert_eq!(parse_int(Some("")), None);
        assert_eq!(parse_int(None), None);
    }
}
