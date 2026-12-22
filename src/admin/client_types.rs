//! The `client-types` feature: `ClientTypesResource` (`GET`/`PUT /admin/realms/{realm}/client-types`,
//! `services/.../resources/admin/ClientTypesResource.java`, `DefaultClientTypeManager`), and what a client type does
//! to a client (`TypeAwareClientModelDelegate`, `TypedClientAttribute`, `RepresentationToModel.updateClientProperties`).
//!
//! The global types are upstream's `keycloak-default-client-types.json` (`golden/`, verbatim); a realm's own types
//! are the realm attribute `client-types`. A type's property is *applicable* (its own entry, else its parent's, else
//! yes) and may carry a *value*, read-only for the client: a client's getter answers the non-applicable value, the
//! type's value or its stored value, in that order, and a setter ignores a non-applicable property and refuses
//! another value than the type's. Keycloak augments every client model it loads; keyclaw applies the type to the
//! admin representation (`effective`) and to the representation a create or update applies (`check`), not to
//! the other readers of the stored client.

use std::sync::OnceLock;

use serde_json::{Map, Value, json};

use super::auth::AdminAuth;
use super::realm_update::{State, writes};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity, error, no_content, warn};
use crate::http1::{Request, Response};
use crate::json::{self, BindError, Class, Json, Shape, json_string};
use crate::realm::model::Client;
use crate::realm::{self, Realm};
use crate::store;

const GLOBAL: &str = include_str!("golden/keycloak-default-client-types.json");
/// `DefaultClientTypeManager.CLIENT_TYPE_REALM_ATTRIBUTE`.
const REALM_ATTRIBUTE: &str = "client-types";
/// `DefaultClientTypeProviderFactory.PROVIDER_ID`.
const PROVIDER: &str = "default";

/// `ClientTypeException.Message`.
const CANNOT_CHANGE: &str = "Not supported to change client type";
const INVALID_PROVIDER: &str = "Did not find client type provider";
const FIELD_NOT_APPLICABLE: &str = "Invalid configuration of 'applicable' property on client type";
const INVALID_CONFIGURATION: &str = "Invalid configuration of property on client type";
const DUPLICATE: &str = "Duplicated client type name";
const VALIDATION_FAILED: &str =
    "Cannot change property of client as it is not allowed by the specified client type.";
const NOT_FOUND_MESSAGE: &str = "Client type not found.";

static REPRESENTATION: Class = Class {
    name: "ClientTypesRepresentation",
    properties: &[
        ("client-types", Shape::Any),
        ("global-client-types", Shape::Any),
    ],
};

pub fn enabled() -> bool {
    crate::realm::features::enabled("client-types")
}

fn global() -> &'static [Value] {
    static TYPES: OnceLock<Vec<Value>> = OnceLock::new();
    TYPES.get_or_init(|| {
        serde_json::from_str::<Value>(GLOBAL)
            .ok()
            .and_then(|v| v.get("client-types").and_then(Value::as_array).cloned())
            .unwrap_or_default()
    })
}

fn realm_types(target: &Realm) -> Vec<Value> {
    target
        .attribute(REALM_ATTRIBUTE)
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.get("client-types").and_then(Value::as_array).cloned())
        .unwrap_or_default()
}

/// `getClientTypeByName`: the realm's types first, then the global ones.
fn find(target: &Realm, name: &str) -> Option<Value> {
    realm_types(target)
        .into_iter()
        .chain(global().iter().cloned())
        .find(|t| t.get("name").and_then(Value::as_str) == Some(name))
}

/// A resolved client type: its configuration and its parent chain (`DefaultClientType`).
pub struct ClientType {
    config: Map<String, Value>,
    parent: Option<Box<ClientType>>,
}

impl ClientType {
    /// `DefaultClientTypeManager.getClientType`.
    fn resolve(target: &Realm, name: &str, depth: usize) -> Result<ClientType, ()> {
        // A cycle recurses until the stack ends in Keycloak; here it is not found.
        if depth > 64 {
            return Err(());
        }
        let found = find(target, name).ok_or(())?;
        let parent = match found.get("parent").and_then(Value::as_str) {
            Some(p) => Some(Box::new(Self::resolve(target, p, depth + 1)?)),
            None => None,
        };
        let config = found
            .get("config")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        Ok(ClientType { config, parent })
    }

    /// `DefaultClientType.isApplicable`.
    fn applicable(&self, option: &str) -> bool {
        match self.config.get(option) {
            Some(c) => c.get("applicable").and_then(Value::as_bool).unwrap_or(true),
            None => self.parent.as_ref().is_none_or(|p| p.applicable(option)),
        }
    }

    /// `DefaultClientType.getTypeValue`.
    fn value(&self, option: &str) -> Option<Value> {
        match self.config.get(option) {
            Some(c) => c.get("value").filter(|v| !v.is_null()).cloned(),
            None => self.parent.as_ref().and_then(|p| p.value(option)),
        }
    }

    /// `DefaultClientType.getOptionNames`.
    fn option_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.config.keys().cloned().collect();
        if let Some(p) = &self.parent {
            names.extend(p.option_names());
        }
        names
    }
}

/// `TypedClientSimpleAttribute`: the representation properties a type governs, in `updateClientProperties` order.
const SIMPLE: &[&str] = &[
    "alwaysDisplayInConsole",
    "bearerOnly",
    "consentRequired",
    "standardFlowEnabled",
    "implicitFlowEnabled",
    "directAccessGrantsEnabled",
    "serviceAccountsEnabled",
    "publicClient",
    "frontchannelLogout",
    "protocol",
    "redirectUris",
    "webOrigins",
];

/// `TypedClientExtendedAttribute`: (attribute, the non-applicable value, `None` for null).
const EXTENDED: &[(&str, Option<&str>)] = &[
    ("oauth2.device.authorization.grant.enabled", Some("false")),
    ("oidc.ciba.grant.enabled", Some("false")),
    ("login_theme", None),
    ("logoUri", None),
    ("policyUri", None),
    ("saml.allow.ecp.flow", Some("false")),
    ("saml.artifact.binding", Some("false")),
    ("saml.artifact.binding.identifier", None),
    ("saml_artifact_binding_url", None),
    ("saml_artifact_resolution_service_url", None),
    ("saml_assertion_consumer_url_post", None),
    ("saml_assertion_consumer_url_redirect", None),
    ("saml.assertion.lifespan", None),
    ("saml.assertion.signature", Some("false")),
    ("saml.authnstatement", Some("false")),
    ("saml.client.signature", Some("false")),
    ("saml.encrypt", Some("false")),
    ("saml.encryption.certificate", None),
    ("saml.encryption.private.key", None),
    ("saml.force.post.binding", Some("false")),
    ("saml_force_name_id_format", Some("false")),
    ("saml_idp_initiated_sso_relay_state", None),
    ("saml_idp_initiated_sso_url_name", None),
    ("saml.onetimeuse.condition", Some("false")),
    ("saml.server.signature", Some("false")),
    ("saml.server.signature.keyinfo.ext", Some("false")),
    (
        "saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer",
        None,
    ),
    ("saml.signature.algorithm", None),
    ("saml_signature_canonicalization_method", None),
    ("saml.signing.certificate", None),
    ("saml.signing.private.key", None),
    ("saml_single_logout_service_url_artifact", None),
    ("saml_single_logout_service_url_post", None),
    ("saml_single_logout_service_url_redirect", None),
    ("saml_single_logout_service_url_soap", None),
];

fn extended(name: &str) -> Option<Option<&'static str>> {
    EXTENDED.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

/// The client's stored type, when the feature is on.
fn type_of(client: &Client) -> Option<&str> {
    client.attribute("type").filter(|_| enabled())
}

/// `Profile.isFeatureEnabled(CLIENT_TYPES) && client.getType() != null`.
pub fn has_type(client: &Client) -> bool {
    type_of(client).is_some()
}

/// A type value as the string an attribute stores.
fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `ClientTypeException` answered by `ClientsResource` / `ClientResource`: `ErrorResponse.error(message, params, 400)`.
fn refused(target: &Realm, message: &str, params: &[String]) -> Response {
    let params: Vec<String> = params.iter().map(|p| json_string(p)).collect();
    error(
        Some(target),
        400,
        format!(
            r#"{{"errorMessage":{},"params":[{}]}}"#,
            json_string(message),
            params.join(",")
        ),
    )
}

/// What a create or update does with the representation `rep` under the type the representation names (a create) or
/// the client already has (an update, `existing`): a changed type is refused, a non-applicable property is left out
/// (its setter ignores it), a property the type fixes is set to that value, and a different value (or a different
/// attribute value) is refused with the property names. Also records the type as the `type` attribute.
pub fn check(
    target: &Realm,
    rep: &mut Value,
    existing: Option<&Client>,
) -> Result<Option<Typed>, Response> {
    let asked = rep.get("type").and_then(Value::as_str).map(str::to_owned);
    if !enabled() {
        // Without the feature the type is stored as given.
        if let Some(t) = asked {
            set_attribute(rep, "type", &t);
        }
        return Ok(None);
    }
    if let Some(client) = existing {
        // `RepresentationToModel.updateClient`: `isEqualOrBothNull(resource.getType(), rep.getType())`.
        if client.attribute("type") != asked.as_deref() {
            return Err(refused(target, CANNOT_CHANGE, &[]));
        }
    }
    let Some(name) = asked else {
        return Ok(None);
    };
    let Ok(ty) = ClientType::resolve(target, &name, 0) else {
        return Err(refused(target, NOT_FOUND_MESSAGE, &[]));
    };
    let mut failed: Vec<String> = Vec::new();
    let Some(members) = rep.as_object_mut() else {
        return Ok(None);
    };
    let service_accounts_asked = members
        .get("serviceAccountsEnabled")
        .and_then(Value::as_bool)
        == Some(true);
    let protocol_asked = members.get("protocol").is_some_and(|v| !v.is_null());
    for property in SIMPLE {
        if !ty.applicable(property) {
            members.remove(*property);
            continue;
        }
        let Some(fixed) = ty.value(property) else {
            continue;
        };
        // Collections are never fixed by a type value (a `Set` is not a JSON array).
        if fixed.is_array() {
            continue;
        }
        match members.get(*property).filter(|v| !v.is_null()) {
            Some(given) if *given != fixed => failed.push((*property).to_owned()),
            // An update leaves the stored value of a property it does not carry.
            None | Some(_) if existing.is_some() => {}
            _ => {
                members.insert((*property).to_owned(), fixed);
            }
        }
    }
    if let Some(Value::Object(attributes)) = members.get_mut("attributes") {
        let names: Vec<String> = attributes.keys().cloned().collect();
        for name in names {
            if extended(&name).is_none() {
                continue;
            }
            if !ty.applicable(&name) {
                attributes.remove(&name);
                continue;
            }
            if let (Some(fixed), Some(given)) = (ty.value(&name), attributes.get(&name))
                && !given.is_null()
                && text_of(given) != text_of(&fixed)
            {
                failed.push(name);
            }
        }
    }
    if !failed.is_empty() {
        return Err(refused(target, VALIDATION_FAILED, &failed));
    }
    set_attribute(rep, "type", &name);
    Ok(Some(Typed {
        protocol: !protocol_asked && rep.get("protocol").is_some_and(|v| !v.is_null()),
        service_accounts: service_accounts_asked,
    }))
}

/// What of a typed client's representation the creation follows as the request gave it, not as the type completed
/// it (`ClientsResource.createClientModel` and the protocol's `setupClientDefaults` read the request's
/// representation, `RepresentationToModel.createClient` the type-aware model).
#[derive(Clone, Copy)]
pub struct Typed {
    /// The protocol is the type's, not the request's: no protocol defaults.
    pub protocol: bool,
    /// The request had `serviceAccountsEnabled` true: only then the service account user is made.
    pub service_accounts: bool,
}

fn set_attribute(rep: &mut Value, name: &str, value: &str) {
    let Some(members) = rep.as_object_mut() else {
        return;
    };
    let attributes = members
        .entry("attributes")
        .or_insert_with(|| Value::Object(Map::new()));
    if !attributes.is_object() {
        *attributes = Value::Object(Map::new());
    }
    attributes[name] = json!(value);
}

/// The client as `TypeAwareClientModelDelegate` shows it: non-applicable properties at their fixed value, the type's
/// values over the stored ones. `None` for a client without a type (or with the feature off).
pub fn effective(target: &Realm, client: &Client) -> Option<Client> {
    let name = type_of(client)?;
    let ty = ClientType::resolve(target, name, 0).ok()?;
    let mut c = client.clone();
    for (property, column) in [
        ("alwaysDisplayInConsole", "always_display_in_console"),
        ("bearerOnly", "bearer_only"),
        ("consentRequired", "consent_required"),
        ("standardFlowEnabled", "standard_flow_enabled"),
        ("implicitFlowEnabled", "implicit_flow_enabled"),
        ("directAccessGrantsEnabled", "direct_access_grants_enabled"),
        ("serviceAccountsEnabled", "service_accounts_enabled"),
        ("publicClient", "public_client"),
        ("frontchannelLogout", "frontchannel_logout"),
        ("protocol", "protocol"),
    ] {
        let shown = if !ty.applicable(property) {
            Some(if property == "protocol" {
                Value::Null
            } else {
                json!(false)
            })
        } else {
            ty.value(property)
        };
        if let Some(v) = shown {
            c.columns.insert(column.to_owned(), v);
        }
    }
    let flag = |c: &Client, column: &str, was: bool| {
        c.columns
            .get(column)
            .and_then(Value::as_bool)
            .unwrap_or(was)
    };
    c.public_client = flag(&c, "public_client", c.public_client);
    c.bearer_only = flag(&c, "bearer_only", c.bearer_only);
    c.consent_required = flag(&c, "consent_required", c.consent_required);
    c.direct_access_grants_enabled = flag(
        &c,
        "direct_access_grants_enabled",
        c.direct_access_grants_enabled,
    );
    c.service_accounts_enabled = flag(&c, "service_accounts_enabled", c.service_accounts_enabled);
    c.protocol = c
        .columns
        .get("protocol")
        .map(|v| v.as_str().map(str::to_owned))
        .unwrap_or(c.protocol);
    for (property, shown) in [("redirectUris", 0), ("webOrigins", 1)] {
        if !ty.applicable(property) {
            if shown == 0 {
                c.redirect_uris.clear();
            } else {
                c.web_origins.clear();
            }
        }
    }
    for option in ty.option_names() {
        let Some(not_applicable) = extended(&option) else {
            continue;
        };
        if !ty.applicable(&option) {
            match not_applicable {
                Some(v) => c.attributes.insert(option, v.to_owned()),
                None => c.attributes.remove(&option),
            };
        } else if let Some(v) = ty.value(&option) {
            c.attributes.insert(option, text_of(&v));
        }
    }
    Some(c)
}

/// `/admin/realms/{realm}/client-types`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !rest.is_empty() {
        return error(Some(target), 404, NOT_FOUND);
    }
    match request.method.as_str() {
        "GET" | "HEAD" => get(auth, target),
        "PUT" => put(request, auth, target).await,
        _ => error(Some(target), 405, METHOD_NOT_ALLOWED),
    }
}

fn get(auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_realm()) {
        return r;
    }
    let body = json!({
        "client-types": realm_types(target),
        "global-client-types": global(),
    });
    entity(Some(target), body.to_string())
}

/// `ClientTypeException` of the realm's types: `ErrorResponse.error(message, 400)`.
fn message(target: &Realm, text: &str) -> Response {
    super::error_message_in(Some(target), 400, text)
}

/// `DefaultClientTypeManager.validateAndCastConfiguration` of the realm's types.
fn validated(target: &Realm, types: &[Value]) -> Result<Vec<Value>, Response> {
    let mut used: Vec<String> = global()
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let mut kept = Vec::new();
    for t in types {
        if t.get("provider").and_then(Value::as_str) != Some(PROVIDER) {
            return Err(message(target, INVALID_PROVIDER));
        }
        let name = t.get("name").and_then(Value::as_str).unwrap_or_default();
        if used.iter().any(|n| n == name) {
            return Err(message(target, DUPLICATE));
        }
        let Some(config) = t.get("config").and_then(Value::as_object) else {
            return Err(super::uncaught_null(
                Some(target),
                "org.keycloak.representations.idm.ClientTypeRepresentation.getConfig()",
                "clientType",
            ));
        };
        for entry in config.values() {
            let applicable = entry.get("applicable").and_then(Value::as_bool);
            let value = entry.get("value").filter(|v| !v.is_null());
            match applicable {
                None => return Err(message(target, FIELD_NOT_APPLICABLE)),
                Some(false) if value.is_some() => {
                    return Err(message(target, INVALID_CONFIGURATION));
                }
                _ => {}
            }
        }
        used.push(name.to_owned());
        kept.push(t.clone());
    }
    Ok(kept)
}

async fn put(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let root = match json::bind(&request.body, &REPRESENTATION) {
        Ok(root) => Some(root),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => return e.response(class),
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let types = root.as_ref().map(Json::value).and_then(|v| {
        v.get("client-types")
            .and_then(Value::as_array)
            .map(|a| a.to_vec())
    });
    let Some(types) = types else {
        return super::uncaught_null(
            Some(target),
            "java.util.List.stream()",
            "clientTypes.getRealmClientTypes()",
        );
    };
    let types = match validated(target, &types) {
        Ok(t) => t,
        Err(r) => return r,
    };
    let stored = json!({ "client-types": types }).to_string();
    let before = State::of(target);
    let mut after = before.clone();
    match after
        .attributes
        .iter_mut()
        .find(|(k, _)| k == REALM_ATTRIBUTE)
    {
        Some(e) => e.1 = Some(stored),
        None => after
            .attributes
            .push((REALM_ATTRIBUTE.to_owned(), Some(stored))),
    }
    let writes = writes(&target.id, &before, &after);
    if let Err(e) = store::backend().execute(&writes).await {
        warn(&e);
        return error(Some(target), 500, SERVER_ERROR);
    }
    if let Err(e) = realm::apply_writes(&target.id, &writes).await {
        warn(&e);
    }
    let updated = realm::realm_by_id(&target.id);
    no_content(request, updated.as_deref().or(Some(target)))
}
