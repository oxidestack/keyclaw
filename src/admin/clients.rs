//! `ClientsResource` and `ClientResource`: client list, create, read, update and delete, the client secret, the service
//! account user, the client's default and optional client scopes, and its protocol mappers
//! ([`super::protocol_mappers`]).
//!
//! Rows are written as `RepresentationToModel.createClient` and the JPA adapters write them (shared with the realm
//! import, `realm::import::clients`) on a [`Staging`] over the realm's stored rows; the read model is reloaded after
//! every change, and representations are built from it. Sets and `HashMap`s (redirect URIs, web origins, attributes,
//! client scope names) keep stored order: their Java iteration order is not contract.

use serde_json::{Value, json};

use super::auth::{AdminAuth, Permissions};
use super::events::{AdminEventBuilder, Operation};
use super::realms::query_param;
use super::users::{bool_param, int_param, jbool, jlong, jtext, server_error};
use super::{
    FORBIDDEN, METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity, error, error_message_in,
};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{self, BindError, Class, Json, Shape};
use crate::main_plane::boxed;
use crate::realm::client_policies as cp;
use crate::realm::import::clients as model_clients;
use crate::realm::import::{Failure, boolean, field, string_map, strings, text};
use crate::realm::model::{Client, ProtocolMapper};
use crate::realm::rows::Staging;
use crate::realm::{Realm, Table, Tables};
use crate::store::{self, Write};

// ---------------------------------------------------------------------------------------------------------------
// Bound representations
// ---------------------------------------------------------------------------------------------------------------

static STRINGS: Shape = Shape::List(&Shape::Str);
static STRING_MAP: Shape = Shape::Map(&Shape::Str);

/// `ProtocolMapperRepresentation`, in Jackson's write order.
pub static MAPPER_REP: Class = Class {
    name: "ProtocolMapperRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("protocol", Shape::Str),
        ("protocolMapper", Shape::Str),
        ("consentRequired", Shape::Bool),
        ("consentText", Shape::Str),
        ("config", STRING_MAP),
    ],
};

/// `ClientRepresentation`, in Jackson's write order (field order).
pub static CLIENT_REP: Class = Class {
    name: "ClientRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("clientId", Shape::Str),
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("type", Shape::Str),
        ("rootUrl", Shape::Str),
        ("adminUrl", Shape::Str),
        ("baseUrl", Shape::Str),
        ("surrogateAuthRequired", Shape::Bool),
        ("enabled", Shape::Bool),
        ("alwaysDisplayInConsole", Shape::Bool),
        ("clientAuthenticatorType", Shape::Str),
        ("secret", Shape::Str),
        ("registrationAccessToken", Shape::Str),
        ("defaultRoles", STRINGS),
        ("redirectUris", STRINGS),
        ("webOrigins", STRINGS),
        ("notBefore", Shape::Int),
        ("bearerOnly", Shape::Bool),
        ("consentRequired", Shape::Bool),
        ("standardFlowEnabled", Shape::Bool),
        ("implicitFlowEnabled", Shape::Bool),
        ("directAccessGrantsEnabled", Shape::Bool),
        ("serviceAccountsEnabled", Shape::Bool),
        ("authorizationServicesEnabled", Shape::Bool),
        ("directGrantsOnly", Shape::Bool),
        ("publicClient", Shape::Bool),
        ("frontchannelLogout", Shape::Bool),
        ("protocol", Shape::Str),
        ("attributes", STRING_MAP),
        ("authenticationFlowBindingOverrides", STRING_MAP),
        ("fullScopeAllowed", Shape::Bool),
        ("nodeReRegistrationTimeout", Shape::Int),
        ("registeredNodes", Shape::Map(&Shape::Int)),
        ("protocolMappers", Shape::List(&Shape::Class(&MAPPER_REP))),
        ("clientTemplate", Shape::Str),
        ("useTemplateConfig", Shape::Bool),
        ("useTemplateScope", Shape::Bool),
        ("useTemplateMappers", Shape::Bool),
        ("defaultClientScopes", STRINGS),
        ("optionalClientScopes", STRINGS),
        ("authorizationSettings", Shape::Class(&RESOURCE_SERVER_REP)),
        ("access", Shape::Map(&Shape::Bool)),
        ("origin", Shape::Str),
    ],
};

/// `ScopeRepresentation`, in Jackson's write order.
pub static SCOPE_REP: Class = Class {
    name: "ScopeRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("iconUri", Shape::Str),
        ("policies", Shape::List(&Shape::Class(&POLICY_REP))),
        ("resources", Shape::List(&Shape::Class(&RESOURCE_REP))),
        ("displayName", Shape::Str),
    ],
};

/// `ResourceOwnerRepresentation`.
pub static OWNER_REP: Class = Class {
    name: "ResourceOwnerRepresentation",
    properties: &[("id", Shape::Str), ("name", Shape::Str)],
};

/// `Set<ScopeRepresentation>`: `ScopeRepresentation(String name)` binds a bare string.
static SCOPES: Shape = Shape::List(&Shape::Creator(&SCOPE_REP, "name"));

/// `ResourceRepresentation`, in Jackson's write order (the renamed `_id`, `uris`, `scopes`, `icon_uri` last).
pub static RESOURCE_REP: Class = Class {
    name: "ResourceRepresentation",
    properties: &[
        ("name", Shape::Str),
        ("type", Shape::Str),
        ("owner", Shape::Creator(&OWNER_REP, "id")),
        ("ownerManagedAccess", Shape::Bool),
        ("displayName", Shape::Str),
        ("attributes", Shape::Map(&STRINGS)),
        ("_id", Shape::Str),
        ("uris", STRINGS),
        ("scopes", SCOPES),
        ("icon_uri", Shape::Str),
        // Setter names only (`@JsonSetter("uri")`, `@JsonSetter("resource_scopes")`): read, never written.
        ("uri", Shape::Str),
        ("resource_scopes", SCOPES),
    ],
};

/// `PolicyRepresentation`, in Jackson's write order.
pub static POLICY_REP: Class = Class {
    name: "PolicyRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("type", Shape::Str),
        ("policies", STRINGS),
        ("resources", STRINGS),
        ("scopes", STRINGS),
        ("logic", Shape::Str),
        ("decisionStrategy", Shape::Str),
        ("owner", Shape::Str),
        ("resourceType", Shape::Str),
        ("resourcesData", Shape::List(&Shape::Class(&RESOURCE_REP))),
        ("scopesData", Shape::List(&Shape::Class(&SCOPE_REP))),
        ("config", STRING_MAP),
    ],
};

/// `ResourceServerRepresentation`, in Jackson's write order.
pub static RESOURCE_SERVER_REP: Class = Class {
    name: "ResourceServerRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("clientId", Shape::Str),
        ("name", Shape::Str),
        ("allowRemoteResourceManagement", Shape::Bool),
        ("policyEnforcementMode", Shape::Str),
        ("resources", Shape::List(&Shape::Class(&RESOURCE_REP))),
        ("policies", Shape::List(&Shape::Class(&POLICY_REP))),
        ("scopes", Shape::List(&Shape::Class(&SCOPE_REP))),
        ("decisionStrategy", Shape::Str),
        ("authorizationSchema", Shape::Any),
    ],
};

/// A bound body: the root object, or the answer for a body that does not bind (`None`: no content or `null`).
pub fn bind(request: &Request, class: &'static Class) -> Result<Option<Json>, Response> {
    match json::bind(&request.body, class) {
        Ok(root) => Ok(Some(root)),
        Err((BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

/// The last non-null value of a member (setters run in document order).
pub fn member<'a>(members: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    members
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .filter(|v| !matches!(v, Json::Null))
}

/// `JsonSerialization.writeValueAsString` of a bound bean: properties in the class's order, nulls left out, values as
/// the Java types hold them; primitive properties (`ProtocolMapperRepresentation.consentRequired`) and initialised
/// ones (its `config`) are always written. `rewrite` may replace a property's written value (`None` drops it).
pub fn serialize(
    v: &Json,
    shape: Shape,
    rewrite: &dyn Fn(&str, &str, String) -> Option<String>,
) -> Option<String> {
    match shape {
        Shape::Str => jtext(v).map(|s| json_string(&s)),
        Shape::Bool => jbool(v).map(|b| b.to_string()),
        Shape::Int | Shape::Long => jlong(v).map(|n| n.to_string()),
        Shape::Any => (!matches!(v, Json::Null)).then(|| v.to_text()),
        Shape::Enum(_) => jtext(v).map(|s| json_string(&s)),
        Shape::List(inner) => match v {
            Json::Array(items) => Some(format!(
                "[{}]",
                items
                    .iter()
                    .map(|i| serialize(i, *inner, rewrite).unwrap_or_else(|| "null".into()))
                    .collect::<Vec<_>>()
                    .join(",")
            )),
            _ => None,
        },
        Shape::Map(inner) => match v {
            Json::Object(members) => {
                // A `LinkedHashMap`: a repeated key keeps its first position and its last value.
                let mut keys: Vec<&str> = Vec::new();
                for (k, _) in members {
                    if !keys.contains(&k.as_str()) {
                        keys.push(k);
                    }
                }
                // `JsonSerialization`'s mapper includes `NON_NULL` for map contents too: a null value is left out.
                let items: Vec<String> = keys
                    .iter()
                    .filter_map(|k| {
                        let value = members
                            .iter()
                            .rev()
                            .find(|(m, _)| m == k)
                            .map(|(_, v)| v)
                            .unwrap();
                        serialize(value, *inner, rewrite).map(|v| format!("{}:{v}", json_string(k)))
                    })
                    .collect();
                Some(format!("{{{}}}", items.join(",")))
            }
            _ => None,
        },
        Shape::Creator(class, property) => match v {
            Json::String(_) => serialize(
                &Json::Object(vec![((*property).to_owned(), v.clone())]),
                Shape::Class(class),
                rewrite,
            ),
            _ => serialize(v, Shape::Class(class), rewrite),
        },
        Shape::Class(class) | Shape::Lenient(class) => {
            let members = v.members()?;
            let mut parts = Vec::new();
            for (name, shape) in class.properties {
                if json::setter_only(class.name, name) {
                    continue;
                }
                let written = match member(members, name) {
                    Some(value) => serialize(value, *shape, rewrite),
                    None => match (class.name, *name) {
                        ("ProtocolMapperRepresentation", "consentRequired") => Some("false".into()),
                        ("ProtocolMapperRepresentation", "config") => Some("{}".into()),
                        // The authorization representations' initialised fields.
                        ("ResourceServerRepresentation", "allowRemoteResourceManagement") => {
                            Some("true".into())
                        }
                        ("ResourceServerRepresentation", "policyEnforcementMode") => {
                            Some("\"ENFORCING\"".into())
                        }
                        ("ResourceServerRepresentation", "resources" | "policies" | "scopes") => {
                            Some("[]".into())
                        }
                        ("PolicyRepresentation", "logic") => Some("\"POSITIVE\"".into()),
                        ("PolicyRepresentation", "decisionStrategy") => {
                            Some("\"UNANIMOUS\"".into())
                        }
                        ("PolicyRepresentation", "config") => Some("{}".into()),
                        _ => None,
                    },
                };
                if let Some(text) = written.and_then(|t| rewrite(class.name, name, t)) {
                    parts.push(format!("{}:{}", json_string(name), text));
                }
            }
            Some(format!("{{{}}}", parts.join(",")))
        }
    }
}

fn keep(_: &str, _: &str, text: String) -> Option<String> {
    Some(text)
}

/// The admin event representation of a client body: `StripSecretsUtils.stripClient` (the secret masked, the rotated
/// secret attribute removed).
fn client_event_json(v: &Json) -> String {
    let rewrite = |class: &str, name: &str, text: String| -> Option<String> {
        match (class, name) {
            ("ClientRepresentation", "secret") => Some(json_string("**********")),
            // `@JsonInclude(NON_EMPTY)`.
            ("ResourceRepresentation", "scopes")
            | ("PolicyRepresentation", "resourcesData" | "scopesData")
                if text == "[]" =>
            {
                None
            }
            ("ClientRepresentation", "attributes") => {
                let parsed: serde_json::Map<String, Value> = serde_json::from_str(&text).ok()?;
                if !parsed.contains_key("client.secret.rotated") {
                    return Some(text);
                }
                // Rebuild without the key, keeping the order.
                let Json::Object(members) = json::parse(&text)? else {
                    return Some(text);
                };
                let kept: Vec<(String, Json)> = members
                    .into_iter()
                    .filter(|(k, _)| k != "client.secret.rotated")
                    .collect();
                Some(Json::Object(kept).to_text())
            }
            _ => Some(text),
        }
    };
    // `getAuthorizationServicesEnabled()` answers true whenever `authorizationSettings` is non-null.
    if let Json::Object(members) = v
        && member(members, "authorizationSettings").is_some()
    {
        let mut members = members.clone();
        members.push(("authorizationServicesEnabled".into(), Json::Bool(true)));
        return serialize(&Json::Object(members), Shape::Class(&CLIENT_REP), &rewrite)
            .unwrap_or_default();
    }
    serialize(v, Shape::Class(&CLIENT_REP), &rewrite).unwrap_or_default()
}

/// The admin event representation of a protocol mapper body.
pub fn mapper_event_json(v: &Json) -> String {
    serialize(v, Shape::Class(&MAPPER_REP), &keep).unwrap_or_default()
}

/// A list of protocol mapper bodies (`add-models`).
pub fn mappers_event_json(v: &Json) -> String {
    static MAPPER: Shape = Shape::Class(&MAPPER_REP);
    serialize(v, Shape::List(&MAPPER), &keep).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------------------------
// Shared plumbing
// ---------------------------------------------------------------------------------------------------------------

/// The request path relative to the realm's admin root (`resourcePath(uriInfo)`).
pub fn relative_path(request: &Request, target: &Realm) -> String {
    let path = request.path();
    let prefix = format!(
        "/admin/realms/{}/",
        crate::realm::http::path_segment(&target.name)
    );
    path.strip_prefix(&prefix)
        .unwrap_or(path)
        .trim_end_matches('/')
        .to_owned()
}

pub fn event(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    resource: &str,
    op: Operation,
    path: &str,
) -> AdminEventBuilder {
    AdminEventBuilder::new(target, auth, request)
        .resource(resource)
        .operation(op)
        .resource_path(&[path])
}

/// Applies `writes` (plus the event row when the realm stores admin events), then reloads the read model. An event
/// whose `resourcePath(session.getContext().getUri())` throws (the realm `frontendUrl` does not build) answers 500
/// and writes nothing, as the oracle rolls back.
pub async fn commit(
    target: &Realm,
    writes: Vec<Write>,
    event: Option<&AdminEventBuilder>,
) -> Result<(), Response> {
    crate::stack::debug_boxed(|| commit_raw(target, writes, event))
        .await
        .map_err(|e| match e {
            Ok(r) => r,
            Err(m) => server_error(&m),
        })
}

/// [`commit`] that hands a storage failure back as its text (`Err(Err(text))`), for a caller that answers some of
/// them itself (a unique violation); a refused event is `Err(Ok(response))`.
pub async fn commit_raw(
    target: &Realm,
    mut writes: Vec<Write>,
    event: Option<&AdminEventBuilder>,
) -> Result<(), Result<Response, String>> {
    if let Some(r) = event.and_then(AdminEventBuilder::uri_failure) {
        return Err(Ok(r));
    }
    if let Some(w) = event.and_then(|e| e.success(current_details(target))) {
        writes.push(w);
    }
    crate::stack::debug_boxed(|| store::backend().execute(&writes))
        .await
        .map_err(Err)?;
    if !crate::realm::model_reads(&writes) {
        return Ok(());
    }
    // A role-only change patches the realm's model; other changes rebuild it.
    crate::stack::debug_boxed(|| crate::realm::apply_writes(&target.id, &writes))
        .await
        .map_err(Err)
}

/// `adminEventsDetailsEnabled` as the realm has it now.
fn current_details(target: &Realm) -> bool {
    target.column_bool("admin_events_details_enabled")
}

/// The stored rows of `tables` (each filtered by its key) as one [`Tables`], for a [`Staging::stored`].
pub async fn stored(
    specs: &[(&'static str, Vec<(&'static str, Value)>)],
) -> Result<Tables, String> {
    let mut out = Vec::new();
    for (table, key) in specs {
        let key: Vec<(&str, Value)> = key.iter().map(|(c, v)| (*c, v.clone())).collect();
        let rows = crate::stack::debug_boxed(|| store::backend().select(table, &key)).await?;
        let mut t = rows.0;
        t.name = (*table).to_owned();
        out.push(Table {
            name: t.name,
            columns: t.columns,
            rows: t.rows,
        });
    }
    Ok(Tables(out))
}

/// The rows a client's creation reads: the realm, its clients, client scopes and defaults, and what a new service
/// account user gets.
async fn creation_rows(realm_id: &str) -> Result<Tables, String> {
    let realm = || vec![("realm_id", json!(realm_id))];
    stored(&[
        ("realm", vec![("id", json!(realm_id))]),
        ("client", realm()),
        ("client_scope", realm()),
        ("default_client_scope", realm()),
        ("realm_default_groups", realm()),
        ("required_action_provider", realm()),
    ])
    .await
}

/// [`creation_rows`] with only the realm's clients a client created from `rep` can collide with: the one with its `id`,
/// and the one with its `clientId` (`createClientModel` takes the `id` when the representation has no `clientId`).
/// `createClientModel` reads no other client, and reading every one made a create's cost grow with the realm's clients
async fn creation_rows_for(realm_id: &str, rep: &Value) -> Result<Tables, String> {
    let mut tables = crate::stack::debug_boxed(|| creation_rows_without_clients(realm_id)).await?;
    let id = text(field(rep, "id"));
    let client_id = text(field(rep, "clientId")).or_else(|| id.clone());
    let mut keys = Vec::new();
    if let Some(id) = id {
        keys.push(vec![("realm_id", json!(realm_id)), ("id", json!(id))]);
    }
    if let Some(client_id) = client_id {
        keys.push(vec![
            ("realm_id", json!(realm_id)),
            ("client_id", json!(client_id)),
        ]);
    }
    let mut clients: Option<Table> = None;
    for key in keys {
        let rows = crate::stack::debug_boxed(|| store::backend().select("client", &key))
            .await?
            .0;
        match clients.as_mut() {
            None => clients = Some(rows),
            Some(t) => {
                let at = t.column("id");
                for r in rows.rows {
                    if !t.rows.iter().any(|x| x[at] == r[at]) {
                        t.rows.push(r);
                    }
                }
            }
        }
    }
    let mut clients = match clients {
        Some(t) => t,
        // Neither an `id` nor a `clientId`: the generated id collides with no client; the table's columns only.
        None => {
            crate::stack::debug_boxed(|| store::backend().select("client", &[("id", Value::Null)]))
                .await?
                .0
        }
    };
    clients.name = "client".to_owned();
    tables.0.insert(1, clients);
    Ok(tables)
}

/// [`creation_rows`] but the clients.
async fn creation_rows_without_clients(realm_id: &str) -> Result<Tables, String> {
    let realm = || vec![("realm_id", json!(realm_id))];
    stored(&[
        ("realm", vec![("id", json!(realm_id))]),
        ("client_scope", realm()),
        ("default_client_scope", realm()),
        ("realm_default_groups", realm()),
        ("required_action_provider", realm()),
    ])
    .await
}

/// The rows one client's update or removal reads, on top of [`creation_rows`].
pub(super) async fn client_rows(realm_id: &str, client: &str) -> Result<Tables, String> {
    let mut tables = crate::stack::debug_boxed(|| creation_rows(realm_id)).await?;
    let by_client = || vec![("client_id", json!(client))];
    let more = stored(&[
        ("client_attributes", by_client()),
        ("redirect_uris", by_client()),
        ("web_origins", by_client()),
        ("client_scope_client", by_client()),
        ("protocol_mapper", by_client()),
        ("client_auth_flow_bindings", by_client()),
        (
            "user_entity",
            vec![
                ("realm_id", json!(realm_id)),
                ("service_account_client_link", json!(client)),
            ],
        ),
    ])
    .await?;
    tables.0.extend(more.0);
    Ok(tables)
}

fn not_allowed(target: &Realm) -> Response {
    error(Some(target), 405, METHOD_NOT_ALLOWED)
}

fn not_found(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        404,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

// ---------------------------------------------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------------------------------------------

/// `RealmAdminResource.getClients()`: everything under `/admin/realms/{realm}/clients`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/')
            .map(crate::realm::http::percent_decode)
            .collect()
    };
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    match (segs.as_slice(), method) {
        ([], "GET") => crate::stack::debug_boxed(|| list(request, auth, target)).await,
        ([], "POST") => crate::stack::debug_boxed(|| create(request, auth, target)).await,
        ([], _) => not_allowed(target),
        ([id, tail @ ..], _) => {
            let p = auth.on(target);
            // `ClientsResource.getClient`.
            let Some(client) = target.client_by_id(id) else {
                // `ClientStorageManager.getClientById`: a storage id asks its provider.
                if crate::providers::custom_storage::storage_id(id).is_some() {
                    match crate::stack::debug_boxed(|| {
                        crate::providers::custom_storage::hardcoded_by_id(&target.id, id)
                    })
                    .await
                    {
                        Ok(Some(c)) if tail.is_empty() && method == "GET" => {
                            let view = p.can_view_clients() || p.can_view_client(&c.id());
                            if let Err(r) = p.require(view) {
                                return r;
                            }
                            return entity(
                                Some(target),
                                crate::providers::custom_storage::hardcoded_representation(
                                    target, &c, view,
                                ),
                            );
                        }
                        // `AbstractReadOnlyClientStorageAdapter`: every write throws `ReadOnlyException`, and the
                        // installation providers find no client authenticator (`getClientAuthenticatorType` is
                        // null: a `NullPointerException`); the reads serve the adapter.
                        Ok(Some(_)) if method != "GET" => {
                            return super::uncaught(
                                "org.keycloak.storage.ReadOnlyException: client is read only for this update",
                            );
                        }
                        Ok(Some(_)) if tail.first() == Some(&"installation") => {
                            return super::uncaught(
                                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.authentication.ClientAuthenticatorFactory.getAdapterConfiguration(org.keycloak.models.ClientModel)\" because \"authenticator\" is null",
                            );
                        }
                        Ok(Some(c)) => {
                            let model = c.model(target);
                            crate::logging::mdc_request_put("clientId", Some(&model.client_id));
                            crate::tracing_provider::trace_attribute_at(
                                "ClientsResource",
                                crate::tracing_provider::attributes::CLIENT_ID,
                                &model.client_id,
                            );
                            return crate::stack::debug_boxed(|| {
                                client_resource(request, auth, target, &model, tail, method)
                            })
                            .await;
                        }
                        Ok(None) => {}
                        Err(e) => return server_error(&e),
                    }
                }
                let thrown = if p.can_list_clients() {
                    not_found(target, "Could not find client")
                } else {
                    error(Some(target), 403, FORBIDDEN)
                };
                return thrown.thrown_by("ClientsResource", "{client-uuid}");
            };
            // `session.getContext().setClient(clientModel)` (`ClientsResource.java:272`): the MDC's `clientId` and, on
            // the `getClient` locator's span, `kc.clientId`.
            crate::logging::mdc_request_put("clientId", Some(&client.client_id));
            crate::tracing_provider::trace_attribute_at(
                "ClientsResource",
                crate::tracing_provider::attributes::CLIENT_ID,
                &client.client_id,
            );
            crate::stack::debug_boxed(|| {
                client_resource(request, auth, target, client, tail, method)
            })
            .await
        }
    }
}

async fn client_resource(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    tail: &[&str],
    method: &str,
) -> Response {
    if let Some(r) =
        super::consumes::refused(request, Some(target), super::consumes::Scope::Client, tail)
    {
        return r;
    }
    // A path some `ClientResource` method serves with another method: 404 for the methods JAX-RS knows a resource
    // for, 405 otherwise.
    let mismatch = || {
        if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
            error(Some(target), 404, NOT_FOUND)
        } else {
            not_allowed(target)
        }
    };
    match (tail, method) {
        ([], "GET") => boxed(|| get(request, auth, target, client)).await,
        ([], "PUT") => boxed(|| update(request, auth, target, client)).await,
        ([], "DELETE") => boxed(|| delete(request, auth, target, client)).await,
        ([], _) => mismatch(),
        (["client-secret"], "GET") => secret(auth, target, client),
        (["client-secret"], "POST") => {
            boxed(|| regenerate_secret(request, auth, target, client)).await
        }
        (["client-secret"], _) => mismatch(),
        (["client-secret", "rotated"], "GET") => rotated_secret(auth, target, client),
        (["client-secret", "rotated"], "DELETE") => {
            boxed(|| invalidate_rotated_secret(request, auth, target, client)).await
        }
        (["client-secret", "rotated"], _) => mismatch(),
        (["registration-access-token"], "POST") => {
            boxed(|| regenerate_registration_access_token(request, auth, target, client)).await
        }
        (["registration-access-token"], _) => mismatch(),
        (["nodes"], "POST") => boxed(|| register_node(request, auth, target, client)).await,
        (["nodes", node], "DELETE") => {
            boxed(|| unregister_node(request, auth, target, client, node)).await
        }
        (["nodes", ..], _) => mismatch(),
        (["test-nodes-available"], "GET") => {
            boxed(|| test_nodes_available(request, auth, target, client)).await
        }
        (["test-nodes-available"], _) => mismatch(),
        (["push-revocation"], "POST") => {
            boxed(|| push_revocation(request, auth, target, client)).await
        }
        (["push-revocation"], _) => mismatch(),
        (["service-account-user"], "GET") => {
            boxed(|| service_account_user(request, auth, target, client)).await
        }
        (["service-account-user"], _) => mismatch(),
        ([kind @ ("default-client-scopes" | "optional-client-scopes")], "GET") => {
            client_scopes(auth, target, client, *kind == "default-client-scopes")
        }
        (
            [
                kind @ ("default-client-scopes" | "optional-client-scopes"),
                scope,
            ],
            "PUT" | "DELETE",
        ) => {
            boxed(|| {
                scope_assignment(
                    request,
                    auth,
                    target,
                    client,
                    scope,
                    *kind == "default-client-scopes",
                )
            })
            .await
        }
        (["default-client-scopes" | "optional-client-scopes", ..], _) => mismatch(),
        (["certificates", attr], "GET") => certificate(auth, target, client, attr),
        (["certificates", _], "POST") => error(Some(target), 404, NOT_FOUND),
        (["certificates", _], _) => not_allowed(target),
        (["certificates", attr, "generate"], "POST") => {
            boxed(|| generate_certificate(request, auth, target, client, attr)).await
        }
        (["certificates", _, "generate"], _) => error(Some(target), 404, NOT_FOUND),
        (["certificates", attr, "download"], "POST") => {
            boxed(|| super::client_certificates::download(request, auth, target, client, attr))
                .await
        }
        (["certificates", attr, "generate-and-download"], "POST") => {
            boxed(|| {
                super::client_certificates::generate_and_download(
                    request, auth, target, client, attr,
                )
            })
            .await
        }
        (["certificates", attr, "upload" | "upload-certificate"], "POST") => {
            boxed(|| super::client_certificates::upload(request, auth, target, client, attr)).await
        }
        (
            [
                "certificates",
                _,
                "download" | "generate-and-download" | "upload" | "upload-certificate",
            ],
            _,
        ) => error(Some(target), 404, NOT_FOUND),
        ([kind @ ("session-count" | "offline-session-count")], "GET") => {
            boxed(|| session_count(auth, target, client, *kind == "offline-session-count")).await
        }
        ([kind @ ("user-sessions" | "offline-sessions")], "GET") => {
            boxed(|| sessions(request, auth, target, client, *kind == "offline-sessions")).await
        }
        (["session-count" | "offline-session-count" | "user-sessions" | "offline-sessions"], _) => {
            mismatch()
        }
        // An empty `{providerId}` matches no `@Path` template.
        (["installation", "providers", provider], "GET") if !provider.is_empty() => {
            boxed(|| super::installation::handle(request, auth, target, client, provider)).await
        }
        (["installation", "providers", _], _) => mismatch(),
        // The locator (`ClientResource.clientScopeEvaluateResource`) hands `session.getContext().getUri()` on, so a
        // realm `frontendUrl` that does not build is a 500 for any method and sub-path (oracle).
        (["evaluate-scopes", rest @ ..], m) => {
            match super::location::require_context_uri(request, target) {
                Err(r) => r,
                Ok(()) if m == "GET" => {
                    boxed(|| evaluate(request, auth, target, client, rest)).await
                }
                Ok(()) => mismatch(),
            }
        }
        (["roles", rest @ ..], _) => {
            let container = super::roles::Container::Client(client);
            boxed(|| super::roles::container(request, auth, target, container, rest, method)).await
        }
        (["scope-mappings", rest @ ..], _) => {
            let owner = super::scope_mappings::Owner::Client(client);
            boxed(|| super::scope_mappings::handle(request, auth, target, owner, rest, method))
                .await
        }
        (["authz", rest @ ..], _) => {
            boxed(|| super::authz::handle(request, auth, target, client, rest, method)).await
        }
        // `getManagementPermissions` (`auth.roles().requireView(client)`, i.e. the client's view check) and
        // `setManagementPermissionsEnabled` (`auth.clients().requireManage(client)`), after the body is bound and the
        // feature is required.
        (["management", "permissions"], "GET" | "PUT") => {
            use super::roles::{
                ManagementRequest, bind_management, management_answer, require_management_feature,
            };
            let req = match bind_management(request, method) {
                Ok(r) => r,
                Err(r) => return r,
            };
            if let Err(r) = require_management_feature(target) {
                return r;
            }
            let p = auth.on(target);
            let allowed = match req {
                ManagementRequest::Get => p.can_view_client(&client.id),
                ManagementRequest::Put(_) => p.can_manage_client(&client.id),
            };
            if let Err(r) = p.require(allowed) {
                return r;
            }
            let object = crate::authz::admin_permissions_v1::Object::Client(&client.id);
            boxed(|| management_answer(target, object, req)).await
        }
        (["management", "permissions"], _) => mismatch(),
        (["protocol-mappers", rest @ ..], _) => {
            let p = auth.on(target);
            let owner = super::protocol_mappers::Owner::Client(client.clone());
            boxed(|| {
                super::protocol_mappers::handle(
                    request,
                    auth,
                    target,
                    owner,
                    p.can_view_client(&client.id),
                    p.can_manage_client(&client.id),
                    rest,
                    method,
                )
            })
            .await
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Representations
// ---------------------------------------------------------------------------------------------------------------

/// `ClientPermissions.getAccess`: `view`, `configure`, `manage` (a `HashMap`; this is the order the oracle wrote);
/// the realm's fine-grained admin permissions client is neither manageable nor configurable.
fn access(target: &Realm, p: &Permissions, c: &Client) -> String {
    let admin_permissions_client =
        target.attribute(crate::authz::admin_permissions::CLIENT_ATTRIBUTE) == Some(c.id.as_str());
    let manage = !admin_permissions_client && p.can_manage_client(&c.id);
    let configure = !admin_permissions_client && p.can_configure_client(&c.id);
    format!(
        r#"{{"view":{},"configure":{configure},"manage":{manage}}}"#,
        p.can_view_client(&c.id)
    )
}

/// `ModelToRepresentation.toRepresentation(ProtocolMapperModel)`.
pub fn mapper_rep(m: &ProtocolMapper, config: &[(String, String)]) -> String {
    let config: Vec<String> = config
        .iter()
        .map(|(k, v)| format!("{}:{}", json_string(k), json_string(v)))
        .collect();
    format!(
        r#"{{"id":{},"name":{},"protocol":{},"protocolMapper":{},"consentRequired":false,"config":{{{}}}}}"#,
        json_string(&m.id),
        json_string(&m.name),
        json_string(&m.protocol),
        json_string(&m.mapper),
        config.join(",")
    )
}

/// A mapper's stored configuration as (name, value) pairs.
pub fn stored_config(m: &ProtocolMapper) -> Vec<(String, String)> {
    let mut config: Vec<(String, String)> = m
        .config
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    config.sort();
    config
}

/// `KeycloakModelUtils.getAcceptedClientScopeProtocols`.
pub fn accepted_protocols(client: &Client) -> Vec<&str> {
    match client.protocol.as_deref().unwrap_or("openid-connect") {
        "openid-connect" => vec!["openid-connect", "oid4vc"],
        other => vec![other],
    }
}

/// `ClientModel.getClientScopes(default)`: (id, name) of the attached scopes whose protocol the client accepts.
pub fn attached_scopes<'a>(
    target: &'a Realm,
    client: &Client,
    default: bool,
) -> Vec<(&'a str, &'a str)> {
    let accepted = accepted_protocols(client);
    let removed = crate::realm::scope_cache::read(&client.id, default, |id| {
        target.client_scope(id).is_some()
    });
    client
        .scopes
        .iter()
        .filter(|(_, d)| *d == default)
        .filter_map(|(id, _)| target.client_scope(id))
        .chain(removed.iter().filter_map(|id| target.client_scope(id)))
        .filter(|s| s.protocol.as_deref().is_some_and(|p| accepted.contains(&p)))
        .map(|s| (s.id.as_str(), s.name.as_str()))
        .collect()
}

/// `ModelToRepresentation.isRealmClient`.
fn is_realm_client(target: &Realm, client_id: &str) -> bool {
    if client_id == "broker" {
        return true;
    }
    if target.name == crate::realm::seed::ADMIN_REALM {
        client_id
            .strip_suffix("-realm")
            .is_some_and(|name| crate::realm::realm(name).is_some())
    } else {
        client_id == "realm-management"
    }
}

/// `ModelToRepresentation.toRepresentation(ClientModel)` with `access`.
pub fn representation(target: &Realm, p: &Permissions, c: &Client) -> String {
    representation_with(
        target,
        c,
        None,
        None,
        Some(access(target, p, c)),
        false,
        None,
    )
}

/// `ClientModel.getRegisteredNodes`: (node, registration time) of `client_node_registrations`, every client's when
/// `client` is `None`, in stored order (a `HashMap` in Keycloak; its order is not contract).
async fn registered_nodes(client: Option<&str>) -> Result<Vec<(String, String, i64)>, String> {
    let key: Vec<(&str, Value)> = client
        .map(|c| vec![("client_id", json!(c))])
        .unwrap_or_default();
    let rows =
        crate::stack::debug_boxed(|| store::backend().select("client_node_registrations", &key))
            .await?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.str("client_id").to_owned(),
                r.str("name").to_owned(),
                r.value("value").as_i64().unwrap_or(0),
            )
        })
        .collect())
}

/// The nodes of `client` among [`registered_nodes`].
fn nodes_of(all: &[(String, String, i64)], client: &str) -> Vec<(String, i64)> {
    all.iter()
        .filter(|(c, _, _)| c == client)
        .map(|(_, n, t)| (n.clone(), *t))
        .collect()
}

/// `ModelToRepresentation.toRepresentation(ClientModel)`, with the `registrationAccessToken` a client registration
/// answer carries, the `access` the admin API adds, whether the client has a resource server
/// (`authorizationServicesEnabled`, written when it has and the feature is on) and the `authorizationSettings` JSON a
/// client registration update echoes.
pub(crate) fn representation_with(
    target: &Realm,
    c: &Client,
    registration_access_token: Option<&str>,
    default_roles: Option<&[String]>,
    access: Option<String>,
    authorization: bool,
    authorization_settings: Option<&str>,
) -> String {
    let authorization = Authorization {
        enabled: authorization,
        settings: authorization_settings,
    };
    representation_nodes(
        target,
        c,
        registration_access_token,
        default_roles,
        access,
        &[],
        authorization,
    )
}

/// A client representation's authorization members: `authorizationServicesEnabled` (written when the client has a
/// resource server and the feature is on) and `authorizationSettings` (a `ResourceServerRepresentation`'s JSON).
#[derive(Clone, Copy)]
struct Authorization<'a> {
    enabled: bool,
    settings: Option<&'a str>,
}

impl From<bool> for Authorization<'_> {
    fn from(enabled: bool) -> Self {
        Authorization {
            enabled,
            settings: None,
        }
    }
}

/// [`representation_with`] with the client's registered cluster nodes (`registeredNodes`, written when not empty).
fn representation_nodes<'a>(
    target: &Realm,
    c: &Client,
    registration_access_token: Option<&str>,
    default_roles: Option<&[String]>,
    access: Option<String>,
    nodes: &[(String, i64)],
    authorization: impl Into<Authorization<'a>>,
) -> String {
    let authorization = authorization.into();
    let typed = super::client_types::effective(target, c);
    let c = typed.as_ref().unwrap_or(c);
    let col = |name: &str| c.columns.get(name).cloned().unwrap_or(Value::Null);
    let mut parts: Vec<String> = Vec::new();
    let mut put =
        |name: &str, value: String| parts.push(format!("{}:{}", json_string(name), value));
    let s = |v: Value| v.as_str().map(json_string);
    let b = |v: Value| v.as_bool().unwrap_or(false).to_string();
    let n = |v: Value| v.as_i64().unwrap_or(0).to_string();
    put("id", json_string(&c.id));
    put("clientId", json_string(&c.client_id));
    for (field, column) in [
        ("name", "name"),
        ("description", "description"),
        ("rootUrl", "root_url"),
        ("adminUrl", "management_url"),
        ("baseUrl", "base_url"),
    ] {
        if let Some(v) = s(col(column)) {
            put(field, v);
        }
    }
    // `ModelToRepresentation.toRepresentation`: `rep.setType(clientModel.getType())`; the attribute is not listed.
    if let Some(t) = c.attribute("type") {
        put("type", json_string(t));
    }
    put("surrogateAuthRequired", b(col("surrogate_auth_required")));
    put("enabled", b(col("enabled")));
    put(
        "alwaysDisplayInConsole",
        b(col("always_display_in_console")),
    );
    if let Some(v) = s(col("client_authenticator_type")) {
        put("clientAuthenticatorType", v);
    }
    if !(c.bearer_only || c.public_client)
        && let Some(secret) = &c.secret
    {
        put("secret", json_string(secret));
    }
    if let Some(token) = registration_access_token {
        put("registrationAccessToken", json_string(token));
    }
    let list = |items: &[String]| {
        format!(
            "[{}]",
            items
                .iter()
                .map(|i| json_string(i))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    if let Some(roles) = default_roles {
        put("defaultRoles", list(roles));
    }
    let list = |items: &[String]| {
        format!(
            "[{}]",
            items
                .iter()
                .map(|i| json_string(i))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    put("redirectUris", list(&c.redirect_uris));
    put("webOrigins", list(&c.web_origins));
    put("notBefore", n(col("not_before")));
    put("bearerOnly", b(col("bearer_only")));
    put("consentRequired", b(col("consent_required")));
    put("standardFlowEnabled", b(col("standard_flow_enabled")));
    put("implicitFlowEnabled", b(col("implicit_flow_enabled")));
    put(
        "directAccessGrantsEnabled",
        b(col("direct_access_grants_enabled")),
    );
    put("serviceAccountsEnabled", b(col("service_accounts_enabled")));
    if authorization.enabled && crate::authz::enabled() {
        put("authorizationServicesEnabled", "true".into());
    }
    put("publicClient", b(col("public_client")));
    put("frontchannelLogout", b(col("frontchannel_logout")));
    if let Some(v) = s(col("protocol")) {
        put("protocol", v);
    }
    let mut attributes: Vec<(String, String)> = vec![(
        "realm_client".into(),
        is_realm_client(target, &c.client_id).to_string(),
    )];
    let mut stored: Vec<(&String, &String)> =
        c.attributes.iter().filter(|(k, _)| *k != "type").collect();
    stored.sort();
    for (k, v) in stored {
        if k != "realm_client" {
            attributes.push((k.clone(), v.clone()));
        }
    }
    let map = |items: &[(String, String)]| {
        format!(
            "{{{}}}",
            items
                .iter()
                .map(|(k, v)| format!("{}:{}", json_string(k), json_string(v)))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    put("attributes", map(&attributes));
    put("authenticationFlowBindingOverrides", map(&c.flow_bindings));
    put("fullScopeAllowed", b(col("full_scope_allowed")));
    put("nodeReRegistrationTimeout", n(col("node_rereg_timeout")));
    if !nodes.is_empty() {
        let items: Vec<String> = nodes
            .iter()
            .map(|(name, time)| format!("{}:{time}", json_string(name)))
            .collect();
        put("registeredNodes", format!("{{{}}}", items.join(",")));
    }
    if !c.mappers.is_empty() {
        let mappers: Vec<String> = c
            .mappers
            .iter()
            .map(|m| mapper_rep(m, &stored_config(m)))
            .collect();
        put("protocolMappers", format!("[{}]", mappers.join(",")));
    }
    let names = |default: bool| -> Vec<String> {
        attached_scopes(target, c, default)
            .into_iter()
            .map(|(_, name)| name.to_owned())
            .collect()
    };
    put("defaultClientScopes", list(&names(true)));
    put("optionalClientScopes", list(&names(false)));
    if let Some(settings) = authorization.settings {
        put("authorizationSettings", settings.to_owned());
    }
    if let Some(access) = access {
        put("access", access);
    }
    format!("{{{}}}", parts.join(","))
}

// ---------------------------------------------------------------------------------------------------------------
// ClientsResource
// ---------------------------------------------------------------------------------------------------------------

/// `GET clients`: `getClientsStream` / `searchClientByClientIdStream` (ordered by `clientId`) or the exact
/// `getClientByClientId`, paged by `first` / `max`.
async fn list(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_list_clients()) {
        return r;
    }
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let search = bool_param(request, "search").unwrap_or(false);
    let client_id = query_param(request, "clientId");
    let q = query_param(request, "q");
    let mut clients: Vec<&Client> = match (&q, client_id.as_deref().map(str::trim)) {
        (Some(q), _) => {
            let wanted = search_query(q);
            // `JpaRealmProvider.searchClientsByAttributes`: a `ModelException`, answered 400 by `getClientModels`.
            let refused: Vec<&str> = wanted
                .iter()
                .map(|(k, _)| k.as_str())
                .filter(|k| !searchable(k))
                .collect();
            if !refused.is_empty() {
                let body = format!(
                    r#"{{"error":"invalid_request","error_description":{}}}"#,
                    json_string(&format!(
                        "Attributes [{}] not allowed for search",
                        refused.join(", ")
                    ))
                );
                return error(Some(target), 400, body);
            }
            target
                .clients
                .iter()
                .filter(|c| {
                    wanted
                        .iter()
                        .all(|(k, v)| c.attribute(k) == Some(v.as_str()))
                })
                .collect()
        }
        (None, None | Some("")) => target.clients.iter().collect(),
        (None, Some(_)) if search => {
            let needle = client_id.as_deref().unwrap_or_default().to_lowercase();
            target
                .clients
                .iter()
                .filter(|c| c.client_id.to_lowercase().contains(&needle))
                .collect()
        }
        (None, Some(_)) => target
            .client_by_client_id(client_id.as_deref().unwrap_or_default())
            .into_iter()
            .filter(|c| {
                !super::users::admin_permissions_enabled(target) || p.can_view_client(&c.id)
            })
            .collect(),
    };
    // The clients queries' partial evaluation predicates (`applyAuthorizationFilters(CLIENTS)`); the lookup by
    // `clientId` is not a query.
    if (q.is_some()
        || client_id
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        || search)
        && let Some(f) = p.id_filter(crate::authz::evaluation::CLIENTS)
    {
        clients.retain(|c| f.allows(&c.id));
    }
    // `getClientModels`: `canView || auth.clients().canView(m)`, with `canView` true whenever the realm has admin
    // permissions on (then the partial evaluation above did the filtering); `query-clients` alone lists nothing.
    if !(super::users::admin_permissions_enabled(target) || p.can_view_clients()) {
        clients.retain(|c| p.can_view_client(&c.id));
    }
    // `ORDER BY clientId` in the database collation (`JpaRealmProvider.java:936`, `:998`, `:1104`).
    if let Err(e) = crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut clients, |c| c.client_id.as_str())
    })
    .await
    {
        return server_error(&e);
    }
    // `ClientStorageManager`: the storage providers' clients after the local ones, for a `clientId`
    // search, or for a `clientId` lookup no local client answers.
    use crate::providers::custom_storage as cs;
    let storage: Vec<cs::HardcodedClient> = match (&q, client_id.as_deref().map(str::trim)) {
        (None, Some(id)) if !id.is_empty() && search => {
            let all = match crate::stack::debug_boxed(|| cs::hardcoded_clients(&target.id)).await {
                Ok(all) => all,
                Err(e) => return server_error(&e),
            };
            // `this.clientId.toLowerCase()` throws while Jackson writes the stream: an unparsable body.
            if all.iter().any(|c| c.client_id.is_none()) {
                return error(
                    Some(target),
                    400,
                    r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
                );
            }
            match crate::stack::debug_boxed(|| {
                cs::hardcoded_search(&target.id, client_id.as_deref().unwrap_or_default())
            })
            .await
            {
                Ok(found) => found,
                Err(e) => return server_error(&e),
            }
        }
        (None, Some(id))
            if !id.is_empty()
                && clients.is_empty()
                && target
                    .client_by_client_id(client_id.as_deref().unwrap_or_default())
                    .is_none() =>
        {
            match crate::stack::debug_boxed(|| {
                cs::hardcoded_by_client_id(&target.id, client_id.as_deref().unwrap_or_default())
            })
            .await
            {
                Ok(Ok(found)) => found.into_iter().collect(),
                Ok(Err(thrown)) => return server_error(thrown),
                Err(e) => return server_error(&e),
            }
        }
        _ => Vec::new(),
    };
    let storage_view: Vec<bool> = storage
        .iter()
        .map(|c| p.can_view_clients() || p.can_view_client(&c.id()))
        .collect();
    let storage: Vec<cs::HardcodedClient> = storage
        .into_iter()
        .zip(storage_view)
        .filter(|(_, v)| *v)
        .map(|(c, _)| c)
        .collect();
    let first = first.filter(|f| *f >= 0).unwrap_or(0) as usize;
    let local_count = clients.len();
    let take = max.filter(|m| *m >= 0).map_or(usize::MAX, |m| m as usize);
    let page: Vec<&Client> = clients.into_iter().skip(first).take(take).collect();
    let storage_page: Vec<cs::HardcodedClient> = storage
        .into_iter()
        .skip(first.saturating_sub(local_count))
        .take(take - page.len().min(take))
        .collect();
    let nodes = if page.is_empty() {
        Vec::new()
    } else {
        match crate::stack::debug_boxed(|| registered_nodes(None)).await {
            Ok(n) => n,
            Err(e) => return server_error(&e),
        }
    };
    let servers = if page.is_empty() {
        Vec::new()
    } else {
        match crate::stack::debug_boxed(|| crate::authz::stored::resource_servers()).await {
            Ok(s) => s,
            Err(e) => return server_error(&e),
        }
    };
    let items: Vec<String> = page
        .iter()
        .map(|c| {
            let authorization = servers.contains(&c.id);
            representation_nodes(
                target,
                c,
                None,
                None,
                Some(access(target, &p, c)),
                &nodes_of(&nodes, &c.id),
                authorization,
            )
        })
        .chain(
            storage_page
                .iter()
                .map(|c| cs::hardcoded_representation(target, c, true)),
        )
        .collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `SearchQueryUtils.getFields`, char for char: `name:value` pairs separated by spaces, either side optionally quoted,
/// `\\"` an escaped quote and `\\\\` dropped; a later duplicate name replaces the earlier value (a `HashMap`, kept
/// here in first-seen order). A backslash ending the query reads past the array in Java (500); here it ends the scan.
fn search_query(q: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = q.trim().chars().collect();
    let mut out: Vec<(String, String)> = Vec::new();
    // One side (name or value) starting at `i`, up to `stop` outside quotes; returns the text and where it stopped.
    let read = |mut i: usize, stop_at_colon: bool| -> (String, usize) {
        let mut in_quotes = false;
        let mut internal = false;
        let mut text = String::new();
        while i < chars.len() && !(stop_at_colon && chars[i] == ':') {
            let c = chars[i];
            if c == '\\' {
                match chars.get(i + 1) {
                    Some('"') => i += 1,
                    Some('\\') => {
                        i += 2;
                        continue;
                    }
                    Some(_) => {}
                    None => return (text, chars.len()),
                }
            } else if c == '"' {
                if !in_quotes && !text.is_empty() {
                    internal = true;
                } else if internal {
                    internal = false;
                } else {
                    in_quotes = !in_quotes;
                    i += 1;
                    continue;
                }
            } else if c == ' ' && !in_quotes {
                break;
            }
            text.push(chars[i]);
            i += 1;
        }
        (text, i)
    };
    let mut i = 0;
    while i < chars.len() {
        let (name, at) = read(i, true);
        i = at;
        if i == chars.len() || chars[i] == ' ' {
            i += 1;
            continue;
        }
        let (value, at) = read(i + 1, false);
        i = at + 1;
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => slot.1 = value,
            None => out.push((name, value)),
        }
    }
    out
}

/// `JpaClientProviderFactory.init`: the attributes `q` may search, `REQUIRED_SEARCHABLE_ATTRIBUTES` plus the
/// `searchable-attributes` array option of the JPA client provider (or the `keycloak.client.searchableAttributes`
/// system property).
static SEARCHABLE: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

const REQUIRED_SEARCHABLE: [&str; 4] = [
    "saml_idp_initiated_sso_url_name",
    "saml.artifact.binding.identifier",
    "jwt.credential.issuer",
    "jwt.credential.sub",
];

/// Reads the client provider's searchable attributes; to be called when the realms are bootstrapped, beside
/// `groups::init`.
pub fn init(config: &crate::config::Config) {
    let option = config
        .value("spi-client--jpa--searchable-attributes")
        .or_else(|| config.value("spi-client-jpa-searchable-attributes"));
    let mut items: Vec<String> = REQUIRED_SEARCHABLE
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    match option {
        // `Config.Scope.getArray`: unescaped commas split, `\\,` is a literal comma, empty items dropped.
        Some(value) => {
            let mut item = String::new();
            let mut chars = value.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    '\\' if chars.peek() == Some(&',') => item.push(chars.next().unwrap_or(',')),
                    ',' => items.push(std::mem::take(&mut item)),
                    _ => item.push(c),
                }
            }
            items.push(item);
        }
        None => {
            if let Some(p) = config
                .system_properties
                .get("keycloak.client.searchableAttributes")
            {
                items.extend(p.split(',').map(|s| s.trim().to_owned()));
            }
        }
    }
    items.retain(|i| !i.is_empty());
    let _ = SEARCHABLE.set(items);
}

fn searchable(name: &str) -> bool {
    match SEARCHABLE.get() {
        Some(list) => list.iter().any(|s| s == name),
        None => REQUIRED_SEARCHABLE.contains(&name),
    }
}

/// Client properties keyclaw does not apply yet through the admin API.
fn unsupported(rep: &Value) -> Option<String> {
    let non_empty = |name: &str| match field(rep, name) {
        None => false,
        Some(Value::Object(m)) => !m.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    };
    if non_empty("clientTemplate") {
        return Some("clientTemplate".to_owned());
    }
    match text(field(rep, "protocol")).as_deref() {
        None | Some("openid-connect" | "saml") => None,
        Some(_) => Some("protocol".into()),
    }
}

fn refuse(target: &Realm, property: &str) -> Response {
    super::warn(&format!(
        "keyclaw does not support the client property '{property}' through the admin API yet"
    ));
    error(Some(target), 500, SERVER_ERROR)
}

/// `POST clients`: `ClientsResource.createClient`.
async fn create(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let body = match bind(request, &CLIENT_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_clients()) {
        return r;
    }
    // `AdminClientRegisterContext(rep)`: the executors may rewrite the representation the client is created from.
    let policies =
        match crate::stack::debug_boxed(|| AdminPolicies::of(request, auth, target)).await {
            Ok(p) => p,
            Err(r) => return r,
        };
    // `createClientModel(null)`: `requireManage()` passes, the REGISTER policies see a null representation (a
    // `reject-request` refuses it), then a NullPointerException.
    let Some(body) = body else {
        if let Some(p) = &policies {
            let mut null = serde_json::Value::Null;
            let mut t = cp::Trigger::new(cp::Event::Register);
            t.proposed = Some(&mut null);
            if let Err(r) = p.run(target, t) {
                return r;
            }
        }
        return super::uncaught_null(
            None,
            "org.keycloak.representations.idm.ClientRepresentation.getClientId()",
            "resourceRep",
        );
    };
    let mut rep = body.value();
    if let Some(p) = &policies {
        let mut t = cp::Trigger::new(cp::Event::Register);
        t.proposed = Some(&mut rep);
        if let Err(r) = p.run(target, t) {
            return r;
        }
    }
    if let Some(property) = unsupported(&rep) {
        return refuse(target, &property);
    }
    // `RepresentationToModel.createClient`: the client type's say over the representation.
    let given = rep.clone();
    let typed = match super::client_types::check(target, &mut rep, None) {
        Ok(typed) => typed,
        Err(r) => return r,
    };
    let rep = rep;
    // `JpaRealmProvider.addClient`: `ModelValidationException`, answered by `createClientModel`.
    if text(field(&rep, "id")).is_some_and(|id| id.encode_utf16().count() > 36) {
        return error(
            Some(target),
            400,
            r#"{"error":"validation error","error_description":"Client ID must not exceed 36 characters"}"#,
        );
    }
    // `getAuthorizationServicesEnabled()`: `authorizationSettings` alone counts.
    let authorization = crate::authz::enabled()
        && crate::authz::resource_server::authorization_services_enabled(&rep);
    let (mut st, created) =
        match crate::stack::debug_boxed(|| stage_create_with(target, &rep, authorization, typed))
            .await
        {
            Ok(c) => c,
            Err(Failure::Conflict(_)) => {
                if let Some(client_id) = text(field(&rep, "clientId")) {
                    crate::stack::debug_boxed(|| {
                        crate::storage::h2::flush_violation(
                            crate::storage::h2::statements::CLIENT_INSERT,
                            vec![
                                ("realm_id", json!(target.id)),
                                ("client_id", json!(client_id)),
                            ],
                            Vec::new(),
                        )
                    })
                    .await;
                }
                let client_id = text(field(&rep, "clientId")).unwrap_or_else(|| "null".into());
                return error_message_in(
                    Some(target),
                    409,
                    &format!("Client {client_id} already exists"),
                );
            }
            Err(
                Failure::Server(m)
                | Failure::BadRequest(m)
                | Failure::Validation(m)
                | Failure::PasswordPolicy { user: m, .. },
            ) => return server_error(&m),
        };
    if let Some(r) =
        crate::stack::debug_boxed(|| validate_client(target, &st, &created.id, &rep, None)).await
    {
        return r;
    }
    // `AuthorizationService.enable(true)`, then `importSettings` of the representation's `authorizationSettings`.
    let mut authz_events = Vec::new();
    if authorization {
        match enable_authorization(request, auth, target, &mut st, &created.id, true) {
            Ok(ev) => authz_events.extend(ev),
            Err(r) => return r,
        }
        if let Some(settings) = field(&rep, "authorizationSettings") {
            if let Err(e) =
                crate::authz::resource_server::to_model(&mut st, &target.id, &created.id, settings)
            {
                return server_error(e.message());
            }
            authz_events.push(resource_server_event(
                request,
                auth,
                target,
                &st,
                &created.id,
                Operation::Update,
                &relative_path(request, target),
            ));
        }
    }
    // `session.getContext().setClient(clientModel)`: the new client (`ClientsResource.java:240`).
    crate::logging::mdc_request_put("clientId", Some(&created.client_id));
    crate::tracing_provider::trace_attribute(
        crate::tracing_provider::attributes::CLIENT_ID,
        &created.client_id,
    );
    // `AdminClientRegisteredContext(clientModel)`: a refusal rolls the creation back.
    if let Some(p) = &policies {
        let staged = staged_target(target, &st, &created.id, true);
        let mut t = cp::Trigger::new(cp::Event::Registered);
        t.client = Some(&staged.facts);
        t.target = Some(&staged);
        match p.run(target, t) {
            Ok(outcome) => apply_secret_rotation(&mut st, &created.id, outcome.secret_rotation),
            Err(r) => return r,
        }
    }
    let (_, mut writes) = st.finish();
    match node_writes(&rep, &created.id, &[]) {
        Ok(w) => writes.extend(w),
        Err(r) => return r,
    }
    // `resourceRep.setId(client.getId())`.
    let mut members = event_members(&body, &given);
    members.push(("id".into(), Json::String(created.id.clone())));
    let path = format!("{}/{}", relative_path(request, target), created.id);
    let ev = event(request, auth, target, "CLIENT", Operation::Create, &path)
        .representation(client_event_json(&Json::Object(members)));
    let details = current_details(target);
    if let Some(r) = ev.uri_failure() {
        return r;
    }
    writes.extend(
        std::iter::once(&ev)
            .chain(&authz_events)
            .filter_map(|e| e.success(details)),
    );
    match crate::stack::debug_boxed(|| commit_raw(target, writes, None)).await {
        Ok(()) => {}
        Err(Ok(r)) => return r,
        // The id is the primary key of every realm's clients: a unique violation the clientId check could not
        // see (another realm's client has the id) reaches `ClientResource`'s duplicate handler.
        Err(Err(m)) if super::unique_violation(&m) => {
            return error_message_in(
                Some(target),
                409,
                &format!("Client {} already exists", created.client_id),
            );
        }
        Err(Err(m)) => return server_error(&m),
    }
    let location = super::location::below(request, &created.id);
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

/// `ClientManager.createClient` (`RepresentationToModel.createClient`, then the protocol's `setupClientDefaults`) and,
/// for a client with service accounts, `ClientManager.enableServiceAccount`, staged over the realm's rows.
pub(crate) async fn stage_create(
    target: &Realm,
    rep: &Value,
) -> Result<(Staging, model_clients::Created), Failure> {
    crate::stack::debug_boxed(|| stage_create_with(target, rep, false, None)).await
}

/// [`stage_create`]; with `authorization`, the realm's roles, groups and users are staged too (what a resource
/// server's settings resolve names with).
async fn stage_create_with(
    target: &Realm,
    rep: &Value,
    authorization: bool,
    typed: Option<super::client_types::Typed>,
) -> Result<(Staging, model_clients::Created), Failure> {
    // An authorization import resolves other clients by `clientId` (`authz::resource_server`): it reads them all.
    let mut tables = if authorization {
        crate::stack::debug_boxed(|| creation_rows(&target.id)).await
    } else {
        crate::stack::debug_boxed(|| creation_rows_for(&target.id, rep)).await
    }
    .map_err(Failure::Server)?;
    if authorization {
        let extra = crate::stack::debug_boxed(|| crate::authz::stored::lookup_rows(&target.id))
            .await
            .map_err(Failure::Server)?;
        crate::authz::stored::merge(&mut tables, extra);
    }
    let mut st = Staging::stored(tables);
    let created = model_clients::create_client_model(&mut st, &target.id, rep)?;
    flow_binding_overrides(&mut st, target, &created.id, rep, true).map_err(Failure::Server)?;
    match created.protocol.as_str() {
        _ if field(rep, "protocol").is_none() || typed.is_some_and(|t| t.protocol) => {}
        "openid-connect" => oidc_client_defaults(&mut st, &created, rep),
        "saml" => saml_client_defaults(&mut st, &created, rep),
        _ => {}
    }
    let service_accounts = match typed {
        Some(t) => t.service_accounts,
        None => boolean(field(rep, "serviceAccountsEnabled")) == Some(true),
    };
    if service_accounts {
        model_clients::enable_service_account(&mut st, &target.id, &created, typed.is_none());
    }
    Ok((st, created))
}

/// The `AUTHORIZATION_RESOURCE_SERVER` admin event of `ResourceServerService.audit`: the resource server's
/// representation (`ModelToRepresentation.toRepresentation(resourceServer, client)`) as it is now.
fn resource_server_event(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    st: &Staging,
    client: &str,
    op: Operation,
    path: &str,
) -> AdminEventBuilder {
    let mut rep = String::new();
    crate::authz::resource_server::server_rep(st, client, None).write(&mut rep);
    event(
        request,
        auth,
        target,
        "AUTHORIZATION_RESOURCE_SERVER",
        op,
        path,
    )
    .representation(rep)
}

/// `AdminPermissionsSchema.throwExceptionIfAdminPermissionClient`: a `ModelValidationException` (400).
fn refuse_admin_permissions_client(target: &Realm, client: &str) -> Result<(), Response> {
    if target.attribute(crate::authz::admin_permissions::CLIENT_ATTRIBUTE) == Some(client) {
        return Err(error(Some(target), 400, r#"{"error":"unknown_error"}"#));
    }
    Ok(())
}

/// `AuthorizationService.enable(newClient)`: nothing when the client has a resource server; otherwise
/// `ResourceServerService.create` (the client's service account user must exist) with its `CREATE` event, whose path
/// names the new client on a creation and is the request's path on an update.
fn enable_authorization(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    st: &mut Staging,
    client: &str,
    new_client: bool,
) -> Result<Option<AdminEventBuilder>, Response> {
    if crate::authz::resource_server::exists(st, client) {
        return Ok(None);
    }
    refuse_admin_permissions_client(target, client)?;
    let p = auth.on(target);
    p.require(p.can_manage_authorization())?;
    if crate::authz::resource_server::service_account(st, client).is_none() {
        return Err(server_error("Client does not have a service account."));
    }
    if let Err(e) =
        crate::authz::resource_server::create_resource_server(st, &target.id, client, true)
    {
        return Err(server_error(e.message()));
    }
    let path = if new_client {
        format!("{}/{client}", relative_path(request, target))
    } else {
        relative_path(request, target)
    };
    Ok(Some(resource_server_event(
        request,
        auth,
        target,
        st,
        client,
        Operation::Create,
        &path,
    )))
}

/// `AuthorizationService.disable()`: when the client has a resource server, `ResourceServerService.delete` (every
/// row of it) with its `DELETE` event (the representation taken before the removal).
fn disable_authorization(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    st: &mut Staging,
    client: &str,
) -> Result<Option<AdminEventBuilder>, Response> {
    if !crate::authz::resource_server::exists(st, client) {
        return Ok(None);
    }
    refuse_admin_permissions_client(target, client)?;
    let p = auth.on(target);
    p.require(p.can_manage_authorization())?;
    let ev = resource_server_event(
        request,
        auth,
        target,
        st,
        client,
        Operation::Delete,
        &relative_path(request, target),
    );
    crate::authz::resource_server::delete(st, client);
    Ok(Some(ev))
}

/// Sets one column of the client's row.
fn set_client(st: &mut Staging, client: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("client", |r| r.str("id") == client) {
        st.set("client", i, column, value);
    }
}

fn client_column(st: &Staging, client: &str, column: &str) -> Value {
    st.find("client", &[("id", client)])
        .map(|r| r.value(column).clone())
        .unwrap_or(Value::Null)
}

/// `ClientModel.addRedirectUri`.
fn add_redirect_uri(st: &mut Staging, client: &str, uri: &str) {
    if st
        .find("redirect_uris", &[("client_id", client), ("value", uri)])
        .is_none()
    {
        st.insert(
            "redirect_uris",
            vec![("client_id", json!(client)), ("value", json!(uri))],
        );
    }
}

/// `ClientModel.setWebOrigins`: the stored set replaced.
fn set_web_origins(st: &mut Staging, client: &str, origins: &[String]) {
    while let Some(i) = st.position("web_origins", |r| {
        r.str("client_id") == client && !origins.iter().any(|o| o == r.str("value"))
    }) {
        st.remove("web_origins", i);
    }
    for o in origins {
        if st
            .find("web_origins", &[("client_id", client), ("value", o)])
            .is_none()
        {
            st.insert(
                "web_origins",
                vec![("client_id", json!(client)), ("value", json!(o))],
            );
        }
    }
}

/// `ClientModel.setRedirectUris`: the stored set replaced.
fn set_redirect_uris(st: &mut Staging, client: &str, uris: &[String]) {
    while let Some(i) = st.position("redirect_uris", |r| {
        r.str("client_id") == client && !uris.iter().any(|o| o == r.str("value"))
    }) {
        st.remove("redirect_uris", i);
    }
    for u in uris {
        add_redirect_uri(st, client, u);
    }
}

/// `KeycloakModelUtils.generateSecret(client)`: a new secret and its creation time.
fn generate_secret(st: &mut Staging, client: &str) -> String {
    let authenticator = client_column(st, client, "client_authenticator_type");
    let alg = st
        .find(
            "client_attributes",
            &[
                ("client_id", client),
                ("name", "token.endpoint.auth.signing.alg"),
            ],
        )
        .map(|r| r.str("value").to_owned());
    let secret = model_clients::random_string(model_clients::secret_length_for(
        authenticator.as_str().unwrap_or("client-secret"),
        alg.as_deref(),
    ));
    set_client(st, client, "secret", json!(secret));
    model_clients::set_attribute(
        st,
        client,
        "client.secret.creation.time",
        Some(&model_clients::now_secs().to_string()),
    );
    secret
}

/// `RepresentationToModel.createClient` / `updateClient`: each `authenticationFlowBindingOverrides` entry binds its
/// flow (`CLIENT_AUTH_FLOW_BINDINGS`); a null or blank value (Java `trim`) is skipped on create and removes the
/// binding on update. A flow id the realm does not have is a `RuntimeException` (500, nothing written).
fn flow_binding_overrides(
    st: &mut Staging,
    target: &Realm,
    client: &str,
    rep: &Value,
    is_new: bool,
) -> Result<(), String> {
    for (binding, flow) in string_map(field(rep, "authenticationFlowBindingOverrides")) {
        let existing = st.position("client_auth_flow_bindings", |r| {
            r.str("client_id") == client && r.str("binding_name") == binding
        });
        match flow.filter(|f| !f.trim_matches(|c: char| c <= ' ').is_empty()) {
            None if is_new => {}
            None => {
                if let Some(i) = existing {
                    st.remove("client_auth_flow_bindings", i);
                }
            }
            Some(flow) => {
                if !target.rows.flow_aliases.contains_key(&flow) {
                    return Err(format!(
                        "Unable to resolve auth flow binding override for: {binding}"
                    ));
                }
                match existing {
                    Some(i) => st.set("client_auth_flow_bindings", i, "flow_id", json!(flow)),
                    None => {
                        st.insert(
                            "client_auth_flow_bindings",
                            vec![
                                ("client_id", json!(client)),
                                ("flow_id", json!(flow)),
                                ("binding_name", json!(binding)),
                            ],
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// `OIDCLoginProtocolFactory.setupClientDefaults`.
fn oidc_client_defaults(st: &mut Staging, created: &model_clients::Created, rep: &Value) {
    let id = created.id.as_str();
    let given = |name: &str| boolean(field(rep, name));
    let root = text(field(rep, "rootUrl"));
    if let Some(root) = &root
        && strings(field(rep, "redirectUris")).is_empty()
    {
        let root = if root.ends_with('/') {
            format!("{root}*")
        } else {
            format!("{root}/*")
        };
        add_redirect_uri(st, id, &root);
        set_web_origins(st, id, &[model_clients::origin(&root)]);
    }
    let (bearer, public) = (given("bearerOnly"), given("publicClient"));
    if bearer.is_none() && public.is_none() {
        set_client(st, id, "public_client", json!(true));
        set_client(st, id, "secret", Value::Null);
    } else if !(bearer == Some(true) || public == Some(true))
        && client_column(st, id, "secret").is_null()
    {
        generate_secret(st, id);
    }
    if bearer.is_none() {
        set_client(st, id, "bearer_only", json!(false));
    }
    if field(rep, "adminUrl").is_none()
        && let Some(root) = &root
    {
        set_client(st, id, "management_url", json!(root));
    }
    match given("directGrantsOnly") {
        Some(only) => {
            set_client(st, id, "standard_flow_enabled", json!(!only));
            set_client(st, id, "direct_access_grants_enabled", json!(only));
        }
        None => {
            if given("standardFlowEnabled").is_none() {
                set_client(st, id, "standard_flow_enabled", json!(true));
            }
            if given("directAccessGrantsEnabled").is_none() {
                set_client(st, id, "direct_access_grants_enabled", json!(true));
            }
        }
    }
    if given("implicitFlowEnabled").is_none() {
        set_client(st, id, "implicit_flow_enabled", json!(false));
    }
    if public.is_none() {
        set_client(st, id, "public_client", json!(true));
    }
    if given("frontchannelLogout").is_none() {
        set_client(st, id, "frontchannel_logout", json!(false));
    }
    let backchannel_url = string_map(field(rep, "attributes"))
        .into_iter()
        .find(|(k, _)| k == "backchannel.logout.url")
        .and_then(|(_, v)| v);
    if backchannel_url.is_none() {
        model_clients::set_attribute(st, id, "backchannel.logout.session.required", Some("true"));
        model_clients::set_attribute(
            st,
            id,
            "backchannel.logout.revoke.offline.tokens",
            Some("false"),
        );
    }
}

/// `ArtifactBindingUtils.computeArtifactBindingIdentifierString`.
pub fn artifact_binding_identifier(client_id: &str) -> String {
    crate::crypto::b64(&crate::crypto::sha1(client_id.as_bytes()))
}

/// `SamlProtocolFactory.setupClientDefaults`.
fn saml_client_defaults(st: &mut Staging, created: &model_clients::Created, rep: &Value) {
    let id = created.id.as_str();
    let attributes = string_map(field(rep, "attributes"));
    let given = |name: &str| attributes.iter().any(|(k, v)| k == name && v.is_some());
    let attribute = |st: &Staging, name: &str| {
        st.find("client_attributes", &[("client_id", id), ("name", name)])
            .and_then(|r| r.opt("value").map(str::to_owned))
    };
    if boolean(field(rep, "standardFlowEnabled")).is_none() {
        set_client(st, id, "standard_flow_enabled", json!(true));
    }
    for (name, value) in [
        (
            "saml_signature_canonicalization_method",
            "http://www.w3.org/2001/10/xml-exc-c14n#",
        ),
        ("saml.signature.algorithm", "RSA_SHA256"),
        ("saml_name_id_format", "username"),
        ("saml.authnstatement", "true"),
        ("saml_force_name_id_format", "false"),
        ("saml.allow.ecp.flow", "false"),
        ("saml.server.signature", "true"),
        ("saml.force.post.binding", "true"),
        ("saml.client.signature", "true"),
    ] {
        if !given(name) {
            model_clients::set_attribute(st, id, name, Some(value));
        }
    }
    let requires_signature = attribute(st, "saml.client.signature").as_deref() == Some("true");
    let use_descriptor = attribute(st, "saml.useMetadataDescriptorUrl")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let descriptor = attribute(st, "saml.metadataDescriptorUrl");
    if requires_signature
        && attribute(st, "saml.signing.certificate").is_none()
        && (!use_descriptor || descriptor.is_some())
        && let Some((certificate, private_key)) = key_pair_certificate(&created.client_id, 4096, 3)
    {
        model_clients::set_attribute(st, id, "saml.signing.certificate", Some(&certificate));
        model_clients::set_attribute(st, id, "saml.signing.private.key", Some(&private_key));
    }
    if boolean(field(rep, "frontchannelLogout")).is_none() {
        set_client(st, id, "frontchannel_logout", json!(true));
    }
    let client_id = text(field(rep, "clientId")).unwrap_or_else(|| created.client_id.clone());
    model_clients::set_attribute(
        st,
        id,
        "saml.artifact.binding.identifier",
        Some(&artifact_binding_identifier(&client_id)),
    );
}

/// `KeycloakModelUtils.generateKeyPairCertificate(subject, keysize, endDate)`: an RSA key of `bits` and a self-signed
/// v1 certificate valid for `years` (from now, the calendar's year added), both base64 without armour; the key as
/// BouncyCastle's `PemUtils.encodeKey` writes it, a PKCS #1 `RSAPrivateKey` (oracle, 2026-10-04).
pub(super) fn key_pair_certificate(
    subject: &str,
    bits: usize,
    years: i64,
) -> Option<(String, String)> {
    use crate::crypto::der::*;
    let key = crate::crypto::RsaKey::generate(bits).ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let time = |t: &crate::crypto::Civil| {
        let rest = format!(
            "{:02}{:02}{:02}{:02}{:02}Z",
            t.month, t.day, t.hour, t.minute, t.second
        );
        if (1950..2050).contains(&t.year) {
            tlv(0x17, format!("{:02}{rest}", t.year % 100).as_bytes())
        } else {
            tlv(0x18, format!("{:04}{rest}", t.year).as_bytes())
        }
    };
    let name = sequence(&[set(&[sequence(&[
        oid(OID_COMMON_NAME),
        utf8_string(subject),
    ])])]);
    let algorithm = sequence(&[oid(OID_SHA256_WITH_RSA), null()]);
    let not_before = time(&crate::crypto::civil((now - 100_000).div_euclid(1000)));
    let mut end = crate::crypto::civil(now.div_euclid(1000));
    end.year += years;
    let leap = |y: i64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if end.month == 2 && end.day == 29 && !leap(end.year) {
        end.day = 28;
    }
    let tbs = sequence(&[
        integer_unsigned(&now.to_be_bytes()),
        algorithm.clone(),
        name.clone(),
        sequence(&[not_before, time(&end)]),
        name,
        key.spki_der(),
    ]);
    let signature = key.sign_sha256(&tbs);
    let certificate = sequence(&[tbs, algorithm, bit_string(&signature)]);
    Some((crate::crypto::b64(&certificate), key.stored_private_key()))
}

/// `ValidationUtil.validateClient` with `DefaultClientValidationProvider` ([`crate::validation`]) over the staged
/// client; `existing` is the stored client of an update. A refusal is `ErrorResponseException(INVALID_INPUT,
/// getAllLocalizedErrorsAsString(admin messages), BAD_REQUEST)`, nothing written.
async fn validate_client(
    target: &Realm,
    st: &Staging,
    client: &str,
    rep: &Value,
    existing: Option<&Client>,
) -> Option<Response> {
    use crate::validation::{self, ClientView, Pairwise};
    let view = ClientView::from_staging(st, client);
    let pairwise = Pairwise::Model(validation::pairwise_sectors(st, client, rep, existing));
    let errors =
        match crate::stack::debug_boxed(|| validation::validate(target, &view, &pairwise)).await {
            Ok(errors) => errors,
            Err(message) => return Some(server_error(&message)),
        };
    if errors.is_empty() {
        return None;
    }
    let description = errors
        .iter()
        .map(validation::Error::admin_localized)
        .collect::<Vec<_>>()
        .join("; ");
    let body = format!(
        r#"{{"error":"invalid_input","error_description":{}}}"#,
        json_string(&description)
    );
    Some(error(Some(target), 400, body))
}

// ---------------------------------------------------------------------------------------------------------------
// ClientResource
// ---------------------------------------------------------------------------------------------------------------

/// `GET clients/{id}`.
async fn get(request: &Request, auth: &AdminAuth, target: &Realm, client: &Client) -> Response {
    // `viewClientModel`: `AdminClientViewContext` comes before `requireView`.
    match crate::stack::debug_boxed(|| AdminPolicies::of(request, auth, target)).await {
        Ok(Some(p)) => {
            let facts = cp::ClientFacts::of(target, client);
            let mut t = cp::Trigger::new(cp::Event::View);
            t.client = Some(&facts);
            if let Err(r) = p.run(target, t) {
                return r;
            }
        }
        Ok(None) => {}
        Err(r) => return r,
    }
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    let nodes = match crate::stack::debug_boxed(|| registered_nodes(Some(&client.id))).await {
        Ok(n) => nodes_of(&n, &client.id),
        Err(e) => return server_error(&e),
    };
    let authorization =
        match crate::stack::debug_boxed(|| crate::authz::stored::has_resource_server(&client.id))
            .await
        {
            Ok(a) => a,
            Err(e) => return server_error(&e),
        };
    entity(
        Some(target),
        representation_nodes(
            target,
            client,
            None,
            None,
            Some(access(target, &p, client)),
            &nodes,
            authorization,
        ),
    )
}

/// The column a `ClientRepresentation` boolean property updates.
const BOOLEAN_COLUMNS: [(&str, &str); 12] = [
    ("enabled", "enabled"),
    ("alwaysDisplayInConsole", "always_display_in_console"),
    ("surrogateAuthRequired", "surrogate_auth_required"),
    ("bearerOnly", "bearer_only"),
    ("consentRequired", "consent_required"),
    ("standardFlowEnabled", "standard_flow_enabled"),
    ("implicitFlowEnabled", "implicit_flow_enabled"),
    ("directAccessGrantsEnabled", "direct_access_grants_enabled"),
    ("serviceAccountsEnabled", "service_accounts_enabled"),
    ("publicClient", "public_client"),
    ("frontchannelLogout", "frontchannel_logout"),
    ("fullScopeAllowed", "full_scope_allowed"),
];

const TEXT_COLUMNS: [(&str, &str); 7] = [
    ("name", "name"),
    ("description", "description"),
    ("adminUrl", "management_url"),
    ("rootUrl", "root_url"),
    ("baseUrl", "base_url"),
    ("protocol", "protocol"),
    ("clientAuthenticatorType", "client_authenticator_type"),
];

/// `PUT clients/{id}`: `ClientResource.update` (`updateClientFromRep`).
async fn update(request: &Request, auth: &AdminAuth, target: &Realm, client: &Client) -> Response {
    let body = match bind(request, &CLIENT_REP) {
        Ok(Some(b)) => b,
        Ok(None) => {
            return super::uncaught_null(
                None,
                "org.keycloak.representations.idm.ClientRepresentation.isServiceAccountsEnabled()",
                "rep",
            );
        }
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_configure_client(&client.id)) {
        return r;
    }
    let mut rep = body.value();
    // `AdminClientUpdateContext(rep, client)`: the executors may rewrite the representation the update applies.
    let policies =
        match crate::stack::debug_boxed(|| AdminPolicies::of(request, auth, target)).await {
            Ok(p) => p,
            Err(r) => return r,
        };
    if let Some(p) = &policies {
        let facts = cp::ClientFacts::of(target, client);
        let mut t = cp::Trigger::new(cp::Event::Update);
        t.client = Some(&facts);
        t.target_consent_required = Some(client.consent_required);
        t.proposed = Some(&mut rep);
        if let Err(r) = p.run(target, t) {
            return r;
        }
    }
    // `updateClientFromRep`: changing `fullScopeAllowed` needs `requireManage(client)`, not only configure.
    if boolean(field(&rep, "fullScopeAllowed")).is_some_and(|f| f != client.full_scope_allowed)
        && let Err(r) = p.require(p.can_manage_client(&client.id))
    {
        return r;
    }
    if let Some(property) = unsupported(&rep) {
        return refuse(target, &property);
    }
    // `RepresentationToModel.updateClient`: the client type's say over the representation.
    let given = rep.clone();
    if let Err(r) = super::client_types::check(target, &mut rep, Some(client)) {
        return r;
    }
    let rep = rep;
    // Only a client that has or asks for a resource server needs its rows staged.
    let authorization = crate::authz::enabled()
        && (crate::authz::resource_server::authorization_services_enabled(&rep)
            || match crate::stack::debug_boxed(|| {
                crate::authz::stored::has_resource_server(&client.id)
            })
            .await
            {
                Ok(has) => has,
                Err(e) => return server_error(&e),
            });
    let (mut st, mut writes) =
        match crate::stack::debug_boxed(|| stage_update_with(target, client, &rep, authorization))
            .await
        {
            Ok(s) => s,
            Err(r) => return r,
        };
    // `updateAuthorizationSettings`: a bearer-only or public client's representation has `authorizationServicesEnabled`
    // false by now; anything but true removes the resource server.
    let mut authz_event = None;
    if authorization {
        let forced_off = [
            boolean(field(&rep, "bearerOnly")),
            boolean(field(&rep, "publicClient")),
        ]
        .contains(&Some(true));
        // The getter still answers true when the representation has `authorizationSettings`.
        let settings = field(&rep, "authorizationSettings").is_some_and(|s| !s.is_null());
        let wanted = settings
            || (!forced_off && boolean(field(&rep, "authorizationServicesEnabled")) == Some(true));
        let changed = if wanted {
            enable_authorization(request, auth, target, &mut st, &client.id, false)
        } else {
            disable_authorization(request, auth, target, &mut st, &client.id)
        };
        match changed {
            Ok(ev) => authz_event = ev,
            Err(r) => return r,
        }
    }
    if let Some(r) =
        crate::stack::debug_boxed(|| validate_client(target, &st, &client.id, &rep, Some(client)))
            .await
    {
        return r;
    }
    // `AdminClientUpdatedContext(rep, client)`; the session's client is still the admin token's. Without a
    // `secret-rotation` run (`CLIENT_SECRET_ROTATION_ENABLED` false) the client's rotation info is removed.
    let mut rotation = None;
    if let Some(p) = &policies {
        let staged = staged_target(target, &st, &client.id, false);
        let mut t = cp::Trigger::new(cp::Event::Updated);
        t.client = Some(&staged.facts);
        t.target = Some(&staged);
        match p.run(target, t) {
            Ok(outcome) => rotation = outcome.secret_rotation,
            Err(r) => return r,
        }
    }
    match rotation {
        Some(r) => apply_secret_rotation(&mut st, &client.id, Some(r)),
        None => remove_secret_rotation_info(&mut st, &client.id),
    }
    let (_, staged) = st.finish();
    writes.extend(staged);
    if field(&rep, "registeredNodes").is_some_and(|n| n.as_object().is_some_and(|m| !m.is_empty()))
    {
        let existing = match crate::stack::debug_boxed(|| registered_nodes(Some(&client.id))).await
        {
            Ok(n) => n,
            Err(e) => return server_error(&e),
        };
        match node_writes(&rep, &client.id, &existing) {
            Ok(w) => writes.extend(w),
            Err(r) => return r,
        }
    }
    let path = relative_path(request, target);
    // `updateClientFromRep`: a bearer-only or public client's representation gets `authorizationServicesEnabled`
    // false before the event records it.
    let mut members = event_members(&body, &given);
    if [
        boolean(field(&rep, "bearerOnly")),
        boolean(field(&rep, "publicClient")),
    ]
    .contains(&Some(true))
    {
        members.push(("authorizationServicesEnabled".into(), Json::Bool(false)));
    }
    // The event builder is shared: after a resource server event the client's event keeps that resource type.
    let resource_type = if authz_event.is_some() {
        "AUTHORIZATION_RESOURCE_SERVER"
    } else {
        "CLIENT"
    };
    let ev = event(
        request,
        auth,
        target,
        resource_type,
        Operation::Update,
        &path,
    )
    .representation(client_event_json(&Json::Object(members)));
    let details = current_details(target);
    if let Some(r) = ev.uri_failure() {
        return r;
    }
    writes.extend(
        authz_event
            .iter()
            .chain(std::iter::once(&ev))
            .filter_map(|e| e.success(details)),
    );
    let removed_users = super::attack_detection::removed_users(&writes);
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, None)).await {
        return r;
    }
    for user in &removed_users {
        super::attack_detection::user_removed(target, user);
    }
    // `InfinispanPublicKeyStorageProviderFactory`: every `ClientUpdatedEvent` drops the client's cached SIG and
    // ENCRYPTION keys, even when the update changed nothing the keys come from.
    for usage in ["SIG", "ENCRYPTION"] {
        crate::oidc::key_storage::invalidate(&format!(
            "{}::client::{}::keyuse::{usage}",
            target.id, client.id
        ));
    }
    super::no_content(request, Some(target))
}

/// `ClientResource.updateClientServiceAccount` and `RepresentationToModel.updateClient` (with
/// `updateClientProtocolMappers`), staged over the client's rows; the writes the staging does not carry come beside it.
pub(crate) async fn stage_update(
    target: &Realm,
    client: &Client,
    rep: &Value,
) -> Result<(Staging, Vec<Write>), Response> {
    crate::stack::debug_boxed(|| stage_update_with(target, client, rep, false)).await
}

/// [`stage_update`]; with `authorization`, the client's resource server rows and the realm's roles, groups and users
/// are staged too.
async fn stage_update_with(
    target: &Realm,
    client: &Client,
    rep: &Value,
    authorization: bool,
) -> Result<(Staging, Vec<Write>), Response> {
    let rep = rep.clone();
    let mut tables = match crate::stack::debug_boxed(|| client_rows(&target.id, &client.id)).await {
        Ok(t) => t,
        Err(e) => return Err(server_error(&e)),
    };
    if authorization {
        let extra = async {
            let mut extra =
                crate::stack::debug_boxed(|| crate::authz::stored::lookup_rows(&target.id)).await?;
            extra.0.extend(
                crate::stack::debug_boxed(|| {
                    crate::authz::stored::resource_server_rows(&client.id)
                })
                .await?
                .0,
            );
            Ok::<Tables, String>(extra)
        };
        match extra.await {
            Ok(extra) => crate::authz::stored::merge(&mut tables, extra),
            Err(e) => return Err(server_error(&e)),
        }
        // The service account's role mappings: `createResourceServer` grants `uma_protection`, which a client that had
        // a resource server before may already hold (`UserAdapter.grantRole` skips a mapping it has).
        let account = tables.table("user_entity").and_then(|t| {
            let (link, id) = (t.column("service_account_client_link"), t.column("id"));
            let row = t
                .rows
                .iter()
                .find(|r| r[link].as_str() == Some(client.id.as_str()))?;
            row[id].as_str().map(str::to_owned)
        });
        if let Some(account) = account
            && tables.table("user_role_mapping").is_none()
        {
            match stored(&[("user_role_mapping", vec![("user_id", json!(account))])]).await {
                Ok(more) => tables.0.extend(more.0),
                Err(e) => return Err(server_error(&e)),
            }
        }
    }
    let mut st = Staging::stored(tables);
    let id = client.id.as_str();
    let mut writes = Vec::new();
    // `updateClientServiceAccount`.
    let sa_user = st
        .find("user_entity", &[("service_account_client_link", id)])
        .map(|r| r.str("id").to_owned());
    let scope_assigned = attached_scopes(target, client, true)
        .iter()
        .any(|(_, n)| *n == "service_account");
    let sa = boolean(field(&rep, "serviceAccountsEnabled"));
    let typed = super::client_types::has_type(client);
    let created = model_clients::Created {
        id: client.id.clone(),
        client_id: client.client_id.clone(),
        protocol: client
            .protocol
            .clone()
            .unwrap_or_else(|| "openid-connect".into()),
        service_accounts_enabled: client.service_accounts_enabled,
    };
    if sa == Some(true) {
        if sa_user.is_none() || !scope_assigned {
            set_client(&mut st, id, "service_accounts_enabled", json!(true));
            model_clients::enable_service_account(&mut st, &target.id, &created, !typed);
            // `addServiceAccountProtocolMappersViaScope` runs whether or not the user existed: an optional
            // `service_account` scope becomes a default one (the shared helper stops at an existing user).
            if !typed
                && let Some(scope) =
                    model_clients::client_scope_by_name(&st, &target.id, "service_account")
            {
                if let Some(i) = st.position("client_scope_client", |r| {
                    r.str("client_id") == id
                        && r.str("scope_id") == scope.0
                        && r.value("default_scope").as_bool() == Some(false)
                }) {
                    st.remove("client_scope_client", i);
                }
                model_clients::add_client_scopes(&mut st, id, &created.protocol, &[scope], true);
            }
        }
    } else if (sa == Some(false) || !client.service_accounts_enabled)
        && (sa_user.is_some() || scope_assigned)
    {
        set_client(&mut st, id, "service_accounts_enabled", json!(false));
        if let Some(user) = &sa_user {
            match crate::stack::debug_boxed(|| super::users::removal_writes(user)).await {
                Ok(w) => writes.extend(w),
                Err(e) => return Err(server_error(&e)),
            }
            match crate::authz::stored::object_removal_writes(
                target,
                &[crate::authz::stored::Removed::User(user)],
            )
            .await
            {
                Ok(w) => writes.extend(w),
                Err(e) => return Err(server_error(&e)),
            }
        }
        if let Some((scope, _)) =
            model_clients::client_scope_by_name(&st, &target.id, "service_account")
            && let Some(i) = st.position("client_scope_client", |r| {
                r.str("client_id") == id && r.str("scope_id") == scope
            })
        {
            st.remove("client_scope_client", i);
        }
    }
    // `clientIdChanged`.
    let new_client_id = text(field(&rep, "clientId"));
    let mut renamed_saml: Option<String> = None;
    if let Some(new) = &new_client_id
        && *new != client.client_id
    {
        if target.client_by_client_id(new).is_some() {
            // The unique key (`REALM_ID`, `CLIENT_ID`) fails at the commit's flush, outside `update`'s
            // `ModelDuplicateException` catch: `KeycloakErrorHandler`'s generic duplicate answer (oracle-checked).
            crate::stack::debug_boxed(|| {
                crate::storage::h2::flush_violation(
                    crate::storage::h2::statements::CLIENT_UPDATE,
                    vec![("id", json!(id))],
                    vec![("client_id", json!(new))],
                )
            })
            .await;
            return Err(error(
                Some(target),
                409,
                r#"{"error":"conflict","error_description":"Duplicate resource error"}"#,
            ));
        }
        if let Some(user) = &sa_user
            && let Some(i) = st.position("user_entity", |r| r.str("id") == user)
        {
            st.set(
                "user_entity",
                i,
                "username",
                json!(format!("service-account-{new}").to_lowercase()),
            );
        }
        set_client(&mut st, id, "client_id", json!(new));
        // `ClientIdChangeEvent` -> `RoleConfigPropertyByClientIdSynchronizer`.
        writes.extend(crate::mappersync::client_id_changed(
            crate::mappersync::Vendor::current(),
            &target.name,
            &target.idp_mappers,
            &client.client_id,
            Some(new),
        ));
        if client.protocol.as_deref() == Some("saml") {
            model_clients::set_attribute(
                &mut st,
                id,
                "saml.artifact.binding.identifier",
                Some(&artifact_binding_identifier(new)),
            );
            // `ClientManager.clientIdChanged` also puts it into the representation, so the attributes applied
            // below do not bring the old identifier back.
            renamed_saml = Some(artifact_binding_identifier(new));
        }
    }
    // `RepresentationToModel.updateClient` publishes `ClientIdChangeEvent` on `!Objects.equals(rep.getClientId(),
    // previous)`, so a representation without `clientId` (absent or null) fires it with a null new client id.
    if new_client_id.is_none() {
        writes.extend(crate::mappersync::client_id_changed(
            crate::mappersync::Vendor::current(),
            &target.name,
            &target.idp_mappers,
            &client.client_id,
            None,
        ));
    }
    // `RepresentationToModel.updateClient` -> `updateClientProperties(isNew = false)`.
    for (property, column) in TEXT_COLUMNS {
        if let Some(v) = text(field(&rep, property)) {
            set_client(&mut st, id, column, json!(v));
        }
    }
    for (property, column) in BOOLEAN_COLUMNS {
        if let Some(v) = boolean(field(&rep, property)) {
            set_client(&mut st, id, column, json!(v));
        }
    }
    // The Infinispan `ClientAdapter.isFrontchannelLogout` of a client being updated answers `updated.isPublicClient()`,
    // so a representation without `frontchannelLogout` stores the (new) `publicClient` (oracle).
    if boolean(field(&rep, "frontchannelLogout")).is_none() {
        let public = client_column(&st, id, "public_client");
        set_client(
            &mut st,
            id,
            "frontchannel_logout",
            json!(public.as_bool() == Some(true)),
        );
    }
    for (property, column) in [
        ("notBefore", "not_before"),
        ("nodeReRegistrationTimeout", "node_rereg_timeout"),
    ] {
        if let Some(v) = crate::realm::import::int(field(&rep, property)) {
            set_client(&mut st, id, column, json!(v));
        }
    }
    // `determineNewSecret`.
    let public = client_column(&st, id, "public_client").as_bool() == Some(true);
    let bearer = client_column(&st, id, "bearer_only").as_bool() == Some(true);
    if public || bearer {
        set_client(&mut st, id, "secret", Value::Null);
    } else if let Some(secret) = text(field(&rep, "secret")) {
        set_client(&mut st, id, "secret", json!(secret));
    } else if client_column(&st, id, "secret").is_null() {
        generate_secret(&mut st, id);
    }
    if field(&rep, "redirectUris").is_some() {
        let uris = model_clients::set(strings(field(&rep, "redirectUris")));
        set_redirect_uris(&mut st, id, &uris);
    }
    if field(&rep, "webOrigins").is_some() {
        let origins = model_clients::set(strings(field(&rep, "webOrigins")));
        set_web_origins(&mut st, id, &origins);
    } else if client.web_origins.is_empty() {
        // `defaultWebOrigins`.
        let redirects: Vec<String> = st
            .rows("redirect_uris")
            .iter()
            .filter(|r| r.str("client_id") == id)
            .map(|r| r.str("value").to_owned())
            .collect();
        let origins = model_clients::set(
            redirects
                .iter()
                .filter(|u| u.starts_with("http"))
                .map(|u| model_clients::origin(u))
                .collect(),
        );
        set_web_origins(&mut st, id, &origins);
    }
    for (k, v) in string_map(field(&rep, "attributes")) {
        if k == "realm_client" {
            continue;
        }
        let v = match (&renamed_saml, k.as_str()) {
            (Some(identifier), "saml.artifact.binding.identifier") => Some(identifier.clone()),
            _ => v,
        };
        model_clients::set_attribute(&mut st, id, &k, v.as_deref());
    }
    if let Some(identifier) = &renamed_saml {
        model_clients::set_attribute(
            &mut st,
            id,
            "saml.artifact.binding.identifier",
            Some(identifier),
        );
    }
    if let Err(message) = flow_binding_overrides(&mut st, target, id, &rep, false) {
        return Err(server_error(&message));
    }
    // `updateClient` leaves `defaultClientScopes` / `optionalClientScopes` alone.
    // `updateClientProtocolMappers`.
    if let Some(Value::Array(mappers)) = field(&rep, "protocolMappers") {
        let mut existing: Vec<&ProtocolMapper> = client.mappers.iter().collect();
        for m in mappers {
            let (protocol, name) = (text(field(m, "protocol")), text(field(m, "name")));
            let found = existing.iter().position(|e| {
                Some(&e.protocol) == protocol.as_ref() && Some(&e.name) == name.as_ref()
            });
            match found {
                Some(i) => {
                    let e = existing.remove(i);
                    writes.extend(super::protocol_mappers::update_writes(&e.id, m));
                }
                None => {
                    model_clients::add_protocol_mapper_plain(&mut st, "client_id", id, m);
                }
            }
        }
        for e in existing {
            writes.extend(super::protocol_mappers::removal_writes(&e.id));
        }
    }
    Ok((st, writes))
}

/// The rows of a role's removal (`JpaRealmProvider.removeRole`): its mappings, composites, attributes, the role.
async fn role_removal_writes(role: &str) -> Vec<Write> {
    let by = |table: &'static str, column: &'static str| Write::Delete {
        table,
        key: vec![(column, json!(role))],
    };
    vec![
        by("composite_role", "child_role"),
        by("composite_role", "composite"),
        by("user_role_mapping", "role_id"),
        by("group_role_mapping", "role_id"),
        by("scope_mapping", "role_id"),
        by("client_scope_role_mapping", "role_id"),
        by("role_attribute", "role_id"),
        Write::Delete {
            table: "keycloak_role",
            key: vec![("id", json!(role))],
        },
    ]
}

/// `DELETE clients/{id}`: `ClientManager.removeClient`.
async fn delete(request: &Request, auth: &AdminAuth, target: &Realm, client: &Client) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_client(&client.id)) {
        return r;
    }
    // `AdminPermissionsSchema.throwExceptionIfAdminPermissionClient`.
    if let Err(r) = refuse_admin_permissions_client(target, &client.id) {
        return r;
    }
    // `AdminClientUnregisterContext(client)`, before `removeClient` refuses an internal client.
    match crate::stack::debug_boxed(|| AdminPolicies::of(request, auth, target)).await {
        Ok(Some(p)) => {
            let facts = cp::ClientFacts::of(target, client);
            let mut t = cp::Trigger::new(cp::Event::Unregister);
            t.client = Some(&facts);
            if let Err(r) = p.run(target, t) {
                return r;
            }
        }
        Ok(None) => {}
        Err(r) => return r,
    }
    let internal = is_internal_client(target, client);
    if internal {
        return error(
            Some(target),
            400,
            r#"{"error":"invalid_request","error_description":"Could not delete client"}"#,
        );
    }
    let mut authz = crate::authz::stored::ObjectRemovals::new(target);
    let mut writes =
        match crate::stack::debug_boxed(|| removal_writes(target, client, &mut authz)).await {
            Ok(Some(w)) => w,
            Ok(None) => return error(Some(target), 500, SERVER_ERROR),
            Err(r) => return r,
        };
    writes.extend(authz.finish());
    let representation = format!(
        r#"{{"id":{},"clientId":{}}}"#,
        json_string(&client.id),
        json_string(&client.client_id)
    );
    let ev = event(
        request,
        auth,
        target,
        "CLIENT",
        Operation::Delete,
        &relative_path(request, target),
    )
    .representation(representation);
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

// ---------------------------------------------------------------------------------------------------------------
// Client policies (`AdminClient*Context`)
// ---------------------------------------------------------------------------------------------------------------

/// What every `AdminClient*Context` of one request exposes: the admin as the authenticated user
/// (`ByAuthenticatedUser`: an admin token is a bearer token with a user), the request's base URIs and address. The
/// session's client is the admin token's on `REGISTER` (which no condition reads), the new client on `REGISTERED`, and
/// under `clients/{id}` the target client (`ClientsResource.getClient` sets it).
struct AdminPolicies {
    user: Option<cp::UpdaterUser>,
    base: cp::BaseUrls,
    source_hosts: Vec<(Vec<String>, bool)>,
}

impl AdminPolicies {
    /// `None` when the realm has no enabled client policy (nothing a trigger could do).
    async fn of(
        request: &Request,
        auth: &AdminAuth,
        target: &Realm,
    ) -> Result<Option<AdminPolicies>, Response> {
        if !cp::has_enabled_policies(target) {
            return Ok(None);
        }
        let user = match crate::stack::debug_boxed(|| crate::users::by_id(&auth.user.id)).await {
            Ok(u) => u,
            Err(e) => return Err(server_error(&e)),
        };
        let user = match user {
            Some(user) => {
                let mut role_ids = user.role_ids.clone();
                for g in &user.groups {
                    match crate::stack::debug_boxed(|| crate::users::group_role_ids_with_parents(g))
                        .await
                    {
                        Ok(ids) => role_ids.extend(ids),
                        Err(e) => return Err(server_error(&e)),
                    }
                }
                Some(cp::UpdaterUser {
                    groups: user.groups.iter().map(|g| g.name.clone()).collect(),
                    roles: cp::expand_role_ids(target, role_ids),
                })
            }
            None => None,
        };
        let mut source_hosts = Vec::new();
        for hosts in cp::source_host_lists(target) {
            let matched = crate::stack::debug_boxed(|| {
                crate::oidc::client_registration::policies::source_host_matched(
                    request.peer,
                    &hosts,
                )
            })
            .await;
            source_hosts.push((hosts, matched));
        }
        Ok(Some(AdminPolicies {
            user,
            base: cp::BaseUrls {
                frontend: crate::hostname::frontend(request, Some(target)),
                admin: crate::hostname::base_url(
                    request,
                    Some(target),
                    crate::hostname::UrlType::Admin,
                ),
            },
            source_hosts,
        }))
    }

    /// `session.clientPolicy().triggerOnEvent(context)`: a `ClientPolicyException` is
    /// `ErrorResponseException(error, detail, BAD_REQUEST)`, anything else a server error.
    fn run<'a>(
        &'a self,
        target: &'a Realm,
        mut t: cp::Trigger<'a>,
    ) -> Result<cp::Outcome, Response> {
        t.admin = true;
        t.updater = Some(cp::Updater::AuthenticatedUser);
        t.updater_user = self.user.as_ref();
        t.realm = Some(target);
        t.base_urls = Some(&self.base);
        t.source_hosts = self.source_hosts.clone();
        match cp::run(target, &mut t) {
            Ok(outcome) => Ok(outcome),
            Err(cp::Refusal::Policy { error: e, detail }) => Err(error(
                Some(target),
                400,
                format!(
                    r#"{{"error":{},"error_description":{}}}"#,
                    json_string(&e),
                    json_string(&detail)
                ),
            )),
            Err(cp::Refusal::Runtime(m)) => Err(server_error(&m)),
        }
    }
}

/// The staged client as the conditions and the SAML executors read it (`getTargetClient()`): its roles from the
/// staged rows of a new client, else from the realm.
fn staged_target(realm: &Realm, st: &Staging, id: &str, new: bool) -> cp::TargetClient {
    let rows = st.rows("client");
    let row = rows.iter().find(|r| r.str("id") == id);
    let flag = |c: &str| row.and_then(|r| r.value(c).as_bool()).unwrap_or(false);
    let text = |c: &str| row.and_then(|r| r.value(c).as_str()).map(str::to_owned);
    let mut attributes: Vec<(String, String)> = st
        .rows("client_attributes")
        .iter()
        .filter(|r| r.str("client_id") == id)
        .filter_map(|r| {
            Some((
                r.value("name").as_str()?.to_owned(),
                r.value("value").as_str()?.to_owned(),
            ))
        })
        .collect();
    attributes.sort();
    let mut roles: Vec<String> = if new {
        st.rows("keycloak_role")
            .iter()
            .filter(|r| r.str("client") == id)
            .map(|r| r.str("name").to_owned())
            .collect()
    } else {
        realm
            .roles
            .values()
            .filter(|r| r.client.as_deref() == Some(id))
            .map(|r| r.name.clone())
            .collect()
    };
    roles.sort();
    let redirect_uris = st
        .rows("redirect_uris")
        .iter()
        .filter(|r| r.str("client_id") == id)
        .map(|r| r.str("value").to_owned())
        .collect();
    cp::TargetClient {
        facts: cp::ClientFacts {
            client_id: text("client_id").unwrap_or_default(),
            protocol: text("protocol"),
            public_client: flag("public_client"),
            bearer_only: flag("bearer_only"),
            client_authenticator_type: text("client_authenticator_type"),
            roles,
            attributes,
            default_scopes: Vec::new(),
            optional_scopes: Vec::new(),
            secret: text("secret"),
        },
        root_url: text("root_url"),
        management_url: text("management_url"),
        base_url: text("base_url"),
        redirect_uris,
    }
}

/// `secret-rotation`'s changes to the target client: a new secret (`KeycloakModelUtils.generateSecret`), then its
/// attributes.
fn apply_secret_rotation(st: &mut Staging, id: &str, rotation: Option<cp::SecretRotation>) {
    let Some(rotation) = rotation else {
        return;
    };
    if rotation.regenerate
        && let Some(i) = st.position("client", |r| r.str("id") == id)
    {
        let authenticator = st.rows("client")[i]
            .str("client_authenticator_type")
            .to_owned();
        let authenticator = if authenticator.is_empty() {
            "client-secret".to_owned()
        } else {
            authenticator
        };
        let secret = model_clients::random_string(model_clients::secret_length(&authenticator));
        st.set("client", i, "secret", json!(secret));
        model_clients::set_attribute(
            st,
            id,
            "client.secret.creation.time",
            Some(&model_clients::now_secs().to_string()),
        );
    }
    for (name, value) in &rotation.attributes {
        model_clients::set_attribute(st, id, name, value.as_deref());
    }
}

/// `OIDCClientSecretConfigWrapper.removeClientSecretRotationInfo`: the expiration and remaining expiration times, and
/// the rotated secret when there is one (`hasRotatedSecret`).
fn remove_secret_rotation_info(st: &mut Staging, id: &str) {
    let blank = |st: &Staging, name: &str| {
        st.find("client_attributes", &[("client_id", id), ("name", name)])
            .is_none_or(|r| r.str("value").trim_matches(|c| c <= ' ').is_empty())
    };
    model_clients::set_attribute(st, id, "client.secret.expiration.time", None);
    model_clients::set_attribute(st, id, "client.secret.remaining.expiration.time", None);
    if !blank(st, "client.secret.rotated") && !blank(st, "client.secret.rotated.creation.time") {
        for name in ROTATED_SECRET_ATTRIBUTES {
            model_clients::set_attribute(st, id, name, None);
        }
    }
}

/// The members of the event representation: the body as sent, or the representation the executors rewrote.
fn event_members(body: &Json, rep: &Value) -> Vec<(String, Json)> {
    if body.value() != *rep
        && let Some(Json::Object(members)) = json::parse(&rep.to_string())
    {
        return members;
    }
    body.members().map(<[_]>::to_vec).unwrap_or_default()
}

/// `ClientManager.isInternalClient`: `Constants.defaultClients`, and in master a `<realm>-realm` client whose realm
/// exists.
fn is_internal_client(target: &Realm, client: &Client) -> bool {
    const DEFAULT_CLIENTS: [&str; 5] = [
        "account",
        "admin-cli",
        "broker",
        "realm-management",
        "security-admin-console",
    ];
    DEFAULT_CLIENTS.contains(&client.client_id.as_str())
        || (target.name == crate::realm::seed::ADMIN_REALM
            && client
                .client_id
                .strip_suffix("-realm")
                .is_some_and(|realm| crate::realm::realm(realm).is_some()))
}

/// `ClientManager.removeClient`'s rows (`None` for the realm's internal clients, which are not removed): consents,
/// roles, scope links, mappers, the client's own rows and its service account user. The synchronizers of the
/// transaction see the client's roles, then the client, through `authz`; the caller appends its
/// [`finish`](crate::authz::stored::ObjectRemovals::finish) writes.
pub(crate) async fn removal_writes(
    target: &Realm,
    client: &Client,
    authz: &mut crate::authz::stored::ObjectRemovals,
) -> Result<Option<Vec<Write>>, Response> {
    if is_internal_client(target, client) {
        return Ok(None);
    }
    let mut writes = Vec::new();
    let backend = store::backend();
    // `UserProvider.preRemove(realm, client)`: consents to the client.
    let consents: Vec<String> = match backend
        .select("user_consent", &[("client_id", json!(client.id))])
        .await
    {
        Ok(rows) => rows.iter().map(|r| r.str("id").to_owned()).collect(),
        Err(e) => return Err(server_error(&e)),
    };
    writes.push(Write::DeleteIn {
        table: "user_consent_client_scope",
        column: "user_consent_id",
        values: consents,
    });
    writes.push(Write::Delete {
        table: "user_consent",
        key: vec![("client_id", json!(client.id))],
    });
    // `JpaUserFederatedStorageProvider.preRemove(realm, client)`: federated users' consents to the client.
    let fed_consents: Vec<String> = match backend
        .select("fed_user_consent", &[("client_id", json!(client.id))])
        .await
    {
        Ok(rows) => rows.iter().map(|r| r.str("id").to_owned()).collect(),
        Err(e) => return Err(server_error(&e)),
    };
    writes.push(Write::DeleteIn {
        table: "fed_user_consent_cl_scope",
        column: "user_consent_id",
        values: fed_consents,
    });
    writes.push(Write::Delete {
        table: "fed_user_consent",
        key: vec![("client_id", json!(client.id))],
    });
    // `RoleProvider.removeRoles(client)`.
    for role in target
        .roles
        .values()
        .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
    {
        writes.extend(crate::stack::debug_boxed(|| role_removal_writes(&role.id)).await);
    }
    // Sessions of the client (`onClientRemoved`).
    writes.push(Write::Delete {
        table: "offline_client_session",
        key: vec![("client_id", json!(client.id))],
    });
    let by_client = |table: &'static str| Write::Delete {
        table,
        key: vec![("client_id", json!(client.id))],
    };
    writes.push(by_client("client_scope_client"));
    writes.push(by_client("scope_mapping"));
    for m in &client.mappers {
        writes.extend(super::protocol_mappers::removal_writes(&m.id));
    }
    for table in [
        "client_attributes",
        "redirect_uris",
        "web_origins",
        "client_auth_flow_bindings",
        "client_node_registrations",
    ] {
        writes.push(by_client(table));
    }
    // `ResourceServerStore.delete` (the authorization provider's client-removed listener), and the client's resource
    // among the fine-grained admin permissions (`AdminPermissionsSchema.removeResourceObject`).
    match crate::stack::debug_boxed(|| crate::authz::stored::removal_writes(&client.id)).await {
        Ok(w) => writes.extend(w),
        Err(e) => return Err(server_error(&e)),
    }
    // The synchronizers: the client's roles (`removeRoles`), then the client (`ClientRemovedEvent`).
    let mut removed: Vec<crate::authz::stored::Removed> = target
        .roles
        .values()
        .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
        .map(|r| crate::authz::stored::Removed::Role(&r.id))
        .collect();
    removed.push(crate::authz::stored::Removed::Client(&client.id));
    if let Err(e) = crate::stack::debug_boxed(|| authz.remove(&removed)).await {
        return Err(server_error(&e));
    }
    writes.push(Write::Delete {
        table: "client",
        key: vec![("id", json!(client.id))],
    });
    // The service account user.
    match crate::stack::debug_boxed(|| crate::users::service_account(&target.id, &client.id)).await
    {
        Ok(Some(user)) => {
            match crate::stack::debug_boxed(|| super::users::removal_writes(&user.id)).await {
                Ok(w) => writes.extend(w),
                Err(e) => return Err(server_error(&e)),
            }
        }
        Ok(None) => {}
        Err(e) => return Err(server_error(&e)),
    }
    Ok(Some(writes))
}

/// `CredentialRepresentation` of a secret: `type`, `value`.
fn credential_rep(secret: Option<&str>) -> String {
    match secret {
        Some(s) => format!(r#"{{"type":"secret","value":{}}}"#, json_string(s)),
        None => r#"{"type":"secret"}"#.to_owned(),
    }
}

/// `GET clients/{id}/client-secret`.
fn secret(auth: &AdminAuth, target: &Realm, client: &Client) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    entity(Some(target), credential_rep(client.secret.as_deref()))
}

/// `POST clients/{id}/client-secret`.
async fn regenerate_secret(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_configure_client(&client.id)) {
        return r;
    }
    let tables = match crate::stack::debug_boxed(|| client_rows(&target.id, &client.id)).await {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    let policies =
        match crate::stack::debug_boxed(|| AdminPolicies::of(request, auth, target)).await {
            Ok(p) => p,
            Err(r) => return r,
        };
    let mut st = Staging::stored(tables);
    let current = client.secret.clone().unwrap_or_default();
    let secret = generate_secret(&mut st, &client.id);
    // `ClientSecretRotationContext`: an `UPDATED` the `secret-rotation` executor answers with the rotated secret.
    let mut rotation = None;
    if let Some(p) = &policies {
        let staged = staged_target(target, &st, &client.id, false);
        let mut t = cp::Trigger::new(cp::Event::Updated);
        t.client = Some(&staged.facts);
        t.target = Some(&staged);
        t.force_rotation = Some(&current);
        match p.run(target, t) {
            Ok(outcome) => rotation = outcome.secret_rotation,
            Err(r) => return r,
        }
    }
    match rotation {
        Some(r) => apply_secret_rotation(&mut st, &client.id, Some(r)),
        None => remove_secret_rotation_info(&mut st, &client.id),
    }
    let (_, writes) = st.finish();
    let rep = credential_rep(Some(&secret));
    let ev = event(
        request,
        auth,
        target,
        "CLIENT",
        Operation::Action,
        &relative_path(request, target),
    )
    .representation(credential_rep(Some("**********")));
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::entity_with(Some(target), rep, false)
}

/// The `client.secret.rotated*` attributes `OIDCClientSecretConfigWrapper.removeClientSecretRotated` clears.
const ROTATED_SECRET_ATTRIBUTES: [&str; 3] = [
    "client.secret.rotated",
    "client.secret.rotated.creation.time",
    "client.secret.rotated.expiration.time",
];

/// `OIDCClientSecretConfigWrapper.hasRotatedSecret`: the rotated secret and its creation time both non-blank
/// (`StringUtil.isNotBlank`: `String.trim` drops every char up to U+0020).
fn has_rotated_secret(client: &Client) -> bool {
    let set = |name: &str| {
        client
            .attribute(name)
            .is_some_and(|v| !v.trim_matches(|c| c <= ' ').is_empty())
    };
    set("client.secret.rotated") && set("client.secret.rotated.creation.time")
}

/// `GET clients/{id}/client-secret/rotated`: `ClientResource.getClientRotatedSecret`.
fn rotated_secret(auth: &AdminAuth, target: &Realm, client: &Client) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    if !has_rotated_secret(client) {
        return not_found(target, "Client does not have a rotated secret");
    }
    entity(
        Some(target),
        credential_rep(client.attribute("client.secret.rotated")),
    )
}

/// `DELETE clients/{id}/client-secret/rotated`: `ClientResource.invalidateRotatedSecret`. The method catches every
/// `RuntimeException` and rethrows it as `rte.getCause().getMessage()`, so the `ForbiddenException` of a caller
/// that may not configure the client (no cause) ends in a `NullPointerException`: a 500. The DELETE admin event
/// records the masked secret whether or not one was rotated, and the attributes go only when `hasRotatedSecret`.
async fn invalidate_rotated_secret(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
) -> Response {
    let p = auth.on(target);
    if !p.can_configure_client(&client.id) {
        return super::uncaught(
            "java.lang.NullPointerException: Cannot invoke \"java.lang.Throwable.getMessage()\" because the return value of \"java.lang.RuntimeException.getCause()\" is null",
        );
    }
    let mut writes = Vec::new();
    if has_rotated_secret(client) {
        let tables = match crate::stack::debug_boxed(|| client_rows(&target.id, &client.id)).await {
            Ok(t) => t,
            Err(e) => return server_error(&e),
        };
        let mut st = Staging::stored(tables);
        for name in ROTATED_SECRET_ATTRIBUTES {
            model_clients::set_attribute(&mut st, &client.id, name, None);
        }
        writes = st.finish().1;
    }
    let ev = event(
        request,
        auth,
        target,
        "CLIENT",
        Operation::Delete,
        &relative_path(request, target),
    )
    .representation(credential_rep(Some("**********")));
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content_with(request, Some(target), false)
}

/// `POST clients/{id}/registration-access-token`: `ClientRegistrationTokenUtils.updateRegistrationAccessToken(session,
/// realm, client, AUTHENTICATED, null)` (a new `registrationToken` id on the client, the token without
/// `allowed-origins`), answered with the client's representation carrying the token, which the ACTION event records.
async fn regenerate_registration_access_token(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_client(&client.id)) {
        return r;
    }
    let token_id = crate::crypto::secure_uuid();
    let token = match registration_access_token(request, target, &token_id) {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    let tables = match crate::stack::debug_boxed(|| client_rows(&target.id, &client.id)).await {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    let mut st = Staging::stored(tables);
    set_client(&mut st, &client.id, "registration_token", json!(token_id));
    let (_, writes) = st.finish();
    // The admin event masks the secret on the representation it is given, which is also the answer.
    let mut masked = client.clone();
    if masked.secret.is_some() {
        masked.secret = Some("**********".into());
    }
    // The client was just updated through the Infinispan `ClientAdapter`, whose `isFrontchannelLogout` then answers
    // `isPublicClient`; the stored flag stays.
    masked
        .columns
        .insert("frontchannel_logout".into(), json!(client.public_client));
    let nodes = match crate::stack::debug_boxed(|| registered_nodes(Some(&client.id))).await {
        Ok(n) => nodes_of(&n, &client.id),
        Err(e) => return server_error(&e),
    };
    let authorization =
        match crate::stack::debug_boxed(|| crate::authz::stored::has_resource_server(&client.id))
            .await
        {
            Ok(a) => a,
            Err(e) => return server_error(&e),
        };
    let rep = representation_nodes(
        target,
        &masked,
        Some(&token),
        None,
        None,
        &nodes,
        authorization,
    );
    let ev = event(
        request,
        auth,
        target,
        "CLIENT",
        Operation::Action,
        &relative_path(request, target),
    )
    .representation(rep.clone());
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    // Not `@NoCache`.
    super::entity_with(Some(target), rep, false)
}

/// `ClientRegistrationTokenUtils.setupToken` for a `RegistrationAccessToken` (`exp` 0, `registration_auth`
/// `authenticated`, no `allowed-origins`), encoded as the `INTERNAL` category: HS512 with the realm's active HMAC key.
fn registration_access_token(
    request: &Request,
    target: &Realm,
    id: &str,
) -> Result<String, String> {
    let issuer = crate::oidc::verify::realm_url(request, target);
    let payload = format!(
        r#"{{"exp":0,"iat":{},"jti":{},"iss":{},"aud":{},"typ":"RegistrationAccessToken","registration_auth":"authenticated"}}"#,
        crate::clock::current_time(),
        json_string(id),
        json_string(&issuer),
        json_string(&issuer)
    );
    let key = target
        .active_key("SIG", "HS512")
        .ok_or("no active HS512 key")?;
    crate::oidc::jose::sign(key, "HS512", "JWT", &payload)
        .ok_or_else(|| "cannot sign HS512".to_owned())
}

/// `POST clients/{id}/nodes`: `ClientResource.registerNode` (`client.registerNode(node, Time.currentTime())`).
async fn register_node(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_configure_client(&client.id)) {
        return r;
    }
    let params = match json::bind_shape(&request.body, STRING_MAP, "HashMap") {
        Ok(Json::Object(m)) => m,
        Ok(_) => Vec::new(),
        // A null map: `formParams.get` throws.
        Err((BindError::Null, _)) => {
            return super::uncaught_null(None, "java.util.Map.get(Object)", "formParams");
        }
        Err((e, class)) => return e.response(class),
    };
    let Some(node) = member(&params, "node").and_then(|v| match v {
        Json::String(s) | Json::Number(s) => Some(s.clone()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }) else {
        return error(Some(target), 400, r#"{"error":"Node not found in params"}"#);
    };
    if let Some(m) = super::realm_input::reserved_char(&node) {
        super::warn(&m);
        return error(
            Some(target),
            400,
            format!(r#"{{"error":{}}}"#, json_string(&m)),
        );
    }
    let existing = match crate::stack::debug_boxed(|| registered_nodes(Some(&client.id))).await {
        Ok(n) => n,
        Err(e) => return server_error(&e),
    };
    let writes = vec![register_node_write(
        &client.id,
        &node,
        crate::clock::current_time(),
        &existing,
    )];
    let path = format!("{}/{node}", relative_path(request, target));
    let ev = event(
        request,
        auth,
        target,
        "CLUSTER_NODE",
        Operation::Create,
        &path,
    );
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    // Not `@NoCache`.
    super::no_content_with(request, Some(target), false)
}

/// `ClientEntity.getRegisteredNodes().put(node, time)`: the row's value replaced, or a new row.
fn register_node_write(
    client: &str,
    node: &str,
    time: i64,
    existing: &[(String, String, i64)],
) -> Write {
    if existing.iter().any(|(c, n, _)| c == client && n == node) {
        Write::Update {
            table: "client_node_registrations",
            key: vec![("client_id", json!(client)), ("name", json!(node))],
            set: vec![("value", json!(time))],
        }
    } else {
        Write::Insert {
            table: "client_node_registrations",
            values: vec![
                ("client_id", json!(client)),
                ("value", json!(time)),
                ("name", json!(node)),
            ],
        }
    }
}

/// `RepresentationToModel.createClient` / `updateClient`: `registerNode(name, time)` for each of the
/// representation's `registeredNodes` (a null time fails unboxing).
fn node_writes(
    rep: &Value,
    client: &str,
    existing: &[(String, String, i64)],
) -> Result<Vec<Write>, Response> {
    let Some(Value::Object(nodes)) = field(rep, "registeredNodes") else {
        return Ok(Vec::new());
    };
    let mut known: Vec<(String, String, i64)> = existing.to_vec();
    let mut writes = Vec::new();
    for (name, time) in nodes {
        let Some(time) = time
            .as_i64()
            .or_else(|| time.as_str().and_then(|t| t.trim().parse().ok()))
        else {
            return Err(server_error(&format!(
                "registeredNodes: no time for node {name}"
            )));
        };
        writes.push(register_node_write(client, name, time, &known));
        known.push((client.to_owned(), name.clone(), time));
    }
    Ok(writes)
}

/// `DELETE clients/{id}/nodes/{node}`: `ClientResource.unregisterNode`.
async fn unregister_node(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    node: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_configure_client(&client.id)) {
        return r;
    }
    match crate::stack::debug_boxed(|| registered_nodes(Some(&client.id))).await {
        Ok(n) if n.iter().any(|(_, name, _)| name == node) => {}
        Ok(_) => return not_found(target, "Client does not have node "),
        Err(e) => return server_error(&e),
    }
    let writes = vec![Write::Delete {
        table: "client_node_registrations",
        key: vec![("client_id", json!(client.id)), ("name", json!(node))],
    }];
    let ev = event(
        request,
        auth,
        target,
        "CLUSTER_NODE",
        Operation::Delete,
        &relative_path(request, target),
    );
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// The client's registered nodes, for [`super::management::send`].
async fn client_nodes(client: &Client) -> Result<Vec<(String, i64)>, String> {
    Ok(nodes_of(
        &crate::stack::debug_boxed(|| registered_nodes(Some(&client.id))).await?,
        &client.id,
    ))
}

/// `GET clients/{id}/test-nodes-available`: `ResourceAdminManager.testNodesAvailability` (a `k_test_available` POST to
/// each management URL; none without one: the empty `GlobalRequestResult`).
async fn test_nodes_available(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_configure_client(&client.id)) {
        return r;
    }
    let sent = match crate::stack::debug_boxed(|| client_nodes(client)).await {
        Ok(nodes) => {
            crate::stack::debug_boxed(|| {
                super::management::send(
                    request,
                    target,
                    client,
                    &nodes,
                    &super::management::Action::TestAvailability,
                )
            })
            .await
        }
        Err(e) => Err(e),
    };
    let (result, writes) = match sent {
        Ok(s) => s,
        Err(e) => return server_error(&e),
    };
    let result = result.to_json();
    let ev = event(
        request,
        auth,
        target,
        "CLUSTER_NODE",
        Operation::Action,
        &relative_path(request, target),
    )
    .representation(result.clone());
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    entity(Some(target), result)
}

/// `POST clients/{id}/push-revocation`: `ResourceAdminManager.pushClientRevocationPolicy` (the client's not-before
/// time to each management URL). The admin event carries no representation.
async fn push_revocation(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_configure_client(&client.id)) {
        return r;
    }
    let action = super::management::Action::PushNotBefore(client.not_before);
    let sent = match crate::stack::debug_boxed(|| client_nodes(client)).await {
        Ok(nodes) => {
            crate::stack::debug_boxed(|| {
                super::management::send(request, target, client, &nodes, &action)
            })
            .await
        }
        Err(e) => Err(e),
    };
    let (result, writes) = match sent {
        Ok(s) => s,
        Err(e) => return server_error(&e),
    };
    let ev = event(
        request,
        auth,
        target,
        "CLIENT",
        Operation::Action,
        &relative_path(request, target),
    );
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::entity_with(Some(target), result.to_json(), false)
}

/// `POST /admin/realms/{realm}/push-revocation`: `RealmAdminResource.pushRevocation`
/// (`ResourceAdminManager.pushRealmRevocationPolicy`: the realm's not-before time to every client's management URLs,
/// clients in `clientId` order as the JPA query returns them).
pub async fn push_realm_revocation(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
) -> Response {
    // `RealmAdminResource.pushRevocation` has no `@Consumes`: the form limits come first.
    if let Some(refused) = crate::oidc::form_refused(request, target) {
        return refused;
    }
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let all = match crate::stack::debug_boxed(|| registered_nodes(None)).await {
        Ok(n) => n,
        Err(e) => return server_error(&e),
    };
    let mut clients: Vec<&Client> = target.clients.iter().collect();
    clients.sort_by(|a, b| a.client_id.encode_utf16().cmp(b.client_id.encode_utf16()));
    let action = super::management::Action::PushNotBefore(target.not_before);
    let mut result = super::management::GlobalRequestResult::default();
    let mut writes = Vec::new();
    for client in clients {
        let nodes = nodes_of(&all, &client.id);
        match crate::stack::debug_boxed(|| {
            super::management::send(request, target, client, &nodes, &action)
        })
        .await
        {
            Ok((r, w)) => {
                result.add_all(r);
                writes.extend(w);
            }
            Err(e) => return server_error(&e),
        }
    }
    let result = result.to_json();
    let ev = event(
        request,
        auth,
        target,
        "REALM",
        Operation::Action,
        &relative_path(request, target),
    )
    .representation(result.clone());
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::entity_with(Some(target), result, false)
}

/// `CertificateRepresentation` in Jackson's write order, null members left out.
pub(super) fn certificate_rep(
    private_key: Option<&str>,
    public_key: Option<&str>,
    certificate: Option<&str>,
    kid: Option<&str>,
) -> String {
    let parts: Vec<String> = [
        ("privateKey", private_key),
        ("publicKey", public_key),
        ("certificate", certificate),
        ("kid", kid),
    ]
    .into_iter()
    .filter_map(|(k, v)| v.map(|v| format!("{}:{}", json_string(k), json_string(v))))
    .collect();
    format!("{{{}}}", parts.join(","))
}

/// `GET clients/{id}/certificates/{attr}`: `ClientAttributeCertificateResource.getKeyInfo`
/// (`CertificateInfoHelper.getCertificateFromClient`).
fn certificate(auth: &AdminAuth, target: &Realm, client: &Client, attr: &str) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    if client.protocol.as_deref() == Some("openid-connect")
        && client
            .attribute("use.jwks.string")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        return super::client_certificates::jwks_key_info(target, client);
    }
    let get = |suffix: &str| {
        client
            .attribute(&format!("{attr}.{suffix}"))
            .map(str::to_owned)
    };
    let rep = certificate_rep(
        get("private.key").as_deref(),
        get("public.key").as_deref(),
        get("certificate").as_deref(),
        get("kid").as_deref(),
    );
    entity(Some(target), rep)
}

/// `POST clients/{id}/certificates/{attr}/generate`: `KeycloakModelUtils.generateKeyPairCertificate(clientId)` stored by
/// `CertificateInfoHelper.updateClientModelCertificateInfo`.
async fn generate_certificate(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    attr: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_configure_client(&client.id)) {
        return r;
    }
    let Some((certificate, private_key)) = key_pair_certificate(&client.client_id, 4096, 3) else {
        return error(Some(target), 500, SERVER_ERROR);
    };
    let tables = match crate::stack::debug_boxed(|| client_rows(&target.id, &client.id)).await {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    let mut st = Staging::stored(tables);
    // `setOrRemoveAttr` for each of the four, then the jwks attributes of an OIDC client.
    for (suffix, value) in [
        ("private.key", Some(private_key.as_str())),
        ("public.key", None),
        ("certificate", Some(certificate.as_str())),
        ("kid", None),
    ] {
        model_clients::set_attribute(&mut st, &client.id, &format!("{attr}.{suffix}"), value);
    }
    if client.protocol.as_deref() == Some("openid-connect") {
        for name in ["use.jwks.string", "jwks.string"] {
            model_clients::set_attribute(&mut st, &client.id, name, None);
        }
    }
    let (_, writes) = st.finish();
    let rep = certificate_rep(Some(&private_key), None, Some(&certificate), None);
    let ev = event(
        request,
        auth,
        target,
        "CLIENT",
        Operation::Action,
        &relative_path(request, target),
    )
    .representation(rep.clone());
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    entity(Some(target), rep)
}

/// `GET clients/{id}/service-account-user`.
async fn service_account_user(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    let mut user =
        match crate::stack::debug_boxed(|| crate::users::service_account(&target.id, &client.id))
            .await
        {
            Ok(u) => u,
            Err(e) => return server_error(&e),
        };
    if user.is_none() {
        if !client.service_accounts_enabled {
            return error(
                Some(target),
                400,
                format!(
                    r#"{{"error":{}}}"#,
                    json_string(&format!(
                        "Service account not enabled for the client '{}'",
                        client.client_id
                    ))
                ),
            );
        }
        let tables = match crate::stack::debug_boxed(|| client_rows(&target.id, &client.id)).await {
            Ok(t) => t,
            Err(e) => return server_error(&e),
        };
        let mut st = Staging::stored(tables);
        let created = model_clients::Created {
            id: client.id.clone(),
            client_id: client.client_id.clone(),
            protocol: client
                .protocol
                .clone()
                .unwrap_or_else(|| "openid-connect".into()),
            service_accounts_enabled: true,
        };
        model_clients::enable_service_account(
            &mut st,
            &target.id,
            &created,
            !super::client_types::has_type(client),
        );
        let (_, writes) = st.finish();
        if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, None)).await {
            return r;
        }
        user = match crate::stack::debug_boxed(|| {
            crate::users::service_account(&target.id, &client.id)
        })
        .await
        {
            Ok(u) => u,
            Err(e) => return server_error(&e),
        };
    }
    let Some(user) = user else {
        return error(None, 500, SERVER_ERROR);
    };
    let _ = request;
    entity(
        Some(target),
        super::users::basic_representation(target, &user),
    )
}

/// `GET clients/{id}/default-client-scopes` / `optional-client-scopes`: `{"id","name"}` each.
fn client_scopes(auth: &AdminAuth, target: &Realm, client: &Client, default: bool) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    let items: Vec<String> = attached_scopes(target, client, default)
        .into_iter()
        .map(|(id, name)| {
            format!(
                r#"{{"id":{},"name":{}}}"#,
                json_string(id),
                json_string(name)
            )
        })
        .collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `PUT` / `DELETE clients/{id}/{default|optional}-client-scopes/{scope}`.
async fn scope_assignment(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    scope: &str,
    default: bool,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_client(&client.id)) {
        return r;
    }
    let Some(scope) = target.client_scope(scope) else {
        return not_found(target, "Client scope not found");
    };
    let mut writes = Vec::new();
    let op = if request.method == "PUT" {
        if default
            && scope
                .attributes
                .get("is.dynamic.scope")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            return error(
                Some(target),
                400,
                r#"{"error":"invalid_request","error_description":"Can't assign a Dynamic Scope to a Client as a Default Scope"}"#,
            );
        }
        // `JpaRealmProvider.addClientScopes`: only a scope the client does not hold yet and whose protocol it accepts.
        let held = client.scopes.iter().any(|(id, _)| *id == scope.id);
        let accepted = accepted_protocols(client);
        if !held
            && scope
                .protocol
                .as_deref()
                .is_some_and(|p| accepted.contains(&p))
        {
            writes.push(Write::Insert {
                table: "client_scope_client",
                values: vec![
                    ("client_id", json!(client.id)),
                    ("scope_id", json!(scope.id)),
                    ("default_scope", json!(default)),
                ],
            });
        }
        Operation::Create
    } else {
        writes.push(Write::Delete {
            table: "client_scope_client",
            key: vec![
                ("client_id", json!(client.id)),
                ("scope_id", json!(scope.id)),
            ],
        });
        Operation::Delete
    };
    let ev = event(
        request,
        auth,
        target,
        "CLIENT_SCOPE_CLIENT_MAPPING",
        op,
        &relative_path(request, target),
    );
    if let Err(r) = crate::stack::debug_boxed(|| commit(target, writes, Some(&ev))).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// The realm and client the request's `ClientScopeAuthorizationRequestParser` is bound to when it is not the evaluated
/// client. The provider is cached per session with the context's client at its creation: with dynamic scopes on,
/// `MgmtPermissions.initIdentity` -> `resolveLightweightAccessTokenRoles` creates it first for a lightweight admin
/// token (or one without `sub`) that has a user session, bound to the admin's own client (admin-cli is lightweight),
/// and the example tokens then parse their `scope` over that client's scopes. Otherwise
/// `attachAuthenticationSession` creates it for the evaluated client. A token without `sid` is taken to have no
/// session (`findValidSessionForAccessToken` of a transient session is not followed).
fn example_parser(auth: &AdminAuth) -> Option<(&Realm, &Client)> {
    if !crate::oidc::tokens::dynamic_scopes() {
        return None;
    }
    let token = &auth.token;
    let lightweight = token["jti"].as_str().unwrap_or_default().get(2..4) == Some("lt");
    let has_session = token.get("sid").is_some_and(|v| !v.is_null());
    let no_subject = token.get("sub").is_none_or(serde_json::Value::is_null);
    (has_session && (lightweight || no_subject)).then_some((&*auth.realm, &auth.client))
}

/// `ClientScopeEvaluateResource`: the mappers a scope parameter brings, and the example tokens.
async fn evaluate(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    rest: &[&str],
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    let scope = query_param(request, "scope");
    let example = match rest {
        ["protocol-mappers"] => {
            let protocol = client.protocol.as_deref();
            let mut items = Vec::new();
            for container in
                crate::oidc::tokens::requested_client_scopes(target, client, scope.as_deref())
            {
                let (mappers, id, name, kind) = match container {
                    crate::oidc::tokens::Scope::Client(c) => {
                        (&c.mappers, c.id.as_str(), "", "client")
                    }
                    crate::oidc::tokens::Scope::Scope(s)
                    | crate::oidc::tokens::Scope::Dynamic(s, _) => {
                        (&s.mappers, s.id.as_str(), s.name.as_str(), "client-scope")
                    }
                };
                for m in mappers.iter() {
                    if super::protocol_mappers::effective_rep(m).is_none()
                        || Some(m.protocol.as_str()) != protocol
                    {
                        continue;
                    }
                    items.push(format!(
                        r#"{{"mapperId":{},"mapperName":{},"containerId":{},"containerName":{},"containerType":{},"protocolMapper":{}}}"#,
                        json_string(&m.id),
                        json_string(&m.name),
                        json_string(id),
                        json_string(name),
                        json_string(kind),
                        json_string(&m.mapper)
                    ));
                }
            }
            return entity(Some(target), format!("[{}]", items.join(",")));
        }
        [
            "scope-mappings",
            container,
            kind @ ("granted" | "not-granted"),
        ] => {
            return crate::stack::debug_boxed(|| {
                super::scope_mappings::evaluate(
                    target,
                    auth,
                    client,
                    scope.as_deref(),
                    container,
                    *kind == "granted",
                )
            })
            .await;
        }
        ["generate-example-access-token"] => crate::oidc::evaluate::Example::AccessToken,
        ["generate-example-id-token"] => crate::oidc::evaluate::Example::IdToken,
        ["generate-example-userinfo"] => crate::oidc::evaluate::Example::UserInfo,
        _ => return error(Some(target), 404, NOT_FOUND),
    };
    let Some(user_id) = query_param(request, "userId") else {
        return not_found(target, "No userId provided");
    };
    let user =
        match crate::stack::debug_boxed(|| crate::users::by_id_in(&target.id, &user_id)).await {
            Ok(Some(u)) => u,
            Ok(_) => return not_found(target, "No user found"),
            Err(e) => return server_error(&e),
        };
    // `sessionAware` -> `attachAuthenticationSession`: with dynamic scopes on, the parser runs over the client its
    // provider was created for, and throws for an optional dynamic scope whose regexp Java does not compile. An empty
    // `scope` reaches it as no scope (the oracle answers it as such).
    let parser = example_parser(auth);
    let (parser_realm, parser_client) = parser.unwrap_or((target, client));
    let parsed = scope.as_deref().filter(|s| !s.is_empty());
    if let Some(m) = crate::oidc::tokens::scope_regexp_failure(parser_realm, parser_client, parsed)
    {
        return server_error(&format!("java.util.regex.PatternSyntaxException: {m}"));
    }
    let audience = if example == crate::oidc::evaluate::Example::UserInfo {
        None
    } else {
        query_param(request, "audience")
    };
    let requested: Vec<String> = audience
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .filter(|a| target.client_by_client_id(a).is_some())
        .map(str::to_owned)
        .collect();
    match crate::stack::debug_boxed(|| {
        crate::oidc::evaluate::example(
            request,
            target,
            client,
            &user,
            scope.as_deref(),
            example,
            parser,
        )
    })
    .await
    {
        Ok((body, audiences)) => {
            let missing: Vec<&String> = requested
                .iter()
                .filter(|a| !audiences.contains(a))
                .collect();
            if !missing.is_empty() {
                let joined: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
                return not_found(
                    target,
                    &format!("Requested audience not available: {}", joined.join(", ")),
                );
            }
            entity(Some(target), body)
        }
        Err(e) => server_error(&e),
    }
}

/// `GET clients/{id}/session-count` / `offline-session-count`: `getActiveUserSessions` / `getOfflineSessionsCount`,
/// the client's client sessions of that flag (`findClientSessionsCountByClient`, expired ones included).
async fn session_count(
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    offline: bool,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    match crate::stack::debug_boxed(|| {
        crate::oidc::session::client_session_count_of_client(&client.id, offline)
    })
    .await
    {
        Ok(n) => entity(Some(target), format!(r#"{{"count":{n}}}"#)),
        Err(e) => server_error(&e),
    }
}

/// `GET clients/{id}/user-sessions` / `offline-sessions`: the valid user sessions of that flag holding a client
/// session of the client, ordered by id, then paged (`first` skips when positive, `max` limits when not negative,
/// 100 by default). `ModelToRepresentation.toRepresentation(UserSessionModel)`; an offline session's `lastAccess` is
/// the client session's timestamp (`ClientResource.toUserSessionRepresentation`).
async fn sessions(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    offline: bool,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let listed = match crate::stack::debug_boxed(|| {
        crate::oidc::session::client_user_sessions(&target.id, &client.id, offline)
    })
    .await
    {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    let now_ms = crate::clock::current_time_millis();
    let first = usize::try_from(first.unwrap_or(-1).max(0)).unwrap_or(0);
    let max = max.unwrap_or(100);
    let max = usize::try_from(max).ok();
    let mut items = Vec::new();
    for s in listed
        .iter()
        .filter(|s| crate::oidc::verify::session_alive(target, &s.session, now_ms))
        .skip(first)
        .take(max.unwrap_or(usize::MAX))
    {
        let user = match crate::stack::debug_boxed(|| crate::users::by_id(&s.session.user_id)).await
        {
            Ok(Some(u)) => u,
            Ok(None) => continue,
            Err(e) => return server_error(&e),
        };
        let last_access = if offline {
            s.clients
                .iter()
                .find(|c| c.client_id == client.id)
                .map_or(s.session.last_session_refresh, |c| c.timestamp)
        } else {
            s.session.last_session_refresh
        };
        let clients: Vec<String> = s
            .clients
            .iter()
            .filter_map(|c| {
                target.any_client_by_id(&c.client_id).map(|known| {
                    format!(
                        "{}:{}",
                        json_string(&c.client_id),
                        json_string(&known.client_id)
                    )
                })
            })
            .collect();
        items.push(format!(
            r#"{{"id":{},"username":{},"userId":{}{},"start":{},"lastAccess":{},"rememberMe":{},"clients":{{{}}},"transientUser":{}}}"#,
            json_string(&s.session.id),
            json_string(&user.username),
            json_string(&user.id),
            super::users::user_sessions::ip_member(&s.ip_address),
            s.session.started * 1000,
            last_access * 1000,
            s.session.remember_me,
            clients.join(","),
            crate::lightweight::is_id(&s.session.user_id),
        ));
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_json_follows_field_order_masks_the_secret_and_writes_mapper_defaults() {
        let body = json::bind(
            br#"{"secret":"s","clientId":"c","attributes":{"b":"1","a":2},"protocolMappers":[{"name":"m","config":{"x":"y"}}]}"#,
            &CLIENT_REP,
        )
        .unwrap();
        assert_eq!(
            client_event_json(&body),
            r#"{"clientId":"c","secret":"**********","attributes":{"b":"1","a":"2"},"protocolMappers":[{"name":"m","consentRequired":false,"config":{"x":"y"}}]}"#
        );
    }

    #[test]
    fn search_queries_split_on_spaces_and_quotes() {
        assert_eq!(
            search_query(r#"a:1 b:"two words""#),
            vec![("a".into(), "1".into()), ("b".into(), "two words".into())]
        );
        // `AbstractClientSearchTest`: quoted names and values with escaped quotes, and quotes inside a value.
        assert_eq!(
            search_query(r#""test \"123\"":"field=\"blah blah\"""#),
            vec![(r#"test "123""#.into(), r#"field="blah blah""#.into())]
        );
        assert_eq!(
            search_query(r#"org:Test_"organisation" url:https://foo.bar/clflds"#),
            vec![
                ("org".into(), r#"Test_"organisation""#.into()),
                ("url".into(), "https://foo.bar/clflds".into())
            ]
        );
        assert_eq!(artifact_binding_identifier("samlMapperClient").len(), 28);
    }
}
