//! `ProtocolMappersResource` over a client or a client scope: list (all, or one protocol's), create one (`models`) or
//! several (`add-models`), read, update and delete one, each read through the provider's `getEffectiveModel`.

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::{
    self, MAPPER_REP, bind, commit, event, mapper_event_json, mappers_event_json, relative_path,
};
use super::events::Operation;
use super::users::server_error;
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::{Json, Shape};
use crate::realm::import::clients as model_clients;
use crate::realm::import::{field, text};
use crate::realm::model::{Client, ProtocolMapper};
use crate::realm::rows::Staging;
use crate::realm::{ClientScope, Realm};
use crate::store::Write;

/// What holds the mappers (`ProtocolMapperContainerModel`).
pub enum Owner {
    Client(Client),
    Scope(ClientScope),
}

impl Owner {
    fn mappers(&self) -> &[ProtocolMapper] {
        match self {
            Owner::Client(c) => &c.mappers,
            Owner::Scope(s) => &s.mappers,
        }
    }

    fn column(&self) -> &'static str {
        match self {
            Owner::Client(_) => "client_id",
            Owner::Scope(_) => "client_scope_id",
        }
    }

    fn id(&self) -> &str {
        match self {
            Owner::Client(c) => &c.id,
            Owner::Scope(s) => &s.id,
        }
    }
}

/// How a mapper provider builds its effective model.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `AbstractOIDCProtocolMapper.getEffectiveModel`.
    Oidc,
    /// `AllowedWebOriginsProtocolMapper` / `AudienceResolveProtocolMapper`: access token and introspection default on.
    AccessDefault,
    /// `ProtocolMapper.getEffectiveModel`: the model as stored.
    Plain,
    /// `OrganizationMembershipMapper.getEffectiveModel`.
    Organization,
}

/// The protocol mapper providers the server registers (the oracle's `serverinfo` `protocolMapperTypes`), with the
/// effective-model behaviour of each.
const PROVIDERS: [(&str, Kind); 36] = [
    ("docker-v2-allow-all-mapper", Kind::Plain),
    ("saml-user-attribute-nameid-mapper", Kind::Plain),
    ("saml-audience-resolve-mapper", Kind::Plain),
    ("saml-organization-membership-mapper", Kind::Plain),
    ("saml-user-session-note-mapper", Kind::Plain),
    ("saml-audience-mapper", Kind::Plain),
    ("saml-group-membership-mapper", Kind::Plain),
    ("saml-role-name-mapper", Kind::Plain),
    ("saml-user-property-mapper", Kind::Plain),
    ("saml-role-list-mapper", Kind::Plain),
    ("saml-hardcode-attribute-mapper", Kind::Plain),
    ("saml-user-attribute-mapper", Kind::Plain),
    ("saml-hardcode-role-mapper", Kind::Plain),
    ("oidc-claims-param-token-mapper", Kind::Oidc),
    ("oidc-usermodel-realm-role-mapper", Kind::Oidc),
    ("oidc-claims-param-value-idtoken-mapper", Kind::Oidc),
    ("oidc-usersessionmodel-note-mapper", Kind::Oidc),
    ("oidc-sub-mapper", Kind::Oidc),
    ("oidc-address-mapper", Kind::Oidc),
    ("oidc-organization-membership-mapper", Kind::Organization),
    ("oidc-usermodel-client-role-mapper", Kind::Oidc),
    ("oidc-role-name-mapper", Kind::Oidc),
    ("oidc-usermodel-property-mapper", Kind::Oidc),
    ("oidc-acr-mapper", Kind::Oidc),
    ("oidc-hardcoded-role-mapper", Kind::Oidc),
    ("oidc-nonce-backwards-compatible-mapper", Kind::Plain),
    ("oidc-hardcoded-claim-mapper", Kind::Oidc),
    ("oidc-sha256-pairwise-sub-mapper", Kind::Oidc),
    ("oidc-amr-mapper", Kind::Oidc),
    ("oidc-full-name-mapper", Kind::Oidc),
    ("oidc-allowed-origins-mapper", Kind::AccessDefault),
    ("oidc-audience-mapper", Kind::Oidc),
    ("oidc-session-state-mapper", Kind::Oidc),
    ("oidc-usermodel-attribute-mapper", Kind::Oidc),
    ("oidc-group-membership-mapper", Kind::Oidc),
    ("oidc-audience-resolve-mapper", Kind::AccessDefault),
];

/// The `OID4VCMapper` providers, registered with the `oid4vc-vci` feature; they keep their model as stored.
const OID4VC_PROVIDERS: [&str; 8] = [
    "oid4vc-context-mapper",
    "oid4vc-generated-id-mapper",
    "oid4vc-issued-at-time-claim-mapper",
    "oid4vc-static-claim-mapper",
    "oid4vc-subject-id-mapper",
    "oid4vc-target-role-mapper",
    "oid4vc-user-attribute-mapper",
    "oid4vc-vc-type-mapper",
];

fn kind(provider: &str) -> Option<Kind> {
    PROVIDERS
        .iter()
        .find(|(p, _)| *p == provider)
        .map(|(_, k)| *k)
        .or_else(|| {
            (OID4VC_PROVIDERS.contains(&provider) && crate::realm::features::enabled("oid4vc-vci"))
                .then_some(Kind::Plain)
        })
        // `DeployedScriptOIDCProtocolMapper` extends `AbstractOIDCProtocolMapper`.
        .or_else(|| crate::providers::scripts::mapper(provider).map(|_| Kind::Oidc))
        // `DeployedScriptSAMLProtocolMapper` keeps `ProtocolMapper.getEffectiveModel`'s default.
        .or_else(|| crate::providers::scripts::saml_mapper(provider).map(|_| Kind::Plain))
}

/// `toEffectiveProtocolMapperRep`, or `None` when the provider is not registered.
pub fn effective_rep(m: &ProtocolMapper) -> Option<String> {
    let kind = kind(&m.mapper)?;
    let mut config = clients::stored_config(m);
    let get = |config: &[(String, String)], k: &str| {
        config.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    };
    let put = |config: &mut Vec<(String, String)>, k: &str, v: bool| {
        let v = v.to_string();
        match config.iter_mut().find(|(n, _)| n == k) {
            Some(e) => e.1 = v,
            None => config.push((k.to_owned(), v)),
        }
    };
    let is_true = |v: Option<String>| v.as_deref() == Some("true");
    match kind {
        Kind::Plain => {}
        Kind::Oidc => {
            let original = config.clone();
            let id_token = get(&original, "id.token.claim");
            if id_token.is_some() {
                let userinfo = get(&original, "userinfo.token.claim");
                let value = if userinfo.is_none() && is_true(id_token.clone()) {
                    true
                } else {
                    is_true(userinfo)
                };
                put(&mut config, "userinfo.token.claim", value);
            }
            let access = get(&original, "access.token.claim");
            if access.is_some() {
                let introspection = get(&original, "introspection.token.claim");
                let value = if introspection.is_none() && is_true(access.clone()) {
                    true
                } else {
                    is_true(introspection)
                };
                put(&mut config, "introspection.token.claim", value);
            }
        }
        // `OrganizationMembershipMapper.getEffectiveModel`.
        Kind::Organization => {
            config = clients::stored_config(&crate::oidc::tokens::organization_model(m));
        }
        Kind::AccessDefault => {
            let access = get(&config, "access.token.claim");
            let access = access.is_none() || is_true(access);
            put(&mut config, "access.token.claim", access);
            let introspection = get(&config, "introspection.token.claim");
            let introspection = if introspection.is_none() && access {
                true
            } else {
                is_true(introspection)
            };
            put(&mut config, "introspection.token.claim", introspection);
        }
    }
    Some(clients::mapper_rep(m, &config))
}

/// The rows of a mapper's removal.
pub fn removal_writes(id: &str) -> Vec<Write> {
    vec![
        Write::Delete {
            table: "protocol_mapper_config",
            key: vec![("protocol_mapper_id", json!(id))],
        },
        Write::Delete {
            table: "protocol_mapper",
            key: vec![("id", json!(id))],
        },
    ]
}

/// `updateProtocolMapper`: the provider id and the whole configuration replaced (name and protocol stay).
pub fn update_writes(id: &str, rep: &Value) -> Vec<Write> {
    let mut writes = vec![
        Write::Update {
            table: "protocol_mapper",
            key: vec![("id", json!(id))],
            set: vec![(
                "protocol_mapper_name",
                text(field(rep, "protocolMapper")).map_or(Value::Null, Value::String),
            )],
        },
        Write::Delete {
            table: "protocol_mapper_config",
            key: vec![("protocol_mapper_id", json!(id))],
        },
    ];
    for (name, value) in model_clients::mapper_config(rep) {
        writes.push(Write::Insert {
            table: "protocol_mapper_config",
            values: vec![
                ("protocol_mapper_id", json!(id)),
                ("value", json!(value)),
                ("name", json!(name)),
            ],
        });
    }
    writes
}

/// `ProtocolMappersResource` under a client or client scope.
#[allow(clippy::too_many_arguments)]
pub async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: Owner,
    can_view: bool,
    can_manage: bool,
    rest: &[&str],
    method: &str,
) -> Response {
    let p = auth.on(target);
    let mismatch = || {
        if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
            error(Some(target), 404, NOT_FOUND)
        } else {
            error(Some(target), 405, METHOD_NOT_ALLOWED)
        }
    };
    match (rest, method) {
        (["models"], "GET") => match p.require(can_view) {
            Err(r) => r,
            Ok(()) => list(target, &owner, None),
        },
        (["protocol", protocol], "GET") => match p.require(can_view) {
            Err(r) => r,
            Ok(()) => list(target, &owner, Some(protocol)),
        },
        (["models"], "POST") => create(request, auth, target, &owner, can_manage).await,
        (["add-models"], "POST") => add_models(request, auth, target, &owner, can_manage).await,
        (["models", id], "GET") => match p.require(can_view) {
            Err(r) => r,
            Ok(()) => get(target, &owner, id),
        },
        (["models", id], "PUT") => update(request, auth, target, &owner, id, can_manage).await,
        (["models", id], "DELETE") => delete(request, auth, target, &owner, id, can_manage).await,
        (["models" | "add-models" | "protocol", ..], _) => mismatch(),
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

fn provider_missing(target: &Realm, m: &ProtocolMapper) -> Response {
    super::warn(&format!(
        "Protocol mapper provider '{}' not found. Configured on mapper with ID '{}'",
        m.mapper, m.id
    ));
    error(
        Some(target),
        404,
        r#"{"error":"Protocol mapper provider not found"}"#,
    )
}

/// `getMappers` / `getMappersPerProtocol`: the mappers of registered (enabled) providers, effective.
fn list(target: &Realm, owner: &Owner, protocol: Option<&str>) -> Response {
    let mut items = Vec::new();
    for m in owner.mappers() {
        if kind(&m.mapper).is_none() {
            continue;
        }
        if protocol.is_some_and(|p| p != m.protocol) {
            continue;
        }
        match effective_rep(m) {
            Some(rep) => items.push(rep),
            None => return provider_missing(target, m),
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

fn get(target: &Realm, owner: &Owner, id: &str) -> Response {
    let Some(m) = owner.mappers().iter().find(|m| m.id == id) else {
        return error(Some(target), 404, r#"{"error":"Model not found"}"#);
    };
    match effective_rep(m) {
        Some(rep) => entity(Some(target), rep),
        None => provider_missing(target, m),
    }
}

/// `validateModel`: the provider must be registered, then its `validateConfig` runs over the model
/// (`RepresentationToModel.toModel`, so empty config values are gone). Only the pairwise subject mapper has one among
/// the registered providers: on a client, `PairwiseSubMapperValidator` over the client's root URL and redirect URIs
/// (a `ProtocolMapperConfigException` is the 400 `{"error": message, "error_description": localized}`); on any owner,
/// `SHA256PairwiseSubMapper.validateAdditionalConfig` generates the salt when it is absent or blank, which the stored
/// mapper keeps (`rep` is changed; the admin event keeps the request's representation).
async fn validate(target: &Realm, owner: &Owner, rep: &mut Value) -> Option<Response> {
    let provider = text(field(rep, "protocolMapper")).unwrap_or_default();
    if kind(&provider).is_none() {
        return Some(error(
            Some(target),
            404,
            r#"{"error":"ProtocolMapper provider not found"}"#,
        ));
    }
    // `ScriptBasedOIDCProtocolMapper.validateConfig`: the script compiles, else a `ProtocolMapperConfigException` with
    // the `ScriptCompilationException`'s text (the name is the mapper's plus `-script`).
    if let Some(script) = crate::providers::scripts::mapper(&provider) {
        let name = text(field(rep, "name")).unwrap_or_default();
        if let Err(e) = crate::scripts::compile(&script.code) {
            let message = format!("Could not compile '{name}-script' problem was: {e}");
            let body = json!({ "error": "{0}", "error_description": message }).to_string();
            return Some(error(Some(target), 400, body));
        }
        return None;
    }
    // `OID4VCTargetRoleMapper.validateConfig`: a `ProtocolMapperConfigException` for a missing or unknown `clientId`,
    // which the resource does not catch (oracle-checked: the 500 `unknown_error`).
    if provider == "oid4vc-target-role-mapper" {
        let config = model_clients::mapper_config(rep);
        let client = config
            .iter()
            .find(|(k, _)| k == "clientId")
            .map(|(_, v)| v.clone());
        if client
            .as_deref()
            .is_none_or(|c| target.client_by_client_id(c).is_none())
        {
            return Some(error(None, 500, SERVER_ERROR));
        }
        return None;
    }
    if provider != PAIRWISE_PROVIDER {
        return None;
    }
    let config = model_clients::mapper_config(rep);
    let get = |name: &str| {
        config
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    if let Owner::Client(client) = owner {
        let root_url = client.columns.get("root_url").and_then(Value::as_str);
        let sector = get(SECTOR_IDENTIFIER_URI);
        if let Err((message, key)) =
            crate::validation::pairwise_check(root_url, &client.redirect_uris, sector.as_deref())
                .await
        {
            // `logger.error(ex.getMessage())`.
            super::log_error_in(
                "org.keycloak.services.resources.admin.ProtocolMappersResource",
                message,
            );
            let localized = crate::validation::Error {
                field: "",
                message: message.to_owned(),
                key: Some(key),
            }
            .admin_localized();
            let body = json!({ "error": message, "error_description": localized }).to_string();
            return Some(error(Some(target), 400, body));
        }
    }
    if get(SALT).is_none_or(|s| s.trim().is_empty()) {
        if !matches!(rep.get("config"), Some(Value::Object(_))) {
            rep["config"] = json!({});
        }
        rep["config"][SALT] = json!(crate::crypto::uuid_v4());
    }
    None
}

/// `SHA256PairwiseSubMapper`'s provider id and its config keys (`PairwiseSubMapperHelper`).
const PAIRWISE_PROVIDER: &str = "oidc-sha256-pairwise-sub-mapper";
const SECTOR_IDENTIFIER_URI: &str = "sectorIdentifierUri";
const SALT: &str = "pairwiseSubAlgorithmSalt";

/// The owner's mapper rows, for a [`Staging::stored`].
async fn owner_rows(owner: &Owner) -> Result<crate::realm::Tables, String> {
    clients::stored(&[("protocol_mapper", vec![(owner.column(), json!(owner.id()))])]).await
}

/// `addProtocolMapper`: 409 when the owner has a mapper of that name and protocol.
fn add(st: &mut Staging, owner: &Owner, rep: &Value) -> Result<String, ()> {
    let (name, protocol) = (text(field(rep, "name")), text(field(rep, "protocol")));
    let exists = st.rows("protocol_mapper").iter().any(|r| {
        r.opt(owner.column()) == Some(owner.id())
            && r.opt("name") == name.as_deref()
            && r.opt("protocol") == protocol.as_deref()
    });
    if exists {
        return Err(());
    }
    Ok(model_clients::add_protocol_mapper_plain(
        st,
        owner.column(),
        owner.id(),
        rep,
    ))
}

fn exists_response(target: &Realm) -> Response {
    error_message_in(Some(target), 409, "Protocol mapper exists with same name")
}

/// A bound `ProtocolMapperRepresentation`; `Ok(None)` for a JSON `null`.
fn bound(request: &Request) -> Result<Option<Json>, Response> {
    bind(request, &MAPPER_REP)
}

/// `rep.getId()` of a JSON `null` mapper (`addMapper`, `update`).
fn null_mapper() -> Response {
    super::uncaught_null(
        None,
        "org.keycloak.representations.idm.ProtocolMapperRepresentation.getId()",
        "rep",
    )
}

async fn create(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: &Owner,
    can_manage: bool,
) -> Response {
    let body = match bound(request) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(can_manage) {
        return r;
    }
    let Some(body) = body else {
        return null_mapper();
    };
    let mut rep = body.value();
    if let Some(r) = validate(target, owner, &mut rep).await {
        return r;
    }
    let mut st = match owner_rows(owner).await {
        Ok(t) => Staging::stored(t),
        Err(e) => return server_error(&e),
    };
    let Ok(id) = add(&mut st, owner, &rep) else {
        return exists_response(target);
    };
    let (_, writes) = st.finish();
    let path = format!("{}/{}", relative_path(request, target), id);
    let ev = event(
        request,
        auth,
        target,
        "PROTOCOL_MAPPER",
        Operation::Create,
        &path,
    )
    .representation(mapper_event_json(&body));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    let location = super::location::below(request, &id);
    super::security_headers_only(
        Response::new(201)
            .header("Cache-Control", "no-cache")
            .header("Location", location),
        request,
    )
}

async fn add_models(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: &Owner,
    can_manage: bool,
) -> Response {
    static MAPPER: Shape = Shape::Class(&MAPPER_REP);
    let body = match crate::json::bind_shape(&request.body, Shape::List(&MAPPER), "ArrayList") {
        Ok(b) => b,
        Err((crate::json::BindError::Null, _)) => {
            return super::uncaught_null(None, "java.util.List.iterator()", "reps");
        }
        Err((e, class)) => return e.response(class),
    };
    let p = auth.on(target);
    if let Err(r) = p.require(can_manage) {
        return r;
    }
    let mut st = match owner_rows(owner).await {
        Ok(t) => Staging::stored(t),
        Err(e) => return server_error(&e),
    };
    let Json::Array(items) = &body else {
        return error(None, 500, SERVER_ERROR);
    };
    for item in items {
        let mut rep = item.value();
        if let Some(r) = validate(target, owner, &mut rep).await {
            return r;
        }
        if add(&mut st, owner, &rep).is_err() {
            // A `ModelDuplicateException` the method does not catch.
            return error(
                Some(target),
                409,
                r#"{"errorMessage":"Protocol mapper name must be unique per protocol"}"#,
            );
        }
    }
    let (_, writes) = st.finish();
    let ev = event(
        request,
        auth,
        target,
        "PROTOCOL_MAPPER",
        Operation::Create,
        &relative_path(request, target),
    )
    .representation(mappers_event_json(&body));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

async fn update(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: &Owner,
    id: &str,
    can_manage: bool,
) -> Response {
    let body = match bound(request) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(can_manage) {
        return r;
    }
    if !owner.mappers().iter().any(|m| m.id == id) {
        return error(Some(target), 404, r#"{"error":"Model not found"}"#);
    }
    let Some(body) = body else {
        return null_mapper();
    };
    let mut rep = body.value();
    if let Some(r) = validate(target, owner, &mut rep).await {
        return r;
    }
    // `updateProtocolMapper(toModel(rep))`: the representation's id names the mapper.
    let rep_id = text(field(&rep, "id"));
    let Some(mapper) = owner
        .mappers()
        .iter()
        .find(|m| Some(&m.id) == rep_id.as_ref())
    else {
        // `ModelException("mapping with id ... does not exist")`: the generic server error.
        return server_error(&format!(
            "mapping with id {} does not exist",
            rep_id.as_deref().unwrap_or("null")
        ));
    };
    let writes = update_writes(&mapper.id, &rep);
    let ev = event(
        request,
        auth,
        target,
        "PROTOCOL_MAPPER",
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(mapper_event_json(&body));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

async fn delete(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    owner: &Owner,
    id: &str,
    can_manage: bool,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(can_manage) {
        return r;
    }
    if !owner.mappers().iter().any(|m| m.id == id) {
        return error(Some(target), 404, r#"{"error":"Model not found"}"#);
    }
    let ev = event(
        request,
        auth,
        target,
        "PROTOCOL_MAPPER",
        Operation::Delete,
        &relative_path(request, target),
    );
    if let Err(r) = commit(target, removal_writes(id), Some(&ev)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}
