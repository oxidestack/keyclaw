//! `ClientScopesResource` and `ClientScopeResource` (list, create, read, update, delete, protocol mappers), and the
//! realm's default and optional client scopes (`RealmAdminResource.default-default-client-scopes` and
//! `default-optional-client-scopes`).

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::{self, commit, event, relative_path};
use super::events::Operation;
use super::users::server_error;
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{Class, Json, Shape};
use crate::realm::import::clients as model_clients;
use crate::realm::import::{field, string_map, text};
use crate::realm::rows::Staging;
use crate::realm::{ClientScope, Realm};
use crate::store::Write;

static MAPPER: Shape = Shape::Class(&clients::MAPPER_REP);

/// `ClientScopeRepresentation` (`@JsonIgnoreProperties(ignoreUnknown = true)`: no property is unknown).
pub(crate) static SCOPE_REP: Class = Class {
    name: "ClientScopeRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("protocol", Shape::Str),
        ("attributes", Shape::Map(&Shape::Str)),
        ("protocolMappers", Shape::List(&MAPPER)),
    ],
};

/// A bound scope body with unknown members dropped (they are ignored, not refused).
fn bind_scope(request: &Request) -> Result<Option<Json>, Response> {
    let known: Vec<(String, Json)>;
    let body = match crate::json::parse(std::str::from_utf8(&request.body).unwrap_or_default()) {
        Some(Json::Object(members)) => {
            known = members
                .into_iter()
                .filter(|(k, _)| SCOPE_REP.properties.iter().any(|(n, _)| n == k))
                .collect();
            Json::Object(known).to_text()
        }
        _ => String::from_utf8_lossy(&request.body).into_owned(),
    };
    match crate::json::bind(body.as_bytes(), &SCOPE_REP) {
        Ok(root) => Ok(Some(root)),
        Err((crate::json::BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

fn not_allowed(target: &Realm) -> Response {
    error(Some(target), 405, METHOD_NOT_ALLOWED)
}

/// `ModelToRepresentation.toRepresentation(ClientScopeModel)`.
fn representation(scope: &ClientScope) -> String {
    let mut parts = vec![
        format!("\"id\":{}", json_string(&scope.id)),
        format!("\"name\":{}", json_string(&scope.name)),
    ];
    if let Some(d) = &scope.description {
        parts.push(format!("\"description\":{}", json_string(d)));
    }
    if let Some(p) = &scope.protocol {
        parts.push(format!("\"protocol\":{}", json_string(p)));
    }
    let mut attributes: Vec<(&String, &String)> = scope.attributes.iter().collect();
    attributes.sort();
    parts.push(format!(
        "\"attributes\":{{{}}}",
        attributes
            .iter()
            .map(|(k, v)| format!("{}:{}", json_string(k), json_string(v)))
            .collect::<Vec<_>>()
            .join(",")
    ));
    if !scope.mappers.is_empty() {
        let mappers: Vec<String> = scope
            .mappers
            .iter()
            .map(|m| clients::mapper_rep(m, &clients::stored_config(m)))
            .collect();
        parts.push(format!("\"protocolMappers\":[{}]", mappers.join(",")));
    }
    format!("{{{}}}", parts.join(","))
}

/// `RealmAdminResource.getClientScopes()`: everything under `/admin/realms/{realm}/client-scopes`.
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
    let p = auth.on(target);
    match (segs.as_slice(), method) {
        ([], "GET") => {
            if let Err(r) = p.require(p.can_list_client_scopes()) {
                return r;
            }
            let items: Vec<String> = if p.can_view_clients() {
                target.client_scopes.iter().map(representation).collect()
            } else {
                Vec::new()
            };
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        ([], "POST") => create(request, auth, target).await,
        ([], _) => not_allowed(target),
        ([id, tail @ ..], _) => {
            // `ClientScopesResource.getClientScope` (the `{client-scope-id}` locator): what it throws keeps its
            // metrics template.
            let thrown = |r: Response| r.thrown_by("ClientScopesResource", "{client-scope-id}");
            if let Err(r) = p.require(p.can_list_client_scopes()) {
                return thrown(r);
            }
            let Some(scope) = target.client_scope(id) else {
                return thrown(error(
                    Some(target),
                    404,
                    r#"{"error":"Could not find client scope"}"#,
                ));
            };
            if let Some(r) = super::consumes::refused(
                request,
                Some(target),
                super::consumes::Scope::ClientScope,
                tail,
            ) {
                return r;
            }
            let mismatch = || {
                if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
                    error(Some(target), 404, NOT_FOUND)
                } else {
                    not_allowed(target)
                }
            };
            match (tail, method) {
                ([], "GET") => match p.require(p.can_view_clients()) {
                    Err(r) => r,
                    Ok(()) => entity(Some(target), representation(scope)),
                },
                ([], "PUT") => update(request, auth, target, scope).await,
                ([], "DELETE") => delete(request, auth, target, scope).await,
                ([], _) => mismatch(),
                (["scope-mappings", rest @ ..], _) => {
                    let owner = super::scope_mappings::Owner::Scope(&scope.id);
                    super::scope_mappings::handle(request, auth, target, owner, rest, method).await
                }
                (["protocol-mappers", rest @ ..], _) => {
                    let owner = super::protocol_mappers::Owner::Scope(scope.clone());
                    super::protocol_mappers::handle(
                        request,
                        auth,
                        target,
                        owner,
                        p.can_view_clients(),
                        p.can_manage_clients(),
                        rest,
                        method,
                    )
                    .await
                }
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
    }
}

/// `ClientScopeResource.validateClientScopeName`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x5B).contains(&b) || (0x5D..=0x7E).contains(&b))
}

fn message(target: &Realm, status: u16, text: &str) -> Response {
    error_message_in(Some(target), status, text)
}

/// `ClientScopeResource.validateDynamicClientScope`.
fn dynamic_scope_error(rep: &Value) -> Option<String> {
    let attributes = string_map(field(rep, "attributes"));
    let get = |k: &str| {
        attributes
            .iter()
            .find(|(n, _)| n == k)
            .and_then(|(_, v)| v.clone())
    };
    // `Boolean.parseBoolean`.
    let is_dynamic = get("is.dynamic.scope").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let regexp = get("dynamic.scope.regexp");
    if crate::realm::features::enabled("dynamic-scopes") {
        if is_dynamic && regexp.as_deref().is_none_or(str::is_empty) {
            return Some("Dynamic scope regexp must not be null or empty".into());
        }
        // `dynamicScreenPattern`, `[^\s\*]*\*{1}[^\s\*]*`: exactly one `*` and no Java whitespace.
        if let Some(r) = regexp.as_deref().filter(|r| !r.is_empty())
            && (r.matches('*').count() != 1
                || r.chars()
                    .any(|c| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')))
        {
            return Some(format!("Invalid format for the Dynamic Scope regexp {r}"));
        }
        return None;
    }
    if let Some(regexp) = regexp
        && !regexp.is_empty()
    {
        return Some(format!(
            "Unexpected value \"{regexp}\" for attribute dynamic.scope.regexp in ClientScope"
        ));
    }
    if is_dynamic {
        return Some(
            "Unexpected value \"true\" for attribute is.dynamic.scope in ClientScope".into(),
        );
    }
    None
}

/// `ClientScopeAdapter.setAttribute`: replaces an existing value, otherwise adds the attribute.
fn set_scope_attribute(st: &mut Staging, scope: &str, name: &str, value: Option<&str>) {
    match st.position("client_scope_attributes", |r| {
        r.str("scope_id") == scope && r.str("name") == name
    }) {
        Some(i) => st.set(
            "client_scope_attributes",
            i,
            "value",
            value.map_or(Value::Null, |v| json!(v)),
        ),
        None => {
            st.insert(
                "client_scope_attributes",
                vec![
                    ("scope_id", json!(scope)),
                    ("value", value.map_or(Value::Null, |v| json!(v))),
                    ("name", json!(name)),
                ],
            );
        }
    }
}

/// `rep.getName()` of a JSON `null` client scope (`createClientScope`, `updateClientScope`).
fn null_scope() -> Response {
    super::uncaught_null(
        None,
        "org.keycloak.representations.idm.ClientScopeRepresentation.getName()",
        "rep",
    )
}

/// `POST client-scopes`.
async fn create(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let body = match bind_scope(request) {
        Ok(Some(b)) => b,
        Ok(None) => return null_scope(),
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_clients()) {
        return r;
    }
    let rep = body.value();
    let Some(name) = text(field(&rep, "name")) else {
        // `scopeNamePattern.matcher(null)`: a NullPointerException.
        return super::uncaught_null(None, "java.lang.CharSequence.length()", "this.text");
    };
    if !valid_name(&name) {
        return message(
            target,
            400,
            &format!("Unexpected name \"{name}\" for ClientScope"),
        );
    }
    let protocol = text(field(&rep, "protocol"));
    if !matches!(
        protocol.as_deref(),
        Some("openid-connect" | "saml" | "docker-v2" | "oid4vc")
    ) {
        return message(target, 400, "Unexpected protocol");
    }
    if let Some(m) = dynamic_scope_error(&rep) {
        return message(target, 400, &m);
    }
    // `OID4VCLoginProtocolFactory.addClientScopeDefaults` runs only when the `oid4vc-vci` feature registers the
    // factory; without it an oid4vc scope is created as given (oracle-checked).
    let defaulted;
    let (body, rep) = if protocol.as_deref() == Some("oid4vc")
        && crate::realm::features::enabled("oid4vc-vci")
    {
        match oid4vc_defaults(&body, &name) {
            Some(b) => {
                defaulted = b;
                let rep = defaulted.value();
                (&defaulted, rep)
            }
            // `clientScope.getAttributes().putIfAbsent(..)` on a representation without attributes.
            None => {
                return super::uncaught_null(
                    None,
                    "java.util.Map.putIfAbsent(Object, Object)",
                    "org.keycloak.representations.idm.ClientScopeRepresentation.getAttributes()",
                );
            }
        }
    } else {
        (&body, rep)
    };
    let converted = name.replace(' ', "_");
    if target.client_scope_by_name(&converted).is_some() {
        // `UK_CLI_SCOPE` fails at the flush of the new scope's insert.
        crate::storage::h2::flush_violation(
            crate::storage::h2::statements::CLIENT_SCOPE_INSERT,
            vec![("realm_id", json!(target.id)), ("name", json!(converted))],
            Vec::new(),
        )
        .await;
        return message(target, 409, &format!("Client Scope {name} already exists"));
    }
    let id = text(field(&rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    let mut st = Staging::stored(Default::default());
    st.insert(
        "client_scope",
        vec![
            ("id", json!(id)),
            ("name", json!(converted)),
            ("realm_id", json!(target.id)),
            (
                "description",
                text(field(&rep, "description")).map_or(Value::Null, Value::String),
            ),
            (
                "protocol",
                protocol.clone().map_or(Value::Null, Value::String),
            ),
        ],
    );
    if let Some(Value::Array(mappers)) = field(&rep, "protocolMappers") {
        for m in mappers {
            model_clients::add_protocol_mapper(&mut st, "client_scope_id", &id, m);
        }
    }
    for (k, v) in string_map(field(&rep, "attributes")) {
        set_scope_attribute(&mut st, &id, &k, v.as_deref());
    }
    let (_, writes) = st.finish();
    let path = format!("{}/{}", relative_path(request, target), id);
    let ev = event(
        request,
        auth,
        target,
        "CLIENT_SCOPE",
        Operation::Create,
        &path,
    )
    .representation(scope_event_json(&body));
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

/// `OID4VCLoginProtocolFactory.addClientScopeDefaults(ClientScopeRepresentation)`: the credential attributes a scope
/// lacks (absent or null) get their defaults. `None` when the representation has no attributes map (a null map).
fn oid4vc_defaults(body: &Json, name: &str) -> Option<Json> {
    const DECOYS: &str = "10";
    const EXPIRY: &str = "31536000";
    let Json::Object(members) = body else {
        return None;
    };
    let mut members = members.clone();
    let slot = members.iter_mut().find(|(k, _)| k == "attributes")?;
    let Json::Object(attrs) = &mut slot.1 else {
        return None;
    };
    let defaults: [(&str, &str); 14] = [
        ("include.in.token.scope", "true"),
        ("vc.include_in_metadata", "true"),
        ("vc.credential_configuration_id", name),
        ("vc.credential_identifier", name),
        ("vc.supported_credential_types", name),
        ("vc.credential_contexts", name),
        ("vc.verifiable_credential_type", name),
        ("vc.format", "dc+sd-jwt"),
        ("vc.cryptographic_binding_methods_supported", "jwk"),
        ("vc.sd_jwt.number_of_decoys", DECOYS),
        (
            "vc.credential_build_config.sd_jwt.visible_claims",
            "id,iat,nbf,exp,jti",
        ),
        ("vc.credential_build_config.hash_algorithm", "SHA-256"),
        ("vc.credential_build_config.token_jws_type", "JWS"),
        ("vc.expiry_in_seconds", EXPIRY),
    ];
    for (k, v) in defaults {
        match attrs.iter_mut().find(|(n, _)| n == k) {
            Some((_, cur @ Json::Null)) => *cur = Json::String(v.into()),
            Some(_) => {}
            None => attrs.push((k.into(), Json::String(v.into()))),
        }
    }
    Some(Json::Object(members))
}

fn scope_event_json(body: &Json) -> String {
    clients::serialize(body, Shape::Class(&SCOPE_REP), &|_, _, t| Some(t)).unwrap_or_default()
}

/// `PUT client-scopes/{id}`.
async fn update(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    scope: &ClientScope,
) -> Response {
    let body = match bind_scope(request) {
        Ok(Some(b)) => b,
        Ok(None) => return null_scope(),
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_clients()) {
        return r;
    }
    let rep = body.value();
    let Some(name) = text(field(&rep, "name")) else {
        // `scopeNamePattern.matcher(null)`: a NullPointerException.
        return super::uncaught_null(None, "java.lang.CharSequence.length()", "this.text");
    };
    if !valid_name(&name) {
        return message(
            target,
            400,
            &format!("Unexpected name \"{name}\" for ClientScope"),
        );
    }
    if string_map(field(&rep, "attributes")).iter().any(|(k, v)| {
        k == "is.dynamic.scope" && v.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("true"))
    }) && target.clients.iter().any(|c| {
        c.scopes
            .iter()
            .any(|(id, d)| *d && id.eq_ignore_ascii_case(&scope.id))
    }) {
        return message(
            target,
            400,
            "This Client Scope can't be made dynamic as it's assigned to a Client as a Default Scope",
        );
    }
    if let Some(m) = dynamic_scope_error(&rep) {
        return message(target, 400, &m);
    }
    let converted = name.replace(' ', "_");
    if converted != scope.name && target.client_scope_by_name(&converted).is_some() {
        crate::storage::h2::flush_violation(
            crate::storage::h2::statements::CLIENT_SCOPE_UPDATE,
            vec![("id", json!(scope.id))],
            vec![("name", json!(converted))],
        )
        .await;
        return message(target, 409, &format!("Client Scope {name} already exists"));
    }
    let tables = match clients::stored(&[
        ("client_scope", vec![("id", json!(scope.id))]),
        (
            "client_scope_attributes",
            vec![("scope_id", json!(scope.id))],
        ),
    ])
    .await
    {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    let mut st = Staging::stored(tables);
    let set_column = |st: &mut Staging, column: &'static str, value: Value| {
        if let Some(i) = st.position("client_scope", |r| r.str("id") == scope.id) {
            st.set("client_scope", i, column, value);
        }
    };
    set_column(&mut st, "name", json!(converted));
    if let Some(d) = text(field(&rep, "description")) {
        set_column(&mut st, "description", json!(d));
    }
    if let Some(p) = text(field(&rep, "protocol")) {
        set_column(&mut st, "protocol", json!(p));
    }
    for (k, v) in string_map(field(&rep, "attributes")) {
        set_scope_attribute(&mut st, &scope.id, &k, v.as_deref());
    }
    let (_, writes) = st.finish();
    let ev = event(
        request,
        auth,
        target,
        "CLIENT_SCOPE",
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(scope_event_json(&body));
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content(request, Some(target))
}

/// `DELETE client-scopes/{id}`: `JpaRealmProvider.removeClientScope`.
async fn delete(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    scope: &ClientScope,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_clients()) {
        return r;
    }
    if target.client_scopes.len() <= 1 {
        return message(
            target,
            403,
            "You are not allowed to delete all the client scopes.",
        );
    }
    let by_scope = |table: &'static str| Write::Delete {
        table,
        key: vec![("scope_id", json!(scope.id))],
    };
    let mut writes = vec![
        by_scope("user_consent_client_scope"),
        // `JpaUserFederatedStorageProvider.preRemove(clientScope)`.
        by_scope("fed_user_consent_cl_scope"),
        Write::Delete {
            table: "default_client_scope",
            key: vec![
                ("realm_id", json!(target.id)),
                ("scope_id", json!(scope.id)),
            ],
        },
        by_scope("client_scope_client"),
        by_scope("client_scope_role_mapping"),
        by_scope("client_scope_attributes"),
    ];
    for m in &scope.mappers {
        writes.extend(super::protocol_mappers::removal_writes(&m.id));
    }
    writes.push(Write::Delete {
        table: "client_scope",
        key: vec![("id", json!(scope.id))],
    });
    // `ClientScopePolicyProviderFactory`'s removal listener.
    match crate::authz::stored::object_removal_writes(
        target,
        &[crate::authz::stored::Removed::ClientScope(&scope.id)],
    )
    .await
    {
        Ok(w) => writes.extend(w),
        Err(e) => return server_error(&e),
    }
    let ev = event(
        request,
        auth,
        target,
        "CLIENT_SCOPE",
        Operation::Delete,
        &relative_path(request, target),
    );
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    // Upstream's cached scope lists keep the removed id.
    crate::realm::scope_cache::scope_removed(
        &scope.id,
        target.clients.iter().flat_map(|c| {
            c.scopes
                .iter()
                .filter(|(id, _)| *id == scope.id)
                .map(|(_, default)| (c.id.as_str(), *default))
        }),
    );
    super::no_content_with(request, Some(target), true)
}

/// `RealmAdminResource` `default-default-client-scopes` / `default-optional-client-scopes` (and `/{id}`).
pub async fn realm_defaults(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    default: bool,
    rest: &str,
) -> Response {
    let p = auth.on(target);
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let rest = crate::realm::http::percent_decode(rest);
    match (rest.as_str(), method) {
        ("", "GET") => {
            if let Err(r) = p.require(p.can_view_clients()) {
                return r;
            }
            let rows = match crate::store::backend()
                .select(
                    "default_client_scope",
                    &[
                        ("realm_id", json!(target.id)),
                        ("default_scope", json!(default)),
                    ],
                )
                .await
            {
                Ok(r) => r,
                Err(e) => return server_error(&e),
            };
            let items: Vec<String> = rows
                .iter()
                .filter_map(|r| target.client_scope(r.str("scope_id")))
                .map(|s| {
                    let protocol = s
                        .protocol
                        .as_deref()
                        .map(|p| format!(",\"protocol\":{}", json_string(p)));
                    format!(
                        "{{\"id\":{},\"name\":{}{}}}",
                        json_string(&s.id),
                        json_string(&s.name),
                        protocol.unwrap_or_default()
                    )
                })
                .collect();
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        ("", _) => not_allowed(target),
        (id, "PUT" | "DELETE") if !id.contains('/') => {
            if let Err(r) = p.require(p.can_manage_clients()) {
                return r;
            }
            let Some(scope) = target.client_scope(id) else {
                return error(Some(target), 404, r#"{"error":"Client scope not found"}"#);
            };
            let (writes, op) = if method == "PUT" {
                (
                    vec![Write::Insert {
                        table: "default_client_scope",
                        values: vec![
                            ("realm_id", json!(target.id)),
                            ("scope_id", json!(scope.id)),
                            ("default_scope", json!(default)),
                        ],
                    }],
                    Operation::Create,
                )
            } else {
                (
                    vec![Write::Delete {
                        table: "default_client_scope",
                        key: vec![
                            ("realm_id", json!(target.id)),
                            ("scope_id", json!(scope.id)),
                        ],
                    }],
                    Operation::Delete,
                )
            };
            let ev = event(
                request,
                auth,
                target,
                "CLIENT_SCOPE",
                op,
                &relative_path(request, target),
            );
            if let Err(r) = commit(target, writes, Some(&ev)).await {
                return r;
            }
            super::no_content_with(request, Some(target), true)
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}
