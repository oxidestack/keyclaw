//! `POST /admin/realms/{realm}/partial-export?exportGroupsAndRoles=&exportClients=`
//! (`RealmAdminResource.partialExport`): `manage-realm`, plus `groups().requireList()` / `clients().requireView()`
//! for the flags asked, and the `RealmRepresentation` that `DefaultExportImportManager.exportRealm` writes:
//! `ExportUtils.exportRealm` with `ExportOptions(false, clients, groupsAndRoles, clients, true)`, secrets stripped
//! (`StripSecretsUtils`), not internal (no credentials).
//!
//! `ExportUtils` reads the models without permission checks. The pieces whose representation an admin endpoint
//! already writes (realm, client scopes, clients, flows, components, identity providers, localization texts) are read
//! here through those endpoints with every realm-management role ([`Reader`]); the rest (roles with their
//! composites, the group tree, scope mappings, service-account users) is assembled from the stored rows as
//! `ExportUtils` does.

use serde_json::{Map, Value, json};

use super::auth::{ALL_REALM_ROLES, AdminAuth};
use super::{NOT_FOUND, SERVER_ERROR, error};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::security_headers;
use crate::store;

/// `ComponentRepresentation.SECRET_VALUE`.
const SECRET_VALUE: &str = "**********";

/// `ClientSecretConstants.CLIENT_ROTATED_SECRET`.
const CLIENT_ROTATED_SECRET: &str = "client.secret.rotated";

/// Everything under `/admin/realms/{realm}/partial-export`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    if !rest.is_empty() {
        return error(Some(target), 404, NOT_FOUND);
    }
    // The oracle answers every other method as an unmatched path (404), `PATCH` included.
    match request.method.as_str() {
        "POST" => partial_export(request, auth, target).await,
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

/// A `Boolean` query parameter as JAX-RS converts it (`Boolean.valueOf`): `true` in any case, anything else false.
fn flag(request: &Request, name: &str) -> bool {
    super::realms::query_param(request, name).is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

async fn partial_export(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let groups_and_roles = flag(request, "exportGroupsAndRoles");
    let clients = flag(request, "exportClients");
    if groups_and_roles && let Err(r) = p.require(p.can_list_groups()) {
        return r;
    }
    if clients && let Err(r) = p.require(p.can_view_clients()) {
        return r;
    }
    let reader = Reader {
        auth: reading_auth(auth, target),
        target,
    };
    match export(&reader, groups_and_roles, clients).await {
        Ok(rep) => answer(target, serde_json::to_string(&rep).unwrap_or_default()),
        Err(e) => {
            super::log_uncaught(&e.to_string());
            error(Some(target), 500, SERVER_ERROR)
        }
    }
}

/// The streamed answer (`StreamingOutput` with `application/json` set by the export manager): chunked, no charset,
/// no `Cache-Control`.
fn answer(target: &Realm, body: String) -> Response {
    let r = Response::new(200)
        .header("transfer-encoding", "chunked")
        .header("Content-Type", "application/json");
    let r = security_headers(r, Some(target), true);
    let mut out = Vec::with_capacity(body.len() + 32);
    for chunk in body.as_bytes().chunks(8192) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    r.body(out)
}

/// The caller with every realm-management role on `target` added: `ExportUtils` reads the models without the
/// permission checks the admin endpoints make.
fn reading_auth(auth: &AdminAuth, target: &Realm) -> AdminAuth {
    let mut identity = auth.identity.clone();
    let client_id = if auth.is_master() {
        target
            .column_str("master_admin_client")
            .and_then(|id| auth.realm.client_by_id(id))
            .map(|c| c.client_id.clone())
    } else {
        Some("realm-management".to_owned())
    };
    if let Some(c) = client_id {
        identity
            .client_roles
            .entry(c)
            .or_default()
            .extend(ALL_REALM_ROLES.iter().map(|r| (*r).to_owned()));
    }
    AdminAuth {
        realm: auth.realm.clone(),
        user: auth.user.clone(),
        client: auth.client.clone(),
        token: auth.token.clone(),
        identity,
        scoped_role_ids: auth.scoped_role_ids.clone(),
        fgap: None,
    }
}

/// The members `ModelToRepresentation.toRepresentation(session, realm, true)` adds to the realm's own fields
/// (`exportAuthenticationFlows`, `exportRequiredActions`, `exportGroups`), read without permission checks, as
/// `RunHelpers.internalRealm()` answers them: `authenticationFlows`, `authenticatorConfig`, `requiredActions` and
/// `groups`.
pub async fn internal_members(
    target: &std::sync::Arc<Realm>,
) -> Result<Map<String, Value>, String> {
    let client = target
        .clients
        .first()
        .cloned()
        .ok_or_else(|| format!("realm {} has no client", target.name))?;
    // An admin of `target` itself holding every realm-management role, as `reading_auth` widens a caller.
    let caller = AdminAuth {
        realm: target.clone(),
        user: crate::users::User::default(),
        client,
        token: json!({}),
        identity: Default::default(),
        scoped_role_ids: Default::default(),
        fgap: None,
    };
    let reader = Reader {
        auth: reading_auth(&caller, target),
        target,
    };
    let (flows, configs) = flows_and_configs(&reader).await?;
    let mut out = Map::new();
    out.insert("authenticationFlows".into(), Value::Array(flows));
    out.insert("authenticatorConfig".into(), Value::Array(configs));
    out.insert(
        "requiredActions".into(),
        Value::Array(reader.list("authentication/required-actions").await?),
    );
    out.insert("groups".into(), Value::Array(group_tree(target).await?));
    Ok(out)
}

/// Reads representations through the realm's admin endpoints.
struct Reader<'a> {
    auth: AdminAuth,
    target: &'a Realm,
}

/// [`Reader::get`]'s future, boxed.
type Read<'s> = std::pin::Pin<Box<dyn Future<Output = Result<Value, String>> + Send + 's>>;

/// An admin handler's future, boxed.
type Handled<'s> = std::pin::Pin<Box<dyn Future<Output = Response> + Send + 's>>;

/// The handler future `make` builds, boxed in this short-lived (non-async) frame: built inside
/// [`Reader::read`]'s poll, each of the seven handlers' futures had its own temporary on that poll frame in a debug
/// build (no slot sharing between match arms), 71632 bytes on aarch64 Linux.
fn handled<'s, F: Future<Output = Response> + Send + 's>(make: impl FnOnce() -> F) -> Handled<'s> {
    Box::pin(make())
}

impl Reader<'_> {
    /// `GET /admin/realms/{realm}/{tail}` as JSON.
    ///
    /// Boxed: unboxed, this future holds the largest of seven admin handlers' futures, and every
    /// `get`/`list` call site in [`export`] kept one of those on the stack of its poll frame in a debug build (no slot
    /// sharing between await points). The export's frame chain then went past the 1.5 MiB worker stack the oracle
    /// harness gives (1.57 MB on aarch64 Linux; the frames are in the ticket) and aborted the server.
    fn get<'s>(&'s self, tail: &'s str) -> Read<'s> {
        Box::pin(self.read(tail))
    }

    async fn read(&self, tail: &str) -> Result<Value, String> {
        let request = Request {
            method: "GET".into(),
            target: format!("/admin/realms/{}/{tail}", self.target.name),
            headers: Vec::new(),
            body: Vec::new(),
            peer: None,
            forwarded_for: None,
        };
        let path = tail.split('?').next().unwrap_or_default();
        let (resource, rest) = path.split_once('/').unwrap_or((path, ""));
        let (auth, target) = (&self.auth, self.target);
        // The handlers directly, not `sub_resource`, so that no future of this module is part of its own type.
        let request = &request;
        // `clients/{id}/authz/...` straight to the `AuthorizationService` handler, as `ExportUtils`
        // reads the resource server without `ClientResource`: through `clients::handle`, whose debug poll frame alone
        // is 226880 bytes, the export of a client with authorization services enabled went past the 1.5 MiB worker
        // stack of the oracle harness on aarch64 Linux.
        let segments: Vec<&str> = rest.split('/').collect();
        let authz = match (resource, segments.as_slice()) {
            ("clients", [id, "authz", authz_rest @ ..]) => {
                target.client_by_id(id).map(|c| (c, authz_rest))
            }
            _ => None,
        };
        let handler = match resource {
            "clients" if let Some((client, authz_rest)) = authz => handled(move || {
                super::authz::handle(request, auth, target, client, authz_rest, "GET")
            }),
            "identity-provider" => {
                handled(|| super::identity_providers::handle(request, auth, target, rest))
            }
            "authentication" => {
                handled(|| super::authentication::handle(request, auth, target, rest))
            }
            "client-scopes" => {
                handled(|| super::client_scopes::handle(request, auth, target, rest))
            }
            "default-default-client-scopes" | "default-optional-client-scopes" => {
                let default = resource == "default-default-client-scopes";
                handled(move || {
                    super::client_scopes::realm_defaults(request, auth, target, default, rest)
                })
            }
            "clients" => handled(|| super::clients::handle(request, auth, target, rest)),
            "components" => handled(|| super::components::handle(request, auth, target, rest)),
            "localization" => {
                handled(|| super::realm_localization::handle(request, auth, target, rest))
            }
            _ => return Err(format!("no reader for {tail}")),
        };
        let response = handler.await;
        if response.status != 200 {
            return Err(format!("GET {tail} answered {}", response.status));
        }
        let chunked = response
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v == "chunked");
        let body = if chunked {
            dechunk(&response.body)?
        } else {
            response.body
        };
        serde_json::from_slice(&body).map_err(|e| format!("GET {tail}: {e}"))
    }

    async fn list(&self, tail: &str) -> Result<Vec<Value>, String> {
        match self.get(tail).await? {
            Value::Array(items) => Ok(items),
            other => Err(format!("GET {tail} answered {other}, not a list")),
        }
    }
}

/// The body of a chunked answer.
fn dechunk(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("truncated chunk size")?;
        let size = usize::from_str_radix(
            std::str::from_utf8(&rest[..line_end])
                .map_err(|e| e.to_string())?
                .trim(),
            16,
        )
        .map_err(|e| e.to_string())?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err("truncated chunk".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn object(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// `StripSecretsUtils.maskNonVaultValue`.
fn mask(value: &str) -> String {
    let vault = value
        .strip_prefix("${vault.")
        .and_then(|v| v.strip_suffix('}'))
        .is_some_and(|k| !k.is_empty());
    if vault {
        value.to_owned()
    } else {
        SECRET_VALUE.to_owned()
    }
}

/// `ExportUtils.exportRealm(session, realm, options, false)`, then `StripSecretsUtils.stripSecrets`.
async fn export(
    r: &Reader<'_>,
    groups_and_roles: bool,
    clients_included: bool,
) -> Result<Value, String> {
    let target = r.target;
    // `ModelToRepresentation.toRepresentation(session, realm, false, true)`.
    let mut rep =
        object(serde_json::from_str(&crate::realm::rep::full(target)).map_err(|e| e.to_string())?);
    // `export`: the identity providers (no `organizationId`) and their mappers.
    let mut providers = r
        .list("identity-provider/instances?briefRepresentation=false")
        .await?;
    let mut mappers = Vec::new();
    for idp in &mut providers {
        if let Value::Object(m) = idp {
            m.remove("organizationId");
            if let Some(alias) = m.get("alias").and_then(Value::as_str) {
                let alias = super::roles::encode_path_segment_as_is(alias);
                mappers.extend(
                    r.list(&format!("identity-provider/instances/{alias}/mappers"))
                        .await?,
                );
            }
        }
    }
    // `getMappersStream()`: by id, as the realm holds them.
    mappers.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    rep.insert("identityProviders".into(), Value::Array(providers));
    rep.insert("identityProviderMappers".into(), Value::Array(mappers));

    // `exportAuthenticationFlows` and `exportRequiredActions`.
    let (flows, configs) = flows_and_configs(r).await?;
    rep.insert("authenticationFlows".into(), Value::Array(flows));
    rep.insert("authenticatorConfig".into(), Value::Array(configs));
    rep.insert(
        "requiredActions".into(),
        Value::Array(r.list("authentication/required-actions").await?),
    );
    rep.insert(
        "keycloakVersion".into(),
        json!(crate::storage::postgres::VERSION),
    );

    // Client scopes and the realm's default scope lists.
    let scopes = r.list("client-scopes").await?;
    let names = |items: Vec<Value>| -> Value {
        Value::Array(
            items
                .into_iter()
                .filter_map(|s| s.get("name").cloned())
                .collect(),
        )
    };
    rep.insert(
        "defaultDefaultClientScopes".into(),
        names(r.list("default-default-client-scopes").await?),
    );
    rep.insert(
        "defaultOptionalClientScopes".into(),
        names(r.list("default-optional-client-scopes").await?),
    );

    // Clients (`exportClient`: the secret whatever the client type, the authorization settings).
    let mut clients: Vec<Value> = Vec::new();
    if clients_included {
        for mut c in r.list("clients").await? {
            let Value::Object(m) = &mut c else { continue };
            m.remove("access");
            let id = m
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if let Some(secret) = target.client_by_id(&id).and_then(|c| c.secret.as_deref()) {
                m.insert("secret".into(), json!(mask(secret)));
            }
            if let Some(Value::Object(attrs)) = m.get_mut("attributes")
                && let Some(Value::String(rotated)) = attrs.get(CLIENT_ROTATED_SECRET)
            {
                let masked = mask(rotated);
                attrs.insert(CLIENT_ROTATED_SECRET.into(), json!(masked));
            }
            if crate::authz::enabled()
                && m.get("authorizationServicesEnabled") == Some(&Value::Bool(true))
            {
                // Read directly: the settings endpoint refuses the admin permissions client (FGAP v2), an export
                // writes its settings like any other client's.
                let settings = super::authz::export_settings(target, &id).await?;
                let settings: Value = serde_json::from_str(&settings).map_err(|e| e.to_string())?;
                m.insert("authorizationSettings".into(), settings);
            }
            clients.push(c);
        }
        rep.insert("clients".into(), Value::Array(clients.clone()));
    }

    let roles = super::roles::load(target).await?;
    let client_id_of = |internal: &str| {
        target
            .client_by_id(internal)
            .map(|c| c.client_id.clone())
            .unwrap_or_default()
    };

    // Groups and roles.
    if groups_and_roles {
        rep.insert("groups".into(), Value::Array(group_tree(target).await?));
        let mut roles_rep = Map::new();
        let mut realm_roles = Vec::new();
        for role in roles.iter().filter(|x| x.client.is_none()) {
            realm_roles.push(export_role(target, &roles, role).await?);
        }
        if !realm_roles.is_empty() {
            roles_rep.insert("realm".into(), Value::Array(realm_roles));
        }
        if clients_included {
            let mut by_client = Map::new();
            for c in &clients {
                let id = c["id"].as_str().unwrap_or_default();
                let mut list = Vec::new();
                for role in roles.iter().filter(|x| x.client.as_deref() == Some(id)) {
                    list.push(export_role(target, &roles, role).await?);
                }
                by_client.insert(
                    c["clientId"].as_str().unwrap_or_default().to_owned(),
                    Value::Array(list),
                );
            }
            if !by_client.is_empty() {
                roles_rep.insert("client".into(), Value::Object(by_client));
            }
        }
        rep.insert("roles".into(), Value::Object(roles_rep));
    }

    // Scope mappings: realm roles under `scopeMappings`, client roles under `clientScopeMappings` by the role's
    // client, first those of the clients, then those of the client scopes.
    let mut scope_mappings: Vec<Value> = Vec::new();
    let mut client_scope_mappings: Vec<(String, Vec<Map<String, Value>>)> = Vec::new();
    let mut add = |owner_key: &str, owner: &str, role_ids: Vec<String>| {
        let mut realm_names: Vec<Value> = Vec::new();
        for role_id in role_ids {
            let Some(role) = target.roles.get(&role_id) else {
                continue;
            };
            match &role.client {
                None => {
                    if !realm_names.contains(&json!(role.name)) {
                        realm_names.push(json!(role.name));
                    }
                }
                Some(container) => {
                    let app = client_id_of(container);
                    let entry = match client_scope_mappings
                        .iter_mut()
                        .position(|(k, _)| *k == app)
                    {
                        Some(i) => &mut client_scope_mappings[i].1,
                        None => {
                            client_scope_mappings.push((app, Vec::new()));
                            &mut client_scope_mappings.last_mut().unwrap().1
                        }
                    };
                    let mapping = match entry
                        .iter()
                        .position(|m| m.get(owner_key) == Some(&json!(owner)))
                    {
                        Some(i) => &mut entry[i],
                        None => {
                            let mut m = Map::new();
                            m.insert(owner_key.into(), json!(owner));
                            m.insert("roles".into(), json!([]));
                            entry.push(m);
                            entry.last_mut().unwrap()
                        }
                    };
                    if let Some(Value::Array(names)) = mapping.get_mut("roles")
                        && !names.contains(&json!(role.name))
                    {
                        names.push(json!(role.name));
                    }
                }
            }
        }
        if !realm_names.is_empty() {
            scope_mappings.push(json!({ owner_key: owner, "roles": realm_names }));
        }
    };
    if clients_included {
        for c in &clients {
            let id = c["id"].as_str().unwrap_or_default();
            let rows = store::backend()
                .select("scope_mapping", &[("client_id", json!(id))])
                .await?;
            let ids = rows.iter().map(|m| m.str("role_id").to_owned()).collect();
            add("client", c["clientId"].as_str().unwrap_or_default(), ids);
        }
    }
    for s in &scopes {
        let id = s["id"].as_str().unwrap_or_default();
        let rows = store::backend()
            .select("client_scope_role_mapping", &[("scope_id", json!(id))])
            .await?;
        let ids = rows.iter().map(|m| m.str("role_id").to_owned()).collect();
        add("clientScope", s["name"].as_str().unwrap_or_default(), ids);
    }
    rep.insert("clientScopes".into(), Value::Array(scopes));
    if !scope_mappings.is_empty() {
        rep.insert("scopeMappings".into(), Value::Array(scope_mappings));
    }
    if !client_scope_mappings.is_empty() {
        let m: Map<String, Value> = client_scope_mappings
            .into_iter()
            .map(|(k, v)| (k, Value::Array(v.into_iter().map(Value::Object).collect())))
            .collect();
        rep.insert("clientScopeMappings".into(), Value::Object(m));
    }

    // Service-account users (`isOnlyServiceAccountsIncluded`), credentials stripped.
    if clients_included {
        let mut users = Vec::new();
        for c in &clients {
            let id = c["id"].as_str().unwrap_or_default();
            let flag = |name: &str| c.get(name) == Some(&Value::Bool(true));
            if !flag("serviceAccountsEnabled") || flag("publicClient") || flag("bearerOnly") {
                continue;
            }
            if let Some(user) = crate::users::service_account(&target.id, id).await? {
                users.push(export_user(target, &roles, &user, groups_and_roles).await?);
            }
        }
        if !users.is_empty() {
            rep.insert("users".into(), Value::Array(users));
        }
    }

    // Components, as a tree by provider type.
    rep.insert(
        "components".into(),
        Value::Object(components(r, &target.id).await?),
    );

    // `getRealmLocalizationTexts`.
    let mut texts = Map::new();
    for locale in r.list("localization").await? {
        let Some(locale) = locale.as_str() else {
            continue;
        };
        let encoded = super::roles::encode_path_segment_as_is(locale);
        texts.insert(
            locale.to_owned(),
            r.get(&format!("localization/{encoded}")).await?,
        );
    }
    rep.insert("localizationTexts".into(), Value::Object(texts));
    Ok(Value::Object(rep))
}

/// Every flow sorted by alias (`AuthenticationFlowComparator`) and every authenticator config sorted by alias
/// (`AuthenticationConfigComparator`), as `GET authentication/flows/{id}` and `config/{id}` write them.
async fn flows_and_configs(r: &Reader<'_>) -> Result<(Vec<Value>, Vec<Value>), String> {
    let realm_key = [("realm_id", json!(r.target.id))];
    let rows = store::backend()
        .select("authentication_flow", &realm_key)
        .await?;
    let mut flows: Vec<(String, String)> = rows
        .iter()
        .map(|f| (f.str("alias").to_owned(), f.str("id").to_owned()))
        .collect();
    flows.sort_by(|a, b| super::roles::java_cmp(&a.0, &b.0));
    let mut out = Vec::new();
    for (_, id) in &flows {
        out.push(r.get(&format!("authentication/flows/{id}")).await?);
    }
    let rows = store::backend()
        .select("authenticator_config", &realm_key)
        .await?;
    let mut configs: Vec<(String, String)> = rows
        .iter()
        .map(|f| (f.str("alias").to_owned(), f.str("id").to_owned()))
        .collect();
    configs.sort_by(|a, b| super::roles::java_cmp(&a.0, &b.0));
    let mut config_reps = Vec::new();
    for (_, id) in &configs {
        config_reps.push(r.get(&format!("authentication/config/{id}")).await?);
    }
    Ok((out, config_reps))
}

/// `ExportUtils.exportRole`: the role's representation with its composites (realm role names, client role names by
/// `clientId`), when it has any.
async fn export_role(
    target: &Realm,
    roles: &[super::roles::RoleData],
    role: &super::roles::RoleData,
) -> Result<Value, String> {
    let mut rep = object(
        serde_json::from_str(&super::roles::full(target, role).await?)
            .map_err(|e| e.to_string())?,
    );
    if !role.composites.is_empty() {
        let mut realm_names: Vec<Value> = Vec::new();
        let mut client_names: Vec<(String, Vec<Value>)> = Vec::new();
        for id in &role.composites {
            let Some(child) = super::roles::by_id(roles, id) else {
                continue;
            };
            match &child.client {
                None => realm_names.push(json!(child.name)),
                Some(c) => {
                    let app = target
                        .client_by_id(c)
                        .map(|c| c.client_id.clone())
                        .unwrap_or_default();
                    match client_names.iter_mut().find(|(k, _)| *k == app) {
                        Some((_, v)) => v.push(json!(child.name)),
                        None => client_names.push((app, vec![json!(child.name)])),
                    }
                }
            }
        }
        let mut composites = Map::new();
        if !realm_names.is_empty() {
            composites.insert("realm".into(), Value::Array(realm_names));
        }
        if !client_names.is_empty() {
            composites.insert(
                "client".into(),
                Value::Object(
                    client_names
                        .into_iter()
                        .map(|(k, v)| (k, Value::Array(v)))
                        .collect(),
                ),
            );
        }
        rep.insert("composites".into(), Value::Object(composites));
    }
    Ok(Value::Object(rep))
}

/// `ModelToRepresentation.toGroupHierarchy(session, realm, true)`: the top-level groups by name, each with its
/// sub-groups by name.
async fn group_tree(target: &Realm) -> Result<Vec<Value>, String> {
    let all = super::groups::load_all(target).await?;
    let mut reps: Vec<Map<String, Value>> = Vec::with_capacity(all.len());
    for g in &all {
        let rep = super::groups::representation(target, g, true).await?;
        reps.push(object(
            serde_json::from_str(&rep).map_err(|e| e.to_string())?,
        ));
    }
    fn node(
        all: &[super::groups::GroupData],
        reps: &[Map<String, Value>],
        i: usize,
        depth: usize,
    ) -> Value {
        let mut rep = reps[i].clone();
        let subs: Vec<Value> = if depth > 1000 {
            Vec::new()
        } else {
            (0..all.len())
                .filter(|&c| all[c].parent.as_deref() == Some(all[i].id.as_str()))
                .map(|c| node(all, reps, c, depth + 1))
                .collect()
        };
        rep.insert("subGroups".into(), Value::Array(subs));
        Value::Object(rep)
    }
    Ok((0..all.len())
        .filter(|&i| all[i].parent.is_none())
        .map(|i| node(&all, &reps, i, 0))
        .collect())
}

/// `ExportUtils.exportUser` for a service account, not internal: no credentials; role mappings and groups only with
/// groups and roles.
async fn export_user(
    target: &Realm,
    roles: &[super::roles::RoleData],
    user: &crate::users::User,
    groups_and_roles: bool,
) -> Result<Value, String> {
    let mut rep = object(
        serde_json::from_str(&super::users::basic_representation(target, user))
            .map_err(|e| e.to_string())?,
    );
    let user_key = [("user_id", json!(user.id))];
    let links = store::backend()
        .select("federated_identity", &user_key)
        .await?;
    if !links.is_empty() {
        let links: Vec<Value> = links
            .iter()
            .map(|l| {
                json!({
                    "identityProvider": l.str("identity_provider"),
                    "userId": l.str("federated_user_id"),
                    "userName": l.opt("federated_username"),
                })
            })
            .collect();
        rep.insert("federatedIdentities".into(), Value::Array(links));
    }
    if groups_and_roles {
        let mut realm_names: Vec<Value> = Vec::new();
        let mut client_names: Vec<(String, Vec<Value>)> = Vec::new();
        for id in &user.role_ids {
            let Some(role) = super::roles::by_id(roles, id) else {
                continue;
            };
            match &role.client {
                None => realm_names.push(json!(role.name)),
                Some(c) => {
                    let app = target
                        .client_by_id(c)
                        .map(|c| c.client_id.clone())
                        .unwrap_or_default();
                    match client_names.iter_mut().find(|(k, _)| *k == app) {
                        Some((_, v)) => v.push(json!(role.name)),
                        None => client_names.push((app, vec![json!(role.name)])),
                    }
                }
            }
        }
        if !realm_names.is_empty() {
            rep.insert("realmRoles".into(), Value::Array(realm_names));
        }
        if !client_names.is_empty() {
            rep.insert(
                "clientRoles".into(),
                Value::Object(
                    client_names
                        .into_iter()
                        .map(|(k, v)| (k, Value::Array(v)))
                        .collect(),
                ),
            );
        }
    }
    // Grants: `session.users().getConsentsStream(realm, id)`, kept only when there are any.
    let consents = consents(target, &user.id).await?;
    if !consents.is_empty() {
        rep.insert("clientConsents".into(), Value::Array(consents));
    }
    if let Some(client) = user
        .service_account_client_link
        .as_deref()
        .and_then(|c| target.client_by_id(c))
    {
        rep.insert("serviceAccountClientId".into(), json!(client.client_id));
    }
    if groups_and_roles {
        let mut paths = Vec::new();
        for g in &user.groups {
            let data = super::groups::load_group(target, &g.id).await?;
            if let Some(data) = data {
                paths.push(json!(super::groups::path_of(target, &data).await?));
            }
        }
        rep.insert("groups".into(), Value::Array(paths));
    }
    Ok(Value::Object(rep))
}

/// `JpaUserProvider.getConsentsStream(realm, userId)` (an exported service account is a local user), each as
/// `ModelToRepresentation.toRepresentation(UserConsentModel)`: `clientId`, `grantedClientScopes` (a client scope's name,
/// or for a client used as a scope, `KeycloakModelUtils.findClientScopeById`, that client's clientId), `createdDate`,
/// `lastUpdatedDate`. The query is unordered (stored order here); a consent whose client is gone is skipped
/// (`toConsentModel`: `client == null`).
async fn consents(target: &Realm, user_id: &str) -> Result<Vec<Value>, String> {
    let backend = store::backend();
    let mut out = Vec::new();
    for row in backend
        .select("user_consent", &[("user_id", json!(user_id))])
        .await?
        .iter()
    {
        let client_id = match row.value("client_id").as_str() {
            Some(internal) => target.client_by_id(internal).map(|c| c.client_id.clone()),
            None => {
                let internal = crate::providers::custom_storage::keycloak_id(
                    row.value("client_storage_provider")
                        .as_str()
                        .unwrap_or_default(),
                    row.value("external_client_id").as_str().unwrap_or_default(),
                );
                crate::providers::custom_storage::hardcoded_by_id(&target.id, &internal)
                    .await?
                    .and_then(|c| c.client_id)
            }
        };
        let Some(client_id) = client_id else {
            continue;
        };
        let mut scopes = Vec::new();
        for s in backend
            .select(
                "user_consent_client_scope",
                &[("user_consent_id", json!(row.str("id")))],
            )
            .await?
            .iter()
        {
            let scope_id = s.str("scope_id");
            if let Some(scope) = target.client_scope(scope_id) {
                scopes.push(json!(scope.name));
            } else if let Some(client) = target.client_by_id(scope_id) {
                scopes.push(json!(client.client_id));
            }
        }
        let num = |name: &str| {
            let v = row.value(name);
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        };
        let mut m = Map::new();
        m.insert("clientId".into(), json!(client_id));
        m.insert("grantedClientScopes".into(), Value::Array(scopes));
        if let Some(d) = num("created_date") {
            m.insert("createdDate".into(), json!(d));
        }
        if let Some(d) = num("last_updated_date") {
            m.insert("lastUpdatedDate".into(), json!(d));
        }
        out.push(Value::Object(m));
    }
    Ok(out)
}

/// `ExportUtils.exportComponents(realm, parent)`: the components under `parent` by provider type, each with its
/// sub-components, as `GET components?parent=` writes them (secrets masked, unknown keys dropped).
async fn components(r: &Reader<'_>, root: &str) -> Result<Map<String, Value>, String> {
    // (parent, provider type, representation) in listing order, parents before their children.
    let mut found: Vec<(String, String, Map<String, Value>)> = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(parent) = pending.pop() {
        let param = super::roles::encode_path_segment_as_is(&parent);
        for c in r.list(&format!("components?parent={param}")).await? {
            let mut c = object(c);
            let provider_type = c
                .remove("providerType")
                .and_then(|t| t.as_str().map(str::to_owned))
                .unwrap_or_default();
            c.remove("parentId");
            if let Some(id) = c.get("id").and_then(Value::as_str)
                && id != parent
            {
                pending.push(id.to_owned());
            }
            found.push((parent.clone(), provider_type, c));
        }
    }
    fn level(
        found: &[(String, String, Map<String, Value>)],
        parent: &str,
        depth: usize,
    ) -> Map<String, Value> {
        let mut out: Map<String, Value> = Map::new();
        for (p, provider_type, c) in found {
            if p != parent {
                continue;
            }
            let mut c = c.clone();
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let subs = if depth > 100 {
                Map::new()
            } else {
                level(found, &id, depth + 1)
            };
            c.insert("subComponents".into(), Value::Object(subs));
            if let Value::Array(list) = out
                .entry(provider_type.clone())
                .or_insert_with(|| json!([]))
            {
                list.push(Value::Object(c));
            }
        }
        out
    }
    Ok(level(&found, root, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_bodies_are_joined() {
        assert_eq!(
            dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap(),
            b"abcde"
        );
        assert!(dechunk(b"5\r\nab").is_err());
    }

    #[test]
    fn vault_references_are_not_masked() {
        assert_eq!(mask("${vault.smtp}"), "${vault.smtp}");
        assert_eq!(mask("plain"), SECRET_VALUE);
        assert_eq!(mask("${vault.}"), SECRET_VALUE);
    }
}
