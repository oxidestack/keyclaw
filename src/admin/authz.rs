//! `clients/{id}/authz/resource-server` (`AuthorizationService` -> `ResourceServerService`, `ScopeService`,
//! `ResourceSetService`, `PolicyService` / `PermissionService` with their typed and per-policy sub-resources): the
//! resource server's settings, scopes, resources, policies and permissions as stored data, over
//! [`crate::authz::resource_server`]. Policy evaluation (`policy/evaluate`, `permission/evaluate`) is served for the
//! realm's admin-permissions client (FGAP v2, [`crate::authz::evaluation`]) and for any other resource server
//! ([`crate::authz::evaluation::generic`]; UMA permissions and permission tickets are handled elsewhere).

use crate::authz::RowExt;
use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::{
    POLICY_REP, RESOURCE_REP, RESOURCE_SERVER_REP, SCOPE_REP, bind, commit, event, relative_path,
    serialize,
};
use super::events::Operation;
use super::realms::query_param;
use super::users::server_error;
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity, error};
use crate::authz::resource_server::{
    self as model, DECISION_STRATEGIES, ENFORCEMENT_MODES, Error as ModelError, Mode, enum_name,
};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{Json, Shape};
use crate::realm::import::{boolean, field, strings, text};
use crate::realm::model::Client;
use crate::realm::rows::Staging;
use crate::realm::{Realm, Tables};
use crate::store;

/// `Constants.DEFAULT_MAX_RESULTS`.
const DEFAULT_MAX: usize = 100;

const RS_EVENT: &str = "AUTHORIZATION_RESOURCE_SERVER";
const SCOPE_EVENT: &str = "AUTHORIZATION_SCOPE";
const RESOURCE_EVENT: &str = "AUTHORIZATION_RESOURCE";
const POLICY_EVENT: &str = "AUTHORIZATION_POLICY";

/// The policy providers `policy/providers` lists (`isInternal` ones left out), in the oracle's order.
const PROVIDERS: [(&str, &str, &str); 10] = [
    ("regex", "Regex", "Identity Based"),
    ("role", "Role", "Identity Based"),
    ("resource", "Resource-Based", "Permission"),
    ("scope", "Scope-Based", "Permission"),
    ("client", "Client", "Identity Based"),
    ("time", "Time", "Time Based"),
    ("user", "User", "Identity Based"),
    ("client-scope", "Client Scope", "Identity Based"),
    ("group", "Group", "Identity Based"),
    ("aggregate", "Aggregated", "Others"),
];

/// `policy/providers`: the built-in [`PROVIDERS`], then each deployed script policy (`DeployedScriptPolicyFactory`:
/// its descriptor name, group `Rule Based` as `JSPolicyProviderFactory`). Upstream streams a `HashMap` of factories, so
/// the oracle interleaves the two; the order is not contract.
/// With the old suite's providers JAR deployed, its `TestPolicyProviderFactory` (id `test`, name `Test`, group
/// `Test Suite`) is listed too (oracle, `GenericPolicyManagementTest.testDefaultPolicyProviders`).
fn policy_providers<'a>(
    deployed: impl Iterator<Item = &'a crate::providers::scripts::Script>,
    testsuite: bool,
) -> String {
    let item = |t: &str, n: &str, g: &str| {
        format!(
            r#"{{"type":{},"name":{},"group":{}}}"#,
            json_string(t),
            json_string(n),
            json_string(g)
        )
    };
    let items: Vec<String> = PROVIDERS
        .iter()
        .map(|(t, n, g)| item(t, n, g))
        .chain(testsuite.then(|| item("test", "Test", "Test Suite")))
        .chain(deployed.map(|s| item(&s.id, &s.name, "Rule Based")))
        .collect();
    format!("[{}]", items.join(","))
}

/// The provider ids a `policy/{type}` path names (`js` included: it exists but refuses creation).
fn is_provider(t: &str) -> bool {
    PROVIDERS.iter().any(|(id, _, _)| *id == t) || t == "js"
}

/// An answer without entity of a JAX-RS `Response.status(...).build()`: the generic security headers (no media
/// type), `Cache-Control` for a `@NoCache` method, `content-length: 0`.
fn empty(request: &Request, target: &Realm, status: u16) -> Response {
    let no_cache = request.method == "GET";
    let mut r = super::no_content_with(request, Some(target), no_cache);
    r.status = status;
    r.header("content-length", "0")
}

/// `204` of a `@NoCache` search that found nothing.
fn none_found(request: &Request, target: &Realm) -> Response {
    super::no_content_with(request, Some(target), true)
}

fn created(target: &Realm, body: String) -> Response {
    let mut r = entity(Some(target), body);
    r.status = 201;
    r
}

fn not_allowed(target: &Realm) -> Response {
    error(Some(target), 405, METHOD_NOT_ALLOWED)
}

/// `ModelValidationException` and `BadRequestException(message)` as the error handler answers them.
fn validation(target: &Realm) -> Response {
    error(Some(target), 400, r#"{"error":"unknown_error"}"#)
}

fn model_error(target: &Realm, e: &ModelError) -> Response {
    match e {
        ModelError::Server(m) if m == model::JSON_PROCESSING => error(
            Some(target),
            500,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#.to_owned(),
        ),
        ModelError::Server(m) => server_error(m),
        ModelError::Validation(_) => validation(target),
        // `PolicyValidationException` (`ErrorResponse.error(message, BAD_REQUEST)`): the message is the `error`.
        ModelError::BadRequest(m) => error(
            Some(target),
            400,
            format!(r#"{{"error":{}}}"#, json_string(m)),
        ),
    }
}

fn write(j: &Json) -> String {
    let mut s = String::new();
    j.write(&mut s);
    s
}

/// One request against a client's resource server: the realm, the client and the staged rows.
struct Ctx<'a> {
    request: &'a Request,
    auth: &'a AdminAuth,
    target: &'a Realm,
    client: &'a Client,
    st: Staging,
}

impl Ctx<'_> {
    fn rs(&self) -> &str {
        &self.client.id
    }

    /// `RealmPermissions.requireViewAuthorization`; with v2, `RealmPermissionsV2` also lets `clients().canView(client)`.
    fn view(&self) -> Result<(), Response> {
        let p = self.auth.on(self.target);
        let v2 =
            crate::authz::admin_permissions::v2_enabled() && p.can_view_client(&self.client.id);
        p.require(p.can_view_authorization() || p.can_manage_authorization() || v2)
    }

    /// `RealmPermissions.requireManageAuthorization`; with v2, also `clients().canManage(client)`.
    fn manage(&self) -> Result<(), Response> {
        let p = self.auth.on(self.target);
        let v2 =
            crate::authz::admin_permissions::v2_enabled() && p.can_manage_client(&self.client.id);
        p.require(p.can_manage_authorization() || v2)
    }

    /// `AdminPermissionsSchema.isAdminPermissionClient`.
    fn is_admin_permissions_client(&self) -> bool {
        self.target
            .attribute(crate::authz::admin_permissions::CLIENT_ATTRIBUTE)
            == Some(self.client.id.as_str())
    }

    /// `supportsAuthorizationSchema`: the realm's admin permissions are enabled and this is their client.
    fn schema(&self) -> bool {
        self.target
            .attribute(crate::authz::admin_permissions::ENABLED_ATTRIBUTE)
            == Some("true")
            && self.is_admin_permissions_client()
    }

    /// `throwExceptionIfAdminPermissionClient`.
    fn refuse_admin_permissions_client(&self) -> Result<(), Response> {
        if self.is_admin_permissions_client() {
            return Err(validation(self.target));
        }
        Ok(())
    }

    /// Writes the staged rows and the event, then reloads.
    async fn commit(self, ev: Option<super::events::AdminEventBuilder>) -> Result<(), Response> {
        let (_, writes) = self.st.finish();
        crate::stack::debug_boxed(|| commit(self.target, writes, ev.as_ref())).await
    }

    fn event(
        &self,
        resource: &str,
        op: Operation,
        path: &str,
        rep: String,
    ) -> super::events::AdminEventBuilder {
        event(self.request, self.auth, self.target, resource, op, path).representation(rep)
    }

    fn path(&self) -> String {
        relative_path(self.request, self.target)
    }

    fn body(&self, class: &'static crate::json::Class) -> Result<Option<Json>, Response> {
        // `ResourceRepresentation.setOwner(String)` beside `setOwner(ResourceOwnerRepresentation)`: Jackson reads a
        // string `owner` as the owner's id.
        if std::ptr::eq(class, &RESOURCE_REP)
            && let Ok(text) = std::str::from_utf8(&self.request.body)
            && let Some(Json::Object(mut members)) = crate::json::parse(text)
            && members
                .iter()
                .any(|(k, v)| k == "owner" && matches!(v, Json::String(_)))
        {
            for (k, v) in members.iter_mut() {
                if k == "owner"
                    && let Json::String(id) = v
                {
                    *v = Json::Object(vec![("id".into(), Json::String(std::mem::take(id)))]);
                }
            }
            return match crate::json::bind(write(&Json::Object(members)).as_bytes(), class) {
                Ok(root) => Ok(Some(root)),
                Err((crate::json::BindError::Null, _)) => Ok(None),
                Err((e, class)) => Err(e.response(class)),
            };
        }
        bind(self.request, class)
    }

    fn first_max(&self) -> (usize, usize) {
        let int = |k: &str| query_param(self.request, k).and_then(|v| v.trim().parse::<i64>().ok());
        let first = int("first").filter(|f| *f >= 0).unwrap_or(0) as usize;
        let max = int("max")
            .filter(|m| *m >= 0)
            .map_or(DEFAULT_MAX, |m| m as usize);
        (first, max)
    }
}

/// The rows a request reads: the realm's clients, roles, groups, users and client scopes, and the resource server's.
async fn rows(target: &Realm, client: &str) -> Result<Tables, String> {
    let backend = store::backend();
    let by_realm = || vec![("realm_id", json!(target.id))];
    let mut tables =
        crate::stack::debug_boxed(|| crate::authz::stored::lookup_rows(&target.id)).await?;
    for table in ["client", "client_scope"] {
        let rows = backend.select(table, &by_realm()).await?;
        let mut t = rows.0;
        t.name = table.to_owned();
        tables.0.push(t);
    }
    tables.0.extend(
        crate::stack::debug_boxed(|| crate::authz::stored::resource_server_rows(client))
            .await?
            .0,
    );
    Ok(tables)
}

/// `ClientResource.authorization()` -> `AuthorizationService`: `authz/resource-server/...`.
pub async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    rest: &[&str],
    method: &str,
) -> Response {
    let Some((&"resource-server", tail)) = rest.split_first() else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let tables = match crate::stack::debug_boxed(|| rows(target, &client.id)).await {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    let st = Staging::stored(tables);
    if !model::exists(&st, &client.id) {
        return error(Some(target), 404, NOT_FOUND);
    }
    if let Some(r) = super::consumes::refused(
        request,
        Some(target),
        super::consumes::Scope::ResourceServer,
        tail,
    ) {
        return r;
    }
    let mut cx = Ctx {
        request,
        auth,
        target,
        client,
        st,
    };
    let answer = match (tail, method) {
        ([], "GET") => server_get(&cx),
        ([], "PUT") => crate::stack::debug_boxed(|| server_update(cx)).await,
        (["settings"], "GET") => settings(&cx),
        (["import"], "POST") => crate::stack::debug_boxed(|| import(cx)).await,
        (["scope", rest @ ..], _) => crate::stack::debug_boxed(|| scopes(cx, rest, method)).await,
        (["resource", rest @ ..], _) => {
            crate::stack::debug_boxed(|| resources(cx, rest, method)).await
        }
        (["policy", rest @ ..], _) => {
            crate::stack::debug_boxed(|| policies(cx, rest, method, false)).await
        }
        (["permission", rest @ ..], _) => {
            if let Err(r) = cx.view() {
                return r;
            }
            if let Some(r) = super::consumes::refused(
                request,
                Some(target),
                super::consumes::Scope::Permission,
                rest,
            ) {
                return r;
            }
            crate::stack::debug_boxed(|| policies(cx, rest, method, true)).await
        }
        ([] | ["settings"] | ["import"], _) => not_allowed(target),
        _ => {
            let _ = &mut cx;
            error(Some(target), 404, NOT_FOUND)
        }
    };
    answer
}

// -----------------------------------------------------------------------------------------------------------------
// ResourceServerService
// -----------------------------------------------------------------------------------------------------------------

/// `AdminPermissionsSchema.SCHEMA` as `AuthorizationSchema` serializes it.
fn authorization_schema() -> Json {
    let s = |v: &str| Json::String(v.to_owned());
    let list = |items: &[&str]| Json::Array(items.iter().map(|i| s(i)).collect());
    let users = Json::Object(vec![
        ("type".into(), s("Users")),
        (
            "scopes".into(),
            list(&[
                "manage",
                "manage-group-membership",
                "reset-password",
                "view",
                "impersonate",
                "map-roles",
            ]),
        ),
        (
            "scopeAliases".into(),
            Json::Object(vec![
                ("manage".into(), list(&["manage-members"])),
                ("impersonate".into(), list(&["impersonate-members"])),
                ("view".into(), list(&["view-members"])),
            ]),
        ),
        ("groupType".into(), s("Groups")),
    ]);
    let plain = |t: &str, scopes: &[&str]| {
        Json::Object(vec![
            ("type".into(), s(t)),
            ("scopes".into(), list(scopes)),
            ("scopeAliases".into(), Json::Object(vec![])),
        ])
    };
    Json::Object(vec![(
        "resourceTypes".into(),
        Json::Object(vec![
            ("Users".into(), users),
            (
                "Groups".into(),
                plain(
                    "Groups",
                    &[
                        "manage",
                        "view",
                        "manage-membership",
                        "manage-members",
                        "view-members",
                        "impersonate-members",
                    ],
                ),
            ),
            (
                "Roles".into(),
                plain(
                    "Roles",
                    &["map-role-composite", "map-role", "map-role-client-scope"],
                ),
            ),
            (
                "Clients".into(),
                plain(
                    "Clients",
                    &[
                        "manage",
                        "map-roles",
                        "map-roles-client-scope",
                        "view",
                        "map-roles-composite",
                    ],
                ),
            ),
        ]),
    )])
}

fn server_rep(cx: &Ctx) -> Json {
    model::server_rep(&cx.st, cx.rs(), cx.schema().then(authorization_schema))
}

fn server_get(cx: &Ctx) -> Response {
    if let Err(r) = cx.view() {
        return r;
    }
    // `findById` has no `@NoCache`.
    super::entity_with(Some(cx.target), write(&server_rep(cx)), false)
}

/// `PUT resource-server`: the three settings, then an `UPDATE` event.
async fn server_update(mut cx: Ctx<'_>) -> Response {
    let body = match cx.body(&RESOURCE_SERVER_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Err(r) = cx
        .refuse_admin_permissions_client()
        .and_then(|_| cx.manage())
    {
        return r;
    }
    // `server.isAllowRemoteResourceManagement()` of a JSON `null`.
    let Some(body) = body else {
        return super::uncaught_null(
            None,
            "org.keycloak.representations.idm.authorization.ResourceServerRepresentation.isAllowRemoteResourceManagement()",
            "server",
        );
    };
    let rep = body.value();
    let rs = cx.client.id.clone();
    // `update` stores what it is given: a null decision strategy stays null in the representation but the column
    // keeps a value, so an absent one is left as it is.
    let allow = boolean(field(&rep, "allowRemoteResourceManagement")).unwrap_or(true);
    let mode = text(field(&rep, "policyEnforcementMode"))
        .and_then(|m| ENFORCEMENT_MODES.iter().position(|n| *n == m))
        .unwrap_or(0);
    set_rs(&mut cx.st, &rs, "allow_rs_remote_mgmt", json!(allow));
    set_rs(&mut cx.st, &rs, "policy_enforce_mode", json!(mode));
    if let Some(d) = text(field(&rep, "decisionStrategy"))
        .and_then(|d| DECISION_STRATEGIES.iter().position(|n| *n == d))
    {
        set_rs(&mut cx.st, &rs, "decision_strategy", json!(d));
    }
    let ev = cx.event(
        RS_EVENT,
        Operation::Update,
        &cx.path(),
        write(&server_rep(&cx)),
    );
    let (target, request) = (cx.target, cx.request);
    match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
        Ok(()) => super::no_content(request, Some(target)),
        Err(r) => r,
    }
}

fn set_rs(st: &mut Staging, rs: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("resource_server", |r| r.s("id") == rs)
        && *st.rows("resource_server")[i].value(column) != value
    {
        st.set("resource_server", i, column, value);
    }
}

/// `GET resource-server/settings`: `ModelToRepresentation.toResourceServerRepresentation`.
fn settings(cx: &Ctx) -> Response {
    if let Err(r) = cx
        .refuse_admin_permissions_client()
        .and_then(|_| cx.manage())
    {
        return r;
    }
    match export(&cx.st, cx.rs(), cx.schema()) {
        Ok(j) => super::entity_with(Some(cx.target), write(&j), false),
        Err(e) => model_error(cx.target, &e),
    }
}

/// `ExportUtils.exportClient`'s authorization settings for a realm export: what the settings endpoint answers, read
/// without its checks (the endpoint refuses the admin permissions client, an export writes it).
pub async fn export_settings(target: &Realm, client: &str) -> Result<String, String> {
    let st = Staging::stored(crate::stack::debug_boxed(|| rows(target, client)).await?);
    let schema = target.attribute(crate::authz::admin_permissions::ENABLED_ATTRIBUTE)
        == Some("true")
        && target.attribute(crate::authz::admin_permissions::CLIENT_ATTRIBUTE) == Some(client);
    export(&st, client, schema)
        .map(|j| write(&j))
        .map_err(|e| format!("{e:?}"))
}

/// `ModelToRepresentation.toResourceServerRepresentation`; `schema`: `AdminPermissionsSchema.getAuthorizationSchema`
/// is not null (the realm's admin permissions client with the permissions enabled).
fn export(st: &Staging, rs: &str, schema: bool) -> Result<Json, ModelError> {
    let r = st.find("resource_server", &[("id", rs)]);
    let get = |c: &str| {
        r.as_ref()
            .map(|r| r.value(c).clone())
            .unwrap_or(Value::Null)
    };
    let mut resources = Vec::new();
    for id in ids_of(st, "resource_server_resource", rs) {
        let Json::Object(mut m) = model::resource_rep(st, rs, &id, true)? else {
            continue;
        };
        m.retain(|(k, _)| k != "_id");
        for (k, v) in m.iter_mut() {
            if k == "owner"
                && let Json::Object(o) = v
            {
                let owner_id = o.iter().find(|(k, _)| k == "id").map(|(_, v)| v.clone());
                if owner_id == Some(Json::String(rs.to_owned())) {
                    *v = Json::Null;
                } else {
                    o.retain(|(k, _)| k != "id");
                }
            }
            if k == "scopes"
                && let Json::Array(items) = v
            {
                for i in items.iter_mut() {
                    if let Json::Object(s) = i {
                        s.retain(|(k, _)| k == "name");
                    }
                }
            }
        }
        m.retain(|(_, v)| !matches!(v, Json::Null));
        resources.push(Json::Object(m));
    }
    let policy_ids = ids_of(st, "resource_server_policy", rs);
    let kind = |id: &str| {
        st.find("resource_server_policy", &[("id", id)])
            .map(|p| p.s("type").to_owned())
            .unwrap_or_default()
    };
    let owner = |id: &str| {
        st.find("resource_server_policy", &[("id", id)])
            .and_then(|p| p.o("owner").map(str::to_owned))
    };
    let mut policies = Vec::new();
    for id in policy_ids
        .iter()
        .filter(|id| !["resource", "scope"].contains(&kind(id).as_str()) && owner(id).is_none())
    {
        policies.push(export_policy(st, id));
    }
    for id in policy_ids
        .iter()
        .filter(|id| ["resource", "scope"].contains(&kind(id).as_str()) && owner(id).is_none())
    {
        policies.push(export_policy(st, id));
    }
    let scopes: Vec<Json> = ids_of(st, "resource_server_scope", rs)
        .iter()
        .map(|id| {
            let Json::Object(mut m) = model::scope_rep(st, id) else {
                return Json::Null;
            };
            m.retain(|(k, _)| k != "id");
            Json::Object(m)
        })
        .collect();
    let mut rep = vec![
        (
            "allowRemoteResourceManagement".into(),
            Json::Bool(get("allow_rs_remote_mgmt").as_bool() == Some(true)),
        ),
        (
            "policyEnforcementMode".into(),
            Json::String(
                enum_name(
                    &ENFORCEMENT_MODES,
                    get("policy_enforce_mode").as_i64().unwrap_or(0),
                )
                .into(),
            ),
        ),
        ("resources".into(), Json::Array(resources)),
        ("policies".into(), Json::Array(policies)),
        ("scopes".into(), Json::Array(scopes)),
        (
            "decisionStrategy".into(),
            Json::String(
                enum_name(
                    &DECISION_STRATEGIES,
                    get("decision_strategy").as_i64().unwrap_or(1),
                )
                .into(),
            ),
        ),
    ];
    if schema {
        rep.push(("authorizationSchema".into(), authorization_schema()));
    }
    Ok(Json::Object(rep))
}

/// A policy as an export writes it: the generic representation without id, its provider's `onExport` config (names
/// for ids), and the names of its scopes, resources and associated policies.
fn export_policy(st: &Staging, id: &str) -> Json {
    let mut m: Vec<(String, Json)> = model::policy_common(st, id)
        .into_iter()
        .filter(|(k, _)| k != "id")
        .collect();
    let kind = st
        .find("resource_server_policy", &[("id", id)])
        .map(|p| p.s("type").to_owned())
        .unwrap_or_default();
    let stored = model::policy_config(st, id);
    let get = |k: &str| stored.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let mut config: Vec<(String, String)> = match kind.as_str() {
        "role" => {
            let mut out = Vec::new();
            let defs: Value = get("roles")
                .and_then(|r| serde_json::from_str(&r).ok())
                .unwrap_or(json!([]));
            let items: Vec<String> = defs
                .as_array()
                .into_iter()
                .flatten()
                .map(|d| {
                    let role = text(field(d, "id")).unwrap_or_default();
                    let name = st
                        .find("keycloak_role", &[("id", &role)])
                        .map(|r| {
                            match r
                                .o("client")
                                .filter(|_| r.value("client_role").as_bool() == Some(true))
                            {
                                Some(c) => format!(
                                    "{}/{}",
                                    model::client_id_of(st, c).unwrap_or_default(),
                                    r.s("name")
                                ),
                                None => r.s("name").to_owned(),
                            }
                        })
                        .unwrap_or(role);
                    format!(
                        "{{\"id\":{},\"required\":{}}}",
                        json_string(&name),
                        boolean(field(d, "required")) == Some(true)
                    )
                })
                .collect();
            out.push(("roles".to_owned(), format!("[{}]", items.join(","))));
            if let Some(f) = get("fetchRoles").filter(|f| !f.trim().is_empty()) {
                out.push(("fetchRoles".to_owned(), f));
            }
            out
        }
        "user" => {
            let names: Vec<String> = ids_in(get("users"))
                .iter()
                .filter_map(|u| model::username(st, u))
                .collect();
            vec![("users".to_owned(), serde_json::to_string(&names).unwrap())]
        }
        "client" => {
            let names: Vec<String> = ids_in(get("clients"))
                .iter()
                .filter_map(|c| model::client_id_of(st, c))
                .collect();
            vec![("clients".to_owned(), serde_json::to_string(&names).unwrap())]
        }
        "group" => {
            let defs: Value = get("groups")
                .and_then(|g| serde_json::from_str(&g).ok())
                .unwrap_or(json!([]));
            let items: Vec<String> = defs
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|d| {
                    let id = text(field(d, "id"))?;
                    let path = crate::authz::uma_permission::group_path(st, &id)?;
                    Some(format!(
                        "{{\"path\":{},\"extendChildren\":{}}}",
                        json_string(&path),
                        boolean(field(d, "extendChildren")) == Some(true)
                    ))
                })
                .collect();
            let mut out = vec![("groups".to_owned(), format!("[{}]", items.join(",")))];
            if let Some(c) = get("groupsClaim") {
                out.push(("groupsClaim".to_owned(), c));
            }
            out
        }
        "client-scope" => {
            let defs: Value = get("clientScopes")
                .and_then(|g| serde_json::from_str(&g).ok())
                .unwrap_or(json!([]));
            let items: Vec<String> = defs
                .as_array()
                .into_iter()
                .flatten()
                .map(|d| {
                    let id = text(field(d, "id")).unwrap_or_default();
                    let name = st
                        .find("client_scope", &[("id", &id)])
                        .map(|s| s.s("name").to_owned())
                        .unwrap_or(id);
                    format!(
                        "{{\"id\":{},\"required\":{}}}",
                        json_string(&name),
                        boolean(field(d, "required")) == Some(true)
                    )
                })
                .collect();
            vec![("clientScopes".to_owned(), format!("[{}]", items.join(",")))]
        }
        _ => stored.clone(),
    };
    let names = |table: &str, column: &str, target: &str, name_table: &str| -> Vec<String> {
        st.rows(table)
            .iter()
            .filter(|r| r.s("policy_id") == id)
            .filter_map(|r| {
                st.find(name_table, &[("id", r.s(column))])
                    .map(|x| x.s("name").to_owned())
            })
            .filter(|_| !target.is_empty())
            .collect()
    };
    for (key, list) in [
        (
            "scopes",
            names("scope_policy", "scope_id", "s", "resource_server_scope"),
        ),
        (
            "resources",
            names(
                "resource_policy",
                "resource_id",
                "r",
                "resource_server_resource",
            ),
        ),
        (
            "applyPolicies",
            names(
                "associated_policy",
                "associated_policy_id",
                "p",
                "resource_server_policy",
            ),
        ),
    ] {
        if !list.is_empty() {
            config.retain(|(k, _)| k != key);
            config.push((key.to_owned(), serde_json::to_string(&list).unwrap()));
        }
    }
    m.push((
        "config".into(),
        Json::Object(
            config
                .into_iter()
                .map(|(k, v)| (k, Json::String(v)))
                .collect(),
        ),
    ));
    Json::Object(m)
}

fn ids_in(text: Option<String>) -> Vec<String> {
    text.and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .map(|v| strings(Some(&v)))
        .unwrap_or_default()
}

fn ids_of(st: &Staging, table: &str, rs: &str) -> Vec<String> {
    st.rows(table)
        .iter()
        .filter(|r| r.s("resource_server_id") == rs)
        .map(|r| r.s("id").to_owned())
        .collect()
}

/// `POST resource-server/import`: `toModel` of the representation, then an `UPDATE` event.
async fn import(mut cx: Ctx<'_>) -> Response {
    let body = match cx.body(&RESOURCE_SERVER_REP) {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Err(r) = cx
        .refuse_admin_permissions_client()
        .and_then(|_| cx.manage())
    {
        return r;
    }
    // `rep.setClientId(...)` of a JSON `null`.
    let Some(body) = body else {
        return super::uncaught_null(
            None,
            "org.keycloak.representations.idm.authorization.ResourceServerRepresentation.setClientId(String)",
            "rep",
        );
    };
    let rep = body.value();
    let (realm, rs) = (cx.target.id.clone(), cx.client.id.clone());
    if let Err(e) = model::to_model(&mut cx.st, &realm, &rs, &rep) {
        return model_error(cx.target, &e);
    }
    let ev = cx.event(
        RS_EVENT,
        Operation::Update,
        &cx.path(),
        write(&server_rep(&cx)),
    );
    let (target, request) = (cx.target, cx.request);
    match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
        Ok(()) => super::no_content(request, Some(target)),
        Err(r) => r,
    }
}

// -----------------------------------------------------------------------------------------------------------------
// ScopeService
// -----------------------------------------------------------------------------------------------------------------

fn contains_ignore_case(hay: &str, needle: &str) -> bool {
    hay.to_lowercase().contains(&needle.to_lowercase())
}

/// Rows of `table` of the resource server, ordered by name in the store's collation (`JPAResourceStore.java:199`,
/// `JPAScopeStore.java:155`, `JPAPolicyStore.java:201`: `ORDER BY name`, paged in the query).
async fn by_name(st: &Staging, table: &str, rs: &str) -> Result<Vec<String>, String> {
    let mut rows: Vec<(String, String)> = st
        .rows(table)
        .iter()
        .filter(|r| r.s("resource_server_id") == rs)
        .map(|r| (r.s("name").to_owned(), r.s("id").to_owned()))
        .collect();
    crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut rows, |r| r.0.as_str())
    })
    .await?;
    Ok(rows.into_iter().map(|(_, id)| id).collect())
}

async fn scopes(mut cx: Ctx<'_>, rest: &[&str], method: &str) -> Response {
    let target = cx.target;
    match (rest, method) {
        ([], "GET") => {
            if let Err(r) = cx.view() {
                return r;
            }
            let name = query_param(cx.request, "name").filter(|n| !n.trim().is_empty());
            let id = query_param(cx.request, "scopeId").filter(|n| !n.trim().is_empty());
            let (first, max) = cx.first_max();
            let ordered = match crate::stack::debug_boxed(|| {
                by_name(&cx.st, "resource_server_scope", cx.rs())
            })
            .await
            {
                Ok(o) => o,
                Err(e) => return server_error(&e),
            };
            let items: Vec<String> = ordered
                .into_iter()
                .filter(|s| id.as_deref().is_none_or(|i| i == s))
                .filter(|s| {
                    name.as_deref().is_none_or(|n| {
                        cx.st
                            .find("resource_server_scope", &[("id", s)])
                            .is_some_and(|r| contains_ignore_case(r.s("name"), n))
                    })
                })
                .skip(first)
                .take(max)
                .map(|s| write(&model::scope_rep(&cx.st, &s)))
                .collect();
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        ([], "POST") => {
            let body = match cx.body(&SCOPE_REP) {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return super::uncaught_null(
                        None,
                        "org.keycloak.representations.idm.authorization.ScopeRepresentation.getId()",
                        "scope",
                    );
                }
                Err(r) => return r,
            };
            if let Err(r) = cx
                .refuse_admin_permissions_client()
                .and_then(|_| cx.manage())
            {
                return r;
            }
            let rep = body.value();
            let rs = cx.client.id.clone();
            let id = match model::scope_to_model(&mut cx.st, &rs, &rep, true) {
                Ok(id) => id,
                Err(e) => return model_error(target, &e),
            };
            let mut members = body.members().map(<[_]>::to_vec).unwrap_or_default();
            members.retain(|(k, _)| k != "id");
            members.insert(0, ("id".into(), Json::String(id.clone())));
            let rep_text = serialize(
                &Json::Object(members),
                Shape::Class(&SCOPE_REP),
                &|_, _, t| Some(t),
            )
            .unwrap_or_default();
            let ev = cx.event(
                SCOPE_EVENT,
                Operation::Create,
                &format!("{}/{id}", cx.path()),
                rep_text.clone(),
            );
            match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
                Ok(()) => created(target, rep_text),
                Err(r) => r,
            }
        }
        (["search"], "GET") => {
            if let Err(r) = cx.view() {
                return r;
            }
            let Some(name) = query_param(cx.request, "name") else {
                return empty(cx.request, target, 400);
            };
            match cx.st.find(
                "resource_server_scope",
                &[("resource_server_id", cx.rs()), ("name", &name)],
            ) {
                Some(r) => {
                    let id = r.s("id").to_owned();
                    entity(Some(target), write(&model::scope_rep(&cx.st, &id)))
                }
                None => none_found(cx.request, target),
            }
        }
        ([id, tail @ ..], _) => {
            let id = id.to_string();
            let exists = model::scope_id(&cx.st, cx.rs(), &id, false).is_some();
            match (tail, method) {
                ([], "GET") => {
                    if let Err(r) = cx.view() {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    entity(Some(target), write(&model::scope_rep(&cx.st, &id)))
                }
                ([], "PUT") => {
                    let body = match cx.body(&SCOPE_REP) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    if let Err(r) = cx
                        .refuse_admin_permissions_client()
                        .and_then(|_| cx.manage())
                    {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    // `scope.setId(...)` of a JSON `null`.
                    let Some(body) = body else {
                        return super::uncaught_null(
                            None,
                            "org.keycloak.representations.idm.authorization.ScopeRepresentation.setId(String)",
                            "scope",
                        );
                    };
                    let mut members = body.members().map(<[_]>::to_vec).unwrap_or_default();
                    members.retain(|(k, _)| k != "id");
                    members.insert(0, ("id".into(), Json::String(id.clone())));
                    let rep = Json::Object(members.clone()).value();
                    let rs = cx.client.id.clone();
                    if let Err(e) = model::scope_to_model(&mut cx.st, &rs, &rep, true) {
                        return model_error(target, &e);
                    }
                    let rep_text = serialize(
                        &Json::Object(members),
                        Shape::Class(&SCOPE_REP),
                        &|_, _, t| Some(t),
                    )
                    .unwrap_or_default();
                    let ev = cx.event(SCOPE_EVENT, Operation::Update, &cx.path(), rep_text);
                    let request = cx.request;
                    match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
                        Ok(()) => super::no_content(request, Some(target)),
                        Err(r) => r,
                    }
                }
                ([], "DELETE") => {
                    if let Err(r) = cx
                        .refuse_admin_permissions_client()
                        .and_then(|_| cx.manage())
                    {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    if cx
                        .st
                        .rows("resource_scope")
                        .iter()
                        .any(|r| r.s("scope_id") == id)
                    {
                        return error(
                            Some(target),
                            400,
                            r#"{"error":"Scopes can not be removed while associated with resources."}"#,
                        );
                    }
                    let rs = cx.client.id.clone();
                    let policies: Vec<String> = cx
                        .st
                        .rows("scope_policy")
                        .iter()
                        .filter(|r| r.s("scope_id") == id)
                        .map(|r| r.s("policy_id").to_owned())
                        .collect();
                    for p in policies {
                        let count = cx
                            .st
                            .rows("scope_policy")
                            .iter()
                            .filter(|r| r.s("policy_id") == p)
                            .count();
                        if count == 1 {
                            model::delete_policy(&mut cx.st, &rs, &p);
                        } else {
                            model::remove_where(&mut cx.st, "scope_policy", |r| {
                                r.s("policy_id") == p && r.s("scope_id") == id
                            });
                        }
                    }
                    let rep_text = write(&model::scope_rep(&cx.st, &id));
                    model::delete_scope(&mut cx.st, &id);
                    let ev = cx.event(SCOPE_EVENT, Operation::Delete, &cx.path(), rep_text);
                    let request = cx.request;
                    match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
                        Ok(()) => super::no_content(request, Some(target)),
                        Err(r) => r,
                    }
                }
                (["resources"], "GET") => {
                    if let Err(r) = cx.view() {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    let items: Vec<String> = cx
                        .st
                        .rows("resource_scope")
                        .iter()
                        .filter(|r| r.s("scope_id") == id)
                        .filter_map(|r| {
                            cx.st
                                .find("resource_server_resource", &[("id", r.s("resource_id"))])
                        })
                        .map(|r| {
                            format!(
                                r#"{{"name":{},"_id":{}}}"#,
                                json_string(r.s("name")),
                                json_string(r.s("id"))
                            )
                        })
                        .collect();
                    entity(Some(target), format!("[{}]", items.join(",")))
                }
                (["permissions"], "GET") => {
                    if let Err(r) = cx.view() {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    let ids: Vec<String> = cx
                        .st
                        .rows("scope_policy")
                        .iter()
                        .filter(|r| r.s("scope_id") == id)
                        .map(|r| r.s("policy_id").to_owned())
                        .collect();
                    let items: Vec<String> =
                        ids.iter().map(|p| brief_policy(&cx.st, p, false)).collect();
                    entity(Some(target), format!("[{}]", items.join(",")))
                }
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
        _ => not_allowed(target),
    }
}

/// A `PolicyRepresentation` with only `id`, `name`, `type` (and `description`) set: its defaults written too.
fn brief_policy(st: &Staging, id: &str, description: bool) -> String {
    let Some(p) = st.find("resource_server_policy", &[("id", id)]) else {
        return "null".into();
    };
    let desc = match p.o("description").filter(|_| description) {
        Some(d) => format!(",\"description\":{}", json_string(d)),
        None => String::new(),
    };
    format!(
        r#"{{"id":{},"name":{}{desc},"type":{},"logic":"POSITIVE","decisionStrategy":"UNANIMOUS","config":{{}}}}"#,
        json_string(p.s("id")),
        json_string(p.s("name")),
        json_string(p.s("type"))
    )
}

// -----------------------------------------------------------------------------------------------------------------
// ResourceSetService
// -----------------------------------------------------------------------------------------------------------------

async fn resources(mut cx: Ctx<'_>, rest: &[&str], method: &str) -> Response {
    let target = cx.target;
    let rs = cx.client.id.clone();
    match (rest, method) {
        ([], "GET") => {
            if let Err(r) = cx.view() {
                return r;
            }
            let q = |k: &str| query_param(cx.request, k).filter(|v| !v.trim().is_empty());
            let deep = query_param(cx.request, "deep")
                .map(|d| d.eq_ignore_ascii_case("true"))
                .unwrap_or(true);
            let exact = query_param(cx.request, "exactName")
                .is_some_and(|d| d.eq_ignore_ascii_case("true"));
            let (first, max) = cx.first_max();
            let owner = q("owner").map(|o| {
                cx.st
                    .find("client", &[("realm_id", &cx.target.id), ("client_id", &o)])
                    .map(|c| c.s("id").to_owned())
                    .or_else(|| {
                        cx.st
                            .find(
                                "user_entity",
                                &[("realm_id", &cx.target.id), ("username", &o.to_lowercase())],
                            )
                            .map(|u| u.s("id").to_owned())
                    })
                    .unwrap_or(o)
            });
            let scope_ids: Option<Vec<String>> = q("scope").map(|s| {
                cx.st
                    .rows("resource_server_scope")
                    .iter()
                    .filter(|r| {
                        r.s("resource_server_id") == rs && contains_ignore_case(r.s("name"), &s)
                    })
                    .map(|r| r.s("id").to_owned())
                    .collect()
            });
            if scope_ids.as_ref().is_some_and(Vec::is_empty) {
                return entity(Some(target), "[]".into());
            }
            let (id, name, uri, kind) = (q("_id"), q("name"), q("uri"), q("type"));
            let mut out = Vec::new();
            let ordered = match crate::stack::debug_boxed(|| {
                by_name(&cx.st, "resource_server_resource", &rs)
            })
            .await
            {
                Ok(o) => o,
                Err(e) => return server_error(&e),
            };
            for r in ordered {
                let Some(row) = cx.st.find("resource_server_resource", &[("id", &r)]) else {
                    continue;
                };
                let ok = id.as_deref().is_none_or(|i| i == r)
                    && name.as_deref().is_none_or(|n| {
                        if exact {
                            row.s("name") == n
                        } else {
                            contains_ignore_case(row.s("name"), n)
                        }
                    })
                    && owner.as_deref().is_none_or(|o| row.s("owner") == o)
                    && kind
                        .as_deref()
                        .is_none_or(|t| contains_ignore_case(row.o("type").unwrap_or(""), t))
                    && uri.as_deref().is_none_or(|u| {
                        cx.st
                            .rows("resource_uris")
                            .iter()
                            .any(|x| x.s("resource_id") == r && x.s("value") == u)
                    })
                    && scope_ids.as_ref().is_none_or(|ids| {
                        cx.st.rows("resource_scope").iter().any(|x| {
                            x.s("resource_id") == r && ids.contains(&x.s("scope_id").to_owned())
                        })
                    });
                if ok {
                    out.push(r);
                }
            }
            let mut items = Vec::new();
            for r in out.into_iter().skip(first).take(max) {
                match model::resource_rep(&cx.st, &rs, &r, deep) {
                    Ok(j) => items.push(write(&j)),
                    Err(e) => return model_error(target, &e),
                }
            }
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        ([], "POST") => {
            let body = match cx.body(&RESOURCE_REP) {
                Ok(Some(b)) => b,
                Ok(None) => return empty(cx.request, target, 400),
                Err(r) => return r,
            };
            if let Err(r) = cx
                .refuse_admin_permissions_client()
                .and_then(|_| cx.manage())
            {
                return r;
            }
            let mut rep = body.value();
            let owner = match field(&rep, "owner") {
                None => rs.clone(),
                Some(o) => match text(field(o, "id")) {
                    Some(id) => id,
                    None => {
                        return error(
                            Some(target),
                            400,
                            r#"{"error":"invalid_request","error_description":"You must specify the resource owner."}"#,
                        );
                    }
                },
            };
            let name = text(field(&rep, "name")).unwrap_or_default();
            if cx
                .st
                .find(
                    "resource_server_resource",
                    &[
                        ("resource_server_id", &rs),
                        ("name", &name),
                        ("owner", &owner),
                    ],
                )
                .is_some()
            {
                return error(
                    Some(target),
                    409,
                    format!(
                        r#"{{"error":"invalid_request","error_description":{}}}"#,
                        json_string(&format!("Resource with name [{name}] already exists."))
                    ),
                );
            }
            if field(&rep, "owner").is_none() {
                rep["owner"] = json!({"id": rs});
            }
            let realm = cx.target.id.clone();
            let id = match model::resource_to_model(&mut cx.st, &realm, &rs, &rep) {
                Ok(id) => id,
                Err(e) => return model_error(target, &e),
            };
            let answer = match model::resource_rep(&cx.st, &rs, &id, true) {
                Ok(j) => write(&j),
                Err(e) => return model_error(target, &e),
            };
            // The event records the request's representation with its new id and the default owner.
            let mut members = body.members().map(<[_]>::to_vec).unwrap_or_default();
            members.retain(|(k, _)| k != "_id");
            if !members.iter().any(|(k, _)| k == "owner") {
                members.push((
                    "owner".into(),
                    Json::Object(vec![("id".into(), Json::String(rs.clone()))]),
                ));
            }
            members.push(("_id".into(), Json::String(id.clone())));
            let ev_text = serialize(
                &Json::Object(members),
                Shape::Class(&RESOURCE_REP),
                &non_empty_scopes,
            )
            .unwrap_or_default();
            let ev = cx.event(
                RESOURCE_EVENT,
                Operation::Create,
                &format!("{}/{id}", cx.path()),
                ev_text,
            );
            match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
                Ok(()) => created(target, answer),
                Err(r) => r,
            }
        }
        (["search"], "GET") => {
            if let Err(r) = cx.view() {
                return r;
            }
            let Some(name) = query_param(cx.request, "name") else {
                return empty(cx.request, target, 400);
            };
            // `ResourceStore.findByName(resourceServer, name)`: owned by the resource server.
            match cx.st.find(
                "resource_server_resource",
                &[("resource_server_id", &rs), ("name", &name), ("owner", &rs)],
            ) {
                Some(r) => {
                    let id = r.s("id").to_owned();
                    match model::resource_rep(&cx.st, &rs, &id, true) {
                        Ok(j) => entity(Some(target), write(&j)),
                        Err(e) => model_error(target, &e),
                    }
                }
                None => none_found(cx.request, target),
            }
        }
        ([id, tail @ ..], _) => {
            let id = id.to_string();
            let exists = cx
                .st
                .find(
                    "resource_server_resource",
                    &[("resource_server_id", &rs), ("id", &id)],
                )
                .is_some();
            match (tail, method) {
                ([], "GET") => {
                    if let Err(r) = cx.view() {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    match model::resource_rep(&cx.st, &rs, &id, true) {
                        Ok(j) => entity(Some(target), write(&j)),
                        Err(e) => model_error(target, &e),
                    }
                }
                ([], "PUT") => {
                    let body = match cx.body(&RESOURCE_REP) {
                        Ok(b) => b,
                        Err(r) => return r,
                    };
                    if let Err(r) = cx
                        .refuse_admin_permissions_client()
                        .and_then(|_| cx.manage())
                    {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    // `resource.setId(...)` of a JSON `null`.
                    let Some(body) = body else {
                        return super::uncaught_null(
                            None,
                            "org.keycloak.representations.idm.authorization.ResourceRepresentation.setId(String)",
                            "resource",
                        );
                    };
                    let mut members = body.members().map(<[_]>::to_vec).unwrap_or_default();
                    members.retain(|(k, _)| k != "_id");
                    members.push(("_id".into(), Json::String(id.clone())));
                    let mut rep = Json::Object(members.clone()).value();
                    rep["id"] = json!(id);
                    let realm = cx.target.id.clone();
                    if let Err(e) = model::resource_to_model(&mut cx.st, &realm, &rs, &rep) {
                        return model_error(target, &e);
                    }
                    let ev_text = serialize(
                        &Json::Object(members),
                        Shape::Class(&RESOURCE_REP),
                        &non_empty_scopes,
                    )
                    .unwrap_or_default();
                    let ev = cx.event(RESOURCE_EVENT, Operation::Update, &cx.path(), ev_text);
                    let request = cx.request;
                    match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
                        Ok(()) => super::no_content(request, Some(target)),
                        Err(r) => r,
                    }
                }
                ([], "DELETE") => {
                    if let Err(r) = cx
                        .refuse_admin_permissions_client()
                        .and_then(|_| cx.manage())
                    {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    let rep_text = match model::resource_rep(&cx.st, &rs, &id, true) {
                        Ok(j) => write(&j),
                        Err(e) => return model_error(target, &e),
                    };
                    let lone = !cx.is_admin_permissions_client();
                    model::delete_resource(&mut cx.st, &rs, &id, lone);
                    let ev = cx.event(RESOURCE_EVENT, Operation::Delete, &cx.path(), rep_text);
                    let request = cx.request;
                    match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
                        Ok(()) => super::no_content(request, Some(target)),
                        Err(r) => r,
                    }
                }
                (["scopes"], "GET") => {
                    if let Err(r) = cx.view() {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    let items: Vec<String> = model::resource_scopes(&cx.st, &id)
                        .iter()
                        .filter_map(|s| cx.st.find("resource_server_scope", &[("id", s)]))
                        .map(|s| {
                            format!(
                                r#"{{"id":{},"name":{}}}"#,
                                json_string(s.s("id")),
                                json_string(s.s("name"))
                            )
                        })
                        .collect();
                    entity(Some(target), format!("[{}]", items.join(",")))
                }
                (["permissions"], "GET") => {
                    if let Err(r) = cx.view() {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    let st = &cx.st;
                    let scopes = model::resource_scopes(st, &id);
                    let mut ids: Vec<String> = st
                        .rows("resource_policy")
                        .iter()
                        .filter(|r| r.s("resource_id") == id)
                        .map(|r| r.s("policy_id").to_owned())
                        .collect();
                    // A resource type instance (a typed resource its owner holds) also lists its type's policies:
                    // `findByResourceType`, and those of the resource server's own resources of that type.
                    if let Some(res) = st.find("resource_server_resource", &[("id", &id)])
                        && !res.s("type").is_empty()
                        && res.s("owner") != rs
                    {
                        let ty = res.s("type").to_owned();
                        let mut more: Vec<String> = st
                            .rows("resource_server_policy")
                            .iter()
                            .map(|p| p.s("id").to_owned())
                            .filter(|p| {
                                model::policy_config(st, p)
                                    .iter()
                                    .any(|(k, v)| k == "defaultResourceType" && *v == ty)
                            })
                            .collect();
                        for r in st
                            .rows("resource_server_resource")
                            .iter()
                            .filter(|r| r.s("owner") == rs && r.s("type") == ty && r.s("id") != id)
                        {
                            more.extend(
                                st.rows("resource_policy")
                                    .iter()
                                    .filter(|x| x.s("resource_id") == r.s("id"))
                                    .map(|x| x.s("policy_id").to_owned()),
                            );
                        }
                        for p in more {
                            if !ids.contains(&p) {
                                ids.push(p);
                            }
                        }
                    }
                    // `findByScopes(resourceServer, null, scopes)`: scope permissions without resources.
                    for r in st
                        .rows("scope_policy")
                        .iter()
                        .filter(|r| scopes.contains(&r.s("scope_id").to_owned()))
                    {
                        let p = r.s("policy_id").to_owned();
                        let has_resources = st
                            .rows("resource_policy")
                            .iter()
                            .any(|x| x.s("policy_id") == p);
                        let on_this = st
                            .rows("resource_policy")
                            .iter()
                            .any(|x| x.s("policy_id") == p && x.s("resource_id") == id);
                        if (!has_resources || on_this) && !ids.contains(&p) {
                            ids.push(p);
                        }
                    }
                    let items: Vec<String> = ids
                        .iter()
                        .filter(|p| {
                            st.find("resource_server_policy", &[("id", p)])
                                .is_some_and(|x| !x.s("type").eq_ignore_ascii_case("uma"))
                        })
                        .map(|p| brief_policy(st, p, false))
                        .collect();
                    entity(Some(target), format!("[{}]", items.join(",")))
                }
                (["attributes"], "GET") => {
                    if let Err(r) = cx.view() {
                        return r;
                    }
                    if !exists {
                        return empty(cx.request, target, 404);
                    }
                    match model::resource_rep(&cx.st, &rs, &id, true) {
                        Ok(Json::Object(m)) => {
                            let a = m
                                .into_iter()
                                .find(|(k, _)| k == "attributes")
                                .map(|(_, v)| v)
                                .unwrap_or(Json::Object(vec![]));
                            entity(Some(target), write(&a))
                        }
                        Ok(_) => entity(Some(target), "{}".into()),
                        Err(e) => model_error(target, &e),
                    }
                }
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
        _ => not_allowed(target),
    }
}

/// `@JsonInclude(NON_EMPTY)` on a resource's scopes.
fn non_empty_scopes(class: &str, name: &str, text: String) -> Option<String> {
    if class == "ResourceRepresentation" && name == "scopes" && text == "[]" {
        return None;
    }
    Some(text)
}

// -----------------------------------------------------------------------------------------------------------------
// PolicyService / PermissionService
// -----------------------------------------------------------------------------------------------------------------

/// A policy's typed representation (`providerFactory.toRepresentation` + the common fields).
fn typed_rep(st: &Staging, id: &str) -> Json {
    let mut m = model::policy_common(st, id);
    let kind = st
        .find("resource_server_policy", &[("id", id)])
        .map(|p| p.s("type").to_owned())
        .unwrap_or_default();
    // Only a user-managed permission's representation names its owner.
    if kind == "uma" {
        return crate::authz::uma_permission::representation(st, id);
    }
    let config = model::policy_config(st, id);
    let get = |k: &str| config.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let parsed = |k: &str| get(k).and_then(|v| crate::json::parse(&v));
    let s = |v: String| Json::String(v);
    match kind.as_str() {
        "resource" | "scope" => {
            if let Some(t) = get("defaultResourceType") {
                m.push(("resourceType".into(), s(t)));
            }
        }
        "user" => m.push((
            "users".into(),
            model::typed_identities(st, id, "user", get("users").as_deref()),
        )),
        "client" => m.push((
            "clients".into(),
            parsed("clients").unwrap_or(Json::Array(vec![])),
        )),
        "role" => {
            m.push((
                "roles".into(),
                model::typed_identities(st, id, "role", get("roles").as_deref()),
            ));
            if let Some(f) = get("fetchRoles") {
                m.push((
                    "fetchRoles".into(),
                    Json::Bool(f.eq_ignore_ascii_case("true")),
                ));
            }
        }
        "client-scope" => m.push((
            "clientScopes".into(),
            parsed("clientScopes").unwrap_or(Json::Array(vec![])),
        )),
        "group" => {
            if let Some(c) = get("groupsClaim") {
                m.push(("groupsClaim".into(), s(c)));
            }
            m.push((
                "groups".into(),
                model::typed_identities(st, id, "group", get("groups").as_deref()),
            ));
        }
        "time" => {
            for (prop, key) in [
                ("notBefore", "nbf"),
                ("notOnOrAfter", "noa"),
                ("dayMonth", "dayMonth"),
                ("dayMonthEnd", "dayMonthEnd"),
                ("month", "month"),
                ("monthEnd", "monthEnd"),
                ("year", "year"),
                ("yearEnd", "yearEnd"),
                ("hour", "hour"),
                ("hourEnd", "hourEnd"),
                ("minute", "minute"),
                ("minuteEnd", "minuteEnd"),
            ] {
                if let Some(v) = get(key) {
                    m.push((prop.into(), s(v)));
                }
            }
        }
        "regex" => {
            if let Some(v) = get("targetClaim") {
                m.push(("targetClaim".into(), s(v)));
            }
            if let Some(v) = get("pattern") {
                m.push(("pattern".into(), s(v)));
            }
            m.push((
                "targetContextAttributes".into(),
                Json::Bool(
                    get("targetContextAttributes").is_some_and(|v| v.eq_ignore_ascii_case("true")),
                ),
            ));
        }
        _ => {}
    }
    Json::Object(m)
}

/// The generic representation: the common fields and the stored `config`.
fn generic_rep(st: &Staging, id: &str) -> Json {
    let mut m = model::policy_common(st, id);
    let config = model::policy_config(st, id)
        .into_iter()
        .map(|(k, v)| (k, Json::String(v)))
        .collect();
    m.push(("config".into(), Json::Object(config)));
    Json::Object(m)
}

/// The typed representation's own properties (after the common ones), in each class's write order.
fn typed_properties(kind: &str) -> &'static [&'static str] {
    match kind {
        "user" => &["users"],
        "client" => &["clients"],
        "role" => &["roles", "fetchRoles"],
        "client-scope" => &["clientScopes"],
        "group" => &["groupsClaim", "groups"],
        "time" => &[
            "notBefore",
            "notOnOrAfter",
            "dayMonth",
            "dayMonthEnd",
            "month",
            "monthEnd",
            "year",
            "yearEnd",
            "hour",
            "hourEnd",
            "minute",
            "minuteEnd",
        ],
        "regex" => &["targetClaim", "pattern", "targetContextAttributes"],
        "js" => &["code"],
        _ => &[],
    }
}

const COMMON: [&str; 11] = [
    "id",
    "name",
    "description",
    "type",
    "policies",
    "resources",
    "scopes",
    "logic",
    "decisionStrategy",
    "owner",
    "resourceType",
];

/// A typed request representation as Jackson writes it back (after the create wrapper resolved its sets and the
/// provider rewrote what it rewrites): the common properties, then the type's.
fn typed_echo(rep: &Value, kind: &str, id: &str, resolved: &Resolved, st: &Staging) -> String {
    let mut parts: Vec<String> = Vec::new();
    for name in COMMON {
        let value: Option<String> = match name {
            "id" => Some(json_string(id)),
            "type" => Some(json_string(kind)),
            "policies" => resolved
                .policies
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap()),
            "resources" => resolved
                .resources
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap()),
            "scopes" => resolved
                .scopes
                .as_ref()
                .map(|v| serde_json::to_string(v).unwrap()),
            "logic" => Some(json_string(
                text(field(rep, "logic")).as_deref().unwrap_or("POSITIVE"),
            )),
            "decisionStrategy" => Some(json_string(
                text(field(rep, "decisionStrategy"))
                    .as_deref()
                    .unwrap_or("UNANIMOUS"),
            )),
            _ => text(field(rep, name)).map(|v| json_string(&v)),
        };
        if let Some(v) = value {
            parts.push(format!("{}:{v}", json_string(name)));
        }
    }
    let stored = model::policy_config(st, id);
    for name in typed_properties(kind) {
        let value: Option<String> = match *name {
            // Rewritten in place by the provider: ids for names.
            "roles" | "groups" | "clientScopes" => field(rep, name).map(|_| {
                stored
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
                    .unwrap_or("[]".into())
            }),
            "fetchRoles" => boolean(field(rep, name)).map(|b| b.to_string()),
            "targetContextAttributes" => {
                Some((boolean(field(rep, name)) == Some(true)).to_string())
            }
            "users" | "clients" => field(rep, name).map(|v| v.to_string()),
            _ => text(field(rep, name)).map(|v| json_string(&v)),
        };
        if let Some(v) = value {
            parts.push(format!("{}:{v}", json_string(name)));
        }
    }
    format!("{{{}}}", parts.join(","))
}

/// The sets the policy store's create wrapper resolved to ids.
#[derive(Default)]
struct Resolved {
    policies: Option<Vec<String>>,
    resources: Option<Vec<String>>,
    scopes: Option<Vec<String>>,
}

/// The policy store wrapper's `create` (`AuthorizationProvider.createPolicyWrapper`): fine-grained admin permissions'
/// checks and typed resources, the sets resolved to ids, the entity, `toModel` with `onCreate`.
fn create_policy(cx: &mut Ctx, rep: &Value, kind: &str) -> Result<(String, Resolved), Response> {
    let target = cx.target;
    let rs = cx.client.id.clone();
    let realm = cx.target.id.clone();
    let resource_type = text(field(rep, "resourceType"));
    let set = |k: &str| match field(rep, k) {
        Some(Value::Array(_)) => Some(strings(field(rep, k))),
        _ => None,
    };
    if cx.schema() && kind == "scope" {
        let known = resource_type.as_deref().is_some_and(|t| {
            crate::authz::admin_permissions::RESOURCE_TYPES
                .iter()
                .any(|(n, _)| *n == t)
        });
        if !known || set("scopes").is_none_or(|s| s.is_empty()) {
            return Err(validation(target));
        }
    }
    let mut resolved = Resolved::default();
    if let Some(resources) = set("resources").filter(|r| !r.is_empty()) {
        let mut ids = Vec::new();
        for r in resources {
            let id = if cx.schema() {
                crate::authz::admin_permissions::get_or_create_resource(
                    &mut cx.st,
                    &realm,
                    &rs,
                    resource_type.as_deref().unwrap_or(""),
                    &r,
                )
            } else {
                None
            };
            let id = match id {
                Some(id) => id,
                None => match cx
                    .st
                    .find(
                        "resource_server_resource",
                        &[("resource_server_id", &rs), ("id", &r)],
                    )
                    .or_else(|| {
                        cx.st.find(
                            "resource_server_resource",
                            &[("resource_server_id", &rs), ("name", &r), ("owner", &rs)],
                        )
                    }) {
                    Some(x) => x.s("id").to_owned(),
                    None => {
                        return Err(server_error(&format!(
                            "Resource [{r}] does not exist or is not owned by the resource server."
                        )));
                    }
                },
            };
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        resolved.resources = Some(ids);
    }
    if let Some(scopes) = set("scopes") {
        let mut ids = Vec::new();
        for s in scopes {
            let Some(id) = model::scope_id(&cx.st, &rs, &s, true) else {
                return Err(validation(target));
            };
            if cx.schema() {
                let name = cx
                    .st
                    .find("resource_server_scope", &[("id", &id)])
                    .map(|x| x.s("name").to_owned())
                    .unwrap_or_default();
                let allowed = crate::authz::admin_permissions::RESOURCE_TYPES
                    .iter()
                    .find(|(t, _)| Some(*t) == resource_type.as_deref())
                    .is_some_and(|(_, scopes)| scopes.contains(&name.as_str()));
                if !allowed {
                    return Err(validation(target));
                }
            }
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        resolved.scopes = Some(ids);
    }
    if let Some(policies) = set("policies") {
        let mut ids = Vec::new();
        for p in policies {
            let Some(id) = model::policy_by_id(&cx.st, &rs, &p)
                .or_else(|| model::policy_by_name(&cx.st, &rs, &p))
            else {
                return Err(server_error(&format!("Policy [{p}] does not exist")));
            };
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        resolved.policies = Some(ids);
    }
    let name = text(field(rep, "name")).unwrap_or_default();
    let id = model::insert_policy(
        &mut cx.st,
        &rs,
        text(field(rep, "id")),
        kind,
        &name,
        text(field(rep, "owner")).as_deref(),
    );
    let mut model_rep = rep.clone();
    for (k, v) in [
        ("resources", &resolved.resources),
        ("scopes", &resolved.scopes),
        ("policies", &resolved.policies),
    ] {
        if let Some(v) = v {
            model_rep[k] = json!(v);
        }
    }
    let schema = cx.schema();
    if let Err(e) = model::policy_to_model_in(
        &mut cx.st,
        &realm,
        &rs,
        &id,
        &model_rep,
        Mode::Create,
        schema,
    ) {
        return Err(model_error(target, &e));
    }
    if cx.schema() {
        crate::authz::admin_permissions::add_resource_type_resource(
            &mut cx.st,
            &rs,
            &id,
            resource_type.as_deref(),
        );
    }
    Ok((id, resolved))
}

async fn policies(mut cx: Ctx<'_>, rest: &[&str], method: &str, permission: bool) -> Response {
    let target = cx.target;
    match (rest, method) {
        ([], "GET") => crate::stack::debug_boxed(|| list_policies(&cx, None, permission)).await,
        ([], "POST") => crate::stack::debug_boxed(|| create_generic(cx)).await,
        (["search"], "GET") => search_policy(&cx, None, permission),
        (["providers"], "GET") => {
            if let Err(r) = cx.view() {
                return r;
            }
            let deployed =
                crate::providers::scripts::deployed(crate::providers::scripts::Kind::Policy);
            let testsuite = crate::providers::enabled(crate::providers::Known::TestsuiteProviders);
            entity(Some(target), policy_providers(deployed, testsuite))
        }
        (["evaluate", ..], _) => {
            if let Err(r) = cx.view() {
                return r;
            }
            if cx.schema() {
                return crate::stack::debug_boxed(|| admin_permissions_evaluate(&cx)).await;
            }
            crate::stack::debug_boxed(|| generic_evaluate(&cx)).await
        }
        ([kind, tail @ ..], _) if is_provider(kind) => {
            let kind = kind.to_string();
            if cx.schema() && kind == "resource" {
                return error(
                    Some(target),
                    400,
                    r#"{"error":"Policy type not supported by feature admin-fine-grained-authz:v2"}"#,
                );
            }
            match (tail, method) {
                ([], "GET") => {
                    crate::stack::debug_boxed(|| list_policies(&cx, Some(&kind), permission)).await
                }
                ([], "POST") => crate::stack::debug_boxed(|| create_typed(cx, &kind)).await,
                (["search"], "GET") => search_policy(&cx, Some(&kind), permission),
                (["provider", ..], _) => error(Some(target), 404, NOT_FOUND),
                ([id, tail @ ..], _) => {
                    let id = id.to_string();
                    crate::stack::debug_boxed(|| policy_resource(cx, &id, tail, method, true)).await
                }
                _ => not_allowed(target),
            }
        }
        ([id, tail @ ..], _) => {
            let id = id.to_string();
            crate::stack::debug_boxed(|| policy_resource(cx, &id, tail, method, permission)).await
        }
        _ => {
            let _ = &mut cx;
            not_allowed(target)
        }
    }
}

/// The context attributes a script policy reads from the request (`DefaultEvaluationContext`): the connection's
/// address and host, the `User-Agent` header, and the evaluation request's `context.attributes`, each value
/// `String.split(",")` (`PolicyEvaluationService.createEvaluationContext`; a null value is skipped).
fn script_request(request: &Request, rep: &Value) -> crate::authz::evaluation::ScriptRequest {
    let given = rep["context"]["attributes"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| {
            let text = v.as_str()?;
            let mut values: Vec<String> = text.split(',').map(str::to_owned).collect();
            // Java's `split` drops trailing empty strings, but keeps the one of an empty input.
            while values.len() > 1 && values.last().is_some_and(String::is_empty) {
                values.pop();
            }
            if values.len() == 1 && values[0].is_empty() && !text.is_empty() {
                values.clear();
            }
            Some((k.clone(), values))
        })
        .collect();
    crate::authz::evaluation::ScriptRequest {
        remote_addr: request.peer.map(crate::java::ip::java_ip),
        remote_host: request.remote_host(),
        user_agent: request
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.clone())
            .collect(),
        given,
        claims: Vec::new(),
    }
}

static EVALUATION_STRINGS: Shape = Shape::List(&Shape::Str);
static EVALUATION_CONTEXT: Shape = Shape::Map(&Shape::Map(&Shape::Str));
static EVALUATION_RESOURCES: Shape = Shape::List(&Shape::Class(&RESOURCE_REP));

/// `PolicyEvaluationRequest`.
static EVALUATION_REQUEST: crate::json::Class = crate::json::Class {
    name: "PolicyEvaluationRequest",
    properties: &[
        ("context", EVALUATION_CONTEXT),
        ("resources", EVALUATION_RESOURCES),
        ("resourceType", Shape::Str),
        ("clientId", Shape::Str),
        ("userId", Shape::Str),
        ("roleIds", EVALUATION_STRINGS),
        ("entitlements", Shape::Bool),
    ],
};

/// The body of `policy/evaluate` and `permission/evaluate` as Jackson binds it to a `PolicyEvaluationRequest`
/// (`JsonNull` for no content or `null`: the method then fails on its null `userId`). A string where a resource's
/// `owner` or a `scopes` item is a bean binds through the class's one-`String` constructor or setter.
fn evaluation_request(body: &[u8]) -> Result<Value, Response> {
    match crate::json::bind(body, &EVALUATION_REQUEST) {
        Ok(root) => Ok(root.value()),
        Err((crate::json::BindError::Null, _)) => Ok(Value::Null),
        Err((crate::json::BindError::Mapping, class)) => {
            let wrapped = std::str::from_utf8(body)
                .ok()
                .and_then(crate::json::parse)
                .and_then(wrap_strings);
            match wrapped {
                Some(text) => match crate::json::bind(text.as_bytes(), &EVALUATION_REQUEST) {
                    Ok(root) => Ok(root.value()),
                    Err((e, class)) => Err(e.response(class)),
                },
                None => Err(crate::json::BindError::Mapping.response(class)),
            }
        }
        Err((e, class)) => Err(e.response(class)),
    }
}

/// The request with each resource's string `owner` as `{"id": ...}` and string `scopes` items as `{"name": ...}`;
/// `None` when there is nothing to wrap.
fn wrap_strings(root: Json) -> Option<String> {
    let Json::Object(mut members) = root else {
        return None;
    };
    let mut changed = false;
    for (k, v) in members.iter_mut() {
        let (true, Json::Array(resources)) = (k == "resources", v) else {
            continue;
        };
        for resource in resources.iter_mut() {
            let Json::Object(fields) = resource else {
                continue;
            };
            for (name, value) in fields.iter_mut() {
                match (name.as_str(), &mut *value) {
                    ("owner", Json::String(id)) => {
                        *value =
                            Json::Object(vec![("id".into(), Json::String(std::mem::take(id)))]);
                        changed = true;
                    }
                    ("scopes", Json::Array(items)) => {
                        for item in items.iter_mut() {
                            if let Json::String(scope) = item {
                                *item = Json::Object(vec![(
                                    "name".into(),
                                    Json::String(std::mem::take(scope)),
                                )]);
                                changed = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    changed.then(|| write(&Json::Object(members)))
}

/// `PolicyEvaluationService.evaluate` on the admin permissions client: the request's first resource as the requested
/// user would be granted it (`createIdentity`, `createPermissions`, the FGAP evaluator, `EvaluationDecisionCollector`),
/// answered by `FGAPPolicyEvaluationResponseBuilder`.
async fn admin_permissions_evaluate(cx: &Ctx<'_>) -> Response {
    use crate::authz::evaluation::{Effect, Evaluator, Resource, Snapshot, Subject, Target};
    let target = cx.target;
    // `logger.error("Error while evaluating permissions", e)`: `exception` as the log prints it (oracle).
    let failed = |exception: &str| {
        super::log_error_in(
            "org.keycloak.authorization.admin.PolicyEvaluationService",
            &super::with_exception("Error while evaluating permissions", exception),
        );
        error(
            Some(target),
            500,
            r#"{"error":"server_error","error_description":"Error while evaluating permissions."}"#,
        )
    };
    let rep = match evaluation_request(&cx.request.body) {
        Ok(rep) => rep,
        Err(r) => return r,
    };
    let resources = rep["resources"].as_array().cloned().unwrap_or_default();
    let resource_type = rep["resourceType"].as_str().map(str::to_owned);
    let user_id = rep["userId"].as_str().map(str::to_owned);
    // `createIdentity`, before the `try`: a null `userId` escapes to `KeycloakErrorHandler` (oracle).
    let Some(user_id) = user_id else {
        return super::uncaught("java.lang.NullPointerException: Null keys are not supported!");
    };
    // `createIdentity`: the user by id or username; the token's roles are the user's own role mappings.
    let user =
        match crate::stack::debug_boxed(|| crate::users::by_id_in(&target.id, &user_id)).await {
            Ok(Some(u)) => Some(u),
            Ok(_) => {
                match crate::stack::debug_boxed(|| crate::users::by_username(&target.id, &user_id))
                    .await
                {
                    Ok(u) => u,
                    Err(e) => return server_error(&e),
                }
            }
            Err(e) => return server_error(&e),
        };
    // `KeycloakIdentity` of a token whose subject is no user, still before the `try` (oracle).
    if user.is_none() {
        return super::uncaught(
            "java.lang.RuntimeException: Error while reading attributes from security token.\nCaused by: java.lang.IllegalArgumentException: User from token not found",
        );
    }
    // `createPermissions`' BadRequestExceptions, caught by `evaluate` as any other failure.
    if resources.is_empty() {
        return failed("jakarta.ws.rs.BadRequestException: No resources provided");
    }
    let Some(resource_type) = resource_type else {
        return failed("jakarta.ws.rs.BadRequestException: No resource type provided");
    };
    let snapshot = Snapshot::from_tables(cx.rs(), &cx.st.tables);
    let client_id = rep["clientId"]
        .as_str()
        .and_then(|id| target.client_by_id(id))
        .unwrap_or(cx.client)
        .client_id
        .clone();
    let mut script_request = script_request(cx.request, &rep);
    let mut subject = Subject {
        id: user_id.clone(),
        client_id: Some(client_id),
        ..Default::default()
    };
    if let Some(u) = &user {
        subject.id = u.id.clone();
        subject.groups = u.groups.iter().map(|g| g.id.clone()).collect();
        // The claims `KeycloakIdentity.attributes` reads from the user's token that a script can ask for.
        script_request
            .claims
            .push(("sub".into(), vec![u.id.clone()]));
        script_request
            .claims
            .push(("preferred_username".into(), vec![u.username.clone()]));
        for (name, value) in [
            ("email", &u.email),
            ("given_name", &u.first_name),
            ("family_name", &u.last_name),
        ] {
            if let Some(v) = value {
                script_request.claims.push((name.into(), vec![v.clone()]));
            }
        }
        for id in &u.role_ids {
            let Some(role) = target.roles.get(id) else {
                continue;
            };
            match role.client.as_deref().and_then(|c| target.client_by_id(c)) {
                Some(c) => {
                    subject
                        .client_roles
                        .entry(c.client_id.clone())
                        .or_default()
                        .insert(role.name.clone());
                }
                None => {
                    subject.realm_roles.insert(role.name.clone());
                }
            }
        }
        let mut queue: Vec<String> = u.role_ids.clone();
        for g in &u.groups {
            match crate::stack::debug_boxed(|| crate::users::group_role_ids_with_parents(g)).await {
                Ok(ids) => queue.extend(ids),
                Err(e) => return server_error(&e),
            }
        }
        while let Some(id) = queue.pop() {
            if subject.effective_roles.insert(id.clone())
                && let Some(r) = target.roles.get(&id)
            {
                queue.extend(r.composites.iter().cloned());
            }
        }
    }
    // `createPermissions`: the permissions of every requested resource, in request order.
    struct Permission {
        resource: Resource,
        /// A stored resource (answered with its `_id`), not a `ResourceWrapper`.
        stored: bool,
        /// `Permissions.resolveScopes`: the scope names the permission carries.
        requested: Vec<String>,
        /// Created with the request's resource type (a named resource); the others carry none.
        typed: bool,
    }
    let type_scopes = snapshot
        .type_resource(&resource_type)
        .map(|r| r.scopes.clone());
    let mut permissions: Vec<Permission> = Vec::new();
    // The first resource's scopes as `createPermissions` leaves them (`deniedScopes` adds them).
    let mut first_given: Vec<String> = Vec::new();
    for (i, rep) in resources.iter().enumerate() {
        // The given scopes, or every scope of the resource type.
        let mut given: Vec<String> = Vec::new();
        for sc in rep["scopes"].as_array().into_iter().flatten() {
            // `ScopeRepresentation(String name)` is also the delegating creator of a bare string.
            if let Some(n) = sc["name"].as_str().or_else(|| sc.as_str())
                && !given.iter().any(|g| g == n)
            {
                given.push(n.to_owned());
            }
        }
        if given.is_empty()
            && let Some(t) = &type_scopes
        {
            given = t.clone();
        }
        if i == 0 {
            first_given = given.clone();
        }
        // `resolveScopes`: the resource's scopes the request names (every one when it names none); the resource
        // server owns every resource here, so no typed scopes are inherited.
        let resolve = |r: &Resource| -> Vec<String> {
            if given.is_empty() {
                r.scopes.clone()
            } else {
                r.scopes
                    .iter()
                    .filter(|s| given.contains(s))
                    .cloned()
                    .collect()
            }
        };
        let mut push = |r: &Resource, stored: bool, typed: bool| {
            permissions.push(Permission {
                requested: resolve(r),
                resource: r.clone(),
                stored,
                typed,
            });
        };
        // `ResourceRepresentation.id` is `_id` on the wire.
        if let Some(id) = rep["_id"].as_str() {
            if let Some(r) = snapshot.resource(id) {
                push(r, true, false);
            }
            continue;
        }
        if let Some(name) = rep["name"].as_str() {
            match snapshot.resource_by_name(name) {
                Some(r) => push(r, true, true),
                // `ResourceWrapper(name, scopes, server)` on the admin permissions client.
                None => push(
                    &Resource {
                        id: String::new(),
                        name: name.to_owned(),
                        owner: snapshot.server.clone(),
                        scopes: given.clone(),
                    },
                    false,
                    true,
                ),
            }
            continue;
        }
        if let Some(ty) = rep["type"].as_str() {
            // `findByType`.
            for r in snapshot
                .resources
                .iter()
                .filter(|r| snapshot.resource_types.get(&r.id).is_some_and(|t| t == ty))
            {
                push(r, true, false);
            }
            continue;
        }
        if given.is_empty() {
            continue;
        }
        // `scopeStore.findByName` answers null for an unknown name, and `findByScopes` dereferences it.
        if given
            .iter()
            .any(|g| model::scope_id(&cx.st, cx.rs(), g, true).is_none())
        {
            return failed(
                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.authorization.model.Scope.getId()\" because \"scope\" is null",
            );
        }
        // `findByScopes`: the resource server's resources with any of the scopes, in stored order. Without one, a
        // permission per scope and no resource, to which the FGAP evaluator applies no policy: no result.
        for r in snapshot
            .resources
            .iter()
            .filter(|r| r.scopes.iter().any(|s| given.contains(s)))
        {
            push(r, true, false);
        }
    }
    // `FGAPPolicyEvaluator.evaluateResourceTypePolicies` of a typed permission whose type has no resource:
    // `findByResource(server, null)`. Probed with a named resource.
    if snapshot.type_resource(&resource_type).is_none()
        && permissions
            .iter()
            .any(|p| p.typed && p.resource.name != resource_type)
    {
        return failed(
            "java.lang.RuntimeException: Failed to evaluate permissions\nCaused by: java.lang.NullPointerException: Cannot invoke \"org.keycloak.authorization.model.Resource.getId()\" because \"resource\" is null",
        );
    }
    let given = first_given;
    let ev = Evaluator {
        snapshot: &snapshot,
        realm: target,
        subject: &subject,
    };
    // `EvaluationDecisionCollector.getResults()` in permission order; the response builder answers the first.
    let mut first_result = None;
    for p in permissions {
        let rt = if p.typed { resource_type.as_str() } else { "" };
        // The evaluated user's groups (`UserResourceTypePolicyEvaluator` resolves the user the resource names).
        let member_of = if rt == crate::authz::evaluation::USERS {
            match crate::stack::debug_boxed(|| crate::users::by_id_in(&target.id, &p.resource.name))
                .await
            {
                Ok(Some(u)) => u.groups.iter().map(|g| g.id.clone()).collect(),
                Ok(_) => Vec::new(),
                Err(e) => return server_error(&e),
            }
        } else {
            Vec::new()
        };
        let t = Target {
            resource_type: rt,
            id: Some(&p.resource.name),
            user_groups: &member_of,
        };
        // Same thread as `evaluate` and `take_script_failure`: no await between the three.
        crate::authz::evaluation::set_script_request(script_request.clone());
        let decision = ev.evaluate(&t, p.resource.clone(), &p.requested, true);
        // A deployed script policy that threw (`JSPolicyProvider`): `evaluate` fails as any other failure.
        if let Some(failure) = crate::authz::evaluation::take_script_failure() {
            return failed(&failure);
        }
        if !decision.results.is_empty() || decision.granted.is_some() {
            first_result = Some((p, decision));
            break;
        }
    }
    let Some((
        Permission {
            resource,
            stored,
            requested,
            ..
        },
        decision,
    )) = first_result
    else {
        // `evaluate` is not `@NoCache`.
        return super::entity_with(
            Some(target),
            r#"{"results":[],"entitlements":false,"status":"DENY"}"#.to_owned(),
            false,
        );
    };
    let scope_id = |name: &str| model::scope_id(&cx.st, cx.rs(), name, true).unwrap_or_default();
    let scope_rep = |name: &str| {
        format!(
            r#"{{"id":{},"name":{}}}"#,
            json_string(&scope_id(name)),
            json_string(name)
        )
    };
    let permit = decision.granted.is_some();
    let scopes: Vec<String> = match &decision.granted {
        Some(g) => requested
            .iter()
            .filter(|s| g.contains(*s))
            .cloned()
            .collect(),
        None => requested.clone(),
    };
    let status = if permit { "PERMIT" } else { "DENY" };
    let names_of = |ids: &[String]| -> Vec<String> {
        ids.iter()
            .filter_map(|r| snapshot.resource(r).map(|r| json_string(&r.name)))
            .collect()
    };
    let policy_json = |id: &str, effect: Effect, associated: String, top: bool| -> String {
        let Some(p) = snapshot.policy(id) else {
            return "null".to_owned();
        };
        let scope_names: Vec<String> = p.scopes.iter().map(|s| json_string(s)).collect();
        let mut policy = vec![
            format!(r#""id":{}"#, json_string(&p.id)),
            format!(r#""name":{}"#, json_string(&p.name)),
            format!(r#""type":{}"#, json_string(&p.kind)),
            format!(r#""resources":[{}]"#, names_of(&p.resources).join(",")),
            format!(r#""scopes":[{}]"#, scope_names.join(",")),
            r#""logic":"POSITIVE""#.to_owned(),
            format!(
                r#""decisionStrategy":{}"#,
                json_string(enum_name(&DECISION_STRATEGIES, p.strategy))
            ),
            r#""config":{}"#.to_owned(),
        ];
        if let Some(d) = cx
            .st
            .find("resource_server_policy", &[("id", id)])
            .and_then(|r| r.o("description").map(str::to_owned))
        {
            policy.insert(3, format!(r#""description":{}"#, json_string(&d)));
        }
        let deny = effect == Effect::Deny;
        let result_scopes = if top || deny {
            scope_names.join(",")
        } else {
            String::new()
        };
        let mut out = format!(
            r#"{{"policy":{{{}}},"status":"{}","associatedPolicies":[{}],"scopes":[{}]"#,
            policy.join(","),
            if deny { "DENY" } else { "PERMIT" },
            associated,
            result_scopes
        );
        if top && let Some(t) = p.resource_type() {
            out.push_str(&format!(r#","resourceType":{}"#, json_string(t)));
        }
        out.push('}');
        out
    };
    let mut policies = Vec::new();
    for r in &decision.results {
        let associated: Vec<String> = r
            .associated
            .iter()
            .map(|(a, e)| policy_json(a, *e, String::new(), false))
            .collect();
        let effects: Vec<Effect> = r.associated.iter().map(|(_, e)| *e).collect();
        let declared = snapshot.policy(&r.policy).map_or(0, |p| p.associated.len());
        let strategy = snapshot.policy(&r.policy).map_or(1, |p| p.strategy);
        let granted = crate::authz::evaluation::granted_by(strategy, &effects, declared);
        let effect = if granted {
            Effect::Permit
        } else {
            Effect::Deny
        };
        policies.push(policy_json(&r.policy, effect, associated.join(","), true));
    }
    let scope_reps: Vec<String> = scopes.iter().map(|s| scope_rep(s)).collect();
    let allowed: Vec<String> = if permit {
        scope_reps.clone()
    } else {
        Vec::new()
    };
    let mut denied: Vec<String> = if permit {
        Vec::new()
    } else {
        scope_reps.clone()
    };
    // `deniedScopes.addAll(request scopes)` (by name, as given), less the allowed ones.
    for g in &given {
        let in_allowed = permit && scopes.contains(g);
        let in_denied = !permit && scopes.contains(g);
        if !in_allowed && !in_denied {
            denied.push(format!(r#"{{"name":{}}}"#, json_string(g)));
        }
    }
    let display = match crate::authz::admin_permissions::resource_name(
        &cx.st,
        target,
        &resource_type,
        &resource.name,
    ) {
        Some(n) => n,
        None => resource_type.clone(),
    };
    let mut sorted = scopes.clone();
    sorted.sort();
    let mut resource_json = format!(
        r#""name":{}"#,
        json_string(&format!("{display} with scopes [{}]", sorted.join(", ")))
    );
    if stored {
        resource_json.push_str(&format!(r#","_id":{}"#, json_string(&resource.id)));
    }
    let body = format!(
        r#"{{"results":[{{"resource":{{{resource_json}}},"scopes":[{}],"policies":[{}],"status":"{status}","allowedScopes":[{}],"deniedScopes":[{}]}}],"entitlements":false,"status":"{status}"}}"#,
        scope_reps.join(","),
        policies.join(","),
        allowed.join(","),
        denied.join(",")
    );
    super::entity_with(Some(target), body, false)
}

/// `PolicyEvaluationService.evaluate` on a regular resource server: the requested resources as the requested user (and
/// the roles the request adds) would be granted them (`createIdentity`, `createPermissions`, `DefaultPolicyEvaluator`,
/// `EvaluationDecisionCollector`), answered by `PolicyEvaluationResponseBuilder` with the evaluated token as `rpt`.
async fn generic_evaluate(cx: &Ctx<'_>) -> Response {
    use crate::authz::evaluation::generic::{self, Perm};
    use crate::authz::evaluation::{Evaluator, Resource, Snapshot, Subject};
    let target = cx.target;
    let failed = |exception: &str| {
        super::log_error_in(
            "org.keycloak.authorization.admin.PolicyEvaluationService",
            &super::with_exception("Error while evaluating permissions", exception),
        );
        error(
            Some(target),
            500,
            r#"{"error":"server_error","error_description":"Error while evaluating permissions."}"#,
        )
    };
    let rep = match evaluation_request(&cx.request.body) {
        Ok(rep) => rep,
        Err(r) => return r,
    };
    let requested = rep["resources"].as_array().cloned().unwrap_or_default();
    // `createIdentity`, before the `try`: no user id, or a user the token cannot be read for, escapes the handler.
    let Some(user_id) = rep["userId"].as_str().map(str::to_owned) else {
        return super::uncaught("java.lang.NullPointerException: Null keys are not supported!");
    };
    let user =
        match crate::stack::debug_boxed(|| crate::users::by_id_in(&target.id, &user_id)).await {
            Ok(Some(u)) => Some(u),
            Ok(_) => {
                match crate::stack::debug_boxed(|| crate::users::by_username(&target.id, &user_id))
                    .await
                {
                    Ok(u) => u,
                    Err(e) => return server_error(&e),
                }
            }
            Err(e) => return server_error(&e),
        };
    let Some(user) = user else {
        return super::uncaught(
            "java.lang.RuntimeException: Error while reading attributes from security token.\nCaused by: java.lang.IllegalArgumentException: User from token not found",
        );
    };
    // The client the token is issued for: the request's `clientId` (an internal id), else the resource server's own.
    let client = rep["clientId"]
        .as_str()
        .and_then(|id| target.client_by_id(id))
        .unwrap_or(cx.client);
    let mut snapshot = Snapshot::from_tables(cx.rs(), &cx.st.tables);
    // `PolicyEvaluationResponseBuilder.toRepresentation`: a `uma` policy is described by the first ticket it granted.
    let mut descriptions: Vec<(String, String)> = Vec::new();
    for p in snapshot.policies.iter().filter(|p| p.kind == "uma") {
        let ticket = cx
            .st
            .rows("resource_server_perm_ticket")
            .iter()
            .find(|t| {
                t.s("resource_server_id") == cx.rs() && t.o("policy_id") == Some(p.id.as_str())
            })
            .map(|t| (t.s("owner").to_owned(), t.s("requester").to_owned()));
        let description = match ticket {
            Some((owner, requester)) => {
                let name =
                    |u: &crate::users::User| u.email.clone().unwrap_or_else(|| u.username.clone());
                let owner = match crate::users::by_id_in(&target.id, &owner).await {
                    Ok(Some(u)) => name(&u),
                    Ok(None) => crate::authz::resource_server::client_id_of(&cx.st, &owner)
                        .unwrap_or_default(),
                    Err(e) => return server_error(&e),
                };
                let requester = match crate::users::by_id_in(&target.id, &requester).await {
                    Ok(Some(u)) => name(&u),
                    Ok(None) => String::new(),
                    Err(e) => return server_error(&e),
                };
                format!("Resource owner ({owner}) grants access to {requester}")
            }
            None => match snapshot.descriptions.get(&p.id) {
                Some(d) => format!("{d} (User-Managed Policy)"),
                None => "User-Managed Policy".to_owned(),
            },
        };
        descriptions.push((p.id.clone(), description));
    }
    snapshot.descriptions.extend(descriptions);
    // `createClientAccessToken` of the user's throw-away session: the token's roles and claims.
    let token = crate::stack::debug_boxed(|| {
        crate::oidc::evaluate::example(
            cx.request,
            target,
            client,
            &user,
            None,
            crate::oidc::evaluate::Example::AccessToken,
            None,
        )
    })
    .await
    .map(|(json, _)| json);
    let token = match token {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    let claims_json: Value = serde_json::from_str(&token).unwrap_or(Value::Null);
    let mut script_request = script_request(cx.request, &rep);
    let mut subject = Subject {
        id: user.id.clone(),
        client_id: Some(client.client_id.clone()),
        groups: user.groups.iter().map(|g| g.id.clone()).collect(),
        ..Default::default()
    };
    // The identity's roles: the token's, then (without `roleIds`) the user's direct role mappings, else `roleIds`.
    for role in claims_json["realm_access"]["roles"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(r) = role.as_str() {
            subject.realm_roles.insert(r.to_owned());
        }
    }
    for (c, access) in claims_json["resource_access"]
        .as_object()
        .into_iter()
        .flatten()
    {
        for role in access["roles"].as_array().into_iter().flatten() {
            if let Some(r) = role.as_str() {
                subject
                    .client_roles
                    .entry(c.clone())
                    .or_default()
                    .insert(r.to_owned());
            }
        }
    }
    let role_ids: Vec<String> = rep["roleIds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_str().map(str::to_owned))
        .collect();
    if role_ids.is_empty() {
        for id in &user.role_ids {
            let Some(role) = target.roles.get(id) else {
                continue;
            };
            match role.client.as_deref().and_then(|c| target.client_by_id(c)) {
                Some(c) => {
                    subject
                        .client_roles
                        .entry(c.client_id.clone())
                        .or_default()
                        .insert(role.name.clone());
                }
                None => {
                    subject.realm_roles.insert(role.name.clone());
                }
            }
        }
    } else {
        subject.realm_roles.extend(role_ids.iter().cloned());
    }
    // `createIdentity` adds the `roleIds` (else the user's direct realm role mappings) to the token before
    // `KeycloakIdentity` reads its attributes; a token without roles has an empty `realm_access`.
    let extra: Vec<String> = if role_ids.is_empty() {
        user.role_ids
            .iter()
            .filter_map(|id| target.roles.get(id))
            .filter(|r| r.client.is_none())
            .map(|r| r.name.clone())
            .collect()
    } else {
        role_ids.clone()
    };
    let token = with_realm_roles(&token, &extra);
    let mut claims_json: Value = serde_json::from_str(&token).unwrap_or(Value::Null);
    if let Some(o) = claims_json.as_object_mut() {
        o.entry("realm_access").or_insert_with(|| json!({}));
    }
    // `KeycloakIdentity.getAttributes`: the token's claims, as lists, plus the roles (`kc.realm.roles`,
    // `kc.client.<clientId>.roles`).
    let roles_of = |v: &Value| -> Vec<String> {
        v["roles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str().map(str::to_owned))
            .collect()
    };
    script_request.claims.push((
        "kc.realm.roles".into(),
        roles_of(&claims_json["realm_access"]),
    ));
    for (c, access) in claims_json["resource_access"]
        .as_object()
        .into_iter()
        .flatten()
    {
        script_request
            .claims
            .push((format!("kc.client.{c}.roles"), roles_of(access)));
    }
    for (name, value) in claims_json.as_object().into_iter().flatten() {
        let values: Vec<String> = match value {
            Value::String(s) => vec![s.clone()],
            Value::Bool(b) => vec![b.to_string()],
            Value::Number(n) => vec![n.to_string()],
            Value::Array(a) => a
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
            // A JSON object claim is kept as its JSON text, for the regex policy's claim paths.
            Value::Object(_) => vec![value.to_string()],
            _ => continue,
        };
        script_request.claims.push((name.clone(), values));
    }
    let mut queue: Vec<String> = user.role_ids.clone();
    for g in &user.groups {
        match crate::stack::debug_boxed(|| crate::users::group_role_ids_with_parents(g)).await {
            Ok(ids) => queue.extend(ids),
            Err(e) => return server_error(&e),
        }
    }
    while let Some(id) = queue.pop() {
        if subject.effective_roles.insert(id.clone())
            && let Some(r) = target.roles.get(&id)
        {
            queue.extend(r.composites.iter().cloned());
        }
    }
    // `createPermissions`.
    let mut perms: Vec<Perm> = Vec::new();
    let resolve = |r: &Resource, given: &[String]| -> Vec<String> {
        if given.is_empty() {
            r.scopes.clone()
        } else {
            r.scopes
                .iter()
                .filter(|s| given.contains(s))
                .cloned()
                .collect()
        }
    };
    for rep in &requested {
        let mut given: Vec<String> = Vec::new();
        for sc in rep["scopes"].as_array().into_iter().flatten() {
            // `ScopeRepresentation(String name)` is also the delegating creator of a bare string.
            if let Some(n) = sc["name"].as_str().or_else(|| sc.as_str())
                && !given.iter().any(|g| g == n)
            {
                given.push(n.to_owned());
            }
        }
        let permission = |r: &Resource| Perm {
            scopes: resolve(r, &given),
            resource: Some(r.clone()),
        };
        // `ResourceRepresentation.id` is `_id` on the wire.
        if let Some(id) = rep["_id"].as_str() {
            if let Some(r) = snapshot.resource(id) {
                perms.push(permission(r));
            }
            continue;
        }
        if let Some(name) = rep["name"].as_str() {
            if let Some(r) = snapshot.resource_by_name(name) {
                perms.push(permission(r));
                continue;
            }
        } else if let Some(ty) = rep["type"].as_str() {
            for r in snapshot
                .resources
                .iter()
                .filter(|r| snapshot.resource_types.get(&r.id).is_some_and(|t| t == ty))
            {
                perms.push(permission(r));
            }
            continue;
        }
        if given.is_empty() {
            continue;
        }
        // `scopeStore.findByName` answers null for an unknown name, and `findByScopes` dereferences it.
        if given.iter().any(|g| !snapshot.scope_ids.contains_key(g)) {
            return failed(
                "java.lang.NullPointerException: Cannot invoke \"org.keycloak.authorization.model.Scope.getId()\" because \"scope\" is null",
            );
        }
        let with: Vec<&Resource> = snapshot
            .resources
            .iter()
            .filter(|r| r.scopes.iter().any(|s| given.contains(s)))
            .collect();
        if with.is_empty() {
            perms.extend(given.iter().map(|s| Perm {
                resource: None,
                scopes: vec![s.clone()],
            }));
        }
        perms.extend(with.into_iter().map(permission));
    }
    if perms.is_empty() {
        // `Permissions.all`: the resources the server owns, then the ones the user owns.
        for owner in [snapshot.server.as_str(), user.id.as_str()] {
            perms.extend(
                snapshot
                    .resources
                    .iter()
                    .filter(|r| r.owner == owner)
                    .map(|r| Perm {
                        scopes: r.scopes.clone(),
                        resource: Some(r.clone()),
                    }),
            );
        }
    }
    let ev = Evaluator {
        snapshot: &snapshot,
        realm: target,
        subject: &subject,
    };
    let mut evaluated = Vec::new();
    for perm in perms {
        // Same thread as `evaluate` and `take_script_failure`: no await between the three.
        crate::authz::evaluation::set_script_request(script_request.clone());
        let outcome = ev.evaluate_generic(&perm);
        if let Some(failure) = crate::authz::evaluation::take_script_failure() {
            return failed(&failure);
        }
        evaluated.push((perm, outcome));
    }
    let built = generic::build_response(&ev, &evaluated);
    // `rpt`: the evaluated token, issued for the resource server, carrying the granted permissions.
    let given_claims: Vec<(String, Vec<String>)> = rep["context"]["attributes"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| {
            let text = v.as_str()?;
            Some((k.clone(), text.split(',').map(str::to_owned).collect()))
        })
        .collect();
    let authorization = generic::authorization_json(&built.permissions, &given_claims);
    let rs_client = target.client_by_id(cx.rs()).unwrap_or(cx.client);
    let rpt = rpt_json(&token, &rs_client.client_id, &authorization, &[]);
    let body = format!("{{{},\"rpt\":{rpt}}}", built.members);
    super::entity_with(Some(target), body, false)
}

/// `createIdentity`: the request's `roleIds` (else the user's direct realm role mappings) join the token's realm roles.
fn with_realm_roles(token: &str, extra_roles: &[String]) -> String {
    let mut json = token.to_owned();
    if !extra_roles.is_empty() {
        // The request's `roleIds` join the token's realm roles (a set: sorted here).
        let mut roles: std::collections::BTreeSet<String> = serde_json::from_str::<Value>(token)
            .ok()
            .and_then(|t| t["realm_access"]["roles"].as_array().cloned())
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str().map(str::to_owned))
            .collect();
        roles.extend(extra_roles.iter().cloned());
        let names: Vec<String> = roles.iter().map(|r| json_string(r)).collect();
        let access = format!(r#""realm_access":{{"roles":[{}]}}"#, names.join(","));
        match json.find(r#""realm_access":"#) {
            Some(start) => {
                if let Some(len) = json[start..].find('}') {
                    json.replace_range(start..start + len + 1, &access);
                }
            }
            None => {
                let at = json
                    .find(r#","resource_access":"#)
                    .or_else(|| json.find(r#","cnf":"#))
                    .or_else(|| json.find(r#","scope":"#))
                    .unwrap_or(json.len() - 1);
                json.insert_str(at, &format!(",{access}"));
            }
        }
    }
    json
}

/// The evaluated token as `PolicyEvaluationResponse.rpt`: no `iss` (the token is built without a request URI), the
/// resource server's client id as the audience (after `jti`), and the `authorization` claim before `scope`.
fn rpt_json(token: &str, audience: &str, authorization: &str, extra_roles: &[String]) -> String {
    let mut json = with_realm_roles(token, extra_roles);
    if let Some(start) = json.find(r#""iss":""#) {
        let value = start + r#""iss":""#.len();
        if let Some(len) = json[value..].find('"') {
            let mut end = value + len + 1;
            if json[end..].starts_with(',') {
                end += 1;
            }
            json.replace_range(start..end, "");
        }
    }
    if !json.contains(r#""aud":"#) {
        let member = format!(r#""aud":{},"#, json_string(audience));
        match json.find(r#""sub":"#) {
            Some(at) => json.insert_str(at, &member),
            None => json.insert_str(1, &member),
        }
    }
    // `createIdentity` gives a token without roles an empty `realm_access`.
    let before_authorization = |json: &str| {
        json.find(r#","cnf":"#)
            .or_else(|| json.find(r#","scope":"#))
            .unwrap_or(json.len() - 1)
    };
    if !json.contains(r#""realm_access":"#) {
        let at = json
            .find(r#","resource_access":"#)
            .unwrap_or_else(|| before_authorization(&json));
        json.insert_str(at, r#","realm_access":{}"#);
    }
    let member = format!(r#""authorization":{authorization}"#);
    match json
        .find(r#","cnf":"#)
        .or_else(|| json.find(r#","scope":"#))
    {
        Some(at) => json.insert_str(at, &format!(",{member}")),
        None => {
            let end = json.len() - 1;
            json.insert_str(end, &format!(",{member}"));
        }
    }
    json
}

fn policy_matches_filters(
    cx: &Ctx,
    id: &str,
    kind: Option<&str>,
    permission: Option<bool>,
) -> bool {
    let st = &cx.st;
    let Some(p) = st.find("resource_server_policy", &[("id", id)]) else {
        return false;
    };
    let q = |k: &str| query_param(cx.request, k).filter(|v| !v.trim().is_empty());
    let t = p.s("type");
    if let Some(k) = kind
        && t != k
    {
        return false;
    }
    if let Some(perm) = permission {
        let is_permission = t == "resource" || t == "scope" || t == "uma";
        if perm != is_permission {
            return false;
        }
    }
    if let Some(i) = q("policyId")
        && i != id
    {
        return false;
    }
    if let Some(n) = q("name")
        && !contains_ignore_case(p.s("name"), &n)
    {
        return false;
    }
    if let Some(ty) = q("type")
        && !contains_ignore_case(t, &ty)
    {
        return false;
    }
    // `JPAPolicyStore.find`: without an owner filter, user-owned policies are left out.
    match q("owner") {
        Some(o) if p.o("owner") != Some(o.as_str()) => return false,
        None if p.o("owner").is_some() => return false,
        _ => {}
    }
    if let Some(rt) = q("resourceType")
        && !model::policy_config(st, id)
            .iter()
            .any(|(k, v)| k == "defaultResourceType" && *v == rt)
    {
        return false;
    }
    true
}

async fn list_policies(cx: &Ctx<'_>, kind: Option<&str>, permission: bool) -> Response {
    let target = cx.target;
    if let Err(r) = cx.view() {
        return r;
    }
    let st = &cx.st;
    let rs = cx.rs();
    let q = |k: &str| query_param(cx.request, k).filter(|v| !v.trim().is_empty());
    let permission_filter = if permission {
        Some(true)
    } else {
        query_param(cx.request, "permission").map(|p| p.eq_ignore_ascii_case("true"))
    };
    // `resource` / `scope` filters: by id, else the first by name; nothing found answers 204.
    let resource = match q("resource") {
        Some(r) => match st
            .find(
                "resource_server_resource",
                &[("resource_server_id", rs), ("id", &r)],
            )
            .or_else(|| {
                st.rows("resource_server_resource").into_iter().find(|x| {
                    x.s("resource_server_id") == rs && contains_ignore_case(x.s("name"), &r)
                })
            }) {
            Some(x) => Some(x.s("id").to_owned()),
            None => return none_found(cx.request, target),
        },
        None => None,
    };
    let scope = match q("scope") {
        Some(s) => match model::scope_id(st, rs, &s, false).or_else(|| {
            st.rows("resource_server_scope")
                .into_iter()
                .find(|x| x.s("resource_server_id") == rs && contains_ignore_case(x.s("name"), &s))
                .map(|x| x.s("id").to_owned())
        }) {
            Some(x) => Some(x),
            None => return none_found(cx.request, target),
        },
        None => None,
    };
    let (first, max) = cx.first_max();
    let all_fields = query_param(cx.request, "fields").as_deref() == Some("*");
    let ordered =
        match crate::stack::debug_boxed(|| by_name(st, "resource_server_policy", rs)).await {
            Ok(o) => o,
            Err(e) => return server_error(&e),
        };
    let items: Vec<String> = ordered
        .into_iter()
        .filter(|id| policy_matches_filters(cx, id, kind, permission_filter))
        .filter(|id| {
            resource.as_ref().is_none_or(|r| {
                st.rows("resource_policy")
                    .iter()
                    .any(|x| x.s("policy_id") == id && x.s("resource_id") == r)
            })
        })
        .filter(|id| {
            scope.as_ref().is_none_or(|s| {
                st.rows("scope_policy")
                    .iter()
                    .any(|x| x.s("policy_id") == id && x.s("scope_id") == s)
            })
        })
        .skip(first)
        .take(max)
        .map(|id| {
            write(&list_rep(
                st,
                rs,
                &id,
                kind.is_some() || permission,
                all_fields,
            ))
        })
        .collect();
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// A listed policy: typed (`permission`, `policy/{type}`) or generic, with `resourcesData`/`scopesData` for
/// `fields=*`.
fn list_rep(st: &Staging, rs: &str, id: &str, typed: bool, all_fields: bool) -> Json {
    let rep = if typed {
        typed_rep(st, id)
    } else {
        generic_rep(st, id)
    };
    if !all_fields {
        return rep;
    }
    let Json::Object(mut m) = rep else {
        return rep;
    };
    let resources: Vec<Json> = st
        .rows("resource_policy")
        .iter()
        .filter(|r| r.s("policy_id") == id)
        .filter_map(|r| model::resource_rep(st, rs, r.s("resource_id"), true).ok())
        .collect();
    let scopes: Vec<Json> = st
        .rows("scope_policy")
        .iter()
        .filter(|r| r.s("policy_id") == id)
        .map(|r| model::scope_rep(st, r.s("scope_id")))
        .collect();
    let at = m.iter().position(|(k, _)| k == "config").unwrap_or(m.len());
    let mut extra = Vec::new();
    if !resources.is_empty() {
        extra.push(("resourcesData".to_owned(), Json::Array(resources)));
    }
    if !scopes.is_empty() {
        extra.push(("scopesData".to_owned(), Json::Array(scopes)));
    }
    for (i, e) in extra.into_iter().enumerate() {
        m.insert(at + i, e);
    }
    Json::Object(m)
}

fn search_policy(cx: &Ctx, kind: Option<&str>, permission: bool) -> Response {
    let target = cx.target;
    if let Err(r) = cx.view() {
        return r;
    }
    let Some(name) = query_param(cx.request, "name") else {
        return empty(cx.request, target, 400);
    };
    match model::policy_by_name(&cx.st, cx.rs(), &name) {
        Some(id) => {
            let all_fields = query_param(cx.request, "fields").as_deref() == Some("*");
            entity(
                Some(target),
                write(&list_rep(
                    &cx.st,
                    cx.rs(),
                    &id,
                    kind.is_some() || permission,
                    all_fields,
                )),
            )
        }
        None => none_found(cx.request, target),
    }
}

/// `POST policy` with a generic `PolicyRepresentation`.
async fn create_generic(mut cx: Ctx<'_>) -> Response {
    let target = cx.target;
    if let Err(r) = cx.manage() {
        return r;
    }
    let rep: Value = match serde_json::from_slice(&cx.request.body) {
        Ok(v) => v,
        Err(_) => return server_error("Failed to deserialize representation"),
    };
    // `checkIfSupportedPolicyType(representation.getType())` of a JSON `null`.
    if rep.is_null() {
        return super::uncaught_null(
            None,
            "org.keycloak.representations.idm.authorization.PolicyRepresentation.getType()",
            "representation",
        );
    }
    // `PolicyRepresentation` has no property `code` (that is `JSPolicyRepresentation`'s) and Jackson refuses what it does
    // not know: `JsonProcessingException`, answered as a JSON that cannot be parsed (oracle).
    if let Some(members) = rep.as_object()
        && members
            .keys()
            .any(|k| !POLICY_REP.properties.iter().any(|(n, _)| n == k))
    {
        return error(
            Some(target),
            500,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
        );
    }
    let kind = text(field(&rep, "type")).unwrap_or_default();
    if cx.schema() && kind == "resource" {
        return error(
            Some(target),
            400,
            r#"{"error":"Policy type not supported by feature admin-fine-grained-authz:v2"}"#,
        );
    }
    let name = text(field(&rep, "name")).unwrap_or_default();
    if model::policy_by_name(&cx.st, cx.rs(), &name).is_some() {
        return conflict(target, &name);
    }
    let rs = cx.client.id.clone();
    let realm = cx.target.id.clone();
    let id = model::insert_policy(
        &mut cx.st,
        &rs,
        text(field(&rep, "id")),
        &kind,
        &name,
        text(field(&rep, "owner")).as_deref(),
    );
    if let Err(e) = model::policy_to_model(&mut cx.st, &realm, &rs, &id, &rep, Mode::Import) {
        return model_error(target, &e);
    }
    // The answer is the request with its id, and the sets `toModel` read from the config.
    let mut members: Vec<(String, Json)> =
        crate::json::parse(std::str::from_utf8(&cx.request.body).unwrap_or("{}"))
            .and_then(|j| j.members().map(<[_]>::to_vec))
            .unwrap_or_default();
    members.retain(|(k, _)| k != "id");
    members.insert(0, ("id".into(), Json::String(id.clone())));
    let config = crate::realm::import::string_map(field(&rep, "config"));
    for (key, prop) in [
        ("resources", "resources"),
        ("scopes", "scopes"),
        ("applyPolicies", "policies"),
    ] {
        if !members.iter().any(|(k, _)| k == prop)
            && let Some(v) = config
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.clone())
            && let Some(j) = crate::json::parse(&v)
        {
            members.push((prop.into(), j));
        }
    }
    let text = serialize(
        &Json::Object(members),
        Shape::Class(&POLICY_REP),
        &|_, _, t| Some(t),
    )
    .unwrap_or_default();
    let ev = cx.event(
        POLICY_EVENT,
        Operation::Create,
        &format!("{}/{id}", cx.path()),
        text.clone(),
    );
    match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
        Ok(()) => created(target, text),
        Err(r) => r,
    }
}

fn ticket_conflict(target: &Realm) -> Response {
    error(
        Some(target),
        409,
        r#"{"error":"conflict","error_description":"Duplicate resource error"}"#,
    )
}

fn conflict(target: &Realm, name: &str) -> Response {
    error(
        Some(target),
        409,
        format!(
            r#"{{"error":{},"error_description":"Conflicting policy"}}"#,
            json_string(&format!("Policy with name [{name}] already exists"))
        ),
    )
}

/// `POST policy/{type}` / `permission/{type}`: the typed representation through the store's create wrapper.
async fn create_typed(mut cx: Ctx<'_>, kind: &str) -> Response {
    let target = cx.target;
    if let Err(r) = cx.manage() {
        return r;
    }
    let mut rep: Value = match serde_json::from_slice(&cx.request.body) {
        Ok(v) => v,
        Err(_) => {
            return server_error(&format!(
                "Failed to deserialize JSON using policy provider for type [{kind}]."
            ));
        }
    };
    // `doCreateRepresentation` of a JSON `null`: `representation.getType()` for `js`, else `setType(type)`.
    if rep.is_null() {
        let method = if kind == "js" {
            "getType()"
        } else {
            "setType(String)"
        };
        return super::uncaught_null(
            None,
            &format!(
                "org.keycloak.representations.idm.authorization.AbstractPolicyRepresentation.{method}"
            ),
            "representation",
        );
    }
    // `doCreateRepresentation`: a `js` representation keeps the type it names (a deployed script policy).
    let deployed = kind == "js" && rep["type"].as_str().is_some_and(|t| t != "js");
    if kind == "js" && !deployed {
        return server_error("Script upload is disabled");
    }
    if !deployed {
        rep["type"] = json!(kind);
    }
    let effective = rep["type"].as_str().unwrap_or(kind).to_owned();
    let kind = effective.as_str();
    let name = text(field(&rep, "name")).unwrap_or_default();
    if model::policy_by_name(&cx.st, cx.rs(), &name).is_some() {
        return conflict(target, &name);
    }
    let (id, resolved) = match create_policy(&mut cx, &rep, kind) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let text = typed_echo(&rep, kind, &id, &resolved, &cx.st);
    let ev = cx.event(
        POLICY_EVENT,
        Operation::Create,
        &format!("{}/{id}", cx.path()),
        text.clone(),
    );
    match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
        Ok(()) => created(target, text),
        Err(r) => r,
    }
}

/// `PolicyResourceService` (generic) / `PolicyTypeResourceService` (typed): one policy.
async fn policy_resource(
    mut cx: Ctx<'_>,
    id: &str,
    tail: &[&str],
    method: &str,
    typed: bool,
) -> Response {
    let target = cx.target;
    let rs = cx.client.id.clone();
    let exists = model::policy_by_id(&cx.st, &rs, id).is_some();
    match (tail, method) {
        ([], "GET") => {
            if let Err(r) = cx.view() {
                return r;
            }
            if !exists {
                return empty(cx.request, target, 404);
            }
            let all_fields = query_param(cx.request, "fields").as_deref() == Some("*");
            entity(
                Some(target),
                write(&list_rep(&cx.st, &rs, id, typed, all_fields)),
            )
        }
        ([], "PUT") => {
            if let Err(r) = cx.manage() {
                return r;
            }
            if !exists {
                return empty(cx.request, target, 404);
            }
            let mut rep: Value = match serde_json::from_slice(&cx.request.body) {
                Ok(v) => v,
                Err(_) => return server_error("Failed to deserialize representation"),
            };
            // A JSON `null`: `representation.setType(type)` (`PolicyTypeResourceService`) or `setId(...)`.
            if rep.is_null() {
                let method = if typed {
                    "setType(String)"
                } else {
                    "setId(String)"
                };
                return super::uncaught_null(
                    None,
                    &format!(
                        "org.keycloak.representations.idm.authorization.AbstractPolicyRepresentation.{method}"
                    ),
                    "representation",
                );
            }
            let kind = cx
                .st
                .find("resource_server_policy", &[("id", id)])
                .map(|p| p.s("type").to_owned())
                .unwrap_or_default();
            if typed {
                rep["type"] = json!(kind);
            }
            rep["id"] = json!(id);
            let realm = cx.target.id.clone();
            let mode = if typed { Mode::Update } else { Mode::Import };
            let schema = cx.schema();
            if let Err(e) =
                model::policy_to_model_in(&mut cx.st, &realm, &rs, id, &rep, mode, schema)
            {
                return model_error(target, &e);
            }
            let text = if typed {
                typed_echo(
                    &rep,
                    &kind,
                    id,
                    &Resolved {
                        policies: rep
                            .get("policies")
                            .map(|_| strings(field(&rep, "policies"))),
                        resources: rep
                            .get("resources")
                            .map(|_| strings(field(&rep, "resources"))),
                        scopes: rep.get("scopes").map(|_| strings(field(&rep, "scopes"))),
                    },
                    &cx.st,
                )
            } else {
                let parsed = Json::Object(
                    crate::json::parse(std::str::from_utf8(&cx.request.body).unwrap_or("{}"))
                        .and_then(|j| j.members().map(<[_]>::to_vec))
                        .unwrap_or_default(),
                );
                let Json::Object(mut members) = parsed else {
                    unreachable!()
                };
                members.retain(|(k, _)| k != "id");
                members.insert(0, ("id".into(), Json::String(id.to_owned())));
                serialize(
                    &Json::Object(members),
                    Shape::Class(&POLICY_REP),
                    &|_, _, t| Some(t),
                )
                .unwrap_or_default()
            };
            let ev = cx.event(POLICY_EVENT, Operation::Update, &cx.path(), text);
            let cx_request = cx.request;
            match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
                Ok(()) => {
                    let mut r = super::no_content_with(cx_request, Some(target), true);
                    r.status = 201;
                    r.header("content-length", "0")
                }
                Err(r) => r,
            }
        }
        ([], "DELETE") => {
            if let Err(r) = cx.manage() {
                return r;
            }
            if !exists {
                return empty(cx.request, target, 404);
            }
            let rep = write(&if typed {
                typed_rep(&cx.st, id)
            } else {
                generic_rep(&cx.st, id)
            });
            if cx.schema() {
                crate::authz::admin_permissions::remove_orphan_resources(&mut cx.st, &rs, id);
            }
            if crate::authz::tickets::hold(&cx.st, id) {
                return ticket_conflict(target);
            }
            if cx
                .st
                .find("resource_server_policy", &[("id", id)])
                .is_some_and(|p| p.s("type") == "uma")
            {
                crate::authz::uma_permission::on_remove(&mut cx.st, &rs, id);
            }
            model::delete_policy(&mut cx.st, &rs, id);
            let ev = cx.event(POLICY_EVENT, Operation::Delete, &cx.path(), rep);
            let request = cx.request;
            match crate::stack::debug_boxed(|| cx.commit(Some(ev))).await {
                Ok(()) => super::no_content(request, Some(target)),
                Err(r) => r,
            }
        }
        ([sub @ ("dependentPolicies" | "scopes" | "resources" | "associatedPolicies")], "GET") => {
            if let Err(r) = cx.view() {
                return r;
            }
            if !exists {
                return empty(cx.request, target, 404);
            }
            let st = &cx.st;
            let items: Vec<String> = match *sub {
                "dependentPolicies" => st
                    .rows("associated_policy")
                    .iter()
                    .filter(|r| r.s("associated_policy_id") == id)
                    .map(|r| brief_policy(st, r.s("policy_id"), false))
                    .collect(),
                "associatedPolicies" => st
                    .rows("associated_policy")
                    .iter()
                    .filter(|r| r.s("policy_id") == id)
                    .map(|r| brief_policy(st, r.s("associated_policy_id"), true))
                    .collect(),
                "scopes" => st
                    .rows("scope_policy")
                    .iter()
                    .filter(|r| r.s("policy_id") == id)
                    .filter_map(|r| st.find("resource_server_scope", &[("id", r.s("scope_id"))]))
                    .map(|s| {
                        format!(
                            r#"{{"id":{},"name":{}}}"#,
                            json_string(s.s("id")),
                            json_string(s.s("name"))
                        )
                    })
                    .collect(),
                _ => st
                    .rows("resource_policy")
                    .iter()
                    .filter(|r| r.s("policy_id") == id)
                    .filter_map(|r| {
                        st.find("resource_server_resource", &[("id", r.s("resource_id"))])
                    })
                    .map(|r| {
                        let policy_type = model::policy_config(st, id)
                            .into_iter()
                            .find(|(k, _)| k == "defaultResourceType")
                            .map(|(_, v)| v);
                        let display = crate::authz::admin_permissions::resource_display_name(
                            st,
                            &cx.target.id,
                            policy_type.as_deref(),
                            r.s("name"),
                            r.o("display_name"),
                            cx.schema(),
                        );
                        let display = display
                            .map(|d| format!(",\"displayName\":{}", json_string(&d)))
                            .unwrap_or_default();
                        format!(
                            r#"{{"name":{}{display},"_id":{}}}"#,
                            json_string(r.s("name")),
                            json_string(r.s("id"))
                        )
                    })
                    .collect(),
            };
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        ([], "POST") => not_allowed(target),
        // `policy/{id}/{sub}`: a POST finds the id's resource and a sub-path it has no POST method for. A deployed
        // script type's id (`script-scripts/default-policy.js`) is such a pair: its creation is the generic endpoint's
        // (the oracle answers 405 whatever the id).
        ([_, ..], "POST") => not_allowed(target),
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::scripts::{self, Kind};

    #[test]
    fn policy_providers_add_the_deployed_script_policies() {
        // The oracle with the old suite's providers-deployment JAR:
        // 45 providers, the 35 script policies named by their descriptor name, else their file name.
        let deployed = scripts::load(&scripts::tests::testsuite_deployment_jar()).unwrap();
        let body = policy_providers(deployed.iter().filter(|s| s.kind == Kind::Policy), false);
        let items: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(items.len(), 45);
        for oracle in [
            r#"{"type":"script-scripts/always-deny-policy.js","name":"Deny Policy","group":"Rule Based"}"#,
            concat!(
                r#"{"type":"script-scripts/resource-visibility-attribute-policy.js","#,
                r#""name":"scripts/resource-visibility-attribute-policy.js","group":"Rule Based"}"#
            ),
            r#"{"type":"role","name":"Role","group":"Identity Based"}"#,
        ] {
            assert!(body.contains(oracle), "{oracle}");
        }
        assert_eq!(
            policy_providers(std::iter::empty(), false)
                .matches("\"type\"")
                .count(),
            10
        );
        let with_testsuite = policy_providers(std::iter::empty(), true);
        assert_eq!(with_testsuite.matches("\"type\"").count(), 11);
        assert!(with_testsuite.contains(r#"{"type":"test","name":"Test","group":"Test Suite"}"#));
    }
}

#[cfg(test)]
mod rpt_tests {
    use super::rpt_json;

    #[test]
    fn the_rpt_drops_the_issuer_and_gains_the_audience_roles_and_authorization() {
        let token = r#"{"exp":1,"iat":1,"jti":"j","iss":"http://h/realms/r","sub":"s","typ":"Bearer","azp":"rs","acr":"1","scope":"email","email_verified":false}"#;
        assert_eq!(
            rpt_json(token, "rs", r#"{"permissions":[]}"#, &[]),
            r#"{"exp":1,"iat":1,"jti":"j","aud":"rs","sub":"s","typ":"Bearer","azp":"rs","acr":"1","realm_access":{},"authorization":{"permissions":[]},"scope":"email","email_verified":false}"#
        );
        let roles = r#"{"exp":1,"iss":"x","sub":"s","realm_access":{"roles":["a"]},"resource_access":{"c":{"roles":["b"]}},"scope":"openid"}"#;
        assert_eq!(
            rpt_json(roles, "rs", "{}", &["c".to_owned()]),
            r#"{"exp":1,"aud":"rs","sub":"s","realm_access":{"roles":["a","c"]},"resource_access":{"c":{"roles":["b"]}},"authorization":{},"scope":"openid"}"#
        );
    }
}
