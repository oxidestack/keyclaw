//! `AuthorizationTokenService.authorize` without a permission ticket: the requested permissions
//! (`KeycloakAuthorizationRequest.addPermissions`, `createPermissions`), `Permissions.all` when none is named, their
//! evaluation over the resource server's policies ([`super::evaluation::generic`]) collected as
//! `DecisionPermissionCollector` does, and `isGranted`. The token endpoint's grant (`PermissionGrantType`) builds the
//! identity and issues the answer.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::RowExt;
use super::evaluation::{Evaluator, Perm, Resource, ScriptRequest, Snapshot, Subject};
use crate::realm::Realm;
use crate::realm::rows::Staging;

/// A `CorsErrorResponseException` of the grant: status, OAuth error and description (the event's error is
/// `invalid_request` unless named).
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub status: u16,
    pub error: &'static str,
    pub description: String,
    /// The `Errors.*` the event records.
    pub event_error: &'static str,
}

impl Failure {
    fn bad(error: &'static str, description: String) -> Failure {
        Failure {
            status: 400,
            error,
            description,
            event_error: "invalid_request",
        }
    }
}

/// One `Permission` of the request's `PermissionTicketToken`: a resource id (or name, or `resource-type:` form) and
/// scope names, in the order given.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Requested {
    /// `Permission.getResourceId()`: `None` for a blank id.
    pub resource: Option<String>,
    pub scopes: Vec<String>,
}

/// A granted `Permission` (`rsid`, `rsname`, `scopes`, `claims`).
#[derive(Debug, Clone, PartialEq)]
pub struct Granted {
    pub resource_id: Option<String>,
    pub resource_name: Option<String>,
    pub scopes: Vec<String>,
    pub claims: Option<serde_json::Map<String, Value>>,
}

impl Granted {
    /// `Permission.equals(that)` (`this` is the receiver): the same resource id, then both without scopes or a shared
    /// scope.
    pub fn java_equals(
        this: (&Option<String>, &[String]),
        that: (&Option<String>, &[String]),
    ) -> bool {
        match this.0 {
            Some(id) => {
                if that.0.as_deref() != Some(id.as_str()) {
                    return false;
                }
                if this.1.is_empty() && that.1.is_empty() {
                    return true;
                }
            }
            None => {
                if that.0.is_some() {
                    return false;
                }
            }
        }
        that.1.iter().any(|s| this.1.contains(s))
    }

    /// The `Permission` JSON: `scopes` and `claims` when not empty, then `rsid` and `rsname` when set.
    pub fn to_json(&self) -> String {
        let mut members = Vec::new();
        if !self.scopes.is_empty() {
            let scopes: Vec<String> = self
                .scopes
                .iter()
                .map(|s| crate::json::json_string(s))
                .collect();
            members.push(format!(r#""scopes":[{}]"#, scopes.join(",")));
        }
        if let Some(c) = self.claims.as_ref().filter(|c| !c.is_empty()) {
            members.push(format!(r#""claims":{}"#, Value::Object(c.clone())));
        }
        if let Some(id) = &self.resource_id {
            members.push(format!(r#""rsid":{}"#, crate::json::json_string(id)));
        }
        if let Some(name) = &self.resource_name {
            members.push(format!(r#""rsname":{}"#, crate::json::json_string(name)));
        }
        format!("{{{}}}", members.join(","))
    }
}

/// The `authorization` claim: `{"permissions":[...]}`.
pub fn authorization_json(granted: &[Granted]) -> String {
    let items: Vec<String> = granted.iter().map(Granted::to_json).collect();
    format!(r#"{{"permissions":[{}]}}"#, items.join(","))
}

/// A previous RPT's `authorization.permissions` (`rsid`, `scopes`, `claims`).
pub fn token_permissions(authorization: &Value) -> Vec<Granted> {
    authorization["permissions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| Granted {
            resource_id: p["rsid"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned),
            resource_name: p["rsname"].as_str().map(str::to_owned),
            scopes: p["scopes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(str::to_owned))
                .collect(),
            claims: p["claims"].as_object().cloned(),
        })
        .collect()
}

/// Java's `String.split` on one literal character: trailing empty strings dropped (all empty gives none).
fn java_split(s: &str, sep: char) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split(sep).collect();
    if s.is_empty() {
        return parts;
    }
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

/// `AuthorizationRequest.addPermission(resourceId, scopes...)`: a named resource's entry collects its scopes.
fn add_requested(list: &mut Vec<Requested>, resource: &str, scopes: &[&str]) {
    let resource = (!resource.trim().is_empty()).then(|| resource.to_owned());
    let at = match &resource {
        Some(r) => list
            .iter()
            .position(|p| p.resource.as_deref() == Some(r.as_str())),
        None => None,
    };
    let entry = match at {
        Some(i) => &mut list[i],
        None => {
            list.push(Requested {
                resource,
                scopes: Vec::new(),
            });
            list.last_mut().unwrap()
        }
    };
    for s in scopes {
        if !entry.scopes.iter().any(|x| x == s) {
            entry.scopes.push((*s).to_owned());
        }
    }
}

/// `addPermissionsById`: `RESOURCE#SCOPE1,SCOPE2`.
pub fn requested_by_id(permissions: &[String]) -> Vec<Requested> {
    let mut list = Vec::new();
    for p in permissions {
        let parts = java_split(p, '#');
        let resource = parts.first().copied().unwrap_or_default();
        if parts.len() <= 1 {
            add_requested(&mut list, resource, &[]);
        } else {
            add_requested(&mut list, resource, &java_split(parts[1], ','));
        }
    }
    list
}

/// The resource server's rows the grant reads: the snapshot and the staged rows (uris, tickets, owners).
pub struct Server {
    pub snapshot: Snapshot,
    pub st: Staging,
}

impl Server {
    pub async fn load(realm: &Realm, client: &str) -> Result<Server, String> {
        let tables = super::stored::import_rows(&realm.id, client).await?;
        let snapshot = Snapshot::from_tables(client, &tables);
        Ok(Server {
            snapshot,
            st: Staging::stored(tables),
        })
    }

    /// `ResourceStore.find(server, {URI: uri}, -1, max)`: by exact URI, ordered by name.
    fn by_uri(&self, uri: &str, max: Option<i64>) -> Vec<String> {
        let mut found: Vec<&Resource> = self
            .snapshot
            .resources
            .iter()
            .filter(|r| {
                self.st
                    .rows("resource_uris")
                    .iter()
                    .any(|x| x.s("resource_id") == r.id && x.s("value") == uri)
            })
            .collect();
        found.sort_by(|a, b| a.name.cmp(&b.name));
        let mut ids: Vec<String> = found.into_iter().map(|r| r.id.clone()).collect();
        if let Some(m) = max.filter(|m| *m > -1) {
            ids.truncate(m as usize);
        }
        ids
    }

    /// `getResourceListByUri`: exact, then (`matchingUri`) the best `PathMatcher` match among the server's own
    /// resources with URIs; `None` when nothing matches.
    fn resources_by_uri(&self, uri: &str, matching: bool, max: Option<i64>) -> Option<Vec<String>> {
        let exact = self.by_uri(uri, max);
        if !matching || !exact.is_empty() {
            return Some(exact);
        }
        let mut entries: Vec<(String, String)> = Vec::new();
        for r in &self.snapshot.resources {
            if r.owner != self.snapshot.server {
                continue;
            }
            for u in self
                .st
                .rows("resource_uris")
                .iter()
                .filter(|x| x.s("resource_id") == r.id)
            {
                entries.push((u.s("value").to_owned(), r.id.clone()));
            }
        }
        super::path_matcher::matches(&entries, uri).map(|id| vec![id.clone()])
    }

    /// `KeycloakAuthorizationRequest.addPermissions`: `RESOURCE#SCOPE1,SCOPE2` by id (or name), or by URI.
    pub fn requested(
        &self,
        permissions: &[String],
        format: Option<&str>,
        matching_uri: bool,
        max: Option<i64>,
    ) -> Result<Vec<Requested>, Failure> {
        let mut list = Vec::new();
        match format.unwrap_or("id") {
            "id" => list = requested_by_id(permissions),
            "uri" => {
                for p in permissions {
                    let parts = java_split(p, '#');
                    let uri = parts.first().copied().unwrap_or_default();
                    let scopes = if parts.len() <= 1 {
                        if uri.is_empty() {
                            return Err(Failure::bad(
                                "invalid_request",
                                "You must provide the uri".into(),
                            ));
                        }
                        Vec::new()
                    } else {
                        let scopes = java_split(parts[1], ',');
                        if uri.is_empty() {
                            add_requested(&mut list, "", &scopes);
                            // `addPermissionsByUri` returns after a scope-only permission.
                            return Ok(list);
                        }
                        scopes
                    };
                    let resources = self
                        .resources_by_uri(uri, matching_uri, max)
                        .unwrap_or_default();
                    if resources.is_empty() {
                        return Err(Failure::bad(
                            "invalid_resource",
                            format!("Resource with uri [{uri}] does not exist."),
                        ));
                    }
                    for r in resources {
                        add_requested(&mut list, &r, &scopes);
                    }
                }
            }
            _ => {}
        }
        Ok(list)
    }

    /// `ResourceStore.findByName(server, name, owner)`.
    fn by_name(&self, name: &str, owner: &str) -> Option<&Resource> {
        self.snapshot
            .resources
            .iter()
            .find(|r| r.name == name && r.owner == owner)
    }

    /// `populateTypedScopes`: a typed resource another owner holds also has the scopes of the server's resource of
    /// the same type.
    fn typed_scopes(&self, resource: &Resource) -> Vec<String> {
        let mut scopes = resource.scopes.clone();
        if resource.owner != self.snapshot.server
            && let Some(ty) = self.snapshot.resource_types.get(&resource.id)
        {
            for typed in self.snapshot.resources.iter().filter(|r| {
                r.owner == self.snapshot.server
                    && self.snapshot.resource_types.get(&r.id) == Some(ty)
            }) {
                for s in &typed.scopes {
                    if !scopes.contains(s) {
                        scopes.push(s.clone());
                    }
                }
            }
        }
        scopes
    }

    /// `Permissions.resolveScopes`.
    fn resolve_scopes(&self, resource: &Resource, requested: &[String]) -> Vec<String> {
        let scopes = self.typed_scopes(resource);
        if requested.is_empty() {
            return scopes;
        }
        scopes
            .into_iter()
            .filter(|s| requested.contains(s))
            .collect()
    }

    /// Granted permission tickets of `requester` on the resource named `name`: (resource id, scope name).
    fn granted_tickets(
        &self,
        name: Option<&str>,
        requester: &str,
    ) -> Vec<(String, Option<String>)> {
        let scope_names: HashMap<&str, &str> = self
            .snapshot
            .scope_ids
            .iter()
            .map(|(n, id)| (id.as_str(), n.as_str()))
            .collect();
        let filter = super::tickets::Filter {
            requester: Some(requester.to_owned()),
            resource_name: name.map(str::to_owned),
            granted: Some(true),
            ..Default::default()
        };
        super::tickets::find(&self.st, Some(&self.snapshot.server), &filter, -1, -1)
            .into_iter()
            .filter_map(|id| {
                let row = self
                    .st
                    .find("resource_server_perm_ticket", &[("id", &id)])?;
                Some((
                    row.s("resource_id").to_owned(),
                    row.o("scope_id")
                        .and_then(|s| scope_names.get(s))
                        .map(|s| (*s).to_owned()),
                ))
            })
            .collect()
    }
}

/// A `ResourcePermission` to evaluate, `granted` when a permission ticket already grants it.
#[derive(Debug, Clone)]
struct ToEvaluate {
    perm: Perm,
    granted: bool,
    claims: Option<serde_json::Map<String, Value>>,
}

/// The entitlement request as `authorize` reads it.
pub struct Request {
    pub requested: Vec<Requested>,
    /// The permissions come from a permission ticket (`request.getTicket() != null`).
    pub ticket: bool,
    /// The `scope` parameter.
    pub scope: Option<String>,
    /// `response_permissions_limit`.
    pub limit: Option<i64>,
    /// `response_include_resource_name` (default true).
    pub include_resource_name: bool,
    /// The pushed claims (`request.getClaims()`).
    pub claims: Option<serde_json::Map<String, Value>>,
    /// The previous RPT: active or not, and its permissions.
    pub rpt: Option<(bool, Vec<Granted>)>,
}

/// The identity the grant evaluates for (`KeycloakIdentity`).
pub struct Identity {
    /// `getId()`: the resource server's client id for its own service account, else the user's id.
    pub id: String,
    pub resource_server: bool,
    pub subject: Subject,
    pub script: ScriptRequest,
}

/// `KeycloakIdentity` of an access token's claims: the attributes (claims as lists, roles), the user's groups and
/// effective roles, and whether it is the resource server `server` (a client id) itself.
pub async fn identity(
    realm: &Realm,
    claims: &Value,
    user: &crate::users::User,
    server_client: Option<&crate::realm::model::Client>,
) -> Result<Identity, String> {
    let mut subject = Subject {
        id: user.id.clone(),
        client_id: claims["azp"].as_str().map(str::to_owned),
        groups: user.groups.iter().map(|g| g.id.clone()).collect(),
        ..Default::default()
    };
    let roles_of = |v: &Value| -> Vec<String> {
        v["roles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str().map(str::to_owned))
            .collect()
    };
    let mut script = ScriptRequest::default();
    for (name, value) in claims.as_object().into_iter().flatten() {
        let values: Vec<String> = match value {
            Value::Array(a) => a
                .iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    Value::Null => "null".to_owned(),
                    Value::Object(_) | Value::Array(_) => String::new(),
                    other => other.to_string(),
                })
                .collect(),
            Value::Object(_) => vec![value.to_string()],
            Value::String(s) if s.is_empty() => continue,
            Value::String(s) => vec![s.clone()],
            Value::Null => continue,
            other => vec![other.to_string()],
        };
        if !values.is_empty() {
            script.claims.push((name.clone(), values));
        }
    }
    if claims["realm_access"].is_object() {
        let roles = roles_of(&claims["realm_access"]);
        subject.realm_roles.extend(roles.iter().cloned());
        script.claims.push(("kc.realm.roles".into(), roles));
    }
    for (c, access) in claims["resource_access"].as_object().into_iter().flatten() {
        let roles = roles_of(access);
        subject
            .client_roles
            .entry(c.clone())
            .or_default()
            .extend(roles.iter().cloned());
        script.claims.push((format!("kc.client.{c}.roles"), roles));
    }
    let mut queue: Vec<String> = user.role_ids.clone();
    for g in &user.groups {
        queue.extend(crate::users::group_role_ids_with_parents(g).await?);
    }
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(id) = queue.pop() {
        if seen.insert(id.clone())
            && let Some(r) = realm.roles.get(&id)
        {
            queue.extend(r.composites.iter().cloned());
        }
    }
    subject.effective_roles = seen;
    let resource_server = match server_client.filter(|c| c.service_accounts_enabled) {
        Some(c) => crate::users::service_account(&realm.id, &c.id)
            .await?
            .is_some_and(|sa| sa.id == user.id),
        None => false,
    };
    let id = match (resource_server, server_client) {
        (true, Some(c)) => c.id.clone(),
        _ => user.id.clone(),
    };
    Ok(Identity {
        id,
        resource_server,
        subject,
        script,
    })
}

/// Pushed claims as context attributes (`DefaultEvaluationContext.getAttributes`).
fn claim_attributes(claims: &serde_json::Map<String, Value>) -> Vec<(String, Vec<String>)> {
    claims
        .iter()
        .map(|(k, v)| {
            let values = match v {
                Value::Array(a) => a
                    .iter()
                    .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_owned))
                    .collect(),
                Value::String(s) => vec![s.clone()],
                other => vec![other.to_string()],
            };
            (k.clone(), values)
        })
        .collect()
}

/// `authorize` from the permission ticket on: the permissions to evaluate, their evaluation and `isGranted`.
/// `Ok(granted)` lists the granted permissions when the request is granted, `Ok(empty)` when it is not.
pub fn authorize(
    server: &Server,
    realm: &Realm,
    identity: &Identity,
    request: &mut Request,
) -> Result<Vec<Granted>, Failure> {
    let mut script = identity.script.clone();
    if let Some(c) = &request.claims {
        script.given = claim_attributes(c);
    }
    let to_evaluate = if !request.ticket && request.requested.is_empty() && request.rpt.is_none() {
        all(server, identity, request)
    } else {
        create_permissions(server, identity, request)?
    };
    let ev = Evaluator {
        snapshot: &server.snapshot,
        realm,
        subject: &identity.subject,
    };
    let mut granted: Vec<Granted> = Vec::new();
    for t in to_evaluate {
        super::evaluation::set_script_request(script.clone());
        let mut script_claims: Vec<(String, String)> = Vec::new();
        let scopes = if t.granted || server.snapshot.enforcement == 2 {
            // `grantAndComplete`, then the collector's PERMIT path.
            let has_scopes = t
                .perm
                .resource
                .as_ref()
                .is_some_and(|r| !r.scopes.is_empty());
            if t.perm.scopes.is_empty() && has_scopes {
                None
            } else {
                Some(t.perm.scopes.clone())
            }
        } else {
            let outcome = ev.evaluate_generic(&t.perm);
            script_claims = outcome.claims;
            outcome.granted
        };
        if let Some(failure) = super::evaluation::take_script_failure() {
            return Err(Failure {
                status: 500,
                error: "server_error",
                description: "Unexpected error while evaluating permissions".into(),
                event_error: "",
            }
            .with_cause(failure));
        }
        let Some(scopes) = scopes else { continue };
        let claims = with_script_claims(t.claims.clone(), script_claims);
        let permission = match &t.perm.resource {
            Some(r) => Granted {
                resource_id: Some(r.id.clone()),
                resource_name: request.include_resource_name.then(|| r.name.clone()),
                scopes,
                claims: claims.clone(),
            },
            None if !scopes.is_empty() => Granted {
                resource_id: None,
                resource_name: None,
                scopes,
                claims,
            },
            None => continue,
        };
        // `DecisionPermissionCollector.permissions` is a `LinkedHashSet`: `hashCode` is the resource id's.
        let duplicate = granted.iter().any(|g| {
            g.resource_id == permission.resource_id
                && Granted::java_equals(
                    (&permission.resource_id, &permission.scopes),
                    (&g.resource_id, &g.scopes),
                )
        });
        if !duplicate {
            granted.push(permission);
        }
    }
    // `isGranted`.
    if request.rpt.is_some()
        && !request.requested.is_empty()
        && request.requested.iter().any(|r| {
            !granted.iter().any(|g| {
                g.resource_id == r.resource
                    && Granted::java_equals((&r.resource, &r.scopes), (&g.resource_id, &g.scopes))
            })
        })
    {
        return Ok(Vec::new());
    }
    Ok(granted)
}

/// The permission's claims once the scripts ran: `ResourcePermission.addClaim` adds each value to the claim's set.
fn with_script_claims(
    claims: Option<serde_json::Map<String, Value>>,
    added: Vec<(String, String)>,
) -> Option<serde_json::Map<String, Value>> {
    if added.is_empty() {
        return claims;
    }
    let mut map = claims.unwrap_or_default();
    for (name, value) in added {
        let slot = map.entry(name).or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(values) = slot {
            let value = Value::String(value);
            if !values.contains(&value) {
                values.push(value);
            }
        }
    }
    Some(map)
}

impl Failure {
    fn with_cause(self, cause: String) -> Failure {
        crate::logging::log(&crate::logging::Record {
            level: crate::logging::Level::Error,
            category: "org.keycloak.authorization.authorization.AuthorizationTokenService",
            logger_class: "org.jboss.logging.Logger",
            thread: "executor-thread-1",
            thread_id: 1,
            message: &format!("Unexpected error while evaluating permissions: {cause}"),
        });
        self
    }
}

/// `Permissions.all`: the server's resources, then the identity's own, then those permission tickets grant it.
fn all(server: &Server, identity: &Identity, request: &Request) -> Vec<ToEvaluate> {
    let snap = &server.snapshot;
    let mut limit = request.limit.unwrap_or(i64::MAX);
    let mut out = Vec::new();
    let mut owners = vec![snap.server.as_str()];
    if snap.server != identity.id {
        owners.push(identity.id.as_str());
    }
    for owner in owners {
        for r in snap.resources.iter().filter(|r| r.owner == owner) {
            limit -= 1;
            if limit >= 0 {
                out.push(ToEvaluate {
                    perm: Perm {
                        scopes: server.resolve_scopes(r, &r.scopes),
                        resource: Some(r.clone()),
                    },
                    granted: false,
                    claims: request.claims.clone(),
                });
            }
        }
    }
    let mut by_resource: Vec<ToEvaluate> = Vec::new();
    for (resource, scope) in server.granted_tickets(None, &identity.id) {
        if limit < 0 {
            break;
        }
        let at = by_resource
            .iter()
            .position(|t| t.perm.resource.as_ref().is_some_and(|r| r.id == resource));
        let i = match at {
            Some(i) => i,
            None => {
                let Some(r) = snap.resource(&resource) else {
                    continue;
                };
                limit -= 1;
                by_resource.push(ToEvaluate {
                    perm: Perm {
                        resource: Some(r.clone()),
                        scopes: Vec::new(),
                    },
                    granted: true,
                    claims: request.claims.clone(),
                });
                by_resource.len() - 1
            }
        };
        // `ResourcePermission.addScope`: only a scope the resource has.
        let has = |s: &String| {
            by_resource[i]
                .perm
                .resource
                .as_ref()
                .is_none_or(|r| r.scopes.contains(s))
        };
        if let Some(s) = scope
            && has(&s)
            && !by_resource[i].perm.scopes.contains(&s)
        {
            by_resource[i].perm.scopes.push(s);
        }
    }
    out.extend(by_resource);
    out
}

/// `createPermissions`: each requested permission resolved to resources (or scope-only permissions), then the
/// previous RPT's permissions.
fn create_permissions(
    server: &Server,
    identity: &Identity,
    request: &mut Request,
) -> Result<Vec<ToEvaluate>, Failure> {
    let snap = &server.snapshot;
    let mut out: Vec<(String, ToEvaluate)> = Vec::new();
    let mut limit: Option<i64> = request.limit;
    let claims = request.claims.clone();
    let exhausted = |limit: &Option<i64>| limit.is_some_and(|l| l <= 0);
    // `addPermission`: a resource's permission once; none when requested scopes resolve to none of its scopes.
    fn add(
        server: &Server,
        out: &mut Vec<(String, ToEvaluate)>,
        limit: &mut Option<i64>,
        requested: &[String],
        resource: &Resource,
        claims: &Option<serde_json::Map<String, Value>>,
    ) -> Option<usize> {
        if let Some(i) = out.iter().position(|(k, _)| *k == resource.id) {
            return Some(i);
        }
        let scopes = server.resolve_scopes(resource, requested);
        if !requested.is_empty() && scopes.is_empty() {
            return None;
        }
        out.push((
            resource.id.clone(),
            ToEvaluate {
                perm: Perm {
                    resource: Some(resource.clone()),
                    scopes,
                },
                granted: false,
                claims: claims.clone(),
            },
        ));
        if let Some(l) = limit {
            *l -= 1;
        }
        Some(out.len() - 1)
    }
    let requested_list = request.requested.clone();
    for (index, permission) in requested_list.iter().enumerate() {
        if exhausted(&limit) {
            break;
        }
        // `resolveRequestedScopes`.
        let mut names: Vec<String> = permission.scopes.clone();
        if let Some(extra) = &request.scope {
            for s in extra.split(' ') {
                if !names.iter().any(|n| n == s) {
                    names.push(s.to_owned());
                }
            }
        }
        let mut scopes: Vec<String> = names
            .iter()
            .filter(|n| snap.scope_ids.contains_key(*n))
            .cloned()
            .collect();
        if !names.is_empty() && scopes.is_empty() {
            return Err(Failure::bad(
                "invalid_scope",
                format!(
                    "One of the given scopes [{}] is invalid",
                    permission.scopes.join(", ")
                ),
            ));
        }
        let Some(resource_id) = permission.resource.clone() else {
            // `resolveScopePermissions`.
            let mut processed = false;
            for r in snap
                .resources
                .iter()
                .filter(|r| r.scopes.iter().any(|s| scopes.contains(s)))
            {
                if exhausted(&limit) {
                    continue;
                }
                match out.iter_mut().find(|(k, _)| *k == r.id) {
                    Some((_, t)) => {
                        for s in &scopes {
                            let has = t
                                .perm
                                .resource
                                .as_ref()
                                .is_none_or(|r| r.scopes.contains(s));
                            if has && !t.perm.scopes.contains(s) {
                                t.perm.scopes.push(s.clone());
                            }
                        }
                    }
                    None => {
                        out.push((
                            r.id.clone(),
                            ToEvaluate {
                                perm: Perm {
                                    scopes: server.resolve_scopes(r, &scopes),
                                    resource: Some(r.clone()),
                                },
                                granted: false,
                                claims: claims.clone(),
                            },
                        ));
                        if let Some(l) = &mut limit {
                            *l -= 1;
                        }
                    }
                }
                processed = true;
            }
            if !processed {
                for s in &scopes {
                    if let Some(l) = &mut limit {
                        let before = *l;
                        *l -= 1;
                        if before <= 0 {
                            break;
                        }
                    }
                    let key = snap.scope_ids.get(s).cloned().unwrap_or_default();
                    if !out.iter().any(|(k, _)| *k == key) {
                        out.push((
                            key,
                            ToEvaluate {
                                perm: Perm {
                                    resource: None,
                                    scopes: vec![s.clone()],
                                },
                                granted: false,
                                claims: claims.clone(),
                            },
                        ));
                    }
                }
            }
            continue;
        };
        // `resolveResourcePermission`.
        let by_id = resource_id
            .contains('-')
            .then(|| snap.resource(&resource_id))
            .flatten();
        if let Some(r) = by_id {
            add(server, &mut out, &mut limit, &scopes, r, &claims);
            continue;
        }
        let typed = [
            ("resource-type:", Some(snap.server.as_str())),
            ("resource-type-any:", None),
            ("resource-type-owner:", Some(identity.id.as_str())),
        ];
        if let Some((prefix, owner)) = typed.iter().find(|(p, _)| resource_id.starts_with(p)) {
            let ty = &resource_id[prefix.len()..];
            for r in snap.resources.iter().filter(|r| {
                snap.resource_types.get(&r.id).map(String::as_str) == Some(ty)
                    && owner.is_none_or(|o| r.owner == o)
            }) {
                add(server, &mut out, &mut limit, &scopes, r, &claims);
            }
            continue;
        }
        if let Some(ty) = resource_id.strip_prefix("resource-type-instance:") {
            for r in snap.resources.iter().filter(|r| {
                snap.resource_types.get(&r.id).map(String::as_str) == Some(ty)
                    && r.owner != snap.server
            }) {
                add(server, &mut out, &mut limit, &scopes, r, &claims);
            }
            continue;
        }
        if let Some(r) = server.by_name(&resource_id, &identity.id) {
            request.requested[index].resource = Some(r.id.clone());
            add(server, &mut out, &mut limit, &scopes, r, &claims);
        }
        if !identity.resource_server || identity.id != snap.server {
            let tickets = server.granted_tickets(Some(&resource_id), &identity.id);
            if !tickets.is_empty() {
                let ticket_scopes: Vec<String> =
                    tickets.iter().filter_map(|(_, s)| s.clone()).collect();
                scopes.retain(|s| ticket_scopes.contains(s));
                if let Some(r) = snap.resource(&tickets[0].0) {
                    if let Some(i) = add(server, &mut out, &mut limit, &scopes, r, &claims) {
                        let t = &mut out[i].1;
                        t.perm.scopes.retain(|s| ticket_scopes.contains(s));
                        t.granted = true;
                    }
                }
            }
            if let Some(r) = server.by_name(&resource_id, &snap.server) {
                request.requested[index].resource = Some(r.id.clone());
                add(server, &mut out, &mut limit, &scopes, r, &claims);
            }
            if out.is_empty() {
                return Err(Failure::bad(
                    "invalid_resource",
                    format!("Resource with id [{resource_id}] does not exist."),
                ));
            }
        }
    }
    // `resolvePreviousGrantedPermissions`.
    if let Some((true, previous)) = &request.rpt {
        for p in previous {
            if exhausted(&limit) {
                break;
            }
            let Some(r) = p.resource_id.as_deref().and_then(|id| snap.resource(id)) else {
                continue;
            };
            let i = match out.iter().position(|(k, _)| *k == r.id) {
                Some(i) => {
                    if let (Some(given), Some(mine)) = (&p.claims, &mut out[i].1.claims) {
                        for (k, v) in given {
                            if let (Some(Value::Array(have)), Value::Array(add)) =
                                (mine.get_mut(k), v)
                            {
                                for x in add {
                                    if !have.contains(x) {
                                        have.push(x.clone());
                                    }
                                }
                            }
                        }
                    }
                    i
                }
                None => {
                    out.push((
                        r.id.clone(),
                        ToEvaluate {
                            perm: Perm {
                                resource: Some(r.clone()),
                                scopes: Vec::new(),
                            },
                            granted: false,
                            claims: p.claims.clone(),
                        },
                    ));
                    if let Some(l) = &mut limit {
                        *l -= 1;
                    }
                    out.len() - 1
                }
            };
            for s in &p.scopes {
                if snap.scope_ids.contains_key(s) && !out[i].1.perm.scopes.contains(s) {
                    out[i].1.perm.scopes.push(s.clone());
                }
            }
        }
    }
    Ok(out.into_iter().map(|(_, t)| t).collect())
}

/// `PermissionTicketAwareDecisionResultCollector.onGrant`: the ticket's permissions left once `granted` are taken
/// out (a permission for any resource or the granted one loses the granted scopes, and goes when none is left).
pub fn remaining_after(ticket: &[Requested], granted: &[Granted]) -> Vec<Requested> {
    let mut left: Vec<Requested> = ticket.to_vec();
    for g in granted {
        left.retain_mut(|p| {
            if p.resource.is_none() || p.resource == g.resource_id {
                p.scopes.retain(|s| !g.scopes.contains(s));
                return !p.scopes.is_empty();
            }
            true
        });
    }
    left
}

/// `PermissionTicketAwareDecisionResultCollector.onComplete` with `submit_request`: a permission ticket request of
/// the identity for each scope (or the whole resource) of an owner-managed resource someone else owns, unless one is
/// already there. The writes to execute.
pub fn submit_requests(
    server: Server,
    identity_id: &str,
    left: &[Requested],
) -> Vec<crate::store::Write> {
    let Server { snapshot, mut st } = server;
    let rs = snapshot.server.clone();
    for p in left {
        let Some(id) = p.resource.as_deref() else {
            continue;
        };
        let resource = snapshot.resource(id).or_else(|| {
            snapshot
                .resources
                .iter()
                .find(|r| r.name == id && r.owner == identity_id)
        });
        let Some(resource) = resource else { continue };
        let managed = st
            .find("resource_server_resource", &[("id", &resource.id)])
            .is_some_and(|r| {
                let v = r.value("owner_managed_access");
                v.as_bool() == Some(true) || v.as_str() == Some("true") || v.as_i64() == Some(1)
            });
        if !managed || resource.owner == identity_id || resource.owner == rs {
            continue;
        }
        let scopes = if p.scopes.is_empty() {
            resource.scopes.clone()
        } else {
            p.scopes.clone()
        };
        if scopes.is_empty() {
            let filter = super::tickets::Filter {
                resource: Some(resource.id.clone()),
                requester: Some(identity_id.to_owned()),
                scope_is_null: Some(true),
                ..Default::default()
            };
            if super::tickets::find(&st, Some(&rs), &filter, -1, -1).is_empty() {
                super::tickets::create(&mut st, &rs, &resource.id, None, identity_id);
            }
            continue;
        }
        for name in scopes {
            let scope_id = snapshot
                .scope_ids
                .get(&name)
                .cloned()
                .or_else(|| snapshot.scope_ids.values().find(|v| **v == name).cloned());
            let Some(scope_id) = scope_id else { continue };
            let filter = super::tickets::Filter {
                resource: Some(resource.id.clone()),
                requester: Some(identity_id.to_owned()),
                scope: Some(scope_id.clone()),
                ..Default::default()
            };
            if super::tickets::find(&st, Some(&rs), &filter, -1, -1).is_empty() {
                super::tickets::create(&mut st, &rs, &resource.id, Some(&scope_id), identity_id);
            }
        }
    }
    st.finish().1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_permissions_split_as_java_does() {
        assert_eq!(java_split("r1#view", '#'), vec!["r1", "view"]);
        assert_eq!(java_split("r1#", '#'), vec!["r1"]);
        assert_eq!(java_split("#view", '#'), vec!["", "view"]);
        assert_eq!(java_split("a,,b,", ','), vec!["a", "", "b"]);
        let mut list = Vec::new();
        add_requested(&mut list, "r1", &["view"]);
        add_requested(&mut list, "r1", &["view", "edit"]);
        add_requested(&mut list, "", &["view"]);
        add_requested(&mut list, " ", &["edit"]);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].scopes, vec!["view", "edit"]);
        assert_eq!(list[1].resource, None);
    }

    #[test]
    fn permission_equality_is_javas() {
        let id = Some("a".to_owned());
        let none: Option<String> = None;
        let v = vec!["view".to_owned()];
        assert!(Granted::java_equals((&id, &[]), (&id, &[])));
        assert!(!Granted::java_equals((&id, &[]), (&id, &v)));
        assert!(Granted::java_equals((&id, &v), (&id, &v)));
        assert!(!Granted::java_equals((&none, &v), (&id, &v)));
        assert!(Granted::java_equals((&none, &v), (&none, &v)));
    }
}
