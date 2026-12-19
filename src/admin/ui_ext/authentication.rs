//! `AuthenticationManagementResource` (`ui-ext/authentication-management/...`): the top-level flows with what uses
//! them (`AuthenticationMapper`), the clients or identity providers using one flow, and the required actions with
//! whether each is configurable.

use serde_json::json;

use super::super::auth::AdminAuth;
use super::super::authentication::required_actions;
use super::super::realms::query_param;
use super::super::roles::java_cmp;
use super::super::users::int_param;
use super::super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity_with, error};
use super::server_error;
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::store;

const SAML_ECP_FLOW: &str = "saml ecp";
/// `AuthenticationMapper.MAX_USED_BY`.
const MAX_USED_BY: usize = 9;

/// The routes: `GET flows`, `GET required-actions`, `GET {type}/{id}`.
pub(super) async fn handle(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rest: &str,
) -> Response {
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let segs: Vec<&str> = rest.split('/').collect();
    let route = match segs.as_slice() {
        ["flows"] => 0,
        ["required-actions"] => 1,
        [_, id] if !id.is_empty() => 2,
        _ => return error(Some(target), 404, NOT_FOUND),
    };
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return error(Some(target), 405, METHOD_NOT_ALLOWED);
    }
    match route {
        0 => flows(auth, target).await,
        1 => actions(auth, target).await,
        _ => {
            used(
                request,
                auth,
                target,
                &percent_decode(segs[0]),
                &percent_decode(segs[1]),
            )
            .await
        }
    }
}

/// `requireViewAuthenticationFlows`: `view-realm`/`manage-realm` or `query-clients`.
fn require_view_flows(auth: &AdminAuth, target: &Realm) -> Result<(), Response> {
    let p = auth.on(target);
    p.require(p.can_view_realm() || auth.has_one_admin_role(target, &["query-clients"]))
}

/// An `AUTHENTICATION_FLOW` row.
struct Flow {
    id: String,
    alias: Option<String>,
    description: Option<String>,
    top_level: bool,
    built_in: bool,
}

async fn load_flows(target: &Realm) -> Result<Vec<Flow>, String> {
    let rows = store::backend()
        .select("authentication_flow", &[("realm_id", json!(target.id))])
        .await?;
    Ok(rows
        .iter()
        .map(|r| Flow {
            id: r.str("id").to_owned(),
            alias: r.opt("alias").map(str::to_owned),
            description: r.opt("description").map(str::to_owned),
            top_level: r.value("top_level").as_bool().unwrap_or(false),
            built_in: r.value("built_in").as_bool().unwrap_or(false),
        })
        .collect())
}

fn string_list(items: &[String]) -> String {
    let items: Vec<String> = items.iter().map(|s| json_string(s)).collect();
    format!("[{}]", items.join(","))
}

/// The aliases of the realm's identity providers whose first or post broker login flow is `flow`, ordered by alias,
/// matching `search` (`getAliasSearchPredicate`) when it is not blank, paged as `paginateQuery` does.
fn idps_by_flow(
    target: &Realm,
    flow: &str,
    search: Option<&str>,
    first: i64,
    max: i64,
) -> Vec<String> {
    let mut aliases: Vec<String> = target
        .identity_providers
        .iter()
        .filter(|i| {
            i.first_broker_login_flow_id.as_deref() == Some(flow)
                || i.post_broker_login_flow_id.as_deref() == Some(flow)
        })
        .filter(|i| {
            search
                .filter(|s| !s.trim().is_empty())
                .is_none_or(|s| super::super::identity_providers::search_matches(i, s))
        })
        .filter_map(|i| i.alias.clone())
        .collect();
    aliases.sort_by(|a, b| java_cmp(a, b));
    super::super::roles::paginate(aliases, Some(first), Some(max))
}

/// The clientIds of the realm's clients whose `binding` override is `flow`, ordered by clientId.
fn clients_by_binding(target: &Realm, binding: &str, flow: &str) -> Vec<String> {
    let mut ids: Vec<String> = target
        .clients
        .iter()
        .filter(|c| {
            c.flow_bindings
                .iter()
                .any(|(b, f)| b == binding && f == flow)
        })
        .map(|c| c.client_id.clone())
        .collect();
    ids.sort_by(|a, b| java_cmp(a, b));
    ids
}

/// `AuthenticationMapper.convertToModel`: `usedBy` is the realm bindings when there are any, else the clients
/// overriding the browser or direct grant flow, else the identity providers.
fn flow_json(target: &Realm, flows: &[Flow], flow: &Flow) -> String {
    let alias = flow.alias.clone().unwrap_or_default();
    let mut used: Option<(&str, Vec<String>)> = None;
    let idps = idps_by_flow(target, &flow.id, None, 0, MAX_USED_BY as i64);
    if !idps.is_empty() {
        used = Some(("SPECIFIC_PROVIDERS", idps));
    }
    let mut clients: Vec<String> = clients_by_binding(target, "browser", &flow.id)
        .into_iter()
        .take(MAX_USED_BY)
        .collect();
    clients.extend(
        clients_by_binding(target, "direct_grant", &flow.id)
            .into_iter()
            .take(MAX_USED_BY),
    );
    clients.truncate(MAX_USED_BY);
    if !clients.is_empty() {
        used = Some(("SPECIFIC_CLIENTS", clients));
    }
    let bound = [
        target.column_str("browser_flow"),
        target.column_str("registration_flow"),
        target.column_str("direct_grant_flow"),
        target.column_str("reset_credentials_flow"),
        target.column_str("client_auth_flow"),
        target.column_str("docker_auth_flow"),
        target.attribute("firstBrokerLoginFlowId"),
    ];
    let defaults: Vec<String> = bound
        .iter()
        .flatten()
        .filter_map(|id| flows.iter().find(|f| f.id == *id))
        .filter_map(|f| f.alias.clone())
        .filter(|a| *a == alias)
        .collect();
    if !defaults.is_empty() {
        used = Some(("DEFAULT", defaults));
    }
    let mut parts = vec![format!(r#""id":{}"#, json_string(&flow.id))];
    if let Some(a) = &flow.alias {
        parts.push(format!(r#""alias":{}"#, json_string(a)));
    }
    parts.push(format!(r#""builtIn":{}"#, flow.built_in));
    if let Some((kind, values)) = used {
        parts.push(format!(
            r#""usedBy":{{"type":"{kind}","values":{}}}"#,
            string_list(&values)
        ));
    }
    if let Some(d) = &flow.description {
        parts.push(format!(r#""description":{}"#, json_string(d)));
    }
    format!("{{{}}}", parts.join(","))
}

/// `GET flows`: the realm's top-level flows but `saml ecp`.
async fn flows(auth: &AdminAuth, target: &Realm) -> Response {
    if let Err(r) = require_view_flows(auth, target) {
        return r;
    }
    let flows = match load_flows(target).await {
        Ok(f) => f,
        Err(e) => return server_error(&e),
    };
    let items: Vec<String> = flows
        .iter()
        .filter(|f| f.top_level && f.alias.as_deref() != Some(SAML_ECP_FLOW))
        .map(|f| flow_json(target, &flows, f))
        .collect();
    entity_with(Some(target), format!("[{}]", items.join(",")), false)
}

/// `GET {type}/{id}`: the flow by id (none: `IndexOutOfBoundsException`, a 500); `clients` lists the clientIds of
/// the clients (by clientId) overriding the browser or direct grant flow with it, containing `search`, skipping
/// `first` only without a search, limited to `max`; `idp` the identity providers using it; any other type is an
/// `IllegalArgumentException`.
async fn used(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    kind: &str,
    id: &str,
) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let (first, max) = (first.unwrap_or(0), max.unwrap_or(10));
    let search = query_param(request, "search").unwrap_or_default();
    if let Err(r) = require_view_flows(auth, target) {
        return r;
    }
    let flows = match load_flows(target).await {
        Ok(f) => f,
        Err(e) => return server_error(&e),
    };
    let Some(flow) = flows.iter().find(|f| f.id == id) else {
        return server_error(
            "java.lang.IndexOutOfBoundsException: Index 0 out of bounds for length 0",
        );
    };
    let items: Vec<String> = match kind {
        "clients" => {
            let skip = if search.is_empty() { first } else { 0 };
            if skip < 0 || max < 0 {
                let bad = if skip < 0 { skip } else { max };
                return server_error(&format!("java.lang.IllegalArgumentException: {bad}"));
            }
            let mut clients: Vec<&crate::realm::model::Client> = target
                .clients
                .iter()
                .filter(|c| {
                    c.flow_bindings
                        .iter()
                        .any(|(b, f)| (b == "browser" || b == "direct_grant") && *f == flow.id)
                })
                .collect();
            clients.sort_by(|a, b| java_cmp(&a.client_id, &b.client_id));
            clients
                .into_iter()
                .map(|c| c.client_id.clone())
                .filter(|c| c.contains(&search))
                .skip(skip as usize)
                .take(max as usize)
                .collect()
        }
        "idp" => idps_by_flow(target, &flow.id, Some(&search), first, max),
        _ => {
            return server_error("java.lang.IllegalArgumentException: Invalid type");
        }
    };
    entity_with(Some(target), string_list(&items), false)
}

/// `GET required-actions` (`@NoCache`): `requireViewRequiredActions`, then each registered action as
/// `RequiredActionProviderRepresentation` with `configurable` (`false`, and a WARN, when its provider is missing).
async fn actions(auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) =
        p.require(p.can_view_realm() || auth.has_one_admin_role(target, &["query-users"]))
    {
        return r;
    }
    let actions = match required_actions::load(&target.id).await {
        Ok(a) => a,
        Err(e) => return server_error(&e),
    };
    let items: Vec<String> = actions
        .iter()
        .map(|a| {
            let provider = a.provider_id.as_deref().unwrap_or_default();
            let configurable = if required_actions::factory(provider).is_some() {
                required_actions::configurable(provider).is_some()
            } else {
                super::super::warn(&format!(
                    "Detected RequiredAction with missing provider. realm={}, alias={}, providerId={}",
                    target.name,
                    a.alias.as_deref().unwrap_or("null"),
                    a.provider_id.as_deref().unwrap_or("null"),
                ));
                false
            };
            let rep = required_actions::rep(a);
            format!(
                "{},\"configurable\":{configurable}}}",
                rep.strip_suffix('}').unwrap_or(&rep)
            )
        })
        .collect();
    entity_with(Some(target), format!("[{}]", items.join(",")), true)
}
