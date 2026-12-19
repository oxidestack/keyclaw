//! `ClientRegistrationPolicyResource` (`/admin/realms/{realm}/client-registration-policy`, mounted at
//! `RealmAdminResource.java:379`): `GET providers` lists every `ClientRegistrationPolicyFactory` as a
//! `ComponentTypeRepresentation` built from `getConfigProperties(session)`
//! (`services/.../resources/admin/ClientRegistrationPolicyResource.java:72-88`).
//!
//! The factories are the ones the oracle's server info describes (`golden/serverinfo.json`, `componentTypes`), whose
//! properties are `getConfigProperties()` without a session. With a session only `allowed-client-templates` differs:
//! its `allowed-client-scopes` property gets the realm's client scope names as `options`, with `openid` added when no
//! client scope has that name (`ClientScopesClientRegistrationPolicyFactory.getConfigProperties(KeycloakSession)`,
//! `getClientScopes`). Keycloak streams the factories in the provider registry's hash map order and the client scopes
//! in a `Set`'s order; keyclaw keeps the server info's order and the realm's client scope order.

use std::sync::OnceLock;

use super::auth::AdminAuth;
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, entity, error};
use crate::http1::{Request, Response};
use crate::json::{self, Json};
use crate::realm::Realm;

const REGISTRATION_POLICY: &str =
    "org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy";
const SERVER_INFO: &str = include_str!("golden/serverinfo.json");

/// `ClientScopesClientRegistrationPolicyFactory.PROVIDER_ID`.
const CLIENT_SCOPES_FACTORY: &str = "allowed-client-templates";
/// `ClientScopesClientRegistrationPolicyFactory.ALLOWED_CLIENT_SCOPES`.
const ALLOWED_CLIENT_SCOPES: &str = "allowed-client-scopes";

/// The `ComponentTypeRepresentation` of every built-in `ClientRegistrationPolicyFactory`, without a session.
fn factories() -> &'static [Json] {
    static FACTORIES: OnceLock<Vec<Json>> = OnceLock::new();
    FACTORIES.get_or_init(|| {
        let types = json::parse(SERVER_INFO).and_then(|info| {
            info.members()?
                .iter()
                .find(|(k, _)| k == "componentTypes")
                .map(|(_, v)| v.clone())
        });
        match types
            .as_ref()
            .and_then(Json::members)
            .and_then(|m| m.iter().find(|(k, _)| k == REGISTRATION_POLICY))
        {
            Some((_, Json::Array(items))) => items.clone(),
            _ => Vec::new(),
        }
    })
}

/// `ClientScopesClientRegistrationPolicyFactory.getClientScopes`.
fn client_scope_options(target: &Realm) -> Json {
    let mut names: Vec<String> = target
        .client_scopes
        .iter()
        .map(|s| s.name.clone())
        .collect();
    if !names.iter().any(|n| n == "openid") {
        names.push("openid".to_owned());
    }
    Json::Array(names.into_iter().map(Json::String).collect())
}

/// A factory's representation with `getConfigProperties(session)`: `options` follows `type`, as
/// `ConfigPropertyRepresentation` writes it.
fn with_session(rep: &Json, target: &Realm) -> Json {
    let Json::Object(members) = rep else {
        return rep.clone();
    };
    let is_client_scopes = members
        .iter()
        .any(|(k, v)| k == "id" && *v == Json::String(CLIENT_SCOPES_FACTORY.into()));
    if !is_client_scopes {
        return rep.clone();
    }
    let members = members
        .iter()
        .map(|(k, v)| match (k.as_str(), v) {
            ("properties", Json::Array(props)) => (
                k.clone(),
                Json::Array(props.iter().map(|p| with_options(p, target)).collect()),
            ),
            _ => (k.clone(), v.clone()),
        })
        .collect();
    Json::Object(members)
}

fn with_options(property: &Json, target: &Realm) -> Json {
    let Json::Object(members) = property else {
        return property.clone();
    };
    if !members
        .iter()
        .any(|(k, v)| k == "name" && *v == Json::String(ALLOWED_CLIENT_SCOPES.into()))
    {
        return property.clone();
    }
    let mut out = Vec::with_capacity(members.len() + 1);
    for (k, v) in members {
        if k == "options" {
            continue;
        }
        out.push((k.clone(), v.clone()));
        if k == "type" {
            out.push(("options".to_owned(), client_scope_options(target)));
        }
    }
    Json::Object(out)
}

pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    match (rest, request.method.as_str()) {
        ("providers", "GET" | "HEAD") => {
            let p = auth.on(target);
            if let Err(r) = p.require(p.can_view_realm()) {
                return r;
            }
            let items: Vec<String> = factories()
                .iter()
                .map(|f| with_session(f, target).to_text())
                .collect();
            let mut r = entity(Some(target), format!("[{}]", items.join(",")));
            if request.method == "HEAD" {
                // The entity is not written, so neither its length nor a chunked encoding is announced.
                r.headers.retain(|(n, _)| {
                    !n.eq_ignore_ascii_case("content-length")
                        && !n.eq_ignore_ascii_case("transfer-encoding")
                });
            }
            r
        }
        ("providers", _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_policy_factory_is_listed() {
        let ids: Vec<String> = factories()
            .iter()
            .filter_map(|f| match f.members()?.iter().find(|(k, _)| k == "id") {
                Some((_, Json::String(id))) => Some(id.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(ids.len(), 8, "{ids:?}");
        assert!(ids.iter().any(|i| i == CLIENT_SCOPES_FACTORY));
    }
}
