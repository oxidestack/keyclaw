//! `ClientPoliciesResource` / `ClientProfilesResource` (`/admin/realms/{realm}/client-policies/{policies,profiles}`,
//! `services/.../resources/admin/ClientPoliciesResource.java`, `ClientProfilesResource.java`) with the
//! `client-policies` feature on (the feature-disabled 501 is `sub_resource`'s arm).
//!
//! - `GET` (`requireViewRealm`): `DefaultClientPolicyManager.getClientPolicies` / `getClientProfiles`, the realm's
//!   stored document with the global ones after it when `include-global-policies` / `include-global-profiles` is
//!   `Boolean.parseBoolean`-true (the first value of the parameter).
//! - `PUT` (`requireManageRealm`, after the body binds): `updateClientPolicies` / `updateClientProfiles` through
//!   `ClientPoliciesUtil`'s validation ([`cp::validated_profiles`] / [`cp::validated_policies`], as for
//!   `PUT /admin/realms/{realm}`) into the realm attribute; a null body or a `ClientPolicyException` answers
//!   `ErrorResponse.error(e.getError(), 400)` after the manager's WARN line, any other exception
//!   `KeycloakErrorHandler`'s 500. No admin event.

use super::auth::AdminAuth;
use crate::json::{self, BindError, Class, Shape};
use super::realm_update::{State, writes};
use super::{
    METHOD_NOT_ALLOWED, NOT_FOUND, SERVER_ERROR, entity, error, error_message_in, no_content, warn,
};
use crate::http1::{Request, Response};
use crate::realm::client_policies as cp;
use crate::realm::http::percent_decode;
use crate::realm::{self, Realm};
use crate::store;

static EXECUTOR: Class = Class {
    name: "ClientPolicyExecutorRepresentation",
    properties: &[("executor", Shape::Str), ("configuration", Shape::Any)],
};
static EXECUTORS: Shape = Shape::Class(&EXECUTOR);
static PROFILE: Class = Class {
    name: "ClientProfileRepresentation",
    properties: &[
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("executors", Shape::List(&EXECUTORS)),
    ],
};
static PROFILE_SHAPE: Shape = Shape::Class(&PROFILE);
/// `ClientProfilesRepresentation` as Jackson binds it.
static PROFILES: Class = Class {
    name: "ClientProfilesRepresentation",
    properties: &[
        ("profiles", Shape::List(&PROFILE_SHAPE)),
        ("globalProfiles", Shape::List(&PROFILE_SHAPE)),
    ],
};

static CONDITION: Class = Class {
    name: "ClientPolicyConditionRepresentation",
    properties: &[("condition", Shape::Str), ("configuration", Shape::Any)],
};
static CONDITIONS: Shape = Shape::Class(&CONDITION);
static POLICY: Class = Class {
    name: "ClientPolicyRepresentation",
    properties: &[
        ("name", Shape::Str),
        ("description", Shape::Str),
        ("enabled", Shape::Bool),
        ("conditions", Shape::List(&CONDITIONS)),
        ("profiles", Shape::List(&Shape::Str)),
    ],
};
static POLICY_SHAPE: Shape = Shape::Class(&POLICY);
/// `ClientPoliciesRepresentation` as Jackson binds it.
static POLICIES: Class = Class {
    name: "ClientPoliciesRepresentation",
    properties: &[
        ("policies", Shape::List(&POLICY_SHAPE)),
        ("globalPolicies", Shape::List(&POLICY_SHAPE)),
    ],
};

/// Which of the two resources.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Document {
    Policies,
    Profiles,
}

impl Document {
    fn global_flag(self) -> &'static str {
        match self {
            Document::Policies => "include-global-policies",
            Document::Profiles => "include-global-profiles",
        }
    }

    fn class(self) -> &'static Class {
        match self {
            Document::Policies => &POLICIES,
            Document::Profiles => &PROFILES,
        }
    }

    /// The manager's log word and the null-representation message's word.
    fn words(self) -> (&'static str, &'static str) {
        match self {
            Document::Policies => ("POLICIES", "clientPolicies"),
            Document::Profiles => ("PROFILES", "clientProfiles"),
        }
    }
}

/// `client-policies/<rest>` below a realm.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let document = match rest {
        "policies" => Document::Policies,
        "profiles" => Document::Profiles,
        _ => return error(Some(target), 404, NOT_FOUND),
    };
    match request.method.as_str() {
        "GET" | "HEAD" => get(request, auth, target, document),
        "PUT" => put(request, auth, target, document).await,
        _ => error(Some(target), 405, METHOD_NOT_ALLOWED),
    }
}

/// The first value of a query parameter, decoded (`@QueryParam`).
fn query_param(request: &Request, name: &str) -> Option<String> {
    let (_, query) = request.target.split_once('?')?;
    query
        .split(crate::realm::http::QUERY_SEPARATORS)
        .find_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k) == name).then(|| percent_decode(&v.replace('+', " ")))
        })
}

fn get(request: &Request, auth: &AdminAuth, target: &Realm, document: Document) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_realm()) {
        return r;
    }
    // `Boolean.parseBoolean`.
    let include_global = query_param(request, document.global_flag())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let body = match document {
        Document::Policies => {
            cp::policies_document(target.attribute(cp::POLICIES_ATTRIBUTE), include_global)
        }
        Document::Profiles => {
            cp::profiles_document(target.attribute(cp::PROFILES_ATTRIBUTE), include_global)
        }
    };
    let mut r = entity(Some(target), body);
    if request.method == "HEAD" {
        // The entity is not written, so neither its length nor a chunked encoding is announced.
        r.headers.retain(|(n, _)| {
            !n.eq_ignore_ascii_case("content-length")
                && !n.eq_ignore_ascii_case("transfer-encoding")
        });
    }
    r
}

async fn put(request: &Request, auth: &AdminAuth, target: &Realm, document: Document) -> Response {
    let (attribute, json) = match validated(request, auth, target, document) {
        Ok(v) => v,
        Err(r) => return r,
    };
    // `ClientPoliciesUtil.setClientPoliciesJsonString` / `setClientProfilesJsonString`: `realm.setAttribute`.
    let before = State::of(target);
    let mut after = before.clone();
    match after.attributes.iter_mut().find(|(k, _)| k == attribute) {
        Some(e) => e.1 = Some(json),
        None => after.attributes.push((attribute.to_owned(), Some(json))),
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

/// The bound, permitted and validated document: the realm attribute and its new value, or the answer.
fn validated(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    document: Document,
) -> Result<(&'static str, String), Response> {
    // The body is bound before the method runs; no content or `null` is a null representation.
    let root = match json::bind(&request.body, document.class()) {
        Ok(root) => Some(root),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => return Err(e.response(class)),
    };
    let p = auth.on(target);
    p.require(p.can_manage_realm())?;
    let (word, null_name) = document.words();
    // `ClientPolicyException(error)`: its error detail defaults to `NA`.
    let refused = |e: &str| {
        warn(&format!(
            "VALIDATE SERIALIZE {word} FAILED :: error = {e}, error detail = NA"
        ));
        error_message_in(Some(target), 400, e)
    };
    let Some(root) = root else {
        return Err(refused(&format!("Passing null {null_name} not allowed")));
    };
    let feature = |f: &str| crate::realm::features::enabled(f);
    let has_client_scope = |s: &str| target.client_scope_by_name(s).is_some();
    let ctx = cp::Context {
        feature: &feature,
        has_client_scope: &has_client_scope,
    };
    let (attribute, result) = match document {
        Document::Profiles => (
            cp::PROFILES_ATTRIBUTE,
            cp::parse_profiles(&root).map(|rep| cp::validated_profiles(&rep, &ctx)),
        ),
        Document::Policies => {
            let stored = cp::stored_profiles(target.attribute(cp::PROFILES_ATTRIBUTE));
            (
                cp::POLICIES_ATTRIBUTE,
                cp::parse_policies(&root).map(|rep| cp::validated_policies(&rep, &stored, &ctx)),
            )
        }
    };
    let json = match result {
        // The binder accepted what the representation classes accept; anything else is a mapping failure.
        Err(_) => return Err(BindError::Mapping.response(document.class().name)),
        Ok(Ok(json)) => json,
        Ok(Err(f)) => match &f.error {
            Some(e) => return Err(refused(e)),
            None => {
                super::log_uncaught(&f.message);
                let body = if f.jackson {
                    r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#
                } else {
                    SERVER_ERROR
                };
                return Err(error(Some(target), 500, body));
            }
        },
    };
    Ok((attribute, json))
}
