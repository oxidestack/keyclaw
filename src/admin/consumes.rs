//! What each admin resource method reads from the request body, and how RESTEasy Reactive refuses a body the method
//! cannot read. Measured on 26.5.3:
//!
//! - A method with an entity parameter enforces its `@Consumes`. Any other `Content-Type` answers
//!   `415 {"error":"The content-type header value did not match the value in @Consumes"}` before the method runs,
//!   and therefore before its permission checks and its own lookups. Media types compare case-insensitively, and
//!   wildcards match.
//! - A method without an entity parameter never answers 415, whatever its `@Consumes`. On `POST`/`PUT`/`PATCH` a form
//!   body meets the form limits (`FormEncodedDataParser`), as on the OIDC endpoints. `DELETE` never reads it.
//! - Sub-resource locators run first: a user, client, client scope, group or organization that is not found answers
//!   its 404 before either refusal. Each locator therefore calls [`refused`] once it has resolved its model, with the
//!   [`Scope`] it opens and the path below it. Each method is listed under the last locator on its path.
//!
//! The table covers the admin methods of `services/resources/admin`, `organization/admin/resource` and
//! `authorization/admin` that read a body. It leaves out the methods whose module already answers the oracle's
//! refusals: `testSMTPConnection`, `client-description-converter`, `localization`, and the multipart uploads, which
//! the oracle never refuses on media type. The workflows resource (`WorkflowsResource`, `WorkflowResource`) opens its
//! own scopes, since its locator answers the disabled feature's 404 before any refusal.

use crate::http1::{Request, Response};
use crate::realm::Realm;

/// The resource a locator opened. Patterns in [`TABLE`] are relative to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    /// `RealmsAdminResource` (`/admin/realms`).
    Realms,
    /// `RealmAdminResource` and the sub-resources its locators open without a lookup (`/admin/realms/{realm}`).
    Realm,
    /// `UserResource` (`users/{user-id}`).
    User,
    /// `ClientResource` (`clients/{client-uuid}`).
    Client,
    /// `ClientScopeResource` (`client-scopes/{client-scope-id}`).
    ClientScope,
    /// `GroupResource` (`groups/{group-id}`).
    Group,
    /// `OrganizationResource` (`organizations/{org-id}`).
    Organization,
    /// `ClientRoleMappingsResource` (`.../role-mappings/clients/{client-id}`).
    ClientRoleMappings,
    /// `ScopeMappedClientResource` (`.../scope-mappings/clients/{client}`).
    ScopeMappedClient,
    /// `ResourceServerService` (`clients/{id}/authz/resource-server`).
    ResourceServer,
    /// `PermissionService` (`.../resource-server/permission`).
    Permission,
    /// `WorkflowsResource` (`/admin/realms/{realm}/workflows`, once the feature is known to be enabled).
    Workflows,
    /// `WorkflowResource` (`workflows/{id}`).
    Workflow,
}

/// What a method reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reads {
    /// An entity under `@Consumes(APPLICATION_JSON)`.
    Json,
    /// An entity under `@Consumes(TEXT_PLAIN)`.
    Text,
    /// An entity under `@Consumes({APPLICATION_JACKSON_YAML, APPLICATION_JSON})`.
    JsonOrYaml,
    /// No entity: a form body meets the form limits (`@FormParam`, or nothing read at all).
    Nothing,
}

use Reads::{Json, JsonOrYaml, Nothing, Text};
use Scope::*;

/// `(scope, method, path below the scope, what it reads)`. `*` stands for one path parameter.
const TABLE: &[(Scope, &str, &str, Reads)] = &[
    // RealmsAdminResource.importRealm.
    (Realms, "POST", "", Json),
    // RealmAdminResource.
    (Realm, "PUT", "", Json),
    (Realm, "PUT", "users-management-permissions", Json),
    (Realm, "PUT", "events/config", Json),
    (Realm, "POST", "partialImport", Json),
    (Realm, "POST", "partial-export", Nothing),
    (Realm, "POST", "push-revocation", Nothing),
    (Realm, "POST", "logout-all", Nothing),
    (Realm, "PUT", "default-groups/*", Nothing),
    (Realm, "PUT", "default-default-client-scopes/*", Nothing),
    (Realm, "PUT", "default-optional-client-scopes/*", Nothing),
    // UsersResource, UserProfileResource.
    (Realm, "POST", "users", Json),
    (Realm, "PUT", "users/profile", Json),
    // ClientsResource, ClientScopesResource, GroupsResource, OrganizationsResource, ClientInitialAccessResource.
    (Realm, "POST", "clients", Json),
    (Realm, "POST", "client-scopes", Json),
    (Realm, "POST", "groups", Json),
    (Realm, "POST", "organizations", Json),
    (Realm, "POST", "clients-initial-access", Json),
    // ClientPoliciesResource, ClientProfilesResource, ClientTypesResource.
    (Realm, "PUT", "client-policies/policies", Json),
    (Realm, "PUT", "client-policies/profiles", Json),
    (Realm, "PUT", "client-types", Json),
    // RoleContainerResource (realm roles) and RoleByIdResource: role lookups are the methods' own.
    (Realm, "POST", "roles", Json),
    (Realm, "PUT", "roles/*", Json),
    (Realm, "POST", "roles/*/composites", Json),
    (Realm, "DELETE", "roles/*/composites", Json),
    (Realm, "PUT", "roles/*/management/permissions", Json),
    (Realm, "PUT", "roles-by-id/*", Json),
    (Realm, "POST", "roles-by-id/*/composites", Json),
    (Realm, "DELETE", "roles-by-id/*/composites", Json),
    (Realm, "PUT", "roles-by-id/*/management/permissions", Json),
    // IdentityProvidersResource, IdentityProviderResource (its locator looks nothing up that can fail).
    (Realm, "POST", "identity-provider/instances", Json),
    (Realm, "PUT", "identity-provider/instances/*", Json),
    (Realm, "POST", "identity-provider/instances/*/mappers", Json),
    (
        Realm,
        "PUT",
        "identity-provider/instances/*/mappers/*",
        Json,
    ),
    (
        Realm,
        "PUT",
        "identity-provider/instances/*/management/permissions",
        Json,
    ),
    // ComponentResource.
    (Realm, "POST", "components", Json),
    (Realm, "PUT", "components/*", Json),
    // AuthenticationManagementResource.
    (Realm, "POST", "authentication/flows", Json),
    (Realm, "PUT", "authentication/flows/*", Json),
    (Realm, "POST", "authentication/flows/*/copy", Json),
    (
        Realm,
        "POST",
        "authentication/flows/*/executions/flow",
        Json,
    ),
    (
        Realm,
        "POST",
        "authentication/flows/*/executions/execution",
        Json,
    ),
    (Realm, "PUT", "authentication/flows/*/executions", Json),
    (Realm, "POST", "authentication/executions", Json),
    (
        Realm,
        "POST",
        "authentication/executions/*/raise-priority",
        Nothing,
    ),
    (
        Realm,
        "POST",
        "authentication/executions/*/lower-priority",
        Nothing,
    ),
    (Realm, "POST", "authentication/executions/*/config", Json),
    (
        Realm,
        "POST",
        "authentication/register-required-action",
        Json,
    ),
    (Realm, "PUT", "authentication/required-actions/*", Json),
    (
        Realm,
        "POST",
        "authentication/required-actions/*/raise-priority",
        Nothing,
    ),
    (
        Realm,
        "POST",
        "authentication/required-actions/*/lower-priority",
        Nothing,
    ),
    (
        Realm,
        "PUT",
        "authentication/required-actions/*/config",
        Json,
    ),
    (Realm, "POST", "authentication/config", Json),
    (Realm, "PUT", "authentication/config/*", Json),
    // UserResource, RoleMapperResource (realm).
    (User, "PUT", "", Json),
    (User, "POST", "impersonation", Nothing),
    (User, "POST", "federated-identity/*", Json),
    (User, "POST", "logout", Nothing),
    (User, "PUT", "disable-credential-types", Json),
    (User, "PUT", "reset-password", Json),
    (User, "PUT", "credentials/*/userLabel", Text),
    (User, "POST", "credentials/*/moveToFirst", Nothing),
    (User, "POST", "credentials/*/moveAfter/*", Nothing),
    (User, "PUT", "reset-password-email", Nothing),
    (User, "PUT", "execute-actions-email", Json),
    (User, "PUT", "send-verify-email", Nothing),
    (User, "PUT", "groups/*", Nothing),
    (User, "POST", "role-mappings/realm", Json),
    (User, "DELETE", "role-mappings/realm", Json),
    // ClientResource and the sub-resources its locators open without a lookup.
    (Client, "PUT", "", Json),
    (Client, "POST", "client-secret", Nothing),
    (Client, "POST", "registration-access-token", Nothing),
    (Client, "PUT", "default-client-scopes/*", Nothing),
    (Client, "PUT", "optional-client-scopes/*", Nothing),
    (Client, "POST", "push-revocation", Nothing),
    (Client, "POST", "nodes", Json),
    (Client, "PUT", "management/permissions", Json),
    (Client, "POST", "roles", Json),
    (Client, "PUT", "roles/*", Json),
    (Client, "POST", "roles/*/composites", Json),
    (Client, "DELETE", "roles/*/composites", Json),
    (Client, "PUT", "roles/*/management/permissions", Json),
    (Client, "POST", "protocol-mappers/models", Json),
    (Client, "POST", "protocol-mappers/add-models", Json),
    (Client, "PUT", "protocol-mappers/models/*", Json),
    (Client, "POST", "scope-mappings/realm", Json),
    (Client, "DELETE", "scope-mappings/realm", Json),
    (Client, "POST", "certificates/*/generate", Nothing),
    (Client, "POST", "certificates/*/download", Json),
    (Client, "POST", "certificates/*/generate-and-download", Json),
    // ClientScopeResource.
    (ClientScope, "PUT", "", Json),
    (ClientScope, "POST", "protocol-mappers/models", Json),
    (ClientScope, "POST", "protocol-mappers/add-models", Json),
    (ClientScope, "PUT", "protocol-mappers/models/*", Json),
    (ClientScope, "POST", "scope-mappings/realm", Json),
    (ClientScope, "DELETE", "scope-mappings/realm", Json),
    // GroupResource.
    (Group, "PUT", "", Json),
    (Group, "POST", "children", Json),
    (Group, "PUT", "management/permissions", Json),
    (Group, "POST", "role-mappings/realm", Json),
    (Group, "DELETE", "role-mappings/realm", Json),
    // OrganizationResource, OrganizationMemberResource, OrganizationIdentityProvidersResource,
    // OrganizationInvitationResource.
    (Organization, "PUT", "", Json),
    (Organization, "POST", "members", Json),
    (Organization, "POST", "members/invite-user", Nothing),
    (
        Organization,
        "POST",
        "members/invite-existing-user",
        Nothing,
    ),
    (Organization, "POST", "identity-providers", Json),
    (Organization, "POST", "invitations/*/resend", Nothing),
    (ClientRoleMappings, "POST", "", Json),
    (ClientRoleMappings, "DELETE", "", Json),
    (ScopeMappedClient, "POST", "", Json),
    (ScopeMappedClient, "DELETE", "", Json),
    // ResourceServerService, ResourceSetService, ScopeService, PolicyService (its `{type}` locator looks nothing up
    // that can fail), PolicyTypeService, PolicyResourceService, PolicyEvaluationService.
    (ResourceServer, "PUT", "", Json),
    (ResourceServer, "POST", "import", Json),
    (ResourceServer, "POST", "resource", Json),
    (ResourceServer, "PUT", "resource/*", Json),
    (ResourceServer, "POST", "scope", Json),
    (ResourceServer, "PUT", "scope/*", Json),
    (ResourceServer, "POST", "policy", Json),
    (ResourceServer, "POST", "policy/*", Json),
    (ResourceServer, "PUT", "policy/*", Json),
    (ResourceServer, "PUT", "policy/*/*", Json),
    // PermissionService (a PolicyService).
    (Permission, "POST", "", Json),
    (Permission, "POST", "*", Json),
    (Permission, "PUT", "*", Json),
    (Permission, "PUT", "*/*", Json),
    // WorkflowsResource, WorkflowResource: `deactivate` declares `@Consumes(JSON)` but reads no entity.
    (Workflows, "POST", "", JsonOrYaml),
    (Workflow, "PUT", "", JsonOrYaml),
    (Workflow, "POST", "activate/*/*", Nothing),
    (Workflow, "POST", "deactivate/*/*", Nothing),
];

/// RESTEasy Reactive's `NotSupportedException` message, as `KeycloakErrorHandler` answers it.
pub const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;

/// What the method at `tail` below `scope` reads, if the table lists it.
pub fn reads(scope: Scope, method: &str, tail: &[&str]) -> Option<Reads> {
    // JAX-RS matches a trailing slash.
    let tail = match tail {
        [rest @ .., ""] => rest,
        t => t,
    };
    TABLE
        .iter()
        .find(|(s, m, pattern, _)| *s == scope && *m == method && matches(pattern, tail))
        .map(|&(.., reads)| reads)
}

fn matches(pattern: &str, tail: &[&str]) -> bool {
    if pattern.is_empty() {
        return tail.is_empty();
    }
    let mut n = 0;
    for (i, p) in pattern.split('/').enumerate() {
        let Some(t) = tail.get(i) else {
            return false;
        };
        if !(p == *t || (p == "*" && !t.is_empty())) {
            return false;
        }
        n += 1;
    }
    n == tail.len()
}

/// Whether the request's `Content-Type` is one of `consumed` (`type/subtype`, lowercase). A request without one
/// matches, and so does a wildcard type or subtype.
fn compatible(request: &Request, consumed: &[(&str, &str)]) -> bool {
    let Some(essence) = request.header("Content-Type").map(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    }) else {
        return true;
    };
    // An empty or unparseable media type is not refused here: the oracle fails on it in other ways.
    let Some((ty, sub)) = essence.split_once('/') else {
        return true;
    };
    consumed
        .iter()
        .any(|(t, s)| (ty == "*" || ty == *t) && (sub == "*" || sub == *s))
}

/// The refusal RESTEasy Reactive answers before the method at `tail` below `scope` runs: a 415 for a body its
/// `@Consumes` does not accept, or the form limits for a method that reads no entity. `None` when the method runs.
pub fn refused(
    request: &Request,
    target: Option<&Realm>,
    scope: Scope,
    tail: &[&str],
) -> Option<Response> {
    let method = request.method.as_str();
    let consumed: &[(&str, &str)] = match reads(scope, method, tail)? {
        Json => &[("application", "json")],
        Text => &[("text", "plain")],
        JsonOrYaml => &[("application", "yaml"), ("application", "json")],
        Nothing => {
            return target.and_then(|t| crate::oidc::form_refused(request, t));
        }
    };
    if compatible(request, consumed) {
        return None;
    }
    Some(super::error(target, 415, UNSUPPORTED).reason("Unsupported Media Type"))
}

/// [`refused`] for a path below `scope` given as one string.
pub fn refused_at(
    request: &Request,
    target: Option<&Realm>,
    scope: Scope,
    tail: &str,
) -> Option<Response> {
    let segments: Vec<&str> = if tail.is_empty() {
        Vec::new()
    } else {
        tail.split('/').collect()
    };
    refused(request, target, scope, &segments)
}
