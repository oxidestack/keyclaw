//! Comparison normalisation by declared rule: what Java hash-collection iteration order decides is not
//! compared, and nothing else is hidden.
//!
//! - **Object member order.** A compact JSON document (no whitespace outside strings) has the members of every object
//!   put in canonical order: by key, duplicates kept in their order. Strings, numbers and literals keep their exact
//!   bytes; a text that is not compact JSON is left as it is and compared byte for byte. The masked forms the scenario
//!   runners produce are accepted: a bare token (`<masked>`) as a value or as a whole member, and decoded JWTs
//!   (`<jwt HEADER.PAYLOAD>`, inside a string or as the whole text), whose two parts are canonicalised as documents
//!   of their own (the hand-built JWS header has spaces, so it stays byte for byte).
//! - **Declared set-valued fields** ([`SET_VALUED`]): only there are array elements or the words of a string sorted;
//!   each rule names the upstream type that makes the field a set. An undeclared array keeps its order as contract.
//!   An array concatenated from a hash map's lists ([`SetKind::GroupedBy`]) is stably sorted by the members that
//!   decide its hash-ordered part only, so the order inside each group stays compared; [`SetKind::GroupedByIfAll`]
//!   does so only for arrays of the objects that carry a named member. An array with a fixed head
//!   ([`SetKind::ArrayAfter`]) keeps that head first and sorts only what follows it.
//!   An object with masked keys ([`SetKind::Members`]) has its members sorted by their whole text.
//! - **Declared set-valued headers** ([`SET_VALUED_HEADERS`]): the comma-separated items of the value are sorted.
//! - **Declared JSON-text fields** ([`JSON_TEXT`]): a string member whose value upstream writes as a JSON document of
//!   its own is decoded and compared in canonical form under these same rules, then encoded again.
//!
//! Sorting keeps every element, so a missing, extra or duplicated element still differs.

#![allow(dead_code)] // each test crate that includes this module uses a part of it

use serde_json::Value;

/// How a set-valued field is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetKind {
    /// A JSON array (a single string, as Jackson writes a one-element `aud`, is left alone).
    Array,
    /// [`SetKind::Array`] for arrays of scalars only (a list of names); an array holding an object under the same path
    /// keeps its order as contract.
    Scalars,
    /// A string of words separated by single spaces.
    Words,
    /// A string of items separated by single commas (`Collectors.joining(",")` over a hash-ordered stream).
    Commas,
    /// A JSON array of objects whose order is a hash map's in the named members only: elements are stably sorted by
    /// those members' values (as written), and elements equal in all of them keep their relative order.
    GroupedBy(&'static [&'static str]),
    /// [`SetKind::GroupedBy`] `by`, for arrays whose every element is an object with member `has` only; other arrays
    /// under the same path (a root path matches every root array of a scenario) keep their order as contract.
    GroupedByIfAll {
        has: &'static str,
        by: &'static [&'static str],
    },
    /// A JSON array whose leading elements, when they are the named ones (as written, e.g. `"\"openid\""`) in that
    /// order, are a `List` prefix and stay in place; the elements after them are a set and are sorted.
    ArrayAfter(&'static [&'static str]),
    /// For a root path that carries arrays of different elements in one scenario: the first `(has, by)` pair whose
    /// `has` member every element carries decides, as [`SetKind::GroupedByIfAll`] `{ has, by }`; when no pair fits, an
    /// array of scalars is sorted ([`SetKind::Scalars`]) and any other array keeps its order.
    GroupedByFirstOf(&'static [(&'static str, &'static [&'static str])]),
    /// [`SetKind::Scalars`] when every element is a scalar, else [`SetKind::GroupedBy`] `by`: for a path whose
    /// declared set holds strings in one answer and objects in another of the same scenario.
    ScalarsOrGroupedBy(&'static [&'static str]),
    /// A JSON object (a Java `HashMap`) whose keys the scenario masks: its members are sorted by their whole text
    /// (key and value), not by key alone, so members with equal masked keys compare as a set of values.
    Members,
}

/// A set-valued field: `path` is the field's keys from the document root, `*` for any key and `[]` for any element of
/// an array (a document is a response body, a JWT header or payload, or a stored JSON column). `only_in` limits a rule
/// to the named scenarios or suites, for claims whose set-ness comes from how a test configures its mappers rather
/// than from the claim's name; empty means everywhere.
pub struct SetRule {
    pub path: &'static str,
    pub kind: SetKind,
    pub only_in: &'static [&'static str],
    /// The upstream type that makes the field a set (`upstream/keycloak` paths, tag 26.5.3).
    pub upstream: &'static str,
}

/// The scenarios whose documents are realm export representations (`ExportUtils.exportRealm` and the partial export
/// built on it, `model/storage-private/.../exportimport/util/ExportUtils.java`): the admin partial export's body, the
/// migration scenarios' exports, and the files `kc.sh export` writes (`export_import_master`'s `read_json`; a singleFile export's root array holds one such document per realm).
pub const EXPORT_CONTEXTS: &[&str] = &[
    "admin_partial_export",
    "admin_partial_export_consents",
    "admin_realm_import_consent_client_scope",
    "realm_import_migrations_1_9_8",
    "realm_import_migrations_2_5_5",
    "realm_import_migrations_3_4_3",
    "realm_import_migrations_4_8_3",
    "export_import_master",
    "export_fgap_v2",
];

/// The scenarios of the account REST API (`/realms/{realm}/account`): `tests/scenarios/account_rest_*`.
pub const ACCOUNT_CONTEXTS: &[&str] = &[
    "account_rest_applications",
    "account_rest_auth",
    "account_rest_credentials",
    "account_rest_frontend_url",
    "account_rest_linked_accounts",
    "account_rest_organizations",
    "account_rest_profile",
    "account_rest_profile_update",
    "account_rest_profile_update_email",
    "account_rest_resources",
    "account_rest_sessions",
    "account_rest_storage_users",
];

/// The scenarios that list serverinfo and authenticator providers while script providers are deployed.
pub const SCRIPT_DEPLOYED_CONTEXTS: &[&str] = &["script_deployed_authenticators_mappers"];

/// The scenarios whose `policy/evaluate` answers come from the admin-permissions client, built by
/// `FGAPPolicyEvaluationResponseBuilder` (services/.../authorization/admin/representation/). The plain
/// `PolicyEvaluationResponseBuilder` groups its results through a HashMap too, but no scenario records it yet.
pub const FGAP_EVALUATE_CONTEXTS: &[&str] = &[
    "admin_fgap_evaluate_nameless_resource",
    "admin_fgap_policy_evaluate",
];

/// The scenarios that read LDAP users with default (random-id) mappers: their `userProfileMetadata.attributes` order is
/// the mapper components' stream order, not contract ("collection order is not contract", user decision 2026-10-03).
/// Includes the three `testsuite_providers_ldap_*` scenarios (their user lists).
pub const LDAP_PROFILE_CONTEXTS: &[&str] = &[
    "ldap_register_timestamps",
    "ldap_user_storage_import",
    "ldap_admin_create_existing",
    "ldap_admin_update_existing",
    "ldap_account_rest",
    "ldap_external_changes",
    "testsuite_providers_ldap_binary_attributes",
    "testsuite_providers_ldap_search_window",
    "testsuite_providers_ldap_testing",
    "testsuite_providers_ldap_testing_null_config",
    "testsuite_providers_ldap_testing_groups",
    "testsuite_providers_ldap_no_cache",
    "testsuite_providers_ldap_multiple_attributes",
    "testsuite_providers_ldap_user_properties_mapping",
    "testsuite_providers_ldap_sync",
    "testsuite_providers_ldap_read_only",
    "testsuite_providers_ldap_search_pagination",
    "testsuite_providers_ldap_search_pagination_no_import",
    "testsuite_providers_ldap_user_profile",
    "testsuite_providers_ldap_providers_integration_no_import",
    "testsuite_providers_ldap_saml_letter_case",
    "testsuite_providers_ldap_integration_login_cache",
    "testsuite_providers_ldap_integration_hardcoded_search",
    "testsuite_providers_ldap_integration_sync_registration",
    "ldap_user_storage_writable",
    "ldap_writable_profile_update",
    "run_on_server_org_member_ldap",
];

/// The scenarios whose user pages hold users of a `user-password-props-arq` component (`UserPropertyFileStorage`)
/// that the page boundary cuts out of a `java.util.Properties` key set: which of the file's names a page holds
/// follows the table's iteration order, not contract (user decision 2026-10-03). Upstream's
/// `LDAPCountQueryTest` asserts the page's size only; such a page (a root array whose elements are all federated
/// users, `f:` ids) is compared by size.
pub const PROPS_PAGE_CONTEXTS: &[&str] = &[
    "testsuite_providers_ldap_count_query",
    "testsuite_providers_ldap_search_pagination_no_import",
];

/// A page of users as the size-only comparison sees it: `<N federated users>` when every user of the root array has a
/// federated (`f:`) id, `None` for any other body. The text is read, not parsed: a recorded golden holds masked
/// members (`<masked>`) that are not JSON.
fn props_page(body: &str) -> Option<String> {
    if !(body.starts_with("[{") && body.ends_with("}]")) {
        return None;
    }
    let federated = body.matches(r#""id":"f:"#).count();
    let users = body.matches(r#""username":""#).count();
    (federated > 0 && federated == users).then(|| format!("<{federated} federated users>"))
}

/// The scenarios of user-managed permissions (`uma-policy`): `tests/scenarios/authz_*uma_policy*`.
pub const UMA_POLICY_CONTEXTS: &[&str] =
    &["authz_protection_uma_policy", "authz_uma_policy_decisions"];

pub const SET_VALUED: &[SetRule] = &[
    SetRule {
        path: "scopes",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "AbstractPolicyRepresentation.scopes: a Set<String> (core/.../idm/authorization/AbstractPolicyRepresentation.java:37)",
    },
    SetRule {
        path: "[].scopes",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "AbstractPolicyRepresentation.scopes: a Set<String> (core/.../idm/authorization/AbstractPolicyRepresentation.java:37)",
    },
    SetRule {
        path: "roles",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "UmaPermissionRepresentation.roles: a Set<String> (core/.../idm/authorization/UmaPermissionRepresentation.java)",
    },
    SetRule {
        path: "[].roles",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "UmaPermissionRepresentation.roles: a Set<String> (core/.../idm/authorization/UmaPermissionRepresentation.java)",
    },
    SetRule {
        path: "groups",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "UmaPermissionRepresentation.groups: a Set<String> (core/.../idm/authorization/UmaPermissionRepresentation.java)",
    },
    SetRule {
        path: "[].groups",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "UmaPermissionRepresentation.groups: a Set<String> (core/.../idm/authorization/UmaPermissionRepresentation.java)",
    },
    SetRule {
        path: "clients",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "UmaPermissionRepresentation.clients: a Set<String> (core/.../idm/authorization/UmaPermissionRepresentation.java)",
    },
    SetRule {
        path: "[].clients",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "UmaPermissionRepresentation.clients: a Set<String> (core/.../idm/authorization/UmaPermissionRepresentation.java)",
    },
    SetRule {
        path: "users",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "UmaPermissionRepresentation.users: a Set<String> (core/.../idm/authorization/UmaPermissionRepresentation.java)",
    },
    SetRule {
        path: "[].users",
        kind: SetKind::Array,
        only_in: UMA_POLICY_CONTEXTS,
        upstream: "UmaPermissionRepresentation.users: a Set<String> (core/.../idm/authorization/UmaPermissionRepresentation.java)",
    },
    // Hash order is not contract (user decision 2026-10-03, collection-order-not-contract):.
    SetRule {
        path: "[].claims.*",
        kind: SetKind::Scalars,
        only_in: &["authz_script_permission_claims"],
        upstream: "Permission.claims of an RPT's permissions with response_mode=permissions: a HashMap of HashSets \
                   filled by ResourcePermission.addClaim (server-spi-private/.../permission/ResourcePermission.java:128-133).",
    },
    SetRule {
        path: "[].scopes",
        kind: SetKind::Scalars,
        only_in: &["authz_script_permission_claims"],
        upstream: "Permission.scopes: a HashSet<String> (core/.../representations/idm/authorization/Permission.java).",
    },
    SetRule {
        path: "[].userProfileMetadata.attributes",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: LDAP_PROFILE_CONTEXTS,
        upstream: "userProfileMetadata.attributes of an LDAP user: LDAPStorageProvider.decorateUserProfile lists the mappers' \
                   attributes in LDAPMappersComparator.sortAsc order (federation/ldap/.../LDAPStorageProvider.java:1180-1185), \
                   whose tie-break is the mapper component's id (LDAPMappersComparator.compareWithStableOrdering). These \
                   scenarios create the default mappers with random ids, so \"creation date\" and \"modify date\" \
                   (createTimestamp, modifyTimestamp) come in either order from one recording to the next; ldap_no_import \
                   fixes the ids and compares the order exactly.",
    },
    SetRule {
        path: "userProfileMetadata.attributes",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: LDAP_PROFILE_CONTEXTS,
        upstream: "userProfileMetadata.attributes of an LDAP user: LDAPStorageProvider.decorateUserProfile lists the mappers' \
                   attributes in LDAPMappersComparator.sortAsc order (federation/ldap/.../LDAPStorageProvider.java:1180-1185), \
                   whose tie-break is the mapper component's id (LDAPMappersComparator.compareWithStableOrdering). These \
                   scenarios create the default mappers with random ids, so \"creation date\" and \"modify date\" \
                   (createTimestamp, modifyTimestamp) come in either order from one recording to the next; ldap_no_import \
                   fixes the ids and compares the order exactly.",
    },
    SetRule {
        path: "roles.realm",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ExportUtils.exportRoles(realm.getRolesStream()) (model/storage-private/.../exportimport/util/ExportUtils.java:118): \
                   RealmCacheSession.getRealmRolesStream, a Set over RoleListQuery.roles (model/infinispan/.../RealmCacheSession.java:736-745; \
                   entities/RoleListQuery.java:13)",
    },
    SetRule {
        path: "roles.client.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "client.getRolesStream() of each exported client (ExportUtils.java:127), the same cached Set (RealmCacheSession.java:771-773)",
    },
    SetRule {
        path: "roles.realm.[].composites.realm",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ExportUtils.exportRole: compositeRealmRoles, a HashSet over role.getCompositesStream().collect(toSet()) (ExportUtils.java:325-350)",
    },
    SetRule {
        path: "roles.client.*.[].composites.realm",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, for client roles",
    },
    SetRule {
        path: "roles.realm.[].composites.client.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ExportUtils.exportRole: ArrayLists filled while iterating the composites' HashSet (ExportUtils.java:325-350)",
    },
    SetRule {
        path: "roles.client.*.[].composites.client.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, for client roles",
    },
    SetRule {
        path: "users.[].clientConsents.[].grantedClientScopes",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ExportUtils.exportUser's Grants (model/storage-private/.../exportimport/util/ExportUtils.java:422-427): \
                   ModelToRepresentation.toRepresentation(UserConsentModel) fills grantedClientScopes while iterating \
                   UserConsentModel.getGrantedClientScopes(), a HashSet<ClientScopeModel> \
                   (server-spi/.../models/UserConsentModel.java:29, :45)",
    },
    SetRule {
        path: "clientScopes",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "realm.getClientScopesStream() (ExportUtils.java:91): RealmCacheSession.getClientScopesStream over \
                   ClientScopeListQuery ids collected toSet() (model/infinispan/.../RealmCacheSession.java:1365-1384)",
    },
    SetRule {
        path: "components.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ExportUtils.exportComponents: realm.getComponentsStream(parentId), CachedRealm.componentsByParent filled while \
                   iterating RealmEntity.components, a HashSet<ComponentEntity> (model/infinispan/.../entities/CachedRealm.java:130, :317; \
                   model/jpa/.../entities/RealmEntity.java:201)",
    },
    SetRule {
        path: "components.*.[].subComponents.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, one level down (ExportUtils.java:293)",
    },
    SetRule {
        path: "components.*.[].config.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ComponentModel config values, added while iterating ComponentEntity.componentConfigs, a HashSet<ComponentConfigEntity> \
                   (model/jpa/.../RealmAdapter.java:2222-2225; model/jpa/.../entities/ComponentEntity.java:67)",
    },
    SetRule {
        path: "components.*.[].subComponents.*.[].config.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, for sub-components",
    },
    SetRule {
        path: "scopeMappings",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ExportUtils: one entry per client, then per client scope, the client scopes in getClientScopesStream() order \
                   (ExportUtils.java:138-210; the cached Set above)",
    },
    SetRule {
        path: "scopeMappings.[].roles",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ScopeMappingRepresentation.roles, a Set<String> (HashSet in role(), core/.../representations/idm/ScopeMappingRepresentation.java:34)",
    },
    SetRule {
        path: "clientScopeMappings.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ExportUtils: the clients' entries, then the client scopes' in getClientScopesStream() order (ExportUtils.java:138-210)",
    },
    SetRule {
        path: "clientScopeMappings.*.[].roles",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ScopeMappingRepresentation.roles, a Set<String> (ScopeMappingRepresentation.java:34)",
    },
    SetRule {
        path: "users.[].realmRoles",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ExportUtils.exportUser: names added while iterating user.getRoleMappingsStream().collect(toSet()) (ExportUtils.java:386-410)",
    },
    SetRule {
        path: "users.[].clientRoles.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, client role names by clientId",
    },
    SetRule {
        path: "groups.[].realmRoles",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ModelToRepresentation.toRepresentation(group, true): group.getRoleMappingsStream(), CachedGroup.roleMappings, a Set<String> \
                   (model/infinispan/.../entities/CachedGroup.java:56)",
    },
    SetRule {
        path: "groups.[].clientRoles.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, client role names by clientId",
    },
    SetRule {
        path: "groups.[].subGroups.[].realmRoles",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, for sub-groups (toGroupHierarchy)",
    },
    SetRule {
        path: "groups.[].subGroups.[].clientRoles.*",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, for sub-groups",
    },
    SetRule {
        path: "clients.[].defaultClientScopes",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ClientRepresentation.defaultClientScopes: client.getClientScopes(true).keySet() of a HashMap (JpaRealmProvider.java:1381)",
    },
    SetRule {
        path: "clients.[].optionalClientScopes",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the same, getClientScopes(false)",
    },
    SetRule {
        path: "clients.[].authorizationSettings.resources.[].scopes",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "ModelToRepresentation.toResourceServerRepresentation's resources (server-spi-private/.../models/utils/\
                   ModelToRepresentation.java:1317-1332): resource.getScopes(), ResourceEntity.scopes, a List read from the \
                   RESOURCE_SCOPE join table with no order column or ORDER BY (model/jpa/.../authorization/jpa/entities/\
                   ResourceEntity.java:103-108), so in the database's order of random scope ids",
    },
    SetRule {
        path: "clients.[].authorizationSettings.authorizationSchema.resourceTypes.*.scopes",
        kind: SetKind::Array,
        only_in: EXPORT_CONTEXTS,
        upstream: "the admin permissions client's AdminPermissionsSchema.getAuthorizationSchema in an export \
                   (ModelToRepresentation.java:1154): ResourceType.scopes, Set.of sets as in the root rule \
                   `authorizationSchema.resourceTypes.*.scopes`",
    },
    SetRule {
        path: "",
        kind: SetKind::Scalars,
        only_in: &["export_fgap_v2"],
        upstream: "a policy's exported `config.scopes`, `config.resources` and `config.applyPolicies` (JSON_TEXT): \
                   PolicyEntity.scopes, resources and associatedPolicies are Sets (model/jpa/.../authorization/jpa/\
                   entities/PolicyEntity.java:110-121) whose names the providers' onExport write as a JSON array; the scenario's documents are objects, so only those texts have a root array",
    },
    SetRule {
        path: "scope",
        kind: SetKind::Words,
        only_in: &[],
        upstream: "DefaultClientSessionContext.getScopeString (services/.../services/util/DefaultClientSessionContext.java:199): \
                   the names of getClientScopesStream(), a Set<ClientScopeModel> collected with Collectors.toSet() (:134), \
                   joined by spaces; `openid` prepended by TokenUtil.attachOIDCScope. RFC 6749 §3.3: order does not matter. \
                   The same string is the token response's, the tokens' and introspection's `scope`.",
    },
    SetRule {
        path: "[].details.scope",
        kind: SetKind::Words,
        only_in: &[],
        upstream: "the same getScopeString() as the event's `scope` detail: AccessTokenResponseBuilder.build \
                   (services/.../protocol/oidc/TokenManager.java:1375-1377, event.detail(Details.SCOPE, responseScope)), \
                   listed by GET .../events as EventRepresentation.details (a Map<String, String>). The stored \
                   details_json_long_value column is a document of its own, covered by `scope`.",
    },
    SetRule {
        path: "[].details.fields_to_update",
        kind: SetKind::Commas,
        only_in: &[],
        upstream: "VerifyUserProfile.requiredActionChallenge's VERIFY_PROFILE event: collectFields joins the distinct \
                   fields of Validation.getFormErrorsFromValidation(ve.getErrors()) with \",\" \
                   (services/.../authentication/requiredactions/VerifyUserProfile.java:94, :99-101); getErrors() \
                   concatenates the values of ValidationException.errors, a HashMap keyed by error message \
                   (server-spi-private/.../userprofile/ValidationException.java:51-56, :102), so fields failing \
                   different validators come in hash order. Listed by GET .../events as EventRepresentation.details.",
    },
    SetRule {
        path: "realm_access.roles",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "AccessToken.Access.roles: Set<String>, a HashSet (core/.../representations/AccessToken.java:41, :52, :74)",
    },
    SetRule {
        path: "resource_access.*.roles",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "AccessToken.Access.roles: Set<String>, a HashSet (core/.../representations/AccessToken.java:41, :52, :74)",
    },
    SetRule {
        path: "realm_access.*",
        kind: SetKind::Array,
        only_in: &["admin_console_whoami"],
        upstream: "AdminConsole.WhoAmI.realmAccess: Map<String, Set<String>> (services/.../resources/admin/AdminConsole.java:108-109), \
                   each realm's role names collected with Collectors.toSet() in getRealmAdminAccess (:303-309). Two oracle \
                   recordings of admin_console_whoami order realm-admin's 19 roles differently (view-realm and \
                   view-identity-providers swap). Only there: a token's `realm_access` is `realm_access.roles`.",
    },
    SetRule {
        path: "authorizationSchema.resourceTypes.*.scopes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "ResourceType.scopes: Set<String> (core/.../representations/idm/authorization/ResourceType.java:30); the \
                   admin-permissions schema's are Set.of(...) (server-spi-private/.../authorization/fgap/AdminPermissionsSchema.java:103-106), \
                   whose iteration order is salted per JVM: two oracle recordings of admin_fgap_resource_server order every \
                   resource type's scopes differently. `resourceTypes` itself is a Map (AuthorizationSchema.java), an object. \
                   The `scopeAliases` values are Set.of sets too, but of one element each, so no rule is needed for them.",
    },
    SetRule {
        path: "results",
        kind: SetKind::Array,
        only_in: &[
            "admin_partial_import",
            "admin_fgap_partial_import",
            "deployed_script_policy",
            "admin_partial_import_order_flush",
        ],
        upstream: "PartialImportResults.importResults: a HashSet<PartialImportResult> (server-spi-private/.../partialimport/PartialImportResults.java:38), \
                   and PartialImportResult has no hashCode, so the order is identity-hash order: two oracle recordings of \
                   admin_partial_import answer a role overwrite's OVERWRITTEN and ADDED results in opposite orders.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &["admin_partial_import"],
        upstream: "GET roles/{name}/composites streams the role's composites, CachedRole.composites, a HashSet \
                   (model/infinispan/.../entities/CachedRole.java:42); GET clients/{id}/default-client-scopes lists the values of \
                   ClientModel.getClientScopes(true), a Map keyed by scope name (server-spi/.../models/ClientModel.java:249; \
                   services/.../resources/admin/ClientResource.java:397-404). Two oracle recordings order the default client scopes differently, and keyclaw \
                   orders the composites differently from the oracle. These are the scenario's only root arrays of more than \
                   one element with a `name` member.",
    },
    SetRule {
        path: "results.[].scopes",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "EvaluationResultRepresentation.scopes is a List (core/.../idm/authorization/PolicyEvaluationResponse.java:72), \
                   filled from the permission's scopes (FGAPPolicyEvaluationResponseBuilder.java:80-87), which \
                   PolicyEvaluationService.createPermissions collects from a HashSet of the requested or the resource type's \
                   scopes (services/.../authorization/admin/PolicyEvaluationService.java:209-227)",
    },
    SetRule {
        path: "results.[].allowedScopes",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "EvaluationResultRepresentation.allowedScopes: a HashSet<ScopeRepresentation> (PolicyEvaluationResponse.java:75), \
                   set from Collectors.toSet() (FGAPPolicyEvaluationResponseBuilder.java:108-111)",
    },
    SetRule {
        path: "results.[].deniedScopes",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "EvaluationResultRepresentation.deniedScopes: a HashSet<ScopeRepresentation> (PolicyEvaluationResponse.java:76; \
                   FGAPPolicyEvaluationResponseBuilder.java:108-118)",
    },
    SetRule {
        path: "results.[].policies",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "EvaluationResultRepresentation.policies: a HashSet<PolicyResultRepresentation> hashed by policy name \
                   (PolicyEvaluationResponse.java:73, :160-170; FGAPPolicyEvaluationResponseBuilder.java:89-106)",
    },
    SetRule {
        path: "results.[].policies.[].scopes",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "PolicyResultRepresentation.scopes: a HashSet<String> (PolicyEvaluationResponse.java:132), set to the \
                   policy's scope names from Collectors.toSet() (FGAPPolicyEvaluationResponseBuilder.java:100, :144-152)",
    },
    SetRule {
        path: "results.[].policies.[].policy.scopes",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "AbstractPolicyRepresentation.scopes: a Set<String> (core/.../idm/authorization/AbstractPolicyRepresentation.java:37) \
                   from Collectors.toSet() (FGAPPolicyEvaluationResponseBuilder.java:144-146)",
    },
    SetRule {
        path: "results.[].policies.[].policy.resources",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "AbstractPolicyRepresentation.resources: a Set<String> (AbstractPolicyRepresentation.java:36) from \
                   Collectors.toSet() (FGAPPolicyEvaluationResponseBuilder.java:142)",
    },
    SetRule {
        path: "results.[].policies.[].associatedPolicies",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "PolicyResultRepresentation.associatedPolicies is a List (PolicyEvaluationResponse.java:131) of \
                   Result.PolicyResult.getAssociatedPolicies(), the values of a HashMap keyed by policy id \
                   (server-spi-private/.../authorization/policy/evaluation/Result.java:83, :113; \
                   FGAPPolicyEvaluationResponseBuilder.java:157)",
    },
    SetRule {
        path: "results.[].policies.[].associatedPolicies.[].scopes",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "As results.[].policies.[].scopes, one level down (toRepresentation recurses, \
                   FGAPPolicyEvaluationResponseBuilder.java:157)",
    },
    SetRule {
        path: "results.[].policies.[].associatedPolicies.[].policy.scopes",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "As results.[].policies.[].policy.scopes, one level down \
                   (FGAPPolicyEvaluationResponseBuilder.java:144-146, :157)",
    },
    SetRule {
        path: "results.[].policies.[].associatedPolicies.[].policy.resources",
        kind: SetKind::Array,
        only_in: FGAP_EVALUATE_CONTEXTS,
        upstream: "As results.[].policies.[].policy.resources, one level down \
                   (FGAPPolicyEvaluationResponseBuilder.java:142, :157)",
    },
    SetRule {
        path: "allowed-origins",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "AccessToken.allowedOrigins: Set<String> (core/.../representations/AccessToken.java:133)",
    },
    SetRule {
        path: "aud",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "JsonWebToken.audience: String[] (core/.../representations/JsonWebToken.java:63) filled by addAudience while \
                   AudienceResolveProtocolMapper.setAudience iterates the resolved resource access, a HashMap \
                   (services/.../oidc/mappers/AudienceResolveProtocolMapper.java:144; AccessToken.java:194)",
    },
    SetRule {
        path: "groups",
        kind: SetKind::Array,
        only_in: &["password_grant", "userinfo", "postgres_tokens"],
        upstream: "the `microprofile-jwt` scope's `groups` mapper is an oidc-usermodel-realm-role-mapper: the realm role names, \
                   a Set<String> (services/.../oidc/mappers/AbstractUserRoleMappingMapper.java:62-69). Not everywhere: \
                   the group-membership mapper's `groups` is a List sorted by group name (GroupMembershipMapper.java:100, \
                   model/infinispan/.../UserAdapter.java:476). In postgres_tokens both write `groups` for a user in one \
                   group, so no group-name order is hidden there.",
    },
    SetRule {
        path: "requiredActions",
        // A realm document's `requiredActions` (an export file) is a list of objects sorted by priority
        // (ModelToRepresentation.exportRequiredActions, server-spi-private/.../ModelToRepresentation.java:711-714;
        // JPA RealmAdapter.getRequiredActionProvidersStream sorted by RequiredActionComparator,
        // model/jpa/.../RealmAdapter.java:1959-1962): its order is contract.
        kind: SetKind::Scalars,
        only_in: &[],
        upstream: "UserRepresentation.requiredActions is a List<String> (core/.../representations/idm/UserRepresentation.java:39) \
                   filled from UserModel.getRequiredActionsStream() (ModelToRepresentation.java:320), which the user cache \
                   serves from CachedUser.requiredActions, a Set<String> collected with Collectors.toSet() \
                   (model/infinispan/.../cache/infinispan/entities/CachedUser.java:51, :73)",
    },
    SetRule {
        path: "[].requiredActions",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each user of GET users (UsersResource lists UserRepresentations)",
    },
    SetRule {
        path: "attributes.[].permissions.view",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "UPAttributePermissions.view: Set<String> (core/.../representations/userprofile/config/UPAttributePermissions.java:36-37), \
                   a HashSet as Jackson binds it and as clone() copies it (:76-77)",
    },
    SetRule {
        path: "attributes.[].permissions.edit",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "UPAttributePermissions.edit: Set<String> (core/.../representations/userprofile/config/UPAttributePermissions.java:36-37), \
                   a HashSet as Jackson binds it and as clone() copies it (:76-77)",
    },
    SetRule {
        path: "attributes.[].required.roles",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "UPAttributeRequired.roles: Set<String> (core/.../representations/userprofile/config/UPAttributeRequired.java:35-36), \
                   a HashSet as Jackson binds it and as clone() copies it (:81-82)",
    },
    SetRule {
        path: "attributes.[].required.scopes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "UPAttributeRequired.scopes: Set<String> (core/.../representations/userprofile/config/UPAttributeRequired.java:35-36), \
                   a HashSet as Jackson binds it and as clone() copies it (:81-82)",
    },
    SetRule {
        path: "attributes.[].selector.scopes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "UPAttributeSelector.scopes: Set<String> (core/.../representations/userprofile/config/UPAttributeSelector.java:33), \
                   a HashSet as Jackson binds it and as clone() copies it (:58)",
    },
    SetRule {
        path: "requiredCredentials",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "RealmRepresentation.requiredCredentials: Set<String> (core/.../representations/idm/RealmRepresentation.java:121), \
                   filled with Collectors.toSet() over the required credential types (server-spi-private/.../models/utils/ModelToRepresentation.java:622-626)",
    },
    SetRule {
        path: "[].requiredCredentials",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each realm of GET /admin/realms",
    },
    SetRule {
        path: "supportedLocales",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "RealmRepresentation.supportedLocales: Set<String> (RealmRepresentation.java:202), filled with Collectors.toSet() \
                   (ModelToRepresentation.java:639-641) over CachedRealm.supportedLocales, a Set<String> \
                   (model/infinispan/.../cache/infinispan/entities/CachedRealm.java:170, :274; JPA RealmEntity.java:228)",
    },
    SetRule {
        path: "[].supportedLocales",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each realm of GET /admin/realms",
    },
    SetRule {
        path: "eventsListeners",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "RealmRepresentation.eventsListeners and RealmEventsConfigRepresentation.eventsListeners are List<String> (RealmRepresentation.java:191; RealmEventsConfigRepresentation.java:29) \
                   collected in stream order from realm.getEventsListenersStream() (ModelToRepresentation.java:494, :724), which streams \
                   CachedRealm.eventsListeners, a Set<String> collected with Collectors.toSet() (CachedRealm.java:158, :253; JPA RealmEntity.java:172 \
                   is a Set<String> element collection too)",
    },
    SetRule {
        path: "[].eventsListeners",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each realm of GET /admin/realms",
    },
    SetRule {
        path: "enabledEventTypes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "RealmRepresentation.enabledEventTypes and RealmEventsConfigRepresentation.enabledEventTypes are List<String> (RealmRepresentation.java:192; RealmEventsConfigRepresentation.java:30) \
                   collected in stream order from realm.getEnabledEventTypesStream() (ModelToRepresentation.java:496, :726), which streams \
                   CachedRealm.enabledEventTypes, a Set<String> collected with Collectors.toSet() (CachedRealm.java:159, :254; JPA RealmEntity.java:177 \
                   is a Set<String> element collection too)",
    },
    SetRule {
        path: "[].enabledEventTypes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each realm of GET /admin/realms",
    },
    SetRule {
        path: "errors",
        kind: SetKind::GroupedBy(&["errorMessage", "field"]),
        only_in: &[],
        upstream: "ErrorRepresentation.errors of a user-profile validation answer: UserResource.validateUserProfile adds one \
                   ErrorRepresentation per ValidationException.getErrors() element (services/.../resources/admin/UserResource.java:276-289). \
                   getErrors() concatenates the lists of a HashMap<String, List<Error>> keyed by message key \
                   (server-spi-private/.../userprofile/ValidationException.java:41, :51-55, :102, :110); each list is filled \
                   while DefaultUserProfile.validate iterates DefaultAttributes' names (DefaultUserProfile.java:82), a \
                   HashMap<String, List<String>> (DefaultAttributes.java:67). So the order of message keys and, within one, of \
                   attributes is a hash order; one attribute's errors with one message key keep validator order, which stays \
                   compared. No upstream test asserts the order of more than one element (AccountRestServiceTest.updateError \
                   uses containsInAnyOrder; ValidatorsTest's errors[1] are one validator's ValidationContext, not this list).",
    },
    SetRule {
        path: "defaultClientScopes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "ClientRepresentation.defaultClientScopes / optionalClientScopes: new LinkedList<>(clientModel.getClientScopes(bool).keySet()) \
                   (server-spi-private/.../models/utils/ModelToRepresentation.java:878-879); JpaRealmProvider.getClientScopes collects \
                   them with Collectors.toMap, a HashMap (model/jpa/.../JpaRealmProvider.java:1381)",
    },
    SetRule {
        path: "optionalClientScopes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same (ModelToRepresentation.java:879)",
    },
    SetRule {
        path: "[].defaultClientScopes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each client of GET clients",
    },
    SetRule {
        path: "[].optionalClientScopes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each client of GET clients",
    },
    SetRule {
        path: "redirectUris",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "ClientRepresentation.redirectUris / webOrigins: new LinkedList<>(clientModel.getRedirectUris() / getWebOrigins()) \
                   (ModelToRepresentation.java:881-889), both Set<String> (server-spi/.../models/ClientModel.java; the JPA entity's \
                   redirectUris and webOrigins are Set<String>, model/jpa/.../entities/ClientEntity.java)",
    },
    SetRule {
        path: "webOrigins",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same (ModelToRepresentation.java:886-889)",
    },
    SetRule {
        path: "[].redirectUris",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each client of GET clients",
    },
    SetRule {
        path: "[].webOrigins",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each client of GET clients",
    },
    SetRule {
        path: "redirect_uris",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "OIDC client registration answers: DescriptionConverter.toExternalResponse sets redirect_uris from \
                   ClientRepresentation.getRedirectUris() (services/.../clientregistration/oidc/DescriptionConverter.java:374), \
                   filled with new LinkedList<>(clientModel.getRedirectUris()) (ModelToRepresentation.java:881-883), a Set<String> \
                   (server-spi/.../models/ClientModel.java:137; JPA ClientEntity.java:106, :232-235 a HashSet)",
    },
    SetRule {
        path: "post_logout_redirect_uris",
        kind: SetKind::Array,
        only_in: &[
            "client_registration_leftovers",
            "client_registration_post_logout_plus",
        ],
        upstream: "Set-valued only when the stored attribute is empty: OIDCAdvancedConfigWrapper.getPostLogoutRedirectUris then \
                   falls back to the representation's redirect URIs, the set above (services/.../protocol/oidc/\
                   OIDCAdvancedConfigWrapper.java:460-468; answered at DescriptionConverter.java:452-453), or when the \
                   stored list contains '+', a Collectors.toSet set joined with the redirect URIs (:474-484). An explicitly \
                   registered list is answered in its stored order (:486-487; the oracle keeps the sent order through \
                   create, read and update in client_registration_post_logout, which this rule leaves ordered). So the \
                   rule is limited to the scenario whose multi-URI registrations send no post_logout_redirect_uris and \
                   to the one that sends '+'.",
    },
    SetRule {
        path: "protocolMappers",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "ClientRepresentation / ClientScopeRepresentation.protocolMappers: getProtocolMappersStream() mapped in order \
                   (ModelToRepresentation.java:891-894, :~556), which the cache serves as mappersById.values(), a HashMap built \
                   with Collectors.toMap (model/infinispan/.../entities/AbstractCachedClientScope.java:24-25, :39)",
    },
    SetRule {
        path: "[].protocolMappers",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each client of GET clients and each scope of GET client-scopes",
    },
    SetRule {
        path: "clients.[].protocolMappers",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each client of a partial export (ModelToRepresentation.toRepresentation(client) in ExportUtils.exportRealm)",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByIfAll {
            has: "decisionStrategy",
            by: &["name"],
        },
        only_in: &["admin_management_permissions_v1"],
        upstream: "GET clients/{id}/authz/resource-server/policy lists the policies JPAPolicyStore.find selects by server id \
                   with no ORDER BY (model/jpa/.../authorization/jpa/store/JPAPolicyStore.java:150-). The rows come back in the \
                   database's physical order, which on SQL Server is its clustered primary key's (random ids) and on PostgreSQL \
                   the insertion order; the oracle and keyclaw then list the policies of one database differently.",
    },
    SetRule {
        path: "clientScopes.[].protocolMappers",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same, for each client scope of a partial export (ExportUtils.exportRealm)",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &[
            "admin_clients",
            "admin_realm_client_scopes_features_disabled_196",
        ],
        upstream: "GET clients/{id}/default-client-scopes and optional-client-scopes: client.getClientScopes(bool).values().stream() \
                   (services/.../resources/admin/ClientResource.java getDefaultClientScopes), the values of a HashMap \
                   (JpaRealmProvider.java:1381); GET client-scopes: realm.getClientScopesStream(), served by the realm cache from \
                   a Set (model/infinispan/.../RealmCacheSession.getClientScopesStream); GET .../protocol-mappers/models: \
                   getProtocolMappersStream(), a HashMap's values (AbstractCachedClientScope.java:39). Only these root arrays \
                   occur in the scenario.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &["client_tenant_setup"],
        upstream: "GET client-scopes and GET clients/{id}/default-client-scopes, as for admin_clients above (a Set in the \
                   realm cache; the values of a HashMap, JpaRealmProvider.java:1381). The scenario's other root arrays are \
                   sorted too and lose nothing they carry as contract here except the required actions' priority order, \
                   which admin_required_actions compares: groups come sorted by name on both sides, user lists hold one \
                   user or none and have no `name` member.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["providerType", "providerId", "subType", "name"]),
        only_in: &["admin_components", "realm_import_migrations_groups"],
        upstream: "GET components: realm.getComponentsStream(...) (services/.../resources/admin/ComponentResource.java:85-94), \
                   served by the realm cache from componentsByParent / componentsByParentAndType, MultivaluedHashMaps filled \
                   from RealmEntity.components, a HashSet<ComponentEntity> (model/infinispan/.../entities/CachedRealm.java:130-131, \
                   :314-319; model/jpa/.../entities/RealmEntity.java:201). Only these root arrays occur in the scenario.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["id"]),
        only_in: &["admin_components_sub_types"],
        upstream: "GET components/{id}/sub-component-types: ComponentResource.getSubcomponentConfig streams \
                   getProviderFactoriesStream(providerClass) (services/.../resources/admin/ComponentResource.java:252-254), \
                   the values of the type's HashMap<String, ProviderFactory> keyed by factory id \
                   (quarkus/runtime/.../integration/QuarkusKeycloakSessionFactory.java:76; \
                   services/.../services/DefaultKeycloakSessionFactory.java:323, :423-431). Each element's `properties` \
                   is a List and keeps its order. The scenario's other root arrays (component lists) hold one element \
                   or masked ids and are unchanged.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["id"]),
        only_in: &["admin_client_registration_policy_providers"],
        upstream: "GET client-registration-policy/providers: ClientRegistrationPolicyResource.getProviders streams \
                   getProviderFactoriesStream(ClientRegistrationPolicy.class) \
                   (services/.../resources/admin/ClientRegistrationPolicyResource.java:80), the values of the type's \
                   HashMap<String, ProviderFactory> keyed by factory id (quarkus/runtime/.../integration/\
                   QuarkusKeycloakSessionFactory.java:76). Each element's `properties` is a List and keeps its order. \
                   The scenario's other root array (the client scope list) holds one element.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["type"]),
        only_in: &[
            "required_action_webauthn_register",
            "required_action_webauthn_register_passwordless",
            "required_action_webauthn_register_kc_action",
        ],
        upstream: "GET .../events: JpaEventQuery orders by `time` descending only (model/jpa/.../events/JpaEventQuery.java), \
                   and WebAuthnRegister.processAction writes its event and the deprecated CUSTOM_REQUIRED_ACTION clone in \
                   the same millisecond (services/.../requiredactions/WebAuthnRegister.java processAction, setErrorResponse), \
                   a tie the database resolves either way: two scenarios of one recording ordered the success pair \
                   differently. The `time` member is masked, so the list is stably sorted by `type`, \
                   which keeps the order of events of one type. The scenarios' other root array, the credential list, has \
                   one element per type.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["type"]),
        only_in: &[
            "logout_sessions_required_actions",
            "logout_sessions_update_email_token",
        ],
        upstream: "GET .../events: JpaEventQuery orders by `time` descending only (model/jpa/.../events/JpaEventQuery.java), \
                   and AuthenticatorUtil.logoutOtherSessions (services/.../authentication/AuthenticatorUtil.java:179-200) \
                   writes one LOGOUT per removed session within the milliseconds of the request's own success event, a tie \
                   the database resolves either way (two recordings ordered the LOGOUT and UPDATE_EMAIL events differently). \
                   The `time` member is masked, so the list is stably sorted by `type`; the LOGOUT events of one request differ \
                   only in their masked ids.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["type"]),
        only_in: &["old_suite_script_providers"],
        upstream: "GET .../authz/resource-server/policy/providers: PolicyService.findPolicyProviders streams \
                   AuthorizationProvider.getProviderFactoriesStream (services/.../authorization/admin/\
                   PolicyService.java:326; server-spi-private/.../authorization/AuthorizationProvider.java:134), \
                   getProviderFactoriesStream(PolicyProvider.class), the values of the type's HashMap<String, \
                   ProviderFactory> keyed by factory id (quarkus/runtime/.../integration/\
                   QuarkusKeycloakSessionFactory.java:75); `type` is the factory id. The scenario's other root array \
                   (the client lookup) holds one element.",
    },
    SetRule {
        path: "[].config.*",
        kind: SetKind::Array,
        only_in: &["admin_components", "realm_import_migrations_groups"],
        upstream: "ComponentModel config values: RealmAdapter.entityToModel adds them while iterating \
                   ComponentEntity.componentConfigs, a HashSet<ComponentConfigEntity> (model/jpa/.../RealmAdapter.java:2222-2225; \
                   model/jpa/.../entities/ComponentEntity.java:67)",
    },
    SetRule {
        path: "config.*",
        kind: SetKind::Array,
        only_in: &["admin_components", "realm_import_migrations_groups"],
        upstream: "the same, for GET components/{id}",
    },
    SetRule {
        path: "defaultGroups",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "RealmRepresentation.defaultGroups: the paths of realm.getDefaultGroupsStream() \
                   (server-spi-private/.../models/utils/ModelToRepresentation.java:616), which streams \
                   RealmEntity.defaultGroupIds, a Set<String> element collection (model/jpa/.../entities/RealmEntity.java:162; \
                   model/jpa/.../RealmAdapter.java:774)",
    },
    SetRule {
        path: "profileInfo.disabledFeatures",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "ServerInfoAdminResource.createProfileInfo / names(Set<Profile.Feature>) \
                   (services/.../resources/admin/info/ServerInfoAdminResource.java:419, :426-432) copies \
                   Profile.getDisabledFeatures(), a Set<Feature> collected with Collectors.toSet() \
                   (common/.../common/Profile.java:495-497); enum identity hashes reorder it on every JVM start",
    },
    SetRule {
        path: "profileInfo.previewFeatures",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same names(...) of Profile.getPreviewFeatures(), a Set<Feature> collected with Collectors.toSet() \
                   (ServerInfoAdminResource.java:420; common/.../common/Profile.java:506-509)",
    },
    SetRule {
        path: "profileInfo.experimentalFeatures",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "the same names(...) of Profile.getExperimentalFeatures() = getFeatures(Type.EXPERIMENTAL), a Set<Feature> \
                   collected with Collectors.toSet() (ServerInfoAdminResource.java:421; common/.../common/Profile.java:511-520)",
    },
    SetRule {
        path: "features.[].dependencies",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "FeatureRepresentation.dependencies, a Set<String> (core/.../representations/info/FeatureRepresentation.java:10), \
                   filled by getFeatureRep from Feature.getDependencies() with Collectors.toSet() \
                   (ServerInfoAdminResource.java:441-442; common/.../common/Profile.java:212). The `features` array itself \
                   iterates Profile.features, a LinkedHashMap (Profile.java:326), and keeps its order as contract.",
    },
    SetRule {
        path: "composites.realm",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "RoleRepresentation.Composites.realm, a Set<String> (core/.../representations/idm/RoleRepresentation.java:44), \
                   as the admin event of POST roles writes the bound request body",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &[
            "admin_roles",
            "admin_role_mappings",
            "admin_roles_scope_param",
            "realm_import_migrations_groups",
            "ldap_mapper_import",
            "ldap_mapper_proxy",
            "ldap_mapper_proxy_no_import",
            "ldap_mapper_uid",
            "ldap_mappings_created_on_read",
        ],
        upstream: "role lists served from the realm cache: GET roles / clients/{id}/roles and the effective and available \
                   role mappings filter realm.getRolesStream() / client.getRolesStream(), RealmCacheSession \
                   getRealmRolesStream / getClientRolesStream (model/infinispan/.../RealmCacheSession.java:736-745, :771-773: \
                   Collectors.toSet() on a miss, a HashSet on a hit, over RoleListQuery.roles, a Set<String>, \
                   entities/RoleListQuery.java:13); composites from CachedRole.composites, a HashSet \
                   (entities/CachedRole.java:42); direct mappings from CachedUser / CachedGroup roleMappings, a Set<String> \
                   (entities/CachedUser.java:74, entities/CachedGroup.java:56). Paged and searched role lists come ordered \
                   by name from JPA and compare equal under this rule. Root arrays of other elements (users, admin events) \
                   have no `name` member and keep their order. In admin_roles_scope_param two recordings of the oracle \
                   order the unpaged realm roles, the default role's composites and a user's effective realm roles \
                   differently (random role ids); its only other root array with `name` is a one-element client list.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &["admin_clients_misc"],
        upstream: "GET clients/{id}/default-client-scopes and optional-client-scopes: client.getClientScopes(bool).values().stream() \
                   (services/.../resources/admin/ClientResource.java getDefaultClientScopes), the values of a HashMap \
                   (JpaRealmProvider.java:1381). Only these root arrays have a `name` member in the scenario; the admin \
                   events list keeps its order.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &["admin_clients_scope_mappings", "custom_storage_members"],
        upstream: "role lists of ScopeMappedResource / ScopeMappedClientResource and ClientScopeEvaluateScopeMappingsResource: \
                   direct scope mappings from CachedClient.scope / CachedClientScope.scope, HashSets \
                   (model/infinispan/.../entities/CachedClient.java:53, entities/CachedClientScope.java:40; \
                   cache/infinispan/ClientAdapter.java:242-246); the available, composite, granted and not-granted forms filter \
                   realm.getRolesStream() / client.getRolesStream(), served from RoleListQuery.roles, a Set<String> \
                   (RealmCacheSession.java:736-745, :771-773). In custom_storage_members the hardcoded storage client's available \
                   realm roles filter the same realm role set. Root arrays of other elements (admin events) have no `name` \
                   member and keep their order.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByIfAll {
            has: "internalId",
            by: &["alias"],
        },
        only_in: &["admin_organization_idps"],
        upstream: "GET organizations/{id}/identity-providers streams OrganizationModel.getIdentityProviders(): \
                   InfinispanIdentityProviderStorageProvider.getByOrganization caches the broker ids with \
                   Collectors.toSet(), a HashSet (model/infinispan/.../idp/InfinispanIdentityProviderStorageProvider.java:213), \
                   and CachedOrganization keeps them in one too (model/infinispan/.../organization/CachedOrganization.java:57); \
                   two recordings of the oracle ordered b1 and b2 differently (dispatch item 174). Gated on `internalId` \
                   (an IdentityProviderRepresentation member): the scenario's `GET organizations` list also has `alias` \
                   but is ordered by name in JPA (model/jpa/.../organization/jpa/JpaOrganizationProvider.java:300), so it \
                   stays compared in order.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByFirstOf(&[
            ("inUse", &["clientId"]),
            ("realmId", &["type"]),
            ("domains", &["alias"]),
        ]),
        only_in: ACCOUNT_CONTEXTS,
        upstream: "GET account/applications: AccountRestService.applications() collects the clients into a HashSet<ClientModel> \
                   (:458-478) and streams it, so the list is in hash order; `clientId` is unique, so sorting by it sorts the \
                   whole set (only the elements that carry `inUse` are application entries). The events list of GET \
                   .../events is ordered by time only (model/jpa/.../events/JpaEventQuery.java), so events written in the same \
                   millisecond (REMOVE_CREDENTIAL and REMOVE_TOTP of one request) come in no stable order; the `time` member \
                   is masked, so the list is stably sorted by `type`, which keeps the order of events of one type compared and \
                   gives up the order across types. GET account/supportedLocales streams RealmModel.getSupportedLocalesStream(), \
                   the cached realm's Set<String> (AccountRestService.java:229-233; model/infinispan/.../entities/CachedRealm.java, \
                   Collectors.toSet()), so a realm with several locales answers in hash order: a root array of scalars sorts. \
                   GET account/organizations streams OrganizationProvider.getByMember(user), which the cache serves from \
                   CachedOrganizationIds.orgIds, built from Collectors.toSet() (model/infinispan/.../organization/InfinispanOrganizationProvider.java:271-280, \
                   CachedOrganizationIds.java:41-46), so the list is in hash order and ignores `first`/`max`; `alias` is unique, so \
                   sorting by it sorts the set, and only lists whose every element carries `domains` do (the admin list \
                   orders by name in JPA and has no `domains` for an organization without domains). \
                   Arrays of other elements (credential containers, sessions) keep their order.",
    },
    SetRule {
        path: "grantedScopes",
        kind: SetKind::GroupedBy(&["name", "displayText"]),
        only_in: ACCOUNT_CONTEXTS,
        upstream: "ConsentRepresentation.grantedScopes of GET/POST/PUT applications/{clientId}/consent: \
                   AccountRestService.modelToRepresentation(UserConsentModel) streams UserConsentModel.getGrantedClientScopes(), \
                   a HashSet<ClientScopeModel> (:287-292; server-spi/.../models/UserConsentModel.java:29, :45). The scope `id` is \
                   masked, so the entries are sorted by their name and display text.",
    },
    SetRule {
        path: "[].consent.grantedScopes",
        kind: SetKind::GroupedBy(&["name", "displayText"]),
        only_in: ACCOUNT_CONTEXTS,
        upstream: "the same, inside the entries of GET account/applications",
    },
    SetRule {
        path: "[].domains",
        kind: SetKind::ScalarsOrGroupedBy(&["name"]),
        only_in: ACCOUNT_CONTEXTS,
        upstream: "GET account/organizations: OrganizationsResource.toRepresentation sets domains to a Collectors.toSet() of \
                   the domain names, a HashSet<String> (services/.../resources/account/OrganizationsResource.java:67), unlike \
                   the admin representation's domain objects; a scenario of the account API reads both, so objects keep the \
                   admin rule's sort by name.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByIfAll {
            has: "type",
            by: &["clientId"],
        },
        only_in: &[
            "saml_client_frontchannel_logout",
            "saml_client_frontchannel_logout_post",
        ],
        upstream: "GET events?type=LOGOUT: JpaEventQuery orders by `time` descending only \
                   (model/jpa/.../events/JpaEventQuery.java), and a SAML front-channel logout writes two LOGOUT events in the \
                   same millisecond (SamlService.handleSamlResponse's blank one, then the OIDC client's \
                   AuthenticationManager.finishBrowserLogout one), so their order is a tie the database resolves either way \
                   (two recordings of the oracle). Sorted by `clientId`; the time order \
                   is masked in the scenarios anyway.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByIfAll {
            has: "type",
            by: &["clientId"],
        },
        only_in: &[
            "saml_idp_sp_logout",
            "saml_idp_artifact_login",
            "saml_idp_artifact_logout",
            "saml_idp_artifact_ext",
            "saml_idp_artifact_sp",
        ],
        upstream: "GET events: JpaEventQuery orders by `time` descending only (model/jpa/.../events/JpaEventQuery.java), \
                   and an SP's LogoutResponse that resumes a SAML logout writes two LOGOUT events in the same millisecond \
                   (SamlProtocol.finishBrowserLogout's, then SamlService.handleSamlResponse's blank one; \
                   services/.../protocol/saml/SamlService.java:260-261, SamlProtocol.java:793-801), a tie the database \
                   resolves either way. Sorted by `clientId` (stable): each client's events stay compared in order, \
                   with their users in `details.username`; the order across clients is given up (the time is masked).",
    },
    SetRule {
        path: "[].clients",
        kind: SetKind::Members,
        only_in: &[
            "saml_idp_sp_logout",
            "saml_idp_artifact_login",
            "saml_idp_artifact_logout",
            "saml_idp_artifact_ext",
            "saml_idp_artifact_sp",
        ],
        upstream: "UserSessionRepresentation.clients: a HashMap<String, String> of client id to clientId \
                   (core/.../representations/idm/UserSessionRepresentation.java:35), filled per client session \
                   (server-spi-private/.../models/utils/ModelToRepresentation.java:815); the scenario masks the client \
                   ids, so the members are compared as a set of key-value texts.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByIfAll {
            has: "offline",
            by: &["clientId"],
        },
        only_in: &["events_uncaught_plain"],
        upstream: "GET client-session-stats: RealmAdminResource.getClientSessionStats walks a HashMap<String, Long> of client \
                   ids (services/.../resources/admin/RealmAdminResource.java), and the scenario's clients get random ids, so \
                   two clients with sessions come in an order that follows their ids (two recordings of the oracle). Gated on \
                   `offline`, which only a stats entry carries, and sorted by `clientId`, which is unique in a realm.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByIfAll {
            has: "parentId",
            by: &["path"],
        },
        only_in: &["testsuite_providers_ldap_testing_groups"],
        upstream: "GET default-groups streams RealmModel.getDefaultGroupsStream(), which RealmAdapter (model/jpa/.../RealmAdapter.java:773) \
                   builds from the realm's default group ids, a hash-ordered collection, so two default groups come in an order \
                   that follows their random ids (two recordings of the oracle). Gated on `parentId`, which \
                   the brief representation of a default group carries (a subgroup here), and sorted by `path`, which is unique.",
    },
    SetRule {
        path: "componentTypes.*",
        kind: SetKind::GroupedByIfAll {
            has: "id",
            by: &["id"],
        },
        only_in: SCRIPT_DEPLOYED_CONTEXTS,
        upstream: "GET serverinfo componentTypes: ServerInfoAdminResource.setProviders puts one list per component SPI, filled \
                   from the HashMap of its factories (services/.../resources/admin/info/ServerInfoAdminResource.java \
                   :147-158, :292-317), so entries come in hash order; `id` is unique per list.",
    },
    SetRule {
        path: "componentTypes.*.[].properties.[].options",
        kind: SetKind::Scalars,
        only_in: SCRIPT_DEPLOYED_CONTEXTS,
        upstream: "GET serverinfo componentTypes of the client registration policies (allowed-protocol-mapper-types and its \
                   consent-required twin): the multivalued-list property's `options` are the ids of the protocol-mapper \
                   factories, listed from the factories' HashMap (AllowedProtocolMappersClientRegistrationPolicyFactory, \
                   services/.../clientregistration/policy/impl/), so they come in hash order; an array holding an object \
                   under this path keeps its order.",
    },
    SetRule {
        path: "protocolMapperTypes.*",
        kind: SetKind::GroupedByIfAll {
            has: "id",
            by: &["id"],
        },
        only_in: SCRIPT_DEPLOYED_CONTEXTS,
        upstream: "GET serverinfo protocolMapperTypes: one list per protocol, built from the factories' HashMap \
                   (ServerInfoAdminResource.java:230-250); `id` is unique per list.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByIfAll {
            has: "id",
            by: &["id"],
        },
        only_in: SCRIPT_DEPLOYED_CONTEXTS,
        upstream: "GET authentication/authenticator-providers: AuthenticationManagementResource.getAuthenticatorProviders \
                   lists the authenticator factories of a HashMap-backed provider set (services/.../resources/admin/ \
                   AuthenticationManagementResource.java), so entries come in hash order; `id` is unique.",
    },
    SetRule {
        path: "domains",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &[],
        upstream: "OrganizationRepresentation.domains, a Set<OrganizationDomainRepresentation> filled by addDomain into a \
                   HashSet (core/.../representations/idm/OrganizationRepresentation.java:37, :117-122) while iterating \
                   OrganizationModel.getDomains(), a stream over OrganizationEntity.domains, a HashSet \
                   (model/jpa/.../organization/jpa/OrganizationAdapter.java:172-173; model/jpa/.../entities/OrganizationEntity.java:77). \
                   Domain names are unique within an organization, so sorting by `name` sorts the whole set; an array \
                   of strings (the account OrganizationRepresentation's Set<String>) has no `name` and keeps its order. \
                   Also the root of an admin event `representation` (JSON text).",
    },
    SetRule {
        path: "[].domains",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &[],
        upstream: "the same, in organization lists (GET organizations, members/{id}/organizations)",
    },
    SetRule {
        path: "[].grantedClientScopes",
        kind: SetKind::Array,
        only_in: &[],
        upstream: "GET users/{id}/consents: UserResource.toConsent puts ModelToRepresentation.toRepresentation(consent)'s \
                   grantedClientScopes (services/.../resources/admin/UserResource.java:614-620), a LinkedList filled while \
                   iterating UserConsentModel.getGrantedClientScopes() (server-spi-private/.../models/utils/ \
                   ModelToRepresentation.java:1010-1021), a HashSet<ClientScopeModel> \
                   (server-spi/.../models/UserConsentModel.java:29, :45)",
    },
    SetRule {
        path: "realmMappings",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &[],
        upstream: "MappingsRepresentation.realmMappings: RoleMapperResource.getRoleMappings iterates \
                   roleMapper.getRoleMappingsStream(), the cached user's or group's role mappings, a Set<String> \
                   (services/.../resources/admin/RoleMapperResource.java:143; model/infinispan/.../entities/CachedUser.java:74, \
                   entities/CachedGroup.java:56)",
    },
    SetRule {
        path: "clientMappings.*.mappings",
        kind: SetKind::GroupedBy(&["name"]),
        only_in: &[],
        upstream: "ClientMappingsRepresentation.mappings, filled from the same getRoleMappingsStream() \
                   (services/.../resources/admin/RoleMapperResource.java:143-158)",
    },
    SetRule {
        path: "scopes_supported",
        kind: SetKind::ArrayAfter(&["\"openid\""]),
        only_in: &[],
        upstream: "OIDCWellKnownProvider.getConfig (services/.../protocol/oidc/OIDCWellKnownProvider.java:171-178) collects \
                   realm.getClientScopesStream() (filtered to OIDC scopes included in the provider metadata) into a List \
                   and inserts `openid` at index 0 when no client scope has that name: that leading `openid` is contract. \
                   The scopes come from the realm cache, which serves them from a Set<ClientScopeModel> \
                   (model/infinispan/.../cache/infinispan/RealmCacheSession.java:1379 Collectors.toSet() on a miss, :1387 \
                   a HashSet on a hit), so the rest is a set. A client scope named `openid` sits at its hash position; \
                   should it come first by chance it is taken for the head (no scenario defines one).",
    },
    SetRule {
        path: "color",
        kind: SetKind::Array,
        only_in: &["group_mapper_attributes"],
        upstream: GROUP_DERIVED_ATTRIBUTE,
    },
    SetRule {
        path: "color_all",
        kind: SetKind::Array,
        only_in: &["group_mapper_attributes"],
        upstream: GROUP_DERIVED_ATTRIBUTE,
    },
    SetRule {
        path: "size",
        kind: SetKind::Array,
        only_in: &["group_mapper_attributes"],
        upstream: GROUP_DERIVED_ATTRIBUTE,
    },
    SetRule {
        path: "size_all",
        kind: SetKind::Array,
        only_in: &["group_mapper_attributes"],
        upstream: GROUP_DERIVED_ATTRIBUTE,
    },
    SetRule {
        path: "",
        kind: SetKind::Scalars,
        only_in: &[
            "testsuite_providers_present_features",
            "client_policy_feature_runtime_toggle",
        ],
        upstream: "GET testing/list-disabled-features and POST testing/enable-feature/{f}, disable-feature/{f}: \
                   TestingResourceProvider.listDisabledFeatures and updateFeature return Profile.getDisabledFeatures() \
                   (testsuite/integration-arquillian/servers/auth-server/services/testsuite-providers/.../rest/\
                   TestingResourceProvider.java:845-849, :936), Collectors.toSet() over the \
                   Feature enums (common/src/main/java/org/keycloak/common/Profile.java:495-497): a HashSet in \
                   identity-hash order. These are the scenarios' only root arrays.",
    },
    SetRule {
        path: "",
        kind: SetKind::GroupedByIfAll {
            has: "key",
            by: &["key", "source", "value"],
        },
        only_in: &[
            "theme_localization_texts",
            "theme_resources_prod",
            "theme_provider_resources",
            "theme_account_messages",
        ],
        upstream: "GET /resources/{realm}/{themeType}/{locale}: ThemeResource.getLocalizationTexts lists \
                   Theme.getEnhancedMessages(realm, locale).entrySet() (a Properties, i.e. a Hashtable) or, with \
                   source=true, a Collectors.toSet() HashSet of KeySource (key, value, THEME) plus the realm texts \
                   as REALM, so an overridden key appears twice (services/src/main/java/org/keycloak/services/\
                   resources/ThemeResource.java:217-232; server-spi/.../theme/Theme.java:83). Sorted by every \
                   member, so the lists are compared as whole-entry multisets. Gated on `key`: the scenarios' \
                   other bodies are not arrays of entries (theme_account_messages' content.json is a root array \
                   of menu objects without `key`, so it keeps its order).",
    },
];

/// The multivalued `oidc-usermodel-attribute-mapper` claims of `group_mapper_attributes` (`color_one` is single-valued).
const GROUP_DERIVED_ATTRIBUTE: &str = "KeycloakModelUtils.resolveAttribute (server-spi-private/.../models/utils/KeycloakModelUtils.java:687-716): a group's \
     values and its ancestors' are a Set from Collectors.toSet() (:688-690), and with aggregate.attrs the user's own and \
     every group's values are merged into a HashSet (:697, :703, :712); OIDCAttributeMapperHelper.mapAttributeValue \
     copies that iteration order into the multivalued claim's List (services/.../oidc/mappers/ \
     OIDCAttributeMapperHelper.java:163-171). Limited to that scenario because there the claims are configured to take \
     group values: elsewhere a user's own multivalued attribute without aggregation is a List answered in its stored \
     order (:696, :700-701), which is contract.";

/// Headers whose value is a `", "`-joined Java set.
pub const SET_VALUED_HEADERS: &[(&str, &str)] = &[
    (
        "Access-Control-Expose-Headers",
        "DefaultCors.exposedHeaders: a HashSet joined by CollectionUtil.join (services/.../cors/DefaultCors.java:54, :148, :196)",
    ),
    (
        "Access-Control-Allow-Methods",
        "DefaultCors.allowedMethods: a HashSet joined by CollectionUtil.join (DefaultCors.java:53, :141, :189); \
         the DEFAULT_ALLOW_METHODS constant is a fixed string and compares equal either way",
    ),
    (
        "Access-Control-Allow-Headers",
        "DefaultCorsFactory: a HashSet of Cors.DEFAULT_ALLOW_HEADERS joined by \", \" \
         (services/.../cors/DefaultCorsFactory.java:47, :54), then \", Authorization\" (DefaultCors.java:203)",
    ),
];

/// String fields whose value is a JSON document written by upstream (`path` as in [`SetRule`]), with the reason.
pub const JSON_TEXT: &[(&str, &str)] = &[
    (
        "[].representation",
        "AdminEventRepresentation.representation is a String (core/.../representations/idm/AdminEventRepresentation.java:34) \
         holding JsonSerialization.writeValueAsString of the request's representation \
         (services/.../resources/admin/AdminEventBuilder.java:256-264), as GET .../admin-events lists it",
    ),
    (
        "clients.[].authorizationSettings.policies.[].config.scopes",
        "an exported policy's config: ModelToRepresentation.toResourceServerRepresentation writes the names of the \
         policy's scopes, resources and associated policies as JsonSerialization.writeValueAsString of a list \
         (server-spi-private/.../models/utils/ModelToRepresentation.java:1385-1398), a JSON text in a String",
    ),
    (
        "clients.[].authorizationSettings.policies.[].config.resources",
        "the same, the policy's resources",
    ),
    (
        "clients.[].authorizationSettings.policies.[].config.applyPolicies",
        "the same, the policy's associated policies",
    ),
];

fn is_json_text(path: &[&str]) -> bool {
    JSON_TEXT.iter().any(|(p, _)| {
        let segments: Vec<&str> = p.split('.').collect();
        segments.len() == path.len()
            && segments
                .iter()
                .zip(path)
                .all(|(s, p)| *s == "*" && *p != "[]" || s == p)
    })
}

/// A scenario answer (`{"status", "headers", "body", ...}`) of scenario or suite `context` with its body canonicalised
/// and its set-valued header values sorted.
pub fn result(v: &Value, context: &str) -> Value {
    let mut v = v.clone();
    let mut size_only = false;
    if let Some(Value::String(body)) = v.get_mut("body") {
        *body = match PROPS_PAGE_CONTEXTS
            .contains(&context)
            .then(|| props_page(body))
            .flatten()
        {
            Some(size) => {
                size_only = true;
                size
            }
            None => text_in(body, context),
        };
    }
    if let Some(Value::Array(headers)) = v.get_mut("headers") {
        for h in headers {
            let Some(pair) = h.as_array_mut() else {
                continue;
            };
            let declared = pair.first().and_then(Value::as_str).is_some_and(|n| {
                SET_VALUED_HEADERS
                    .iter()
                    .any(|(d, _)| d.eq_ignore_ascii_case(n))
            });
            // The names in a size-only page decide its byte length too.
            if size_only
                && pair
                    .first()
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.eq_ignore_ascii_case("content-length"))
            {
                pair[1] = Value::String("<size-only>".into());
            }
            if declared && let Some(Value::String(value)) = pair.get_mut(1) {
                let mut items: Vec<&str> = value.split(", ").collect();
                items.sort_unstable();
                *value = items.join(", ");
            }
        }
    }
    v
}

/// A text (a body, a stored JSON column) in canonical form under the rules that apply everywhere.
pub fn text(s: &str) -> String {
    text_in(s, "")
}

/// A text in canonical form under the rules for scenario or suite `context`: decoded JWTs' parts canonicalised, then
/// the whole text if it is a compact JSON document. Anything else is returned unchanged.
pub fn text_in(s: &str, context: &str) -> String {
    let (holed, jwts) = extract_jwts(s, context);
    let out = match parse_document(&holed) {
        Some(node) => {
            let mut out = String::with_capacity(holed.len());
            node.write(&mut out, &mut Vec::new(), context);
            out
        }
        None => holed,
    };
    if jwts.is_empty() {
        return out;
    }
    let mut filled = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(i) = rest.find(HOLE) {
        filled.push_str(&rest[..i]);
        rest = &rest[i + HOLE.len_utf8()..];
        let end = rest.find(HOLE).expect("hole index is closed");
        let n: usize = rest[..end].parse().expect("hole index");
        filled.push_str(&jwts[n]);
        rest = &rest[end + HOLE.len_utf8()..];
    }
    filled.push_str(rest);
    filled
}

/// Marks a decoded JWT's place while the surrounding document is parsed (a character no answer contains).
const HOLE: char = '\u{1}';

/// Every `<jwt HEADER.PAYLOAD>` whose parts are brace-balanced becomes a hole `\u1<n>\u1`; the returned list holds the
/// JWTs with both parts canonicalised.
fn extract_jwts(s: &str, context: &str) -> (String, Vec<String>) {
    const OPEN: &str = "<jwt ";
    let mut out = String::with_capacity(s.len());
    let mut jwts = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find(OPEN) {
        out.push_str(&rest[..i]);
        let after = &rest[i + OPEN.len()..];
        let parsed = balanced(after).and_then(|h| {
            let tail = after[h..].strip_prefix('.')?;
            let p = balanced(tail)?;
            tail[p..].starts_with('>').then_some((h, p))
        });
        match parsed {
            Some((h, p)) => {
                let header = &after[..h];
                let payload = &after[h + 1..h + 1 + p];
                jwts.push(format!(
                    "<jwt {}.{}>",
                    text_in(header, context),
                    text_in(payload, context)
                ));
                out.push(HOLE);
                out.push_str(&(jwts.len() - 1).to_string());
                out.push(HOLE);
                rest = &after[h + 1 + p + 1..];
            }
            None => {
                out.push_str(OPEN);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    (out, jwts)
}

/// The length of the `{...}` object at the start of `s`, braces counted outside strings.
fn balanced(s: &str) -> Option<usize> {
    if !s.starts_with('{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if in_string {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

enum Node {
    Object(Vec<Member>),
    Array(Vec<Node>),
    /// A string lexeme with its quotes and escapes, exactly as written.
    Str(String),
    /// A number, literal, mask or hole, exactly as written.
    Token(String),
}

enum Member {
    Pair(String, Node),
    /// A whole member replaced by a mask.
    Bare(String),
}

fn parse_document(s: &str) -> Option<Node> {
    let t = s.trim_end_matches('\n');
    if !(t.starts_with('{') || t.starts_with('[')) {
        return None;
    }
    let mut p = Parser {
        s: t.as_bytes(),
        i: 0,
    };
    let node = p.value()?;
    // A trailing newline would be lost by the canonical form; such texts are compared as they are.
    (p.i == p.s.len() && t.len() == s.len()).then_some(node)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn value(&mut self) -> Option<Node> {
        match self.peek()? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string().map(Node::Str),
            _ => self.token().map(Node::Token),
        }
    }

    fn object(&mut self) -> Option<Node> {
        self.i += 1;
        let mut members = Vec::new();
        if self.peek()? == b'}' {
            self.i += 1;
            return Some(Node::Object(members));
        }
        loop {
            let key = match self.peek()? {
                b'"' => self.string()?,
                _ => self.token()?,
            };
            if self.peek()? == b':' {
                self.i += 1;
                members.push(Member::Pair(key, self.value()?));
            } else {
                members.push(Member::Bare(key));
            }
            match self.peek()? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(Node::Object(members));
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self) -> Option<Node> {
        self.i += 1;
        let mut items = Vec::new();
        if self.peek()? == b']' {
            self.i += 1;
            return Some(Node::Array(items));
        }
        loop {
            items.push(self.value()?);
            match self.peek()? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Some(Node::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        let start = self.i;
        self.i += 1;
        let mut escaped = false;
        while let Some(c) = self.peek() {
            self.i += 1;
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => {
                    return Some(String::from_utf8_lossy(&self.s[start..self.i]).into_owned());
                }
                _ => {}
            }
        }
        None
    }

    fn token(&mut self) -> Option<String> {
        let start = self.i;
        while let Some(c) = self.peek() {
            if matches!(c, b',' | b':' | b'}' | b']' | b'{' | b'[' | b'"')
                || c.is_ascii_whitespace()
            {
                break;
            }
            self.i += 1;
        }
        (self.i > start).then(|| String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }
}

/// The unescaped key of a string lexeme, for matching rule paths (keys with escapes never match a rule).
fn key_name(lexeme: &str) -> &str {
    lexeme
        .strip_prefix('"')
        .and_then(|k| k.strip_suffix('"'))
        .unwrap_or(lexeme)
}

/// The written value of member `key` of an object node (empty when absent).
fn member<'a>(node: &'a Node, key: &str) -> &'a str {
    let Node::Object(members) = node else {
        return "";
    };
    members
        .iter()
        .find_map(|m| match m {
            Member::Pair(k, Node::Str(v) | Node::Token(v)) if key_name(k) == key => {
                Some(v.as_str())
            }
            _ => None,
        })
        .unwrap_or("")
}

/// Whether an object node has a member named `key` (with any value).
fn has_member(node: &Node, key: &str) -> bool {
    let Node::Object(members) = node else {
        return false;
    };
    members
        .iter()
        .any(|m| matches!(m, Member::Pair(k, _) if key_name(k) == key))
}

fn rule_for(path: &[&str], context: &str) -> Option<SetKind> {
    SET_VALUED.iter().find_map(|r| {
        // The empty path is the document root.
        let segments: Vec<&str> = if r.path.is_empty() {
            Vec::new()
        } else {
            r.path.split('.').collect()
        };
        (segments.len() == path.len()
            && (r.only_in.is_empty() || r.only_in.contains(&context))
            && segments.iter().zip(path).all(|(s, p)| match *s {
                "*" => *p != "[]",
                _ => s == p,
            }))
        .then_some(r.kind)
    })
}

impl Node {
    fn write(&self, out: &mut String, path: &mut Vec<String>, context: &str) {
        let p: Vec<&str> = path.iter().map(String::as_str).collect();
        let rule = rule_for(&p, context);
        match self {
            Node::Object(members) => {
                let mut written: Vec<(String, String)> = members
                    .iter()
                    .map(|m| match m {
                        Member::Pair(k, v) => {
                            path.push(key_name(k).to_owned());
                            let mut s = format!("{k}:");
                            v.write(&mut s, path, context);
                            path.pop();
                            (k.clone(), s)
                        }
                        Member::Bare(t) => (t.clone(), t.clone()),
                    })
                    .collect();
                if rule == Some(SetKind::Members) {
                    written.sort_by(|a, b| a.1.cmp(&b.1));
                } else {
                    // Stable: members with the same key keep their relative order.
                    written.sort_by(|a, b| a.0.cmp(&b.0));
                }
                out.push('{');
                out.push_str(
                    &written
                        .into_iter()
                        .map(|(_, s)| s)
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push('}');
            }
            Node::Array(items) => {
                path.push("[]".into());
                let mut written: Vec<(Vec<&str>, String)> = items
                    .iter()
                    .map(|v| {
                        let mut s = String::new();
                        v.write(&mut s, path, context);
                        let key = match rule {
                            Some(
                                SetKind::GroupedBy(keys)
                                | SetKind::GroupedByIfAll { by: keys, .. }
                                | SetKind::ScalarsOrGroupedBy(keys),
                            ) => keys.iter().map(|k| member(v, k)).collect(),
                            Some(SetKind::GroupedByFirstOf(pairs)) => pairs
                                .iter()
                                .find(|(has, _)| items.iter().all(|i| has_member(i, has)))
                                .map(|(_, by)| by.iter().map(|k| member(v, k)).collect())
                                .unwrap_or_default(),
                            _ => Vec::new(),
                        };
                        (key, s)
                    })
                    .collect();
                path.pop();
                match rule {
                    Some(SetKind::Array) => written.sort_by(|a, b| a.1.cmp(&b.1)),
                    Some(SetKind::Scalars)
                        if items
                            .iter()
                            .all(|v| matches!(v, Node::Str(_) | Node::Token(_))) =>
                    {
                        written.sort_by(|a, b| a.1.cmp(&b.1))
                    }
                    // Stable: elements with equal keys keep their relative order.
                    Some(SetKind::GroupedBy(_)) => written.sort_by(|a, b| a.0.cmp(&b.0)),
                    Some(SetKind::GroupedByIfAll { has, .. })
                        if items.iter().all(|v| has_member(v, has)) =>
                    {
                        written.sort_by(|a, b| a.0.cmp(&b.0))
                    }
                    Some(SetKind::GroupedByFirstOf(pairs)) => {
                        if pairs
                            .iter()
                            .any(|(has, _)| items.iter().all(|i| has_member(i, has)))
                        {
                            written.sort_by(|a, b| a.0.cmp(&b.0))
                        } else if items
                            .iter()
                            .all(|v| matches!(v, Node::Str(_) | Node::Token(_)))
                        {
                            written.sort_by(|a, b| a.1.cmp(&b.1))
                        }
                    }
                    Some(SetKind::ScalarsOrGroupedBy(_)) => {
                        if items
                            .iter()
                            .all(|v| matches!(v, Node::Str(_) | Node::Token(_)))
                        {
                            written.sort_by(|a, b| a.1.cmp(&b.1))
                        } else {
                            written.sort_by(|a, b| a.0.cmp(&b.0))
                        }
                    }
                    Some(SetKind::ArrayAfter(head)) => {
                        let fixed = head
                            .iter()
                            .zip(&written)
                            .take_while(|(h, w)| **h == w.1)
                            .count();
                        written[fixed..].sort_by(|a, b| a.1.cmp(&b.1));
                    }
                    _ => {}
                }
                let written: Vec<String> = written.into_iter().map(|(_, s)| s).collect();
                out.push('[');
                out.push_str(&written.join(","));
                out.push(']');
            }
            Node::Str(s)
                if matches!(rule, Some(SetKind::Words | SetKind::Commas)) && !s.contains(HOLE) =>
            {
                let separator = if rule == Some(SetKind::Words) {
                    " "
                } else {
                    ","
                };
                let inner = &s[1..s.len() - 1];
                let mut words: Vec<&str> = inner.split(separator).collect();
                words.sort_unstable();
                out.push('"');
                out.push_str(&words.join(separator));
                out.push('"');
            }
            Node::Str(s) if is_json_text(&p) && !s.contains(HOLE) => {
                match serde_json::from_str::<String>(s) {
                    Ok(inner) => out.push_str(
                        &serde_json::to_string(&text_in(&inner, context)).expect("string"),
                    ),
                    Err(_) => out.push_str(s),
                }
            }
            Node::Str(s) | Node::Token(s) => out.push_str(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn member_order_is_canonical_and_scalars_are_kept() {
        assert_eq!(
            text(r#"{"b":1.0,"a":[3,1],"c":{"z":null,"y":"\"x"}}"#),
            r#"{"a":[3,1],"b":1.0,"c":{"y":"\"x","z":null}}"#
        );
        assert_ne!(text(r#"{"a":1.0}"#), text(r#"{"a":1}"#));
        assert_ne!(text(r#"{"a":1,"a":2}"#), text(r#"{"a":2,"a":1}"#));
    }

    #[test]
    fn props_pages_compare_by_size_in_their_scenario_only() {
        let page = |names: &[&str]| {
            let users: Vec<String> = names
                .iter()
                .map(|n| format!(r#"{{"id":"f:c:{n}","username":"{n}"}}"#))
                .collect();
            json!({ "body": format!("[{}]", users.join(",")) })
        };
        let ctx = "testsuite_providers_ldap_count_query";
        let (a, b) = (page(&["thor", "zeus"]), page(&["apollo", "perseus"]));
        assert_eq!(result(&a, ctx), result(&b, ctx));
        assert_eq!(result(&a, ctx)["body"], "<2 federated users>");
        // The byte length follows the names, so it is not compared for such a page.
        let sized = |p: &Value, len: &str| {
            let mut p = p.clone();
            p["headers"] = json!([["content-length", len]]);
            p
        };
        assert_eq!(result(&sized(&a, "10"), ctx), result(&sized(&b, "99"), ctx));
        assert_ne!(
            result(&sized(&a, "10"), "other"),
            result(&sized(&a, "99"), "other")
        );
        // A different size, another scenario, and a page with a local user all keep their content.
        assert_ne!(result(&a, ctx), result(&page(&["thor"]), ctx));
        assert_ne!(result(&a, "other"), result(&b, "other"));
        let mixed = json!({ "body": r#"[{"id":"f:c:a"},{"id":"1"}]"# });
        assert_eq!(
            result(&mixed, ctx)["body"],
            r#"[{"id":"f:c:a"},{"id":"1"}]"#
        );
    }

    #[test]
    fn non_compact_or_non_json_texts_are_unchanged() {
        for s in [
            r#"{"b": 1, "a": 2}"#,
            "{\"b\":1,\"a\":2}\n",
            "plain text",
            r#"{"b":1"#,
            "",
            "\"str\"",
        ] {
            assert_eq!(text(s), s);
        }
    }

    #[test]
    fn masks_are_accepted() {
        assert_eq!(
            text(r#"{<masked>,"scope":"profile email",<masked>,"exp":<masked>,"a":1}"#),
            r#"{"a":1,"exp":<masked>,"scope":"email profile",<masked>,<masked>}"#
        );
    }

    #[test]
    fn only_declared_sets_are_sorted() {
        assert_eq!(
            text(
                r#"{"realm_access":{"roles":["b","a"]},"groups":["b","a"],"resource_access":{"c":{"roles":["y","x"]}}}"#
            ),
            r#"{"groups":["b","a"],"realm_access":{"roles":["a","b"]},"resource_access":{"c":{"roles":["x","y"]}}}"#
        );
        assert_eq!(text(r#"{"x":{"scope":"b a"}}"#), r#"{"x":{"scope":"b a"}}"#);
        assert_ne!(
            text(r#"{"aud":["a","b"]}"#),
            text(r#"{"aud":["a","b","b"]}"#)
        );
        // A scoped rule applies only in its scenarios.
        assert_eq!(text(r#"{"groups":["b","a"]}"#), r#"{"groups":["b","a"]}"#);
        assert_eq!(
            text_in(r#"{"groups":["b","a"]}"#, "userinfo"),
            r#"{"groups":["a","b"]}"#
        );
    }

    #[test]
    fn decoded_jwts_are_canonicalised_inside_strings_and_alone() {
        let a = r#"{"access_token":"<jwt {"alg":"RS256","typ" : "JWT"}.{"b":1,"scope":"y x","a":2}>","z":0}"#;
        assert_eq!(
            text(a),
            r#"{"access_token":"<jwt {"alg":"RS256","typ" : "JWT"}.{"a":2,"b":1,"scope":"x y"}>","z":0}"#
        );
        assert_eq!(
            text(r#"<jwt {"b":1,"a":2}.{"d":1,"c":2}>"#),
            r#"<jwt {"a":2,"b":1}.{"c":2,"d":1}>"#
        );
        // The JWS header string is compared byte for byte (it has spaces).
        assert_ne!(
            text(r#"<jwt {"typ" : "JWT","alg":"RS256"}.{}>"#),
            text(r#"<jwt {"alg":"RS256","typ" : "JWT"}.{}>"#)
        );
    }

    #[test]
    fn declared_json_text_fields_are_compared_canonically() {
        let a = r#"[{"representation":"{\"b\":{\"y\":1,\"x\":2},\"a\":[2,1]}","z":"{\"b\":1,\"a\":2}"}]"#;
        let b = r#"[{"representation":"{\"a\":[2,1],\"b\":{\"x\":2,\"y\":1}}","z":"{\"b\":1,\"a\":2}"}]"#;
        assert_eq!(text(a), text(b));
        // Arrays inside keep their order, and other string fields stay byte for byte.
        assert_ne!(text(a), text(&a.replace("[2,1]", "[1,2]")));
        assert_ne!(
            text(a),
            text(&a.replace(r#""z":"{\"b\":1,\"a\":2}""#, r#""z":"{\"a\":2,\"b\":1}""#))
        );
    }

    #[test]
    fn set_valued_headers_are_sorted() {
        let v = serde_json::json!({"headers": [["Access-Control-Expose-Headers", "b, a"], ["Allow", "b, a"]], "body": ""});
        assert_eq!(
            result(&v, ""),
            serde_json::json!({"headers": [["Access-Control-Expose-Headers", "a, b"], ["Allow", "b, a"]], "body": ""})
        );
    }

    #[test]
    fn grouped_arrays_sort_by_their_hash_ordered_members_only() {
        let e = |m: &str, f: &str, p: &str| {
            format!(r#"{{"field":"{f}","errorMessage":"{m}","params":[{p}]}}"#)
        };
        let body = |items: &[String]| format!(r#"{{"errors":[{}]}}"#, items.join(","));
        let oracle = body(&[e("b", "x", "1"), e("a", "y", "2"), e("a", "x", "3")]);
        let ours = body(&[e("a", "x", "3"), e("b", "x", "1"), e("a", "y", "2")]);
        assert_eq!(text(&oracle), text(&ours));
        // One attribute's errors with one message key keep their order.
        let first = body(&[e("a", "x", "1"), e("a", "x", "2")]);
        let swapped = body(&[e("a", "x", "2"), e("a", "x", "1")]);
        assert_ne!(text(&first), text(&swapped));
        // Undeclared arrays of the same shape are left alone.
        assert_eq!(
            text(r#"{"other":[{"errorMessage":"b"},{"errorMessage":"a"}]}"#),
            r#"{"other":[{"errorMessage":"b"},{"errorMessage":"a"}]}"#
        );
    }

    #[test]
    fn logout_events_of_the_same_millisecond_are_a_set_in_the_saml_logout_scenarios() {
        let blank = r#"{"id":<masked>,"time":<masked>,"type":"LOGOUT","realmId":<masked>}"#;
        let app = r#"{"id":<masked>,"time":<masked>,"type":"LOGOUT","realmId":<masked>,"clientId":"app"}"#;
        let (a, b) = (format!("[{blank},{app}]"), format!("[{app},{blank}]"));
        for scenario in [
            "saml_client_frontchannel_logout",
            "saml_client_frontchannel_logout_post",
        ] {
            assert_eq!(text_in(&a, scenario), text_in(&b, scenario));
        }
        // Everywhere else the order of an events list is contract, and a missing event still differs.
        assert_ne!(text(&a), text(&b));
        assert_ne!(
            text_in(&a, "saml_client_frontchannel_logout"),
            text_in(&format!("[{app},{app}]"), "saml_client_frontchannel_logout")
        );
    }

    #[test]
    fn the_sp_logout_scenarios_events_sort_by_client_and_session_clients_are_a_set() {
        let scenario = "saml_idp_sp_logout";
        let blank = r#"{"id":<masked>,"time":<masked>,"type":"LOGOUT","realmId":<masked>}"#;
        let plain = r#"{"id":<masked>,"time":<masked>,"type":"LOGOUT","realmId":<masked>,"clientId":"plain-sp"}"#;
        let (a, b) = (format!("[{blank},{plain}]"), format!("[{plain},{blank}]"));
        assert_eq!(text_in(&a, scenario), text_in(&b, scenario));
        assert_ne!(text(&a), text(&b));
        // One client's events keep their order.
        let u = |n: &str| {
            format!(r#"{{"type":"LOGOUT","clientId":"plain-sp","details":{{"username":"{n}"}}}}"#)
        };
        assert_ne!(
            text_in(&format!("[{},{}]", u("u1"), u("u2")), scenario),
            text_in(&format!("[{},{}]", u("u2"), u("u1")), scenario)
        );
        let session = |c: &str| format!(r#"[{{"clients":{{{c}}},"id":"<masked>"}}]"#);
        let (ps, sp) = (
            session(r#""<masked>":"plain-sp","<masked>":"sig-sp""#),
            session(r#""<masked>":"sig-sp","<masked>":"plain-sp""#),
        );
        assert_eq!(text_in(&ps, scenario), text_in(&sp, scenario));
        assert_ne!(text(&ps), text(&sp));
        // A missing client still differs.
        assert_ne!(
            text_in(&ps, scenario),
            text_in(&session(r#""<masked>":"sig-sp""#), scenario)
        );
    }

    #[test]
    fn organization_broker_lists_sort_by_alias_and_organization_lists_do_not() {
        let scenario = "admin_organization_idps";
        let b =
            |a: &str| format!(r#"{{"alias":"{a}","internalId":"<masked>","providerId":"oidc"}}"#);
        let (b21, b12) = (
            format!("[{},{}]", b("b2"), b("b1")),
            format!("[{},{}]", b("b1"), b("b2")),
        );
        assert_eq!(text_in(&b21, scenario), text_in(&b12, scenario));
        assert_ne!(text(&b21), text(&b12));
        let o = |a: &str| format!(r#"{{"id":"<masked>","name":"{a}","alias":"{a}"}}"#);
        let (ba, ab) = (
            format!("[{},{}]", o("b"), o("a")),
            format!("[{},{}]", o("a"), o("b")),
        );
        assert_ne!(text_in(&ba, scenario), text_in(&ab, scenario));
        // A broker list mixed with other objects is not one.
        let (mixed, swapped) = (
            format!("[{},{}]", b("b2"), o("a")),
            format!("[{},{}]", o("a"), b("b2")),
        );
        assert_ne!(text_in(&mixed, scenario), text_in(&swapped, scenario));
    }

    #[test]
    fn organization_domains_are_a_set_of_values_that_stay_compared() {
        let d = |n: &str, v: bool| format!(r#"{{"name":"{n}","verified":{v}}}"#);
        let org =
            |ds: &[String]| format!(r#"{{"alias":"o","domains":[{}],"name":"o"}}"#, ds.join(","));
        let (ab, ba) = (
            org(&[d("a.org", false), d("b.org", true)]),
            org(&[d("b.org", true), d("a.org", false)]),
        );
        assert_eq!(text(&ab), text(&ba));
        assert_eq!(text(&format!("[{ab}]")), text(&format!("[{ba}]")));
        // The admin event's `representation` carries the same set.
        let event = |o: &str| {
            format!(
                r#"[{{"representation":{}}}]"#,
                serde_json::to_string(o).unwrap()
            )
        };
        assert_eq!(text(&event(&ab)), text(&event(&ba)));
        // A different value, a missing or an extra domain still differs.
        assert_ne!(
            text(&ab),
            text(&org(&[d("b.org", false), d("a.org", false)]))
        );
        assert_ne!(
            text(&ab),
            text(&org(&[d("b.org", true), d("c.org", false)]))
        );
        assert_ne!(text(&ab), text(&org(&[d("b.org", true)])));
        assert_ne!(
            text(&ab),
            text(&org(&[
                d("b.org", true),
                d("a.org", false),
                d("a.org", false)
            ]))
        );
        // Nowhere else: `domains` under another key, and arrays of strings, keep their order.
        assert_ne!(
            text(&format!(r#"{{"x":{ab}}}"#)),
            text(&format!(r#"{{"x":{ba}}}"#))
        );
        assert_ne!(
            text(r#"[{"domains":["b.org","a.org"]}]"#),
            text(r#"[{"domains":["a.org","b.org"]}]"#)
        );
    }

    #[test]
    fn fields_to_update_of_listed_events_are_a_comma_separated_set() {
        let events = |f: &str| {
            format!(r#"[{{"details":{{"fields_to_update":"{f}","username":"u"}},"type":"T"}}]"#)
        };
        assert_eq!(
            text(&events("lastName,email,firstName")),
            text(&events("email,firstName,lastName"))
        );
        assert_eq!(
            text(&events("lastName,email,firstName")),
            events("email,firstName,lastName")
        );
        // A missing, extra or duplicated field still differs, and so does another separator.
        assert_ne!(text(&events("lastName,email")), text(&events("email")));
        assert_ne!(
            text(&events("lastName,email")),
            text(&events("email,lastName,firstName"))
        );
        assert_ne!(
            text(&events("lastName,email")),
            text(&events("email,lastName,email"))
        );
        assert_ne!(
            text(&events("lastName,email")),
            text(&events("email lastName"))
        );
        // Nowhere else: the same key outside the root array's details, and other details, keep their order.
        let nested = |f: &str| format!(r#"{{"details":{{"fields_to_update":"{f}"}}}}"#);
        assert_ne!(
            text(&nested("lastName,email")),
            text(&nested("email,lastName"))
        );
        let other = |f: &str| format!(r#"[{{"details":{{"fields":"{f}"}}}}]"#);
        assert_ne!(
            text(&other("lastName,email")),
            text(&other("email,lastName"))
        );
        // Space-separated sets stay space-separated: a comma inside a `scope` word is not a separator.
        assert_ne!(text(r#"{"scope":"b,a c"}"#), text(r#"{"scope":"a,b c"}"#));
    }

    #[test]
    fn granted_client_scopes_of_consents_are_a_set() {
        let consents = |s: &str| {
            format!(r#"[{{"clientId":"c","grantedClientScopes":[{s}],"additionalGrants":[]}}]"#)
        };
        assert_eq!(
            text(&consents(r#""profile","email""#)),
            text(&consents(r#""email","profile""#))
        );
        // A missing, extra or duplicated scope still differs.
        assert_ne!(
            text(&consents(r#""profile","email""#)),
            text(&consents(r#""email""#))
        );
        assert_ne!(
            text(&consents(r#""profile","email""#)),
            text(&consents(r#""email","profile","roles""#))
        );
        assert_ne!(
            text(&consents(r#""profile","email""#)),
            text(&consents(r#""email","profile","email""#))
        );
        // Nowhere else: the same key outside a root array keeps its order.
        let nested = |s: &str| format!(r#"{{"grantedClientScopes":[{s}]}}"#);
        assert_ne!(
            text(&nested(r#""profile","email""#)),
            text(&nested(r#""email","profile""#))
        );
    }

    #[test]
    fn account_answers_sort_their_hash_ordered_parts_in_account_scenarios_only() {
        let sc = "account_rest_applications";
        let scope = |n: &str| format!(r#"{{"displayText":"{n}","id":"<masked>","name":"{n}"}}"#);
        let app = |id: &str, scopes: &[&str]| {
            let scopes: Vec<String> = scopes.iter().map(|n| scope(n)).collect();
            format!(
                r#"{{"clientId":"{id}","consent":{{"grantedScopes":[{}]}},"inUse":true}}"#,
                scopes.join(",")
            )
        };
        let list = |a: &[String]| format!("[{}]", a.join(","));
        let (x, y) = (app("a", &["p", "q"]), app("b", &["q"]));
        // The applications list and the scopes of each consent are sets.
        assert_eq!(
            text_in(&list(&[x.clone(), y.clone()]), sc),
            text_in(&list(&[y.clone(), x.clone()]), sc)
        );
        assert_eq!(
            text_in(&list(&[app("a", &["p", "q"])]), sc),
            text_in(&list(&[app("a", &["q", "p"])]), sc)
        );
        let consent =
            |a: &str, b: &str| format!(r#"{{"grantedScopes":[{},{}]}}"#, scope(a), scope(b));
        assert_eq!(
            text_in(&consent("p", "q"), sc),
            text_in(&consent("q", "p"), sc)
        );
        // A missing, extra or different element still differs.
        assert_ne!(
            text_in(&list(&[x.clone(), y.clone()]), sc),
            text_in(&list(&[x.clone()]), sc)
        );
        assert_ne!(
            text_in(&list(&[x.clone()]), sc),
            text_in(&list(&[app("a", &["p"])]), sc)
        );
        assert_ne!(
            text_in(&list(&[x.clone(), x.clone()]), sc),
            text_in(&list(&[x.clone(), y.clone()]), sc)
        );
        // Same-instant events sort by type; events of one type keep their order.
        let ev = |t: &str, d: &str| {
            format!(r#"{{"details":{{"k":"{d}"}},"realmId":"<masked>","type":"{t}"}}"#)
        };
        assert_eq!(
            text_in(
                &list(&[ev("REMOVE_CREDENTIAL", "1"), ev("REMOVE_TOTP", "1")]),
                sc
            ),
            text_in(
                &list(&[ev("REMOVE_TOTP", "1"), ev("REMOVE_CREDENTIAL", "1")]),
                sc
            )
        );
        assert_ne!(
            text_in(&list(&[ev("REMOVE_TOTP", "1"), ev("REMOVE_TOTP", "2")]), sc),
            text_in(&list(&[ev("REMOVE_TOTP", "2"), ev("REMOVE_TOTP", "1")]), sc)
        );
        assert_ne!(
            text_in(&list(&[ev("REMOVE_TOTP", "1")]), sc),
            text_in(&list(&[ev("REMOVE_TOTP", "2")]), sc)
        );
        // Credential containers (a root array with `type` and no `realmId`) keep their order.
        let c = |t: &str| format!(r#"{{"category":"basic-authentication","type":"{t}"}}"#);
        assert_ne!(
            text_in(&list(&[c("otp"), c("password")]), sc),
            text_in(&list(&[c("password"), c("otp")]), sc)
        );
        // Supported locales are a set: arrays of scalars only, and only in account scenarios.
        assert_eq!(text_in(r#"["en","de"]"#, sc), text_in(r#"["de","en"]"#, sc));
        assert_ne!(text_in(r#"["en","de"]"#, sc), text_in(r#"["de"]"#, sc));
        assert_ne!(
            text_in(r#"["en","de"]"#, "other"),
            text_in(r#"["de","en"]"#, "other")
        );
        assert_ne!(
            text_in(&list(&[x.clone(), y.clone()]), "other"),
            text_in(&list(&[y.clone(), x.clone()]), "other")
        );
        // Organization domains: the account answer's names sort, the admin objects sort by name as before.
        let org = |d: &str| format!(r#"[{{"alias":"o","domains":[{d}],"name":"o"}}]"#);
        assert_eq!(
            text_in(&org(r#""a.org","b.org""#), sc),
            text_in(&org(r#""b.org","a.org""#), sc)
        );
        assert_ne!(
            text_in(&org(r#""a.org","b.org""#), sc),
            text_in(&org(r#""a.org""#), sc)
        );
        let obj = |n: &str| format!(r#"{{"name":"{n}","verified":{}}}"#, n == "b.org");
        let objs = |a: &str, b: &str| org(&format!("{},{}", obj(a), obj(b)));
        assert_eq!(
            text_in(&objs("a.org", "b.org"), sc),
            text_in(&objs("b.org", "a.org"), sc)
        );
        assert_ne!(
            text_in(&org(r#""a.org","b.org""#), "other"),
            text_in(&org(r#""b.org","a.org""#), "other")
        );
        // The organizations of a member come in hash order: sorted by alias when every one carries `domains`.
        let o = |a: &str| format!(r#"{{"alias":"{a}","domains":[],"name":"{a}"}}"#);
        assert_eq!(
            text_in(&list(&[o("a"), o("b")]), sc),
            text_in(&list(&[o("b"), o("a")]), sc)
        );
        assert_ne!(
            text_in(&list(&[o("a"), o("b")]), sc),
            text_in(&list(&[o("a")]), sc)
        );
        let admin = |a: &str| format!(r#"{{"alias":"{a}","name":"{a}"}}"#);
        assert_ne!(
            text_in(&list(&[o("a"), admin("b")]), sc),
            text_in(&list(&[admin("b"), o("a")]), sc)
        );
        assert_ne!(
            text_in(&list(&[o("a"), o("b")]), "other"),
            text_in(&list(&[o("b"), o("a")]), "other")
        );
    }

    #[test]
    fn deployed_script_provider_lists_are_sets_keyed_by_id() {
        let sc = "script_deployed_authenticators_mappers";
        let e = |i: &str| format!(r#"{{"id":"{i}","name":"n"}}"#);
        let info = |a: &str, b: &str| {
            format!(
                r#"{{"componentTypes":{{"x":[{},{}]}},"protocolMapperTypes":{{"p":[{},{}]}}}}"#,
                e(a),
                e(b),
                e(a),
                e(b)
            )
        };
        assert_eq!(text_in(&info("a", "b"), sc), text_in(&info("b", "a"), sc));
        assert_eq!(
            text_in(&format!("[{},{}]", e("a"), e("b")), sc),
            text_in(&format!("[{},{}]", e("b"), e("a")), sc)
        );
        assert_ne!(text_in(&info("a", "b"), sc), text_in(&info("a", "c"), sc));
        assert_ne!(
            text_in(&info("a", "b"), "other"),
            text_in(&info("b", "a"), "other")
        );
        // The mapper-type option lists of the client registration policies are sets of ids; a missing id still differs.
        let opts = |o: &str| {
            format!(
                r#"{{"componentTypes":{{"x":[{{"id":"p","properties":[{{"name":"n","options":[{o}]}}]}}]}}}}"#
            )
        };
        assert_eq!(
            text_in(&opts(r#""a","b""#), sc),
            text_in(&opts(r#""b","a""#), sc)
        );
        assert_ne!(
            text_in(&opts(r#""a","b""#), sc),
            text_in(&opts(r#""a""#), sc)
        );
        assert_ne!(
            text_in(&opts(r#""a","b""#), "other"),
            text_in(&opts(r#""b","a""#), "other")
        );
    }

    #[test]
    fn serverinfo_feature_sets_are_sorted_and_the_feature_list_is_not() {
        assert_eq!(
            text(
                r#"{"profileInfo":{"name":"default","disabledFeatures":["B","A"],"previewFeatures":["D","C"],"experimentalFeatures":["F","E"]},"features":[{"name":"Y","dependencies":["Q","P"]},{"name":"X","dependencies":[]}]}"#
            ),
            r#"{"features":[{"dependencies":["P","Q"],"name":"Y"},{"dependencies":[],"name":"X"}],"profileInfo":{"disabledFeatures":["A","B"],"experimentalFeatures":["E","F"],"name":"default","previewFeatures":["C","D"]}}"#
        );
    }

    #[test]
    fn scopes_supported_keeps_a_leading_openid_and_sorts_the_rest() {
        assert_eq!(
            text(r#"{"scopes_supported":["openid","phone","acr","address"]}"#),
            r#"{"scopes_supported":["openid","acr","address","phone"]}"#
        );
        // `openid` elsewhere is not a head: everything is sorted, so a moved `openid` still differs.
        assert_eq!(
            text(r#"{"scopes_supported":["phone","openid","acr"]}"#),
            r#"{"scopes_supported":["acr","openid","phone"]}"#
        );
        assert_ne!(
            text(r#"{"scopes_supported":["openid","b","a"]}"#),
            text(r#"{"scopes_supported":["b","openid","a"]}"#)
        );
        assert_ne!(
            text(r#"{"scopes_supported":["openid","a"]}"#),
            text(r#"{"scopes_supported":["openid","a","a"]}"#)
        );
    }

    #[test]
    fn sub_component_types_are_a_set_of_factories_whose_properties_keep_their_order() {
        let t = |id: &str, props: &str| format!(r#"{{"id":"{id}","properties":[{props}]}}"#);
        let oracle = format!(
            "[{},{}]",
            t("rsa", r#"{"name":"b"},{"name":"a"}"#),
            t("aes", "")
        );
        let ours = format!(
            "[{},{}]",
            t("aes", ""),
            t("rsa", r#"{"name":"b"},{"name":"a"}"#)
        );
        assert_eq!(
            text_in(&oracle, "admin_components_sub_types"),
            text_in(&ours, "admin_components_sub_types")
        );
        assert_ne!(text(&oracle), text(&ours));
        let reordered = format!(
            "[{},{}]",
            t("aes", ""),
            t("rsa", r#"{"name":"a"},{"name":"b"}"#)
        );
        assert_ne!(
            text_in(&oracle, "admin_components_sub_types"),
            text_in(&reordered, "admin_components_sub_types")
        );
    }

    #[test]
    fn policy_providers_are_a_set_of_policy_types() {
        let p = |t: &str| format!(r#"{{"type":"{t}","name":"{t}","group":"Rule Based"}}"#);
        let oracle = format!("[{},{},{}]", p("role"), p("script-scripts/a.js"), p("js"));
        let ours = format!("[{},{},{}]", p("js"), p("role"), p("script-scripts/a.js"));
        let s = "old_suite_script_providers";
        assert_eq!(text_in(&oracle, s), text_in(&ours, s));
        assert_ne!(text(&oracle), text(&ours));
        assert_ne!(
            text_in(&oracle, s),
            text_in(&format!("[{},{}]", p("js"), p("role")), s)
        );
    }

    #[test]
    fn export_file_sets_are_sorted_in_export_contexts_only() {
        let realm = |roles: &str, config: &str, flows: &str| {
            format!(
                r#"{{"roles":{{"realm":[{roles}]}},"components":{{"k":[{{"name":"c","config":{{"v":[{config}]}}}}]}},"authenticationFlows":[{flows}]}}"#
            )
        };
        let a = realm(r#"{"name":"b"},{"name":"a"}"#, r#""2","1""#, r#""f","e""#);
        let b = realm(r#"{"name":"a"},{"name":"b"}"#, r#""1","2""#, r#""f","e""#);
        for context in EXPORT_CONTEXTS {
            assert_eq!(text_in(&a, context), text_in(&b, context), "{context}");
        }
        assert_ne!(text(&a), text(&b));
        let export = "export_import_master";
        // An undeclared array keeps its order; a changed, missing or extra element still differs.
        assert_ne!(
            text_in(&a, export),
            text_in(
                &realm(r#"{"name":"b"},{"name":"a"}"#, r#""2","1""#, r#""e","f""#),
                export
            )
        );
        assert_ne!(
            text_in(&a, export),
            text_in(
                &realm(r#"{"name":"b"},{"name":"c"}"#, r#""2","1""#, r#""f","e""#),
                export
            )
        );
        assert_ne!(
            text_in(&a, export),
            text_in(
                &realm(r#"{"name":"b"}"#, r#""2","1""#, r#""f","e""#),
                export
            )
        );
        assert_ne!(
            text_in(&a, export),
            text_in(
                &realm(
                    r#"{"name":"b"},{"name":"a"}"#,
                    r#""2","1","1""#,
                    r#""f","e""#
                ),
                export
            )
        );
    }

    #[test]
    fn fgap_evaluate_sets_are_sorted_in_evaluate_contexts_only() {
        let answer = |scopes: &str, policies: &str| {
            format!(
                r#"{{"results":[{{"resource":{{"name":"Users with scopes [a, b]"}},"scopes":[{scopes}],"allowedScopes":[{scopes}],"policies":[{policies}]}}],"status":"PERMIT"}}"#
            )
        };
        let p = |n: &str, s: &str| {
            format!(
                r#"{{"policy":{{"name":"{n}","scopes":[{s}],"resources":[]}},"associatedPolicies":[]}}"#
            )
        };
        let a = answer(
            r#"{"name":"b"},{"name":"a"}"#,
            &format!("{},{}", p("y", r#""b","a""#), p("x", r#""a""#)),
        );
        let b = answer(
            r#"{"name":"a"},{"name":"b"}"#,
            &format!("{},{}", p("x", r#""a""#), p("y", r#""a","b""#)),
        );
        for context in FGAP_EVALUATE_CONTEXTS {
            assert_eq!(text_in(&a, context), text_in(&b, context), "{context}");
        }
        assert_ne!(text(&a), text(&b));
        let s = "admin_fgap_evaluate_nameless_resource";
        // A missing or extra element still differs.
        assert_ne!(
            text_in(&a, s),
            text_in(&answer(r#"{"name":"a"}"#, &p("x", r#""a""#)), s)
        );
        assert_ne!(
            text_in(&a, s),
            text_in(
                &answer(
                    r#"{"name":"a"},{"name":"b"},{"name":"b"}"#,
                    &p("x", r#""a""#)
                ),
                s
            )
        );
    }

    #[test]
    fn admin_sets_are_sorted_where_declared() {
        assert_eq!(
            text(r#"{"requiredActions":["b","a"]}"#),
            r#"{"requiredActions":["a","b"]}"#
        );
        // A realm's required action providers are a list sorted by priority.
        let realm =
            r#"{"requiredActions":[{"alias":"b","priority":10},{"alias":"a","priority":20}]}"#;
        assert_eq!(text(realm), realm);
        assert_eq!(
            text(r#"[{"requiredActions":["b","a"]}]"#),
            r#"[{"requiredActions":["a","b"]}]"#
        );
        assert_eq!(
            text(r#"{"attributes":[{"permissions":{"view":["user","admin"],"edit":["b","a"]},"x":["b","a"]}]}"#),
            r#"{"attributes":[{"permissions":{"edit":["a","b"],"view":["admin","user"]},"x":["a","b"]}]}"#
                .replace(r#""x":["a","b"]"#, r#""x":["b","a"]"#)
        );
        assert_eq!(
            text(r#"{"supportedLocales":["en","de"],"otpSupportedApplications":["b","a"]}"#),
            r#"{"otpSupportedApplications":["b","a"],"supportedLocales":["de","en"]}"#
        );
    }

    #[test]
    fn ldap_user_profile_attributes_are_sorted_in_declared_scenarios() {
        let list =
            r#"[{"userProfileMetadata":{"attributes":[{"name":"b"},{"name":"c"},{"name":"a"}]}}]"#;
        let sorted =
            r#"[{"userProfileMetadata":{"attributes":[{"name":"a"},{"name":"b"},{"name":"c"}]}}]"#;
        for context in LDAP_PROFILE_CONTEXTS {
            assert_eq!(text_in(list, context), sorted, "{context}");
            // A missing or extra attribute still differs.
            assert_ne!(
                text_in(list, context),
                text_in(&list.replace(r#",{"name":"a"}"#, ""), context),
                "{context}"
            );
        }
        // Scoped: elsewhere the order stays contract.
        assert_eq!(text(list), list);
    }
}
