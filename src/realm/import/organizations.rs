//! `DefaultExportImportManager.importOrganizations`, the last step of `importRealm` (with the `organization` feature):
//! each organization through `JpaOrganizationProvider.create` (its group, the entity), `RepresentationToModel.toModel`
//! (description, redirect URL, attributes, domains), then its identity providers by alias and its members by
//! username.

use serde_json::{Value, json};

use super::{Failure, boolean, field, string_lists, text};
use crate::realm::rows::Staging;

/// `GroupModel.Type.ORGANIZATION`.
const ORGANIZATION_GROUP: i64 = 1;

/// `importOrganizations`.
pub fn import(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    if !crate::realm::features::enabled("organization") {
        return Ok(());
    }
    for org in field(rep, "organizations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        import_one(st, realm_id, org)?;
    }
    Ok(())
}

fn import_one(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    // `OrganizationsValidation.validateUrl`: an `OrganizationValidationException` (a `RuntimeException`).
    let redirect_url = text(field(rep, "redirectUrl"));
    if !valid_url(redirect_url.as_deref()) {
        return Err(Failure::Server(
            "Organization redirect URL is not valid.".into(),
        ));
    }
    // `JpaOrganizationProvider.create(id, name, alias)`.
    let name = text(field(rep, "name"))
        .filter(|n| !n.trim().is_empty())
        .ok_or_else(|| Failure::BadRequest("Name can not be null".into()))?;
    let alias = match text(field(rep, "alias")).filter(|a| !a.trim().is_empty()) {
        Some(a) => a,
        None => {
            if name
                .chars()
                .any(|c| matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'))
                || crate::admin::realm_input::reserved_char(&name).is_some()
            {
                return Err(Failure::BadRequest(
                    "Name contains a reserved character and cannot be used as alias".into(),
                ));
            }
            name.clone()
        }
    };
    let orgs: Vec<(String, String)> = st
        .rows("org")
        .iter()
        .filter(|r| r.str("realm_id") == realm_id)
        .map(|r| (r.str("name").to_owned(), r.str("alias").to_owned()))
        .collect();
    if orgs.iter().any(|(n, _)| *n == name) {
        return Err(Failure::Conflict(Some(
            "A organization with the same name already exists.".into(),
        )));
    }
    if orgs.iter().any(|(_, a)| *a == alias) {
        return Err(Failure::Conflict(Some(
            "A organization with the same alias already exists".into(),
        )));
    }
    // The organization group's `GroupEvent`: `Organizations.canManageOrganizationGroup` resolves no organization while
    // the realm's organizations are disabled.
    let enabled_in_realm = st
        .find(
            "realm_attribute",
            &[("realm_id", realm_id), ("name", "organizationsEnabled")],
        )
        .is_some_and(|r| r.str("value").eq_ignore_ascii_case("true"));
    if !enabled_in_realm {
        return Err(Failure::BadRequest(
            "Can not update organization group".into(),
        ));
    }
    let id = text(field(rep, "id")).unwrap_or_else(crate::crypto::uuid_v4);
    let group = crate::crypto::uuid_v4();
    st.insert(
        "keycloak_group",
        vec![
            ("id", json!(group)),
            ("name", json!(id)),
            ("parent_group", json!(crate::admin::groups::TOP_PARENT)),
            ("realm_id", json!(realm_id)),
            ("type", json!(ORGANIZATION_GROUP)),
            ("description", Value::Null),
        ],
    );
    // `toModel(rep, model)`: name and alias are the created ones; `enabled` is a primitive defaulting to true;
    // `OrganizationEntity.setRedirectUrl` stores an empty URL as null.
    let org_enabled = boolean(field(rep, "enabled")).unwrap_or(true);
    st.insert(
        "org",
        vec![
            ("id", json!(id)),
            ("enabled", json!(org_enabled)),
            ("realm_id", json!(realm_id)),
            ("group_id", json!(group)),
            ("name", json!(name)),
            (
                "description",
                text(field(rep, "description")).map_or(Value::Null, Value::String),
            ),
            ("alias", json!(alias)),
            (
                "redirect_url",
                redirect_url
                    .filter(|u| !u.is_empty())
                    .map_or(Value::Null, Value::String),
            ),
        ],
    );
    // `setAttributes`: `GroupAdapter.setAttribute` per name (an empty list stores nothing).
    for (k, values) in string_lists(field(rep, "attributes")) {
        for v in values {
            st.insert(
                "group_attribute",
                vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("name", json!(k)),
                    ("value", json!(v)),
                    ("group_id", json!(group)),
                ],
            );
        }
    }
    // `setDomains`: non-null domains with a name, one per name, each through `validateDomain`.
    let realm_name = st
        .find("realm", &[("id", realm_id)])
        .map(|r| r.str("name").to_owned())
        .unwrap_or_default();
    let mut domains: Vec<(String, bool)> = Vec::new();
    for d in field(rep, "domains")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        // `OrganizationDomainModel`: the name trimmed and lower-cased.
        let Some(name) = text(field(d, "name"))
            .filter(|n| !n.trim().is_empty())
            .map(|n| n.trim().to_lowercase())
        else {
            continue;
        };
        if !domains.iter().any(|(n, _)| *n == name) {
            domains.push((name, boolean(field(d, "verified")).unwrap_or(false)));
        }
    }
    for (name, _) in &domains {
        if !crate::user_profile::valid_email(&format!("nouser@{name}"), 64) {
            return Err(Failure::BadRequest(format!(
                "The specified domain is invalid: {name}"
            )));
        }
        let linked = st.rows("org_domain").iter().any(|r| {
            r.str("name") == name
                && r.str("org_id") != id
                && st
                    .find("org", &[("id", r.str("org_id")), ("realm_id", realm_id)])
                    .is_some()
        });
        if linked {
            return Err(Failure::BadRequest(format!(
                "Domain {name} is already linked to another organization in realm {realm_name}"
            )));
        }
    }
    for (name, verified) in domains {
        st.insert(
            "org_domain",
            vec![
                ("id", json!(crate::crypto::uuid_v4())),
                ("name", json!(name)),
                ("verified", json!(verified)),
                ("org_id", json!(id)),
            ],
        );
    }
    // `addIdentityProvider` for each identity provider by alias.
    for idp in field(rep, "identityProviders")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let alias = text(field(idp, "alias")).unwrap_or_default();
        let Some(i) = st.position("identity_provider", |r| {
            r.str("realm_id") == realm_id && r.str("provider_alias") == alias
        }) else {
            return Err(Failure::BadRequest(
                "Identity provider cannot be null".into(),
            ));
        };
        let current = st
            .find(
                "identity_provider",
                &[("realm_id", realm_id), ("provider_alias", &alias)],
            )
            .and_then(|r| r.opt("organization_id").map(str::to_owned));
        match current {
            Some(o) if o == id => {}
            Some(_) => {
                return Err(Failure::BadRequest(
                    "Identity provider already associated with a different organization".into(),
                ));
            }
            None => {
                st.set("identity_provider", i, "organization_id", json!(id));
                // `identityProviders().update(identityProvider)` writes the organization-aware model, whose
                // `isEnabled()` is false while its organization is disabled.
                if !org_enabled {
                    st.set("identity_provider", i, "enabled", json!(false));
                }
            }
        }
    }
    // Members by username: `addManagedMember` and `addMember` alike store an UNMANAGED membership here (the user the
    // import looks up is the cache's adapter, whose `joinGroup(group, metadata)` drops the metadata); a missing user
    // fails in the provider's invalidation (`user.getId()`).
    for member in field(rep, "members")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let username = text(field(member, "username")).map(|u| u.to_lowercase());
        let user = username.as_deref().and_then(|u| {
            st.find("user_entity", &[("realm_id", realm_id), ("username", u)])
                .map(|r| r.str("id").to_owned())
        });
        let Some(user) = user else {
            return Err(Failure::Server(
                "java.lang.NullPointerException: the organization member's user".into(),
            ));
        };
        super::users::join_group(st, &user, &group);
    }
    Ok(())
}

/// `OrganizationsValidation.validateUrl`: `BuiltinValidators.uriValidator()` with its defaults (http and https,
/// fragments allowed, a valid URL required); null and empty pass.
fn valid_url(url: Option<&str>) -> bool {
    let Some(url) = url.filter(|u| !u.is_empty()) else {
        return true;
    };
    use crate::java::uri as java_uri;
    match java_uri::parse(url) {
        Err(_) => false,
        Ok(uri) => {
            if uri
                .scheme
                .as_deref()
                .is_some_and(|s| s != "http" && s != "https")
            {
                return false;
            }
            java_uri::to_url_problem(url, &uri).is_none()
        }
    }
}
