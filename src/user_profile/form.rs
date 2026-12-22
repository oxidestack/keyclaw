//! The login-theme side of the user profile, shared by registration and the `UPDATE_PROFILE` / `VERIFY_PROFILE` /
//! `UPDATE_EMAIL` required actions: `AbstractUserProfileBean`'s attribute list and
//! `Validation.getFormErrorsFromValidation`. The duplicate-user lookups are [`super::Lookup::of_users`].

use super::{Profile, ValidationError};
use crate::json::Json;
use crate::theme::login_forms::{FormMessage, ProfileAttributeView, ProfileGroupView};

/// `AbstractUserProfileBean.init`: the profile's readable, managed attributes (read-only ones too when
/// `include_read_only`), sorted by group (`null` first, then by display header) and `guiOrder`
/// (`ATTRIBUTE_COMPARATOR`). `values` gives an attribute's values by name.
pub fn attribute_views(
    profile: &Profile<'_>,
    include_read_only: bool,
    values: impl Fn(&str) -> Vec<Option<String>>,
) -> Vec<ProfileAttributeView> {
    let groups = profile.config().groups.clone().unwrap_or_default();
    let mut shown: Vec<(i32, ProfileAttributeView)> = Vec::new();
    for (name, _) in profile.readable() {
        let Some(m) = profile.metadata.iter().find(|m| m.name == name) else {
            continue;
        };
        let read_only = profile.is_read_only(&name);
        if (read_only && !include_read_only) || profile.unmanaged.iter().any(|(n, _)| *n == name) {
            continue;
        }
        let group = m.group.as_ref().and_then(|g| {
            groups
                .iter()
                .find(|x| x.name.as_deref() == Some(g.as_str()))
                .map(|x| ProfileGroupView {
                    name: g.clone(),
                    display_header: x.display_header.clone(),
                    display_description: x.display_description.clone(),
                    annotations: x.annotations.clone().unwrap_or_default(),
                })
        });
        let mut validators: Vec<(String, Vec<(String, Json)>)> = Vec::new();
        for v in &m.validators {
            if !validators.iter().any(|(id, _)| *id == v.id) {
                validators.push((v.id.clone(), v.config.clone()));
            }
        }
        shown.push((
            m.gui_order,
            ProfileAttributeView {
                name: name.clone(),
                display_name: m.display_name.clone(),
                required: profile.is_required(&name),
                read_only,
                multivalued: m.multivalued,
                default_value: m.default_value.clone(),
                values: values(&name),
                annotations: m.annotations.clone().unwrap_or_default(),
                group,
                validators,
            },
        ));
    }
    shown.sort_by(|(ga, a), (gb, b)| match (&a.group, &b.group) {
        (None, None) => ga.cmp(gb),
        (Some(x), Some(y)) if x.name == y.name => ga.cmp(gb),
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (Some(x), Some(y)) => x
            .display_header
            .as_deref()
            .unwrap_or(&x.name)
            .cmp(y.display_header.as_deref().unwrap_or(&y.name)),
    });
    shown.into_iter().map(|(_, a)| a).collect()
}

/// `Validation.getFormErrorsFromValidation`: the attribute as the field, the message key and its parameters.
pub fn form_message(e: &ValidationError) -> FormMessage {
    FormMessage {
        field: Some(e.attribute.clone()),
        message: e.message.clone(),
        parameters: e
            .params
            .iter()
            .map(|p| match p {
                Json::String(s) => s.clone(),
                Json::Number(n) => n.clone(),
                Json::Bool(b) => b.to_string(),
                Json::Null => "null".into(),
                other => other.value().to_string(),
            })
            .collect(),
    }
}

/// `requestedScopePredicate`'s names: `TokenManager.getRequestedClientScopes` of the auth session's `scope` note,
/// the client itself included.
pub fn requested_scope_names(
    realm: &crate::realm::Realm,
    client: &crate::realm::model::Client,
    scope_param: Option<&str>,
) -> Vec<String> {
    use crate::oidc::tokens::{self, Scope};
    tokens::requested_client_scopes(realm, client, scope_param)
        .into_iter()
        .map(|s| match s {
            Scope::Scope(s) => s.name.clone(),
            Scope::Dynamic(_, name) => (*name).to_owned(),
            Scope::Client(c) => c.client_id.clone(),
        })
        .collect()
}

/// The errors of the user's stored attributes in the `UPDATE_PROFILE` context (`VerifyUserProfile`'s
/// `profile.validate()`): the one evaluation behind the `VERIFY_PROFILE` trigger of the browser login and of the
/// password grant. `requested_scopes`: the names of the auth session's client scopes.
pub async fn verify_profile_errors(
    realm: &crate::realm::Realm,
    user: &crate::users::User,
    requested_scopes: Vec<String>,
) -> Result<Vec<ValidationError>, String> {
    let users = crate::store::backend()
        .select("user_entity", &[("realm_id", serde_json::json!(realm.id))])
        .await?;
    let lookup = super::Lookup::of_users(&users);
    let attributes = super::user_attributes(user)
        .into_iter()
        .map(|(n, v)| (n, v.into_iter().map(Some).collect()))
        .collect();
    let profile =
        Profile::update_profile(realm, user, attributes).with_requested_scopes(requested_scopes);
    let errors = profile.validate(&lookup);
    if let Some(e) = lookup.thrown() {
        return Err(format!("org.keycloak.models.ModelException: {e}"));
    }
    Ok(errors)
}
