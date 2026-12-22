//! A user's identity provider links (`UserResource.java:482-561`): `GET federated-identity`,
//! `POST`/`DELETE federated-identity/{provider}`, over `FEDERATED_IDENTITY` rows.
//!
//! Links are stored whatever the alias (Keycloak does not check that the provider exists), but only those whose
//! alias names an identity provider of the realm are listed (`getFederatedIdentities`). Adding and removing a link
//! publishes `FederatedIdentityCreatedEvent` / `FederatedIdentityRemovedEvent`, which the workflows see
//! (`crate::workflows::engine::events_of`).

use serde_json::{Value, json};

use super::{commit, event, json_string, relative_path, server_error};
use crate::admin::auth::AdminAuth;
use crate::admin::events::Operation;
use crate::admin::{entity, error, error_message_in};
use crate::http1::{Request, Response};
use crate::json::{self, BindError, Class, Shape};
use crate::realm::Realm;
use crate::store::{self, Write};
use crate::users::User;

/// `FederatedIdentityRepresentation`, in Jackson's write order.
static FEDERATED_IDENTITY_REP: Class = Class {
    name: "FederatedIdentityRepresentation",
    properties: &[
        ("identityProvider", Shape::Str),
        ("userId", Shape::Str),
        ("userName", Shape::Str),
    ],
};

/// A stored link (`FederatedIdentityModel` without its token).
pub(crate) struct Link {
    pub(crate) identity_provider: String,
    pub(crate) user_id: Option<String>,
    pub(crate) user_name: Option<String>,
}

impl Link {
    /// `ModelToRepresentation.toRepresentation(FederatedIdentityModel)`; nulls left out.
    pub(crate) fn json(&self) -> String {
        let mut parts = vec![format!(
            "\"identityProvider\":{}",
            json_string(&self.identity_provider)
        )];
        if let Some(v) = &self.user_id {
            parts.push(format!("\"userId\":{}", json_string(v)));
        }
        if let Some(v) = &self.user_name {
            parts.push(format!("\"userName\":{}", json_string(v)));
        }
        format!("{{{}}}", parts.join(","))
    }
}

/// `getFederatedIdentitiesStream` (stored order), keeping the links whose identity provider exists.
pub(crate) async fn listed(target: &Realm, user_id: &str) -> Result<Vec<Link>, String> {
    // A user of a storage provider without import keeps its links in `broker_link`
    // (`JpaUserFederatedStorageProvider.addFederatedIdentity`).
    let federated = crate::providers::custom_storage::storage_id(user_id).is_some();
    let (table, id_column, name_column) = if federated {
        ("broker_link", "broker_user_id", "broker_username")
    } else {
        (
            "federated_identity",
            "federated_user_id",
            "federated_username",
        )
    };
    let rows = store::backend()
        .select(table, &[("user_id", json!(user_id))])
        .await?;
    let opt = |v: &Value| v.as_str().map(str::to_owned);
    let mut out: Vec<Link> = Vec::new();
    for r in rows.iter() {
        let alias = r.str("identity_provider").to_owned();
        if target.identity_provider(&alias).is_none()
            || out.iter().any(|l| l.identity_provider == alias)
        {
            continue;
        }
        out.push(Link {
            identity_provider: alias,
            user_id: opt(r.get(id_column)),
            user_name: opt(r.get(name_column)),
        });
    }
    Ok(out)
}

/// `UserResource.getFederatedIdentity`.
pub(super) async fn get(auth: &AdminAuth, target: &Realm, user: &User) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    match listed(target, &user.id).await {
        Ok(links) => {
            let items: Vec<String> = links.iter().map(Link::json).collect();
            entity(Some(target), format!("[{}]", items.join(",")))
        }
        Err(e) => server_error(&e),
    }
}

/// The table that keeps a user's links: `broker_link` for a user of a storage provider without import
/// (`UserStorageManager.addFederatedIdentity` hands it to the federated storage), else `federated_identity`.
fn link_table(user_id: &str) -> &'static str {
    if crate::providers::custom_storage::storage_id(user_id).is_some() {
        "broker_link"
    } else {
        "federated_identity"
    }
}

async fn stored(user_id: &str, alias: &str) -> Result<bool, String> {
    let rows = store::backend()
        .select(
            link_table(user_id),
            &[
                ("user_id", json!(user_id)),
                ("identity_provider", json!(alias)),
            ],
        )
        .await?;
    Ok(!rows.is_empty())
}

/// `UserResource.addFederatedIdentity`.
pub(super) async fn add(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    alias: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    // The body binds before the method runs.
    let rep = match json::bind(&request.body, &FEDERATED_IDENTITY_REP) {
        Ok(root) => Some(root.members().map(<[_]>::to_vec).unwrap_or_default()),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => return e.response(class),
    };
    match stored(&user.id, alias).await {
        Ok(true) => {
            return error_message_in(Some(target), 409, "User is already linked with provider");
        }
        Ok(false) => {}
        Err(e) => return server_error(&e),
    }
    // `rep.getUserId()` on a missing body.
    let Some(members) = rep else {
        return crate::admin::uncaught_null(
            None,
            "org.keycloak.representations.idm.FederatedIdentityRepresentation.getUserId()",
            "rep",
        );
    };
    let field = |name: &str| -> Option<String> {
        members
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| super::jtext(v))
    };
    let link_rep = Link {
        identity_provider: field("identityProvider").unwrap_or_default(),
        user_id: field("userId"),
        user_name: field("userName"),
    };
    let representation = {
        let mut parts = Vec::new();
        if let Some(v) = field("identityProvider") {
            parts.push(format!("\"identityProvider\":{}", json_string(&v)));
        }
        if let Some(v) = &link_rep.user_id {
            parts.push(format!("\"userId\":{}", json_string(v)));
        }
        if let Some(v) = &link_rep.user_name {
            parts.push(format!("\"userName\":{}", json_string(v)));
        }
        format!("{{{}}}", parts.join(","))
    };
    let mut writes = Vec::new();
    if let Some((provider, _)) = crate::providers::custom_storage::storage_id(&user.id) {
        // `JpaUserFederatedStorageProvider.createIndex`: the `federated_user` row of the user, once, first.
        match store::backend()
            .select("federated_user", &[("id", json!(user.id))])
            .await
        {
            Ok(rows) if rows.is_empty() => writes.push(Write::Insert {
                table: "federated_user",
                values: vec![
                    ("id", json!(user.id)),
                    ("storage_provider_id", json!(provider)),
                    ("realm_id", json!(target.id)),
                ],
            }),
            Ok(_) => {}
            Err(e) => return server_error(&e),
        }
        writes.push(Write::Insert {
            table: "broker_link",
            values: vec![
                ("identity_provider", json!(alias)),
                ("realm_id", json!(target.id)),
                ("broker_user_id", json!(link_rep.user_id)),
                ("broker_username", json!(link_rep.user_name)),
                ("token", Value::Null),
                ("user_id", json!(user.id)),
                ("storage_provider_id", json!(provider)),
            ],
        });
    } else {
        writes.push(Write::Insert {
            table: "federated_identity",
            values: vec![
                ("identity_provider", json!(alias)),
                ("realm_id", json!(target.id)),
                ("federated_user_id", json!(link_rep.user_id)),
                ("federated_username", json!(link_rep.user_name)),
                ("token", Value::Null),
                ("user_id", json!(user.id)),
            ],
        });
    }
    if let Err(r) = crate::admin::location::require_context_uri(request, target) {
        return r;
    }
    if let Some(w) = event(
        request,
        auth,
        target,
        "USER",
        Operation::Create,
        &relative_path(request, target),
    )
    .representation(representation)
    .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    finish(request, target, writes).await
}

/// `UserResource.removeFederatedIdentity`.
pub(super) async fn remove(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    alias: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    match stored(&user.id, alias).await {
        Ok(true) => {}
        Ok(false) => return error(Some(target), 404, r#"{"error":"Link not found"}"#),
        Err(e) => return server_error(&e),
    }
    let mut writes = vec![Write::Delete {
        table: link_table(&user.id),
        key: vec![
            ("identity_provider", json!(alias)),
            ("user_id", json!(user.id)),
        ],
    }];
    if let Err(r) = crate::admin::location::require_context_uri(request, target) {
        return r;
    }
    if let Some(w) = event(
        request,
        auth,
        target,
        "USER",
        Operation::Delete,
        &relative_path(request, target),
    )
    .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    finish(request, target, writes).await
}

/// Commits the link's writes inside the workflows' prepare/submit pair.
async fn finish(request: &Request, target: &Realm, writes: Vec<Write>) -> Response {
    let workflow_events = match crate::workflows::engine::prepare(target, &writes, Vec::new()).await
    {
        Ok(e) => e,
        Err(r) => return r,
    };
    if let Err(r) = commit(&writes).await {
        return r;
    }
    if let Err(r) = crate::workflows::engine::submit_or_timeout(&target.id, workflow_events).await {
        return r;
    }
    crate::admin::no_content_with(request, Some(target), true)
}
