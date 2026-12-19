//! The `default` registration provider (`DefaultClientRegistrationProvider`): Keycloak's own `ClientRepresentation` in
//! and out, without `Cors`.

use super::{Cx, Fail};
use crate::http1::Response;
use crate::json::{self, BindError};
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::realm::rows::Staging;
use crate::store::Write;
use serde_json::{Value, json};

pub(super) async fn route(
    cx: &mut Cx<'_>,
    segments: &[String],
    method: &str,
) -> Result<Response, Fail> {
    match (segments, method) {
        // No `@OPTIONS` method: RESTEasy's automatic answer.
        ([] | [_], "OPTIONS") => Ok(crate::admin::automatic_options(
            cx.request,
            Some(cx.realm),
            "HEAD, DELETE, POST, GET, OPTIONS, PUT",
        )),
        ([], "POST") => create(cx).await,
        ([id], "GET") => get(cx, id).await,
        ([id], "PUT") => update(cx, id).await,
        ([id], "DELETE") => delete(cx, id).await,
        _ => Ok(super::mismatch(cx.realm, method)),
    }
}

fn bind(cx: &Cx<'_>) -> Result<serde_json::Value, Fail> {
    match json::bind(&cx.request.body, &crate::admin::clients::CLIENT_REP) {
        Ok(b) => Ok(b.value()),
        Err((BindError::Null, _)) => Err(Fail::Server("client is null".into())),
        Err((e, class)) => Err(Fail::Answer(e.response(class))),
    }
}

/// `getDefaultRolesStream`: the client's roles among the realm default role's composites.
fn default_roles(realm: &Realm, client: &Client) -> Vec<String> {
    let Some(default_role) = realm.columns.get("default_role").and_then(|v| v.as_str()) else {
        return Vec::new();
    };
    let Some(role) = realm.roles.get(default_role) else {
        return Vec::new();
    };
    role.composites
        .iter()
        .filter_map(|id| realm.roles.get(id))
        .filter(|r| r.client.as_deref() == Some(client.id.as_str()))
        .map(|r| r.name.clone())
        .collect()
}

/// `ModelToRepresentation.toRepresentation(client)` with the secret, registration access token and default roles the
/// provider sets; `authorizationServicesEnabled` when the client has a resource server (or the answer carries
/// `authorizationSettings`, whose getter makes it true), and those settings.
pub(super) async fn representation(
    realm: &Realm,
    client: &Client,
    token: Option<&str>,
    settings: Option<&Value>,
) -> Result<String, Fail> {
    let roles = default_roles(realm, client);
    let authorization = crate::authz::enabled()
        && (settings.is_some()
            || crate::authz::stored::has_resource_server(&client.id)
                .await
                .map_err(Fail::Server)?);
    let settings = if authorization {
        settings.and_then(settings_json)
    } else {
        None
    };
    Ok(crate::admin::clients::representation_with(
        realm,
        client,
        token,
        Some(&roles),
        None,
        authorization,
        settings.as_deref(),
    ))
}

/// Jackson's writing of the `ResourceServerRepresentation` the request carried, as the import left it.
fn settings_json(settings: &Value) -> Option<String> {
    let bound = json::parse(&settings.to_string())?;
    let rewrite = |class: &str, name: &str, text: String| -> Option<String> {
        match (class, name) {
            // `@JsonInclude(NON_EMPTY)`.
            ("ResourceRepresentation", "scopes")
            | ("PolicyRepresentation", "resourcesData" | "scopesData")
                if text == "[]" =>
            {
                None
            }
            _ => Some(text),
        }
    };
    crate::admin::clients::serialize(
        &bound,
        crate::json::Shape::Class(&crate::admin::clients::RESOURCE_SERVER_REP),
        &rewrite,
    )
}

/// `POST`: `createDefault`.
async fn create(cx: &mut Cx<'_>) -> Result<Response, Fail> {
    let mut rep = bind(cx)?;
    let registered = super::create(cx, &mut rep, None, None).await?;
    super::commit(registered.writes).await?;
    cx.event.client(Some(&registered.client_id)).success();
    let (realm, client) = super::reloaded(cx.realm, &registered.client_id)?;
    let body = representation(
        &realm,
        &client,
        Some(&registered.registration_access_token),
        None,
    )
    .await?;
    let location = format!(
        "{}{}/{}",
        crate::realm::http::base_url(cx.request),
        cx.request.path().trim_end_matches('/'),
        crate::realm::http::path_segment(&client.client_id)
    );
    Ok(super::json_answer(
        cx.realm,
        201,
        None,
        body,
        &[("Location", location)],
    ))
}

/// `GET {clientId}`: `getDefault`.
async fn get(cx: &mut Cx<'_>, client_id: &str) -> Result<Response, Fail> {
    let client = cx.realm.client_by_client_id(client_id).cloned();
    cx.event.event("CLIENT_INFO");
    cx.require_view(client.as_ref()).await?;
    let Some(client) = client else {
        return Err(Fail::Server("client is null".into()));
    };
    let token = cx.view_token()?;
    cx.event.client(Some(&client.client_id)).success();
    let body = representation(cx.realm, &client, token.as_deref(), None).await?;
    Ok(super::json_answer(cx.realm, 200, None, body, &[]))
}

/// The client columns `importAuthorizationSettings` sets, as `update` left them (the answer is written before the
/// import).
type Flags = [(&'static str, Value); 3];

/// `PUT {clientId}`: `updateDefault`. After `update`, `updateAuthorizationSettings` puts the request's
/// `authorizationSettings` on the answer and runs `importAuthorizationSettings` with it: when the client has a resource
/// server or settings were given, the client becomes confidential with service accounts and the settings (or an empty
/// representation) are imported; the answer is the one `update` wrote, with the settings as the import left them.
async fn update(cx: &mut Cx<'_>, client_id: &str) -> Result<Response, Fail> {
    use crate::realm::import::field;
    let mut rep = bind(cx)?;
    let settings = field(&rep, "authorizationSettings")
        .filter(|s| !s.is_null())
        .cloned();
    let existing = cx.realm.client_by_client_id(client_id).cloned();
    let import = match &existing {
        Some(c) if crate::authz::enabled() => {
            settings.is_some()
                || crate::authz::stored::has_resource_server(&c.id)
                    .await
                    .map_err(Fail::Server)?
        }
        _ => false,
    };
    let tables = match (&existing, import) {
        (Some(c), true) => Some(
            crate::authz::stored::import_rows(&cx.realm.id, &c.id)
                .await
                .map_err(Fail::Server)?,
        ),
        _ => None,
    };
    let realm_id = cx.realm.id.clone();
    let mut echo: Option<Value> = None;
    let mut before: Option<Flags> = None;
    let mut hook = |st: &mut Staging, writes: &mut Vec<Write>, id: &str| -> Result<(), Fail> {
        let Some(tables) = tables.clone() else {
            return Ok(());
        };
        let Some(i) = st.position("client", |r| r.str("id") == id) else {
            return Ok(());
        };
        let flags: Flags = ["service_accounts_enabled", "bearer_only", "public_client"]
            .map(|c| (c, st.rows("client")[i].value(c).clone()));
        for (column, value) in [
            ("service_accounts_enabled", true),
            ("bearer_only", false),
            ("public_client", false),
        ] {
            if st.rows("client")[i].value(column).as_bool() != Some(value) {
                st.set("client", i, column, json!(value));
            }
        }
        before = Some(flags);
        let mut resource_server = settings.clone().unwrap_or_else(|| json!({}));
        let mut authz = Staging::stored(tables);
        crate::authz::resource_server::to_model_mut(
            &mut authz,
            &realm_id,
            id,
            &mut resource_server,
        )
        .map_err(super::authz_failure)?;
        // `rep.setClientId(client.getId())` on the representation the answer carries.
        resource_server["clientId"] = json!(id);
        let (_, staged) = authz.finish();
        writes.extend(staged);
        echo = settings.is_some().then_some(resource_server);
        Ok(())
    };
    let (writes, token, shown) =
        super::update(cx, client_id, &mut rep, Some(&mut hook), None).await?;
    super::commit_update(cx.realm, writes).await?;
    let (realm, mut client) = super::reloaded(cx.realm, client_id)?;
    shown.apply(&mut client);
    cx.event.client(Some(&client.client_id)).success();
    if let Some(flags) = before {
        for (column, value) in flags {
            let on = value.as_bool().unwrap_or(false);
            match column {
                "service_accounts_enabled" => client.service_accounts_enabled = on,
                "bearer_only" => client.bearer_only = on,
                _ => client.public_client = on,
            }
            client.columns.insert(column.into(), value);
        }
    }
    // `toRepresentation` reads the just-updated Infinispan `ClientAdapter`, whose `isFrontchannelLogout` answers
    // `isPublicClient`; the stored flag stays and a later `GET` reports it (oracle).
    client.columns.insert(
        "frontchannel_logout".into(),
        serde_json::json!(client.public_client),
    );
    let body = representation(&realm, &client, token.as_deref(), echo.as_ref()).await?;
    Ok(super::json_answer(cx.realm, 200, None, body, &[]))
}

/// `DELETE {clientId}`: `deleteDefault`.
async fn delete(cx: &mut Cx<'_>, client_id: &str) -> Result<Response, Fail> {
    let writes = super::delete(cx, client_id).await?;
    super::commit(writes).await?;
    cx.event.success();
    Ok(crate::admin::no_content(cx.request, Some(cx.realm)))
}
