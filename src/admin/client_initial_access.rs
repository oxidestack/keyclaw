//! `ClientInitialAccessResource` (`/admin/realms/{realm}/clients-initial-access`): create, list and delete the realm's
//! initial access tokens (`RealmAdapter.createClientInitialAccessModel` over `CLIENT_INITIAL_ACCESS` rows), with the
//! `InitialAccessToken` a creation answers (`ClientRegistrationTokenUtils.createInitialAccessToken`).

use serde_json::json;

use super::auth::AdminAuth;
use super::clients::{commit, event, relative_path, serialize};
use super::events::Operation;
use super::users::{jlong, server_error};
use super::{METHOD_NOT_ALLOWED, NOT_FOUND, error};
use crate::http1::{Request, Response};
use crate::json::{self, BindError, Class, Json, Shape};
use crate::realm::Realm;
use crate::realm::http::security_headers;
use crate::store::{self, Write};

static STRINGS: Shape = Shape::List(&Shape::Str);

/// `ClientInitialAccessCreatePresentation`, in Jackson's write order.
static CREATE_REP: Class = Class {
    name: "ClientInitialAccessCreatePresentation",
    properties: &[
        ("expiration", Shape::Int),
        ("count", Shape::Int),
        ("webOrigins", STRINGS),
    ],
};

/// A stored `ClientInitialAccessModel`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialAccess {
    pub id: String,
    pub timestamp: i64,
    pub expiration: i64,
    pub count: i64,
    pub remaining_count: i64,
}

impl InitialAccess {
    /// `ClientInitialAccessPresentation` (`wrap`), with the token when there is one.
    fn representation(&self, token: Option<&str>) -> String {
        let token = token.map_or(String::new(), |t| {
            format!(r#""token":{},"#, json::Json::String(t.into()).to_text())
        });
        format!(
            r#"{{"id":{},{token}"timestamp":{},"expiration":{},"count":{},"remainingCount":{}}}"#,
            Json::String(self.id.clone()).to_text(),
            self.timestamp,
            self.expiration,
            self.count,
            self.remaining_count
        )
    }
}

/// The realm's initial access models, ordered by `timestamp` (`findClientInitialAccessByRealm`).
pub async fn list_models(realm_id: &str) -> Result<Vec<InitialAccess>, String> {
    let rows = store::backend()
        .select("client_initial_access", &[("realm_id", json!(realm_id))])
        .await?;
    let mut out: Vec<InitialAccess> = rows
        .iter()
        .map(|r| InitialAccess {
            id: r.str("id").to_owned(),
            timestamp: r.value("timestamp").as_i64().unwrap_or(0),
            expiration: r.value("expiration").as_i64().unwrap_or(0),
            count: r.value("count").as_i64().unwrap_or(0),
            remaining_count: r.value("remaining_count").as_i64().unwrap_or(0),
        })
        .collect();
    out.sort_by_key(|m| m.timestamp);
    Ok(out)
}

/// `RealmProvider.getClientInitialAccessModel(realm, id)`.
pub async fn find_model(realm_id: &str, id: &str) -> Result<Option<InitialAccess>, String> {
    Ok(list_models(realm_id)
        .await?
        .into_iter()
        .find(|m| m.id == id))
}

/// `decreaseClientInitialAccessRemainingCount`: `remainingCount - 1` on the row.
pub fn decrease_remaining_count(model: &InitialAccess) -> Write {
    Write::Update {
        table: "client_initial_access",
        key: vec![("id", json!(model.id))],
        set: vec![("remaining_count", json!(model.remaining_count - 1))],
    }
}

/// `RealmProvider.removeExpiredClientInitialAccess()` (`removeExpiredClientInitialAccess`, every realm): the rows
/// with `expiration > 0 and timestamp + expiration < currentTime`, or `remainingCount = 0`.
pub async fn remove_expired() -> Result<(), String> {
    let now = crate::clock::current_time();
    let rows = store::backend()
        .select("client_initial_access", &[])
        .await?;
    let writes: Vec<Write> = rows
        .iter()
        .filter(|r| {
            expired(
                r.value("timestamp").as_i64().unwrap_or(0),
                r.value("expiration").as_i64().unwrap_or(0),
                r.value("remaining_count").as_i64(),
                now,
            )
        })
        .map(|r| Write::Delete {
            table: "client_initial_access",
            key: vec![("id", json!(r.str("id")))],
        })
        .collect();
    if writes.is_empty() {
        return Ok(());
    }
    store::backend().execute(&writes).await
}

/// The `removeExpiredClientInitialAccess` predicate (a null `remainingCount` is not `= 0`).
fn expired(timestamp: i64, expiration: i64, remaining_count: Option<i64>, now: i64) -> bool {
    (expiration > 0 && timestamp + expiration < now) || remaining_count == Some(0)
}

/// `InitialAccessTokenResourceTest`'s lambda in `removeExpired(realmUuid)` (keycloak-tests-base 26.5.3), recognised
/// by `crate::providers`' `testing-run-on-server` by capturing class and synthetic method name.
pub const REMOVE_EXPIRED_LAMBDA: (&str, &str) = (
    "org.keycloak.tests.admin.InitialAccessTokenResourceTest",
    "lambda$removeExpired$3449040a$1",
);

/// Runs `REMOVE_EXPIRED_LAMBDA` (`None` for any other lambda): `UserSessionPersisterProvider.removeExpired(realm)`
/// (the realm by id; an unknown one is a null realm upstream, which fails the lambda), then
/// `removeExpiredClientInitialAccess()`.
pub async fn run_on_server(
    capturing: &str,
    method: &str,
    args: &[crate::java::jser::Value],
) -> Option<Result<(), String>> {
    if (capturing, method) != REMOVE_EXPIRED_LAMBDA {
        return None;
    }
    let [crate::java::jser::Value::Str(realm_uuid)] = args else {
        return None;
    };
    let Some(realm) = crate::realm::realm_by_id(realm_uuid) else {
        return Some(Err(format!("realm {realm_uuid} not found")));
    };
    if let Err(e) = crate::oidc::session::remove_expired(&realm).await {
        return Some(Err(e));
    }
    Some(remove_expired().await)
}

/// Everything under `clients-initial-access`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    match (rest, method) {
        ("", "POST") => create(request, auth, target).await,
        ("", "GET") => list(auth, target).await,
        ("", _) => error(Some(target), 405, METHOD_NOT_ALLOWED),
        (id, "DELETE") if !id.contains('/') => {
            delete(
                request,
                auth,
                target,
                &crate::realm::http::percent_decode(id),
            )
            .await
        }
        (id, "GET" | "PUT" | "POST") if !id.contains('/') => error(Some(target), 404, NOT_FOUND),
        (id, _) if !id.contains('/') => error(Some(target), 405, METHOD_NOT_ALLOWED),
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

fn member<'a>(rep: &'a Json, name: &str) -> Option<&'a Json> {
    super::clients::member(rep.members().unwrap_or(&[]), name)
}

/// `POST clients-initial-access`: `200` with the presentation, its token and a `Location` (the method returns an
/// entity, so the status it sets on the context response is not what goes out).
async fn create(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let body = match json::bind(&request.body, &CREATE_REP) {
        Ok(b) => Some(b),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => return e.response(class),
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_clients()) {
        return r;
    }
    // `config.getExpiration()` on a null representation.
    let Some(body) = body else {
        return super::uncaught_null(
            None,
            "org.keycloak.representations.idm.ClientInitialAccessCreatePresentation.getExpiration()",
            "config",
        );
    };
    let expiration = member(&body, "expiration").and_then(jlong).unwrap_or(0);
    let count = member(&body, "count").and_then(jlong).unwrap_or(1);
    if expiration < 0 {
        return oauth_error(
            target,
            "Invalid value for expiration",
            "The expiration time interval cannot be less than 0",
        );
    }
    if count < 0 {
        return oauth_error(
            target,
            "Invalid value for count",
            "The count cannot be less than 0",
        );
    }
    let origins: Option<Vec<String>> = match member(&body, "webOrigins") {
        Some(Json::Array(items)) => Some(items.iter().filter_map(super::users::jtext).collect()),
        _ => None,
    };
    let model = InitialAccess {
        id: crate::crypto::uuid_v4(),
        timestamp: crate::clock::current_time(),
        expiration,
        count,
        remaining_count: count,
    };
    let writes = vec![Write::Insert {
        table: "client_initial_access",
        values: vec![
            ("id", json!(model.id)),
            ("realm_id", json!(target.id)),
            ("timestamp", json!(model.timestamp)),
            ("expiration", json!(model.expiration)),
            ("count", json!(model.count)),
            ("remaining_count", json!(model.remaining_count)),
        ],
    }];
    let representation =
        serialize(&body, Shape::Class(&CREATE_REP), &|_, _, t| Some(t)).unwrap_or_default();
    let path = format!("{}/{}", relative_path(request, target), model.id);
    let ev = event(
        request,
        auth,
        target,
        "CLIENT_INITIAL_ACCESS_MODEL",
        Operation::Create,
        &path,
    )
    .representation(representation);
    let token = match crate::oidc::client_registration::initial_access_token(
        request,
        target,
        &model.id,
        if model.expiration > 0 {
            model.timestamp + model.expiration
        } else {
            0
        },
        origins.as_deref(),
    ) {
        Ok(t) => t,
        Err(e) => return server_error(&e),
    };
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    let body = model.representation(Some(&token));
    let location = super::location::below(request, &model.id);
    let r = Response::new(200)
        .header("Location", location)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(target), true).body(body)
}

/// An `OAuth2ErrorRepresentation` entity with an explicit `application/json` type.
fn oauth_error(target: &Realm, error_code: &str, description: &str) -> Response {
    error(
        Some(target),
        400,
        format!(
            r#"{{"error":{},"error_description":{}}}"#,
            Json::String(error_code.into()).to_text(),
            Json::String(description.into()).to_text()
        ),
    )
}

/// `GET clients-initial-access`.
async fn list(auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_clients()) {
        return r;
    }
    let models = match list_models(&target.id).await {
        Ok(m) => m,
        Err(e) => return server_error(&e),
    };
    let items: Vec<String> = models.iter().map(|m| m.representation(None)).collect();
    super::entity_with(Some(target), format!("[{}]", items.join(",")), false)
}

/// `DELETE clients-initial-access/{id}`: the row when it belongs to the realm; an unknown id is not an error.
async fn delete(request: &Request, auth: &AdminAuth, target: &Realm, id: &str) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_clients()) {
        return r;
    }
    let writes = vec![Write::Delete {
        table: "client_initial_access",
        key: vec![("id", json!(id)), ("realm_id", json!(target.id))],
    }];
    let ev = event(
        request,
        auth,
        target,
        "CLIENT_INITIAL_ACCESS_MODEL",
        Operation::Delete,
        &relative_path(request, target),
    );
    if let Err(r) = commit(target, writes, Some(&ev)).await {
        return r;
    }
    super::no_content(request, Some(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_expired_predicate() {
        // `testPeriodicExpiration` at offset 10: (expiration 1, count 1) and (1000, 0) go, (1000, 1) and (0, 1) stay.
        assert!(expired(100, 1, Some(1), 110));
        assert!(expired(100, 1000, Some(0), 110));
        assert!(!expired(100, 1000, Some(1), 110));
        assert!(!expired(100, 0, Some(1), 110));
        // At offset 2000 the (1000, 1) one goes too; `timestamp + expiration == now` is not yet expired.
        assert!(expired(100, 1000, Some(1), 2100));
        assert!(!expired(100, 1000, Some(1), 1100));
        assert!(!expired(100, 0, Some(1), 2100));
    }

    #[test]
    fn presentation_follows_the_oracle_order() {
        let m = InitialAccess {
            id: "i".into(),
            timestamp: 5,
            expiration: 0,
            count: 10,
            remaining_count: 9,
        };
        assert_eq!(
            m.representation(Some("t")),
            r#"{"id":"i","token":"t","timestamp":5,"expiration":0,"count":10,"remainingCount":9}"#
        );
        assert_eq!(
            m.representation(None),
            r#"{"id":"i","timestamp":5,"expiration":0,"count":10,"remainingCount":9}"#
        );
    }
}
