//! The external tokens a provider with `storeToken` keeps on the federated identity: what `OIDCIdentityProvider` and
//! `AbstractOAuth2IdentityProvider` store at login (`AccessTokenResponse` / `OAuthResponse` re-serialized with the
//! `accessTokenExpiration` added), what a later login merges into the stored one, and `retrieveToken`'s refresh.
//!
//! Both representations are Jackson POJOs with `NON_NULL` inclusion and an `@JsonAnyGetter` map of the other claims
//! (a `HashMap`, so in `java.util.HashMap` order); [`render`] writes them in the declared field order.

use serde_json::{Map, Value};

/// `AbstractOAuth2IdentityProvider.ACCESS_TOKEN_EXPIRATION`.
pub const ACCESS_TOKEN_EXPIRATION: &str = "accessTokenExpiration";

/// A declared property of the POJO: `primitive` ones (`long`, `int`) are written even when the input had none.
struct Field {
    name: &'static str,
    primitive: bool,
}

const fn opt(name: &'static str) -> Field {
    Field {
        name,
        primitive: false,
    }
}

const fn prim(name: &'static str) -> Field {
    Field {
        name,
        primitive: true,
    }
}

/// `org.keycloak.representations.AccessTokenResponse` (OIDC providers).
const ACCESS_TOKEN_RESPONSE: &[Field] = &[
    opt("access_token"),
    prim("expires_in"),
    prim("refresh_expires_in"),
    opt("refresh_token"),
    opt("token_type"),
    opt("id_token"),
    prim("not-before-policy"),
    opt("session_state"),
    opt("scope"),
    opt("error"),
    opt("error_description"),
    opt("error_uri"),
];

/// `AbstractOAuth2IdentityProvider.OAuthResponse` (OAuth 2.0 providers, and the result of a refresh).
const OAUTH_RESPONSE: &[Field] = &[
    opt("access_token"),
    opt("expires_in"),
    opt("refresh_token"),
    opt("refresh_expires_in"),
    opt("id_token"),
    opt(ACCESS_TOKEN_EXPIRATION),
];

/// Jackson's `long` / `Long` from a number or a numeric string.
pub fn long(v: &Map<String, Value>, name: &str) -> Option<i64> {
    match v.get(name)? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn parse(text: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str::<Value>(text).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

/// The POJO written as `JsonSerialization.writeValueAsString` does.
fn render(fields: &[Field], v: &Map<String, Value>) -> String {
    let mut out = String::from("{");
    let mut write = |name: &str, value: &Value| {
        if out.len() > 1 {
            out.push(',');
        }
        out.push_str(&Value::String(name.to_owned()).to_string());
        out.push(':');
        out.push_str(&value.to_string());
    };
    for f in fields {
        if f.primitive {
            write(f.name, &Value::from(long(v, f.name).unwrap_or(0)));
        } else if let Some(value) = v.get(f.name).filter(|x| !x.is_null()) {
            write(f.name, value);
        }
    }
    let others: Vec<(&String, &Value)> = v
        .iter()
        .filter(|(k, val)| !fields.iter().any(|f| f.name == k.as_str()) && !val.is_null())
        .collect();
    for (k, value) in crate::storage::model_upgrade::java_hash_order(others, |(k, _)| k.as_str()) {
        write(k, value);
    }
    out.push('}');
    out
}

/// `OIDCIdentityProvider.getFederatedIdentity`: with `storeToken` the token response is stored as the provider sent
/// it, or, when it has an `expires_in`, re-serialized with the expiration time of the access token.
pub fn oidc_login_token(response: &str, now: i64) -> String {
    let Some(mut map) = parse(response) else {
        return response.to_owned();
    };
    let expires_in = long(&map, "expires_in").unwrap_or(0);
    if expires_in > 0 {
        map.insert(
            ACCESS_TOKEN_EXPIRATION.to_owned(),
            Value::from(now + expires_in),
        );
        return render(ACCESS_TOKEN_RESPONSE, &map);
    }
    response.to_owned()
}

/// A stored token read as `AccessTokenResponse`, its refresh token cleared and written again (the testsuite's
/// `test-keycloak-oidc` provider after a username's first login).
pub fn without_refresh_token(token: &str) -> String {
    let Some(mut map) = parse(token) else {
        return token.to_owned();
    };
    map.remove("refresh_token");
    render(ACCESS_TOKEN_RESPONSE, &map)
}

/// `AbstractOAuth2IdentityProvider.getFederatedIdentity`: only a JSON response is stored; `None` when it is not one.
pub fn oauth2_login_token(response: &str, now: i64) -> Option<String> {
    if !response.starts_with('{') {
        return None;
    }
    let mut map = parse(response)?;
    if long(&map, "expires_in").is_some_and(|e| e > 0) {
        let expires_in = long(&map, "expires_in").unwrap_or(0);
        map.insert(
            ACCESS_TOKEN_EXPIRATION.to_owned(),
            Value::from(now + expires_in),
        );
        return Some(render(OAUTH_RESPONSE, &map));
    }
    Some(response.to_owned())
}

/// `IdentityBrokerService.updateToken` for a provider that exchanges tokens (OIDC and OAuth 2.0): a new token that
/// has no refresh token keeps the stored one's (a Google refresh token is only sent once).
pub fn merge_on_login(previous: &str, new: &str) -> String {
    let (Some(prev), Some(mut next)) = (parse(previous), parse(new)) else {
        return new.to_owned();
    };
    let missing = |m: &Map<String, Value>| m.get("refresh_token").is_none_or(Value::is_null);
    if missing(&next) && !missing(&prev) {
        next.insert("refresh_token".to_owned(), prev["refresh_token"].clone());
        next.insert(
            "refresh_expires_in".to_owned(),
            Value::from(long(&prev, "refresh_expires_in").unwrap_or(0)),
        );
    }
    render(ACCESS_TOKEN_RESPONSE, &next)
}

/// What `retrieveToken` reads of the stored token: the access token's expiration and the refresh token.
pub struct Stored {
    map: Map<String, Value>,
}

impl Stored {
    /// `JsonSerialization.readValue(token, OAuthResponse.class)` of a stored JSON token.
    pub fn read(token: &str) -> Option<Stored> {
        parse(token).map(|map| Stored { map })
    }

    pub fn expiration(&self) -> Option<i64> {
        long(&self.map, ACCESS_TOKEN_EXPIRATION)
    }

    pub fn refresh_token(&self) -> Option<&str> {
        self.map.get("refresh_token").and_then(Value::as_str)
    }

    /// The refreshed token: the provider's answer as `OAuthResponse`, the old refresh token and ID token kept when the
    /// answer has none, `accessTokenExpiration` from `expires_in`.
    pub fn refreshed(&self, answer: &str, now: i64) -> Option<String> {
        let mut next = parse(answer)?;
        let missing = |m: &Map<String, Value>, k: &str| m.get(k).is_none_or(Value::is_null);
        if missing(&next, "refresh_token") && !missing(&self.map, "refresh_token") {
            next.insert(
                "refresh_token".to_owned(),
                self.map["refresh_token"].clone(),
            );
            if let Some(v) = self.map.get("refresh_expires_in") {
                next.insert("refresh_expires_in".to_owned(), v.clone());
            }
        }
        if missing(&next, "id_token") && !missing(&self.map, "id_token") {
            next.insert("id_token".to_owned(), self.map["id_token"].clone());
        }
        if let Some(expires_in) = long(&next, "expires_in").filter(|e| *e > 0) {
            next.insert(
                ACCESS_TOKEN_EXPIRATION.to_owned(),
                Value::from(now + expires_in),
            );
        }
        Some(render(OAUTH_RESPONSE, &next))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// GET /realms/{realm}/broker/{alias}/token
// ---------------------------------------------------------------------------------------------------------------

use super::event::EventBuilder;
use super::{CorsMode, reply};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use serde_json::json;

/// `IdentityBrokerService.getToken` (`retrieveToken`): the bearer token of a client with the `broker` client's
/// `read-token` role gets the token the user's federated identity stores, the provider's refresh of it first when the
/// access token is about to expire.
pub(super) async fn retrieve_token(
    request: &Request,
    realm: &Realm,
    alias: &str,
) -> Result<Response, String> {
    let mut event = EventBuilder::new(realm, request);
    event.event("IDENTITY_PROVIDER_RETRIEVE_TOKEN");
    let answer = get_token(request, realm, alias, &mut event).await;
    event.flush().await;
    answer
}

/// `ErrorResponse.error(message, status)` thrown: the `ErrorRepresentation`, no CORS (the throw skips `corsResponse`).
fn error(request: &Request, realm: &Realm, status: u16, message: &str) -> Response {
    json_answer(request, realm, status, message, CorsMode::None)
}

fn json_answer(
    request: &Request,
    realm: &Realm,
    status: u16,
    message: &str,
    cors: CorsMode<'_>,
) -> Response {
    let body = format!(
        r#"{{"errorMessage":{}}}"#,
        crate::json::json_string(message)
    );
    super::broker::with_reason(reply::json(
        request,
        realm,
        status,
        body,
        cors,
        &[],
        &[("Cache-Control", "no-cache".to_owned())],
    ))
}

const UNABLE_TO_REFRESH: &str = "Unable to refresh token";

async fn get_token(
    request: &Request,
    realm: &Realm,
    alias: &str,
    event: &mut EventBuilder,
) -> Result<Response, String> {
    let fail = |event: &mut EventBuilder, response: Response| {
        event.error("identity_provider_error");
        Ok(response)
    };
    // `BearerTokenAuthenticator.authenticate`.
    let bearer = request.header("Authorization").and_then(|h| {
        let mut parts = h.split_whitespace();
        match (parts.next(), parts.next(), parts.next()) {
            (Some(scheme), Some(token), None) if scheme.eq_ignore_ascii_case("bearer") => {
                Some((false, token))
            }
            (Some("DPoP"), Some(token), None) => Some((true, token)),
            _ => None,
        }
    });
    let verified = match bearer {
        Some((dpop, encoded)) => {
            super::uma_grant::verified_access_token(request, realm, encoded, dpop).await?
        }
        None => None,
    };
    let Some(verified) = verified else {
        return fail(&mut *event, error(request, realm, 400, "Invalid token."));
    };
    let Some(client) = verified
        .token
        .text("azp")
        .and_then(|azp| realm.any_client_by_client_id(azp))
    else {
        return fail(&mut *event, error(request, realm, 400, "Invalid token."));
    };
    event.client(Some(&client.client_id));
    event.user(Some(&verified.user.id));
    if !realm.clients.iter().any(|c| c.client_id == "broker") {
        return fail(
            &mut *event,
            error(
                request,
                realm,
                403,
                "Realm has not migrated to support the broker token exchange service",
            ),
        );
    }
    // `canReadBrokerToken`.
    let can_read = verified
        .token
        .claims
        .pointer("/resource_access/broker/roles")
        .and_then(Value::as_array)
        .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some("read-token")));
    if !can_read {
        return fail(
            &mut *event,
            error(
                request,
                realm,
                403,
                &format!(
                    "Client [{}] not authorized to retrieve tokens from identity provider [{alias}].",
                    client.client_id
                ),
            ),
        );
    }
    let Some(idp) = realm
        .identity_providers
        .iter()
        .find(|i| i.alias.as_deref() == Some(alias))
    else {
        // `IdentityBrokerException` -> `redirectToErrorPage(BAD_GATEWAY, COULD_NOT_OBTAIN_TOKEN)`.
        return Ok(super::broker::error_page(
            request,
            realm,
            Some(client),
            502,
            "couldNotObtainTokenMessage",
            event,
        ));
    };
    if idp.store_token != Some(true) {
        return fail(
            &mut *event,
            error(
                request,
                realm,
                400,
                &format!("Identity Provider [{alias}] does not support this operation."),
            ),
        );
    }
    let user_id = &verified.user.id;
    let rows = crate::store::backend()
        .select(
            "federated_identity",
            &[
                ("identity_provider", json!(alias)),
                ("user_id", json!(user_id)),
            ],
        )
        .await?;
    let Some(row) = rows.first() else {
        return fail(
            &mut *event,
            error(
                request,
                realm,
                400,
                &format!("User [{user_id}] is not associated with identity provider [{alias}]."),
            ),
        );
    };
    let Some(stored) = row.opt("token").map(str::to_owned) else {
        return fail(
            &mut *event,
            error(
                request,
                realm,
                404,
                &format!(
                    "No token stored for user [{user_id}] with associated identity provider [{alias}]."
                ),
            ),
        );
    };
    let mut token = stored.clone();
    // `AbstractOAuth2IdentityProvider.retrieveToken`.
    if token.starts_with('{')
        && (crate::realm::idps::is_oidc_broker(&idp.provider_id) || idp.provider_id == "oauth2")
    {
        let now = crate::clock::seconds(crate::clock::current_time_millis());
        let refreshed = match Stored::read(&token) {
            None => Err("could not read the stored token".to_owned()),
            Some(previous) => {
                let min_validity = idp
                    .config("minValidityToken")
                    .and_then(|v| v.parse::<i64>().ok())
                    .filter(|v| *v > 0)
                    .unwrap_or(5);
                let due = previous
                    .expiration()
                    .is_some_and(|e| e != 0 && e < now + min_validity);
                match previous.refresh_token() {
                    Some(refresh_token) if due => {
                        refresh(realm, idp, &previous, refresh_token, now).map(Some)
                    }
                    _ => Ok(None),
                }
            }
        };
        match refreshed {
            Ok(Some(new)) => token = new,
            Ok(None) => {}
            Err(reason) => {
                event.detail("reason", Some(&reason));
                return fail(
                    &mut *event,
                    json_answer(
                        request,
                        realm,
                        502,
                        UNABLE_TO_REFRESH,
                        CorsMode::Client(client),
                    ),
                );
            }
        }
    }
    if token != stored {
        crate::store::backend()
            .execute(&[crate::store::Write::Update {
                table: "federated_identity",
                key: vec![
                    ("identity_provider", json!(alias)),
                    ("user_id", json!(user_id)),
                ],
                set: vec![("token", json!(token))],
            }])
            .await?;
    }
    event.success();
    // A stored token that is not a JSON token response (a SAML provider's `SAMLResponse`) is plain text.
    let content_type = if token.starts_with('{') {
        "application/json"
    } else {
        "text/plain"
    };
    Ok(reply::entity(
        request,
        realm,
        200,
        token,
        content_type,
        CorsMode::Client(client),
        &[],
        &[("Cache-Control", "no-cache".to_owned())],
    ))
}

/// `AbstractOAuth2IdentityProvider.refreshToken`: the provider's token endpoint with the stored refresh token and the
/// provider's client authentication; an answer that mentions an error is a `502`.
fn refresh(
    realm: &Realm,
    idp: &crate::realm::idps::IdentityProvider,
    previous: &Stored,
    refresh_token: &str,
    now: i64,
) -> Result<String, String> {
    let token_url = idp.config("tokenUrl").unwrap_or_default().to_owned();
    let mut params: Vec<(&'static str, String)> = vec![
        ("refresh_token", refresh_token.to_owned()),
        ("grant_type", "refresh_token".to_owned()),
    ];
    let mut headers: Vec<(&'static str, String)> = Vec::new();
    super::broker::authenticate_token_request(realm, idp, &token_url, &mut headers, &mut params)
        .map_err(|_| "could not authenticate the refresh request".to_owned())?;
    let form: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let header_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let answer = crate::outgoing::blocking(|| {
        crate::outgoing::post_form_simple_http(&token_url, &header_refs, &form)
    })?;
    let body = String::from_utf8_lossy(&answer.body).into_owned();
    if body.contains("error") {
        return Err(format!(
            "Received and response code {} with a response '{body}'",
            answer.status
        ));
    }
    previous
        .refreshed(&body, now)
        .ok_or_else(|| "could not read the token response".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oidc_token_is_reserialized_with_the_expiration() {
        let response = r#"{"access_token":"a","expires_in":60,"refresh_expires_in":1800,"refresh_token":"r","token_type":"Bearer","not-before-policy":0,"session_state":"s","scope":"email"}"#;
        assert_eq!(
            oidc_login_token(response, 1000),
            r#"{"access_token":"a","expires_in":60,"refresh_expires_in":1800,"refresh_token":"r","token_type":"Bearer","not-before-policy":0,"session_state":"s","scope":"email","accessTokenExpiration":1060}"#
        );
    }

    #[test]
    fn a_single_refresh_token_login_keeps_the_first_refresh_token() {
        let first = r#"{"access_token":"a","expires_in":60,"refresh_expires_in":1800,"refresh_token":"r","accessTokenExpiration":1060}"#;
        let second = oidc_login_token(
            r#"{"access_token":"b","expires_in":60,"refresh_expires_in":1800,"refresh_token":"r2"}"#,
            2000,
        );
        let stripped = without_refresh_token(&second);
        assert!(!stripped.contains("refresh_token"));
        let merged = merge_on_login(first, &stripped);
        assert!(merged.contains(r#""access_token":"b""#));
        assert!(merged.contains(r#""refresh_token":"r""#));
    }

    #[test]
    fn a_token_without_expiry_is_kept_verbatim() {
        let response = r#"{"access_token":"a", "expires_in":0}"#;
        assert_eq!(oidc_login_token(response, 1000), response);
    }

    #[test]
    fn login_merge_keeps_the_stored_refresh_token() {
        let prev =
            r#"{"access_token":"a","expires_in":60,"refresh_expires_in":1800,"refresh_token":"r"}"#;
        let new = r#"{"access_token":"b","expires_in":60}"#;
        assert_eq!(
            merge_on_login(prev, new),
            r#"{"access_token":"b","expires_in":60,"refresh_expires_in":1800,"refresh_token":"r","not-before-policy":0}"#
        );
    }
}
