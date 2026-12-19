//! The old suite JAR's realm resource `example` (`org.keycloak.testsuite.domainextension.rest`,
//! `ExampleRealmResourceProviderFactory`), over the `EXAMPLE_COMPANY` table its JPA entity provider
//! creates ([`super::example_entity`]). `CustomExtensionTest` drives it through `TestExampleCompanyResource`.
//!
//! `ExampleRestResource` authenticates the bearer token in its constructor (`BearerTokenAuthenticator`, a failure is
//! no caller) and has two locators, `companies` and `companies-auth`; the latter refuses a request without caller
//! (`NotAuthorizedException`, 401) or whose token lacks realm role `admin` (`ForbiddenException`, 403) before any
//! method matching, `OPTIONS` included. Both give a `CompanyResource`:
//!
//! - `GET ""`: `ExampleServiceImpl.listCompanies`, the context realm's rows (`from Company where realmId`), in the
//!   order the table yields them;
//! - `POST ""` (`@Consumes(APPLICATION_JSON)`): `addCompany` (the given id or a new one, the context realm), then 201
//!   with `getAbsolutePathBuilder().path(id)`;
//! - `DELETE ""`: `deleteAllCompanies` of the context realm, 204;
//! - `GET {id}`: `findCompany`, `EntityManager.find` by id whatever the realm; none is a `null` entity, 204.
//!
//! Every method is `@NoCache`. RESTEasy Reactive routes the tree method first (oracle):
//! a path that no locator takes is 405 for every method but `OPTIONS` (`Allow: HEAD, OPTIONS`); below a locator a
//! method none of `CompanyResource`'s has is 405, one it has on another path 404, and `OPTIONS` lists the class's.

use serde_json::Value;

use super::timeoffset::{json, uncaught};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{self as rest_json, BindError, Class, Json, Shape};
use crate::oidc::verify;
use crate::realm::Realm;
use crate::store::Write;

pub const ID: &str = "example";

const TABLE: &str = "example_company";
const REALM_DOES_NOT_EXIST: &str = r#"{"error":"Realm does not exist"}"#;
const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;
const UNAUTHORIZED: &str = r#"{"error":"HTTP 401 Unauthorized"}"#;
const FORBIDDEN: &str = r#"{"error":"Does not have realm admin role"}"#;
const UNSUPPORTED: &str =
    r#"{"error":"The content-type header value did not match the value in @Consumes"}"#;
/// `ModelDuplicateException` through `KeycloakErrorHandler`.
const CONFLICT: &str = r#"{"error":"conflict","error_description":"Duplicate resource error"}"#;
/// `CompanyResource`'s methods, as RESTEasy Reactive's automatic `OPTIONS` lists them.
const COMPANY_METHODS: &str = "HEAD, DELETE, POST, GET, OPTIONS";

/// `CompanyRepresentation`: `id` and `name`, both `String`.
static COMPANY: Class = Class {
    name: "CompanyRepresentation",
    properties: &[("id", Shape::Str), ("name", Shape::Str)],
};

/// `/realms/{realm}/example[/{sub}]`.
pub async fn handle(request: &Request, realm: &str, sub: &str) -> Response {
    let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(realm)) else {
        return json(None, 404, REALM_DOES_NOT_EXIST);
    };
    let realm = &*realm;
    let sub = sub.trim_end_matches('/');
    let (locator, rest) = sub.split_once('/').unwrap_or((sub, ""));
    match locator {
        "companies" => {}
        "companies-auth" => match caller_is_realm_admin(request, realm).await {
            Ok(Ok(())) => {}
            Ok(Err(refusal)) => return refusal,
            Err(e) => return uncaught(realm, &e),
        },
        // No locator takes the path: only the automatic `OPTIONS` answers.
        _ => {
            return match request.method.as_str() {
                "OPTIONS" => crate::admin::automatic_options(request, Some(realm), "HEAD, OPTIONS"),
                _ => json(Some(realm), 405, METHOD_NOT_ALLOWED),
            };
        }
    }
    let method = request.method.as_str();
    if !matches!(method, "GET" | "HEAD" | "POST" | "DELETE" | "OPTIONS") {
        return json(Some(realm), 405, METHOD_NOT_ALLOWED);
    }
    if method == "OPTIONS" {
        return crate::admin::automatic_options(request, Some(realm), COMPANY_METHODS);
    }
    let result = match (method, rest) {
        ("GET" | "HEAD", "") => list(realm).await,
        ("POST", "") => create(request, realm).await,
        ("DELETE", "") => delete_all(request, realm).await,
        ("GET" | "HEAD", id) if !id.contains('/') => {
            find(request, realm, &crate::realm::http::percent_decode(id)).await
        }
        _ => Ok(json(Some(realm), 404, NOT_FOUND)),
    };
    result.unwrap_or_else(|e| uncaught(realm, &e))
}

/// `AppAuthManager.BearerTokenAuthenticator.authenticate` in the context realm, then `checkRealmAdmin`.
async fn caller_is_realm_admin(
    request: &Request,
    realm: &Realm,
) -> Result<Result<(), Response>, String> {
    let unauthorized = || json(Some(realm), 401, UNAUTHORIZED);
    let Some(token) = authenticated_token(request, realm).await? else {
        return Ok(Err(unauthorized()));
    };
    let admin = token.claims["realm_access"]["roles"]
        .as_array()
        .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some("admin")));
    Ok(if admin {
        Ok(())
    } else {
        Err(json(Some(realm), 403, FORBIDDEN))
    })
}

/// `AuthenticationManager.verifyIdentityToken` for a bearer token: signature, issuer, type, activity, revocation,
/// client, user session and user. `None` when any check fails.
async fn authenticated_token(
    request: &Request,
    realm: &Realm,
) -> Result<Option<verify::Token>, String> {
    let Some((dpop_scheme, encoded)) = request.header("Authorization").and_then(|h| {
        let mut parts = h.split_whitespace();
        match (parts.next(), parts.next(), parts.next()) {
            (Some(scheme), Some(token), None) if scheme.eq_ignore_ascii_case("bearer") => {
                Some((false, token))
            }
            (Some("DPoP"), Some(token), None) => Some((true, token)),
            _ => None,
        }
    }) else {
        return Ok(None);
    };
    let now_ms = crate::clock::current_time_millis();
    let now = crate::clock::seconds(now_ms);
    // `verifyIdentityToken`'s `SignatureProvider.verifier(kid)`: no key for a token without `kid` (scenario
    // `testsuite_providers_example_token_without_kid`).
    let Some(token) = verify::decode_by_kid(realm, encoded) else {
        return Ok(None);
    };
    let typ_ok = token
        .typ()
        .is_some_and(|t| t.eq_ignore_ascii_case("Bearer") || t.eq_ignore_ascii_case("DPoP"));
    if token.text("iss") != Some(verify::realm_url(request, realm).as_str())
        || !typ_ok
        || !token.is_active(now)
        || verify::is_revoked(token.jti(), now)
    {
        return Ok(None);
    }
    match crate::oidc::dpop::check_scheme(request, realm, dpop_scheme, encoded, &token.claims) {
        Ok(()) => {}
        Err(crate::oidc::dpop::Refusal::Invalid(_)) => return Ok(None),
        Err(crate::oidc::dpop::Refusal::Uncaught(e)) => return Err(e),
    }
    let Some(client) = token
        .text("azp")
        .and_then(|azp| realm.client_by_client_id(azp))
        .filter(|c| c.enabled)
    else {
        return Ok(None);
    };
    if token.iat() < verify::client_not_before(realm, client) {
        return Ok(None);
    }
    let lookup = verify::access_lookup(&token);
    let Ok(stored) = verify::find_valid_session(realm, &token, client, lookup, now_ms).await?
    else {
        return Ok(None);
    };
    let Some(user) = crate::users::by_id(&stored.user_id).await? else {
        return Ok(None);
    };
    if !verify::user_enabled(realm, &user).await? || token.iat() < user.not_before {
        return Ok(None);
    }
    Ok(Some(token))
}

/// A row's `CompanyRepresentation`.
fn representation(id: &str, name: &str) -> String {
    format!(
        r#"{{"id":{},"name":{}}}"#,
        json_string(id),
        json_string(name)
    )
}

/// A 200 of `@Produces(APPLICATION_JSON)` under `@NoCache`.
fn entity(realm: &Realm, body: String) -> Response {
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "application/json;charset=UTF-8");
    crate::realm::http::security_headers(r, Some(realm), true).body(body)
}

/// A bodiless answer under `@NoCache` (201, 204): the security headers follow the request's media type.
fn bodiless(request: &Request, realm: &Realm, r: Response) -> Response {
    crate::admin::security_headers_by_media_type(r, request, Some(realm))
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

async fn list(realm: &Realm) -> Result<Response, String> {
    let rows = crate::store::backend()
        .select(TABLE, &[("realm_id", Value::String(realm.id.clone()))])
        .await?;
    let items: Vec<String> = rows
        .iter()
        .map(|r| representation(&text(r.get("id")), &text(r.get("name"))))
        .collect();
    Ok(entity(realm, format!("[{}]", items.join(","))))
}

async fn find(request: &Request, realm: &Realm, id: &str) -> Result<Response, String> {
    let rows = crate::store::backend()
        .select(TABLE, &[("id", Value::String(id.to_owned()))])
        .await?;
    Ok(match rows.first() {
        Some(r) => entity(
            realm,
            representation(&text(r.get("id")), &text(r.get("name"))),
        ),
        // A `null` entity: 204.
        None => bodiless(
            request,
            realm,
            Response::new(204).header("Cache-Control", "no-cache"),
        ),
    })
}

/// `@Consumes(APPLICATION_JSON)`: no content type is taken as JSON; parameters and case do not matter.
fn consumes_json(request: &Request) -> bool {
    request.header("Content-Type").is_none_or(|ct| {
        let essence = ct.split(';').next().unwrap_or("").trim();
        essence.is_empty() || essence.eq_ignore_ascii_case("application/json")
    })
}

/// A bound `String` property: Jackson coerces scalars to their text.
fn property(members: &[(String, Json)], name: &str) -> Option<String> {
    members
        .iter()
        .find(|(k, _)| k == name)
        .and_then(|(_, v)| match v.value() {
            Value::Null => None,
            Value::String(s) => Some(s),
            other => Some(other.to_string()),
        })
}

async fn create(request: &Request, realm: &Realm) -> Result<Response, String> {
    if !consumes_json(request) {
        return Ok(json(Some(realm), 415, UNSUPPORTED).reason("Unsupported Media Type"));
    }
    let members = match rest_json::bind(&request.body, &COMPANY) {
        Ok(Json::Object(members)) => members,
        Ok(_) => Vec::new(),
        // No body or `null`: `addCompany(null)`.
        Err((BindError::Null, _)) => {
            return Ok(uncaught(
                realm,
                "java.lang.NullPointerException: Cannot invoke \
                 \"org.keycloak.testsuite.domainextension.CompanyRepresentation.getId()\" because \"company\" is null",
            ));
        }
        Err((e, class)) => return Ok(e.response(class)),
    };
    let id = property(&members, "id").unwrap_or_else(crate::crypto::uuid_v4);
    // `@Column(nullable = false)`: Hibernate refuses the entity at `persist`.
    let Some(name) = property(&members, "name") else {
        return Ok(uncaught(
            realm,
            "org.keycloak.models.ModelException: Database operation failed",
        ));
    };
    let store = crate::store::backend();
    // The primary key: the flush at commit meets it, a `ModelDuplicateException`.
    if !store
        .select(TABLE, &[("id", Value::String(id.clone()))])
        .await?
        .is_empty()
    {
        return Ok(json(Some(realm), 409, CONFLICT));
    }
    let write = Write::Insert {
        table: TABLE,
        values: vec![
            ("id", Value::String(id.clone())),
            ("name", Value::String(name)),
            ("realm_id", Value::String(realm.id.clone())),
        ],
    };
    if let Err(e) = store.execute(&[write]).await {
        if crate::storage::h2::is_unique_violation(&e)
            || crate::storage::mysql::is_unique_violation(&e)
            || crate::storage::mssql::is_unique_violation(&e)
            || crate::storage::oracle::is_unique_violation(&e)
            || e.contains("duplicate key")
        {
            return Ok(json(Some(realm), 409, CONFLICT));
        }
        // A value the column does not take (`VARCHAR(36)` id, `VARCHAR(255)` name).
        return Ok(uncaught(
            realm,
            "org.keycloak.models.ModelException: Database operation failed",
        ));
    }
    let segment: Vec<String> = id
        .split('/')
        .map(crate::admin::roles::encode_path_segment_as_is)
        .collect();
    let location = crate::admin::location::below(request, &segment.join("/"));
    Ok(bodiless(
        request,
        realm,
        Response::new(201)
            .header("Cache-Control", "no-cache")
            .header("Location", location),
    )
    .header("content-length", "0"))
}

async fn delete_all(request: &Request, realm: &Realm) -> Result<Response, String> {
    crate::store::backend()
        .execute(&[Write::Delete {
            table: TABLE,
            key: vec![("realm_id", Value::String(realm.id.clone()))],
        }])
        .await?;
    Ok(bodiless(
        request,
        realm,
        Response::new(204).header("Cache-Control", "no-cache"),
    ))
}
