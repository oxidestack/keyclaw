//! `/applications` and `/applications/{clientId}/consent` of the account REST API (`AccountRestService.applications`,
//! `getConsent`, `grantConsent`, `updateConsent`, `revokeConsent`).
//!
//! The application list is a `HashSet` of clients upstream, in no contract order: here the clients in use, those with
//! an offline token, those with a consent, then the always displayed ones. A consent's scopes are a `Set` as well.

use serde_json::{Value, json};

use super::{Auth, MANAGE_ACCOUNT, NOT_FOUND, sessions};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{self, BindError, Class, Shape};
use crate::realm::Realm;
use crate::realm::model::Client;
use crate::store::{self, Write};

const VIEW_APPLICATIONS: &str = "view-applications";
const VIEW_CONSENT: &str = "view-consent";
const MANAGE_CONSENT: &str = "manage-consent";
const NO_MESSAGE_BODY_READER: &str = r#"{"error":"No supported MessageBodyReader found"}"#;
const METHOD_NOT_ALLOWED: &str = super::METHOD_NOT_ALLOWED;

/// `org.keycloak.representations.account.ConsentScopeRepresentation`.
static SCOPE_REP: Class = Class {
    name: "ConsentScopeRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("name", Shape::Str),
        ("displayText", Shape::Str),
        ("displayTest", Shape::Str),
    ],
};
static SCOPE_LIST: Shape = Shape::Class(&SCOPE_REP);
/// `org.keycloak.representations.account.ConsentRepresentation`.
static CONSENT_REP: Class = Class {
    name: "ConsentRepresentation",
    properties: &[
        ("grantedScopes", Shape::List(&SCOPE_LIST)),
        ("createdDate", Shape::Long),
        ("lastUpdatedDate", Shape::Long),
    ],
};

/// A stored consent: its row id, the client's internal id, the dates and the granted scope ids.
struct Consent {
    id: String,
    client: String,
    created: Option<i64>,
    updated: Option<i64>,
    scopes: Vec<String>,
}

fn tables(user_id: &str) -> (&'static str, &'static str) {
    crate::users::consent_tables(user_id)
}

async fn consents(auth: &Auth<'_>) -> Result<Vec<Consent>, String> {
    let backend = store::backend();
    let (table, scope_table) = tables(&auth.user.id);
    let mut out = Vec::new();
    for row in backend
        .select(table, &[("user_id", json!(auth.user.id))])
        .await?
        .iter()
    {
        let id = row.str("id").to_owned();
        let client = match row.value("client_id").as_str() {
            Some(c) => c.to_owned(),
            None => crate::providers::custom_storage::keycloak_id(
                row.value("client_storage_provider")
                    .as_str()
                    .unwrap_or_default(),
                row.value("external_client_id").as_str().unwrap_or_default(),
            ),
        };
        let scopes = backend
            .select(scope_table, &[("user_consent_id", json!(id))])
            .await?
            .iter()
            .map(|r| r.str("scope_id").to_owned())
            .collect();
        let num = |name: &str| {
            let v = row.value(name);
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        };
        out.push(Consent {
            id,
            client,
            created: num("created_date"),
            updated: num("last_updated_date"),
            scopes,
        });
    }
    Ok(out)
}

pub(super) fn text(client: &Client, column: &str) -> Option<String> {
    client
        .columns
        .get(column)
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// `ResolveRelative.resolveRelativeUri(session, rootUrl, url)`.
pub(super) fn resolve_relative(
    request: &Request,
    realm: &Realm,
    root: Option<&str>,
    url: Option<String>,
) -> Option<String> {
    use crate::hostname::UrlType;
    let url = url?;
    let resolved = if !url.starts_with('/') {
        url
    } else {
        match root.filter(|r| !r.is_empty()) {
            Some("${authBaseUrl}") => {
                format!("{}{url}", crate::hostname::frontend(request, Some(realm)))
            }
            Some("${authAdminUrl}") => format!(
                "{}{url}",
                crate::hostname::base_url(request, Some(realm), UrlType::Admin)
            ),
            Some(r) => format!("{r}{url}"),
            None => {
                let frontend = crate::hostname::frontend(request, Some(realm));
                let authority = frontend.find("://").map_or(0, |i| i + 3);
                let end = frontend[authority..]
                    .find('/')
                    .map_or(frontend.len(), |i| authority + i);
                format!("{}{url}", &frontend[..end])
            }
        }
    };
    Some(crate::validation::replace_properties(&resolved))
}

/// `StringPropertyReplacer.replaceProperties(text, resolver)`: `${key}`, `${key:default}` and `${a,b}`; an unresolved
/// reference stays as written; a value is itself replaced.
fn replace_properties(text: &str, props: &dyn Fn(&str) -> Option<String>, depth: usize) -> String {
    let Some(start) = text.find("${") else {
        return text.to_owned();
    };
    let mut out = text[..start].to_owned();
    let mut rest = &text[start..];
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[i..]);
            return out;
        };
        let key = &after[..end];
        let lookup = |k: &str| props(k);
        let composite = |k: &str| k.split(',').find_map(|part| lookup(part));
        let value = lookup(key).or_else(|| match key.split_once(':') {
            Some((real, default)) if !real.is_empty() => lookup(real)
                .or_else(|| composite(real))
                .or(Some(default.to_owned())),
            _ => composite(key),
        });
        match value {
            Some(v) if depth < 8 => out.push_str(&replace_properties(&v, props, depth + 1)),
            Some(v) => out.push_str(&v),
            None => {
                out.push_str("${");
                out.push_str(key);
                out.push('}');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// The account theme's `messages` bundle for the user's locale (`getProperties`).
pub(super) fn messages(request: &Request, auth: &Auth<'_>) -> crate::theme::messages::Messages {
    use crate::theme::messages::{Locale, RealmLocales};
    let realm = auth.realm;
    let tag = crate::admin::console::resolve_locale(realm, &auth.user, request);
    let locale = Locale::for_language_tag(&tag);
    let name = realm
        .column_str("account_theme")
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| crate::theme::default_theme_name(crate::theme::ThemeType::Account));
    let theme = crate::theme::theme(&name, crate::theme::ThemeType::Account);
    theme.messages(
        "messages",
        &locale,
        &RealmLocales {
            internationalization_enabled: realm.column_bool("internationalization_enabled"),
            default_locale: realm.default_locale().map(str::to_owned),
        },
        None,
    )
}

/// `modelToRepresentation(UserConsentModel)`.
fn consent_json(
    auth: &Auth<'_>,
    props: &crate::theme::messages::Messages,
    consent: &Consent,
) -> String {
    let mut scopes = Vec::new();
    for id in &consent.scopes {
        // A client scope, or the client itself granted as a scope.
        // `getConsentScreenText()` of a client scope or client is its attribute, else its name.
        let shown = if let Some(s) = auth.realm.client_scope(id) {
            s.attributes
                .get("consent.screen.text")
                .cloned()
                .or_else(|| Some(s.name.clone()))
        } else if let Some(c) = auth.realm.any_client_by_id(id) {
            c.attribute("consent.screen.text")
                .map(str::to_owned)
                .or_else(|| text(c, "name"))
        } else {
            continue;
        };
        let display = shown
            .as_deref()
            .map(|t| replace_properties(t, &|k| props.get(k).map(str::to_owned), 0));
        let mut parts = vec![format!(r#""id":{}"#, json_string(id))];
        if let Some(n) = &shown {
            parts.push(format!(r#""name":{}"#, json_string(n)));
        }
        if let Some(d) = &display {
            parts.push(format!(r#""displayText":{}"#, json_string(d)));
            parts.push(format!(r#""displayTest":{}"#, json_string(d)));
        }
        scopes.push(format!("{{{}}}", parts.join(",")));
    }
    let mut parts = vec![format!(r#""grantedScopes":[{}]"#, scopes.join(","))];
    if let Some(c) = consent.created {
        parts.push(format!(r#""createdDate":{c}"#));
    }
    if let Some(u) = consent.updated {
        parts.push(format!(r#""lastUpdatedDate":{u}"#));
    }
    format!("{{{}}}", parts.join(","))
}

fn message_error(auth: &Auth<'_>, status: u16, message: &str) -> Response {
    let body = format!(r#"{{"errorMessage":{}}}"#, json_string(message));
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    auth.cors(crate::realm::http::security_headers(r, Some(auth.realm), true).body(body))
}

fn no_content(request: &Request, auth: &Auth<'_>) -> Response {
    let r = Response::new(204);
    auth.cors(crate::admin::security_headers_by_media_type(
        r,
        request,
        Some(auth.realm),
    ))
}

/// `GET applications`.
pub(super) async fn list(request: &Request, auth: &Auth<'_>) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_APPLICATIONS]) {
        return Ok(r);
    }
    let name = crate::admin::realms::query_param(request, "name");
    let realm = auth.realm;
    let mut clients: Vec<&Client> = Vec::new();
    let mut in_use: Vec<String> = Vec::new();
    let mut offline: Vec<String> = Vec::new();
    for (flag, list) in [(false, &mut in_use), (true, &mut offline)] {
        for s in sessions::valid(auth, flag).await? {
            for cs in &s.clients {
                if let Some(c) = realm.any_client_by_id(&cs.client_id) {
                    list.push(c.client_id.clone());
                    if !clients.iter().any(|x| x.id == c.id) {
                        clients.push(c);
                    }
                }
            }
        }
    }
    let stored = consents(auth).await?;
    for c in &stored {
        if let Some(client) = realm.any_client_by_id(&c.client)
            && !clients.iter().any(|x| x.id == client.id)
        {
            clients.push(client);
        }
    }
    for c in realm.clients.iter().filter(|c| {
        c.columns
            .get("always_display_in_console")
            .is_some_and(truthy)
    }) {
        if !clients.iter().any(|x| x.id == c.id) {
            clients.push(c);
        }
    }
    let props = messages(request, auth);
    let mut items = Vec::new();
    for client in clients {
        if client.bearer_only || client.client_id.is_empty() {
            continue;
        }
        let client_name = text(client, "name");
        if let Some(n) = &name
            && !client_name
                .as_deref()
                .is_some_and(|c| c.to_lowercase().contains(&n.to_lowercase()))
        {
            continue;
        }
        let consent = stored.iter().find(|c| c.client == client.id);
        let root = text(client, "root_url");
        let base = text(client, "base_url");
        let mut parts = vec![format!(r#""clientId":{}"#, json_string(&client.client_id))];
        let mut opt = |key: &str, v: Option<&str>| {
            if let Some(v) = v {
                parts.push(format!(r#""{key}":{}"#, json_string(v)));
            }
        };
        opt("clientName", client_name.as_deref());
        opt("description", text(client, "description").as_deref());
        parts.push(format!(
            r#""userConsentRequired":{}"#,
            client.consent_required
        ));
        parts.push(format!(r#""inUse":{}"#, in_use.contains(&client.client_id)));
        parts.push(format!(
            r#""offlineAccess":{}"#,
            offline.contains(&client.client_id)
        ));
        let effective = resolve_relative(request, realm, root.as_deref(), base.clone());
        let mut opt = |key: &str, v: Option<&str>| {
            if let Some(v) = v {
                parts.push(format!(r#""{key}":{}"#, json_string(v)));
            }
        };
        opt("rootUrl", root.as_deref());
        opt("baseUrl", base.as_deref());
        opt("effectiveUrl", effective.as_deref());
        if let Some(c) = consent {
            parts.push(format!(r#""consent":{}"#, consent_json(auth, &props, c)));
            for (key, attr) in [
                ("logoUri", "logoUri"),
                ("policyUri", "policyUri"),
                ("tosUri", "tosUri"),
            ] {
                if let Some(v) = client.attribute(attr) {
                    parts.push(format!(r#""{key}":{}"#, json_string(v)));
                }
            }
        }
        items.push(format!("{{{}}}", parts.join(",")));
    }
    Ok(auth.entity(request, format!("[{}]", items.join(",")), true))
}

fn truthy(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| matches!(v.as_str(), Some("true" | "t" | "1")))
}

/// Whether a request body of this `Content-Type` has a reader for `ConsentRepresentation` (Jackson's: `*/*`,
/// `application/json`, `application/*+json`; no `Content-Type` is `application/octet-stream`).
fn json_readable(request: &Request) -> bool {
    let Some(essence) = request.header("Content-Type").map(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    }) else {
        return false;
    };
    let Some((ty, sub)) = essence.split_once('/') else {
        return false;
    };
    (ty == "*" && sub == "*")
        || (ty == "application" && (sub == "json" || sub == "*" || sub.ends_with("+json")))
}

/// `applications/{clientId}/consent`.
pub(super) async fn consent(
    request: &Request,
    auth: &Auth<'_>,
    client_id: &str,
) -> Result<Response, String> {
    let client_id = crate::realm::http::percent_decode(client_id);
    match request.method.as_str() {
        "GET" | "HEAD" => get(request, auth, &client_id).await,
        "DELETE" => revoke(request, auth, &client_id).await,
        "POST" | "PUT" => upsert(request, auth, &client_id).await,
        _ => Ok(auth.error(405, METHOD_NOT_ALLOWED)),
    }
}

async fn get(request: &Request, auth: &Auth<'_>, client_id: &str) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_CONSENT, MANAGE_CONSENT]) {
        return Ok(r);
    }
    let Some(client) = auth.realm.client_by_client_id(client_id) else {
        return Ok(message_error(
            auth,
            404,
            &format!("No client with clientId: {client_id} found."),
        ));
    };
    let stored = consents(auth).await?;
    let Some(c) = stored.iter().find(|c| c.client == client.id) else {
        return Ok(no_content(request, auth));
    };
    let body = consent_json(auth, &messages(request, auth), c);
    Ok(plain_entity(request, auth, body))
}

/// A JSON entity without `Cache-Control` (the consent resource methods are not `@NoCache`).
fn plain_entity(request: &Request, auth: &Auth<'_>, body: String) -> Response {
    auth.entity(request, body, false)
}

fn event<'a>(
    request: &Request,
    auth: &Auth<'a>,
    event_type: &str,
) -> crate::oidc::event::EventBuilder {
    let mut event = crate::oidc::event::EventBuilder::new(auth.realm, request);
    event
        .event(event_type)
        .client(Some(super::ACCOUNT_CLIENT))
        .user(Some(&auth.user.id));
    event
}

async fn revoke(request: &Request, auth: &Auth<'_>, client_id: &str) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, MANAGE_CONSENT]) {
        return Ok(r);
    }
    let mut event = event(request, auth, "REVOKE_GRANT");
    let Some(client) = auth.realm.client_by_client_id(client_id) else {
        let message = format!("No client with clientId: {client_id} found.");
        event.error(&message);
        event.flush().await;
        return Ok(message_error(auth, 404, &message));
    };
    let stored = consents(auth).await?;
    let (table, scope_table) = tables(&auth.user.id);
    let mut writes = Vec::new();
    let mut revoked = false;
    for c in stored.iter().filter(|c| c.client == client.id) {
        revoked = true;
        writes.push(Write::Delete {
            table: scope_table,
            key: vec![("user_consent_id", json!(c.id))],
        });
        writes.push(Write::Delete {
            table,
            key: vec![("id", json!(c.id))],
        });
    }
    store::backend().execute(&writes).await?;
    // `revokeOfflineToken`: the client's offline client sessions.
    for s in sessions::valid(auth, true).await? {
        if s.clients.iter().any(|c| c.client_id == client.id) {
            crate::oidc::session::detach_client_session(&s.session.id, true, &client.id).await?;
        }
    }
    // A revoked consent logs the client's online client sessions out of it.
    if revoked {
        let mut writes = Vec::new();
        for s in sessions::valid(auth, false).await? {
            if s.clients.iter().any(|c| c.client_id == client.id) {
                writes.extend(crate::oidc::session::detach_client_session_writes(
                    &s.session.id,
                    false,
                    &client.id,
                ));
            }
        }
        store::backend().execute(&writes).await?;
    }
    event.detail("revoked_client", Some(&client.client_id));
    event.success();
    event.flush().await;
    Ok(no_content(request, auth))
}

async fn upsert(request: &Request, auth: &Auth<'_>, client_id: &str) -> Result<Response, String> {
    let update = request.method == "PUT";
    if !json_readable(request) {
        return Ok(auth
            .error(415, NO_MESSAGE_BODY_READER)
            .reason("Unsupported Media Type"));
    }
    let rep = match json::bind(&request.body, &CONSENT_REP) {
        Ok(root) => Some(root),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => return Ok(auth.cors(e.response(class))),
    };
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, MANAGE_CONSENT]) {
        return Ok(r);
    }
    let mut event = event(
        request,
        auth,
        if update {
            "UPDATE_CONSENT"
        } else {
            "GRANT_CONSENT"
        },
    );
    let realm = auth.realm;
    let Some(client) = realm.client_by_client_id(client_id) else {
        let message = format!("No client with clientId: {client_id} found.");
        event.error(&message);
        event.flush().await;
        return Ok(message_error(auth, 404, &message));
    };
    // `requested.getGrantedScopes()` of an absent body or property is a `NullPointerException`.
    let requested = rep
        .as_ref()
        .and_then(|r| r.members())
        .and_then(|m| m.iter().rev().find(|(k, _)| k == "grantedScopes"))
        .map(|(_, v)| v);
    let Some(json::Json::Array(requested)) = requested else {
        return Err("java.lang.NullPointerException: Cannot invoke \"org.keycloak.representations.account.ConsentRepresentation.getGrantedScopes()\"".into());
    };
    let mut granted: Vec<String> = Vec::new();
    for item in requested {
        let Some(members) = item.members() else {
            return Err("java.lang.NullPointerException: scope is null".into());
        };
        let id = members
            .iter()
            .rev()
            .find(|(k, _)| k == "id")
            .and_then(|(_, v)| match v {
                json::Json::String(s) => Some(s.as_str()),
                _ => None,
            });
        let known = id.is_some_and(|id| {
            realm.client_scope(id).is_some() || (client.consent_required && id == client.id)
        });
        if !known {
            let message = format!(
                "Scope id org.keycloak.representations.account.ConsentScopeRepresentation@{:x} does not exist for client {}.",
                0x1b2c_3d4eu32,
                text(client, "name").unwrap_or_else(|| "null".into())
            );
            event.error(&message);
            event.flush().await;
            return Ok(message_error(auth, 400, &message));
        }
        let id = id.unwrap_or_default().to_owned();
        if !granted.contains(&id) {
            granted.push(id);
        }
    }
    let backend = store::backend();
    let (table, scope_table) = tables(&auth.user.id);
    let now = crate::clock::current_time_millis();
    let stored = consents(auth).await?;
    let mut writes = Vec::new();
    let id = match stored.iter().find(|c| c.client == client.id) {
        Some(existing) => {
            event.event("UPDATE_CONSENT");
            for gone in existing.scopes.iter().filter(|s| !granted.contains(s)) {
                writes.push(Write::Delete {
                    table: scope_table,
                    key: vec![
                        ("user_consent_id", json!(existing.id)),
                        ("scope_id", json!(gone)),
                    ],
                });
            }
            for new in granted.iter().filter(|s| !existing.scopes.contains(s)) {
                writes.push(Write::Insert {
                    table: scope_table,
                    values: vec![
                        ("user_consent_id", json!(existing.id)),
                        ("scope_id", json!(new)),
                    ],
                });
            }
            writes.push(Write::Update {
                table,
                key: vec![("id", json!(existing.id))],
                set: vec![("last_updated_date", json!(now))],
            });
            existing.id.clone()
        }
        None => {
            event.event("GRANT_CONSENT");
            let id = crate::crypto::uuid_v4();
            writes.extend(
                crate::users::consent_insert(&realm.id, &auth.user.id, &id, &client.id, now)
                    .await?,
            );
            for new in &granted {
                writes.push(Write::Insert {
                    table: scope_table,
                    values: vec![("user_consent_id", json!(id)), ("scope_id", json!(new))],
                });
            }
            id
        }
    };
    backend.execute(&writes).await?;
    let names: Vec<String> = granted
        .iter()
        .map(|g| {
            realm.client_scope(g).map_or_else(
                || text(client, "name").unwrap_or_else(|| "null".into()),
                |s| s.name.clone(),
            )
        })
        .collect();
    event.detail("granted_client", Some(&client.client_id));
    event.detail("scope", Some(&names.join(" ")));
    event.success();
    event.flush().await;
    let stored = consents(auth).await?;
    let Some(c) = stored.iter().find(|c| c.id == id) else {
        return Err("consent vanished".into());
    };
    let body = consent_json(auth, &messages(request, auth), c);
    Ok(plain_entity(request, auth, body))
}

/// The paths of `applications/**`: `rest` follows `applications`.
pub(super) async fn handle(
    request: &Request,
    auth: &Auth<'_>,
    rest: &str,
) -> Result<Response, String> {
    let get = matches!(request.method.as_str(), "GET" | "HEAD");
    let segments: Vec<&str> = rest.split('/').collect();
    match segments.as_slice() {
        [""] if get => list(request, auth).await,
        [client, "consent"] if !client.is_empty() => consent(request, auth, client).await,
        _ => Ok(auth.error(404, NOT_FOUND)),
    }
}
