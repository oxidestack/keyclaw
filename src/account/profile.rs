//! The profile resource of the account REST API: `GET /` (`AccountRestService.account`), the user's
//! `UserRepresentation` in the `ACCOUNT` user profile context (`DefaultUserProfile.toRepresentation`), and `POST /`
//! (`AccountRestService.updateAccount`), which validates and writes the posted representation in that context.

use super::{Auth, MANAGE_ACCOUNT, VIEW_PROFILE};
use crate::http1::{Request, Response};
use crate::json::{self, BindError, Class, Json, Shape};
use crate::store::Write;
use crate::user_profile::{self as up, Profile};
use crate::users::User;
use serde_json::{Value, json};

/// `GET /?userProfileMetadata=`: `@QueryParam Boolean` (`Boolean.valueOf`), metadata left out unless absent or
/// `true`.
pub(super) async fn get(request: &Request, auth: &Auth<'_>) -> Result<Response, String> {
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT, VIEW_PROFILE]) {
        return Ok(r);
    }
    let metadata = crate::admin::realms::query_param(request, "userProfileMetadata")
        .is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let profile = account_profile(auth.realm, &auth.user, auth.scopes.clone()).await?;
    let body = representation(&auth.user, &profile, metadata);
    Ok(auth.entity(request, body, true))
}

/// `create(ACCOUNT, user)`, with the linked user storage provider's decoration.
pub(super) async fn account_profile<'a>(
    realm: &'a crate::realm::Realm,
    user: &'a User,
    scopes: Vec<String>,
) -> Result<Profile<'a>, String> {
    let attributes = up::user_attributes(user)
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().map(Some).collect()))
        .collect();
    let storage = match &user.federation_link {
        None => None,
        Some(link) => crate::admin::components::enabled_user_storage(realm)
            .await?
            .into_iter()
            .find(|(id, _)| id == link)
            .map(|(_, factory)| factory),
    };
    Ok(
        Profile::account(realm, user, attributes, storage.as_deref())?
            .with_requested_scopes(scopes),
    )
}

/// `DefaultUserProfile.toRepresentation` outside the admin contexts: a plain `UserRepresentation` with the readable,
/// non-blank attributes (root ones as fields, `locale` kept as an attribute), the disabled reason and the temporary
/// admin flag, the id and the profile metadata; in Jackson's field order.
fn representation(user: &User, profile: &Profile, with_metadata: bool) -> String {
    let readable = profile.readable();
    let mut root: Vec<(&str, String)> = Vec::new();
    let mut attributes: up::LinkedMap<Vec<String>> = up::LinkedMap::sized_for(readable.len());
    let mut email_verified = None;
    for (name, values) in readable {
        let values: Vec<String> = values
            .into_iter()
            .filter(|v| !v.trim().is_empty())
            .collect();
        if values.is_empty() {
            continue;
        }
        if up::is_root(&name) && name != up::LOCALE {
            // An unmanaged root attribute (no metadata) is not written.
            if profile.metadata.iter().any(|m| m.name == name) {
                let field = match name.as_str() {
                    up::USERNAME => "username",
                    up::EMAIL => "email",
                    up::FIRST_NAME => "firstName",
                    _ => "lastName",
                };
                root.push((field, values[0].clone()));
            }
            if name == up::EMAIL {
                email_verified = Some(user.email_verified);
            }
            continue;
        }
        attributes.insert(name, values);
    }
    for special in ["disabledReason", "is_temporary_admin"] {
        let values: Vec<String> = user
            .attributes
            .iter()
            .filter(|(n, _)| n == special)
            .map(|(_, v)| v.clone())
            .collect();
        if !values.is_empty() {
            attributes.insert(special.to_owned(), values);
        }
    }
    let attributes = attributes.into_vec();
    let text = |s: &str| serde_json::Value::String(s.to_owned()).to_string();
    let mut parts = vec![format!("\"id\":{}", text(&user.id))];
    for key in ["username", "firstName", "lastName", "email"] {
        if let Some((_, v)) = root.iter().find(|(k, _)| *k == key) {
            parts.push(format!("\"{key}\":{}", text(v)));
        }
    }
    if let Some(v) = email_verified {
        parts.push(format!("\"emailVerified\":{v}"));
    }
    if !attributes.is_empty() {
        let items: Vec<String> = attributes
            .iter()
            .map(|(k, vs)| {
                let list: Vec<String> = vs.iter().map(|v| text(v)).collect();
                format!("{}:[{}]", text(k), list.join(","))
            })
            .collect();
        parts.push(format!("\"attributes\":{{{}}}", items.join(",")));
    }
    if with_metadata {
        parts.push(format!(
            "\"userProfileMetadata\":{}",
            profile.metadata_json()
        ));
    }
    format!("{{{}}}", parts.join(","))
}

/// `org.keycloak.representations.account.UserRepresentation` (`AbstractUserRepresentation`'s fields).
static USER_REP: Class = Class {
    name: "UserRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("username", Shape::Str),
        ("firstName", Shape::Str),
        ("lastName", Shape::Str),
        ("email", Shape::Str),
        ("emailVerified", Shape::Bool),
        // `StringListMapDeserializer` reads any tree.
        ("attributes", Shape::Any),
        ("userProfileMetadata", Shape::Any),
        ("enabled", Shape::Bool),
    ],
};

pub(super) const UNSUPPORTED: &str =
    "The content-type header value did not match the value in @Consumes";

/// A JSON answer with a computed body: the REST security headers, then the CORS headers.
fn answer(auth: &Auth<'_>, status: u16, body: String) -> Response {
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    auth.cors(crate::realm::http::security_headers(r, Some(auth.realm), true).body(body))
}

/// `@Consumes(APPLICATION_JSON)` of `updateAccount`: another media type is a 415 before the method (and so before
/// its role check); a missing `Content-Type` is not refused.
pub(super) fn consumes_json(request: &Request) -> bool {
    let Some(essence) = request.header("Content-Type").map(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    }) else {
        return true;
    };
    let Some((ty, sub)) = essence.split_once('/') else {
        return true;
    };
    (ty == "*" || ty == "application") && (sub == "*" || sub == "json")
}

/// The bound representation's property, last occurrence wins; JSON `null` is unset.
fn member<'a>(members: &'a [(String, Json)], name: &str) -> Option<&'a Json> {
    members
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .filter(|v| !matches!(v, Json::Null))
}

/// `AbstractUserRepresentation.getRawAttributes()`: the attributes (`StringListMapDeserializer`, `asText`) plus the
/// root properties that are set.
fn raw_attributes(members: &[(String, Json)]) -> Vec<(String, Vec<Option<String>>)> {
    let as_text = |v: &Json| match v {
        Json::Null => None,
        Json::Array(_) | Json::Object(_) => Some(String::new()),
        other => crate::admin::users::jtext(other),
    };
    let mut map = up::LinkedMap::new();
    for (k, v) in member(members, "attributes")
        .and_then(Json::members)
        .unwrap_or_default()
    {
        let values = match v {
            Json::Array(items) => items.iter().map(as_text).collect(),
            other => vec![as_text(other)],
        };
        map.insert(k.clone(), values);
    }
    let text = |name: &str| member(members, name).and_then(crate::admin::users::jtext);
    match text("username") {
        Some(u) => map.insert(up::USERNAME.to_owned(), vec![Some(u)]),
        None => {
            map.remove(&up::USERNAME.to_owned());
        }
    }
    match text("email") {
        Some(e) => map.insert(up::EMAIL.to_owned(), vec![Some(e)]),
        None => {
            map.remove(&up::EMAIL.to_owned());
        }
    }
    if let Some(l) = text("lastName") {
        map.insert(up::LAST_NAME.to_owned(), vec![Some(l)]);
    }
    if let Some(f) = text("firstName") {
        map.insert(up::FIRST_NAME.to_owned(), vec![Some(f)]);
    }
    map.into_vec()
}

/// `POST /` (`AccountRestService.updateAccount`).
pub(super) async fn update(request: &Request, auth: &Auth<'_>) -> Result<Response, String> {
    if !consumes_json(request) {
        return Ok(answer(
            auth,
            415,
            format!(r#"{{"error":{}}}"#, up::json_string(UNSUPPORTED)),
        )
        .reason("Unsupported Media Type"));
    }
    let rep = match json::bind(&request.body, &USER_REP) {
        Ok(root) => Some(root.members().map(<[_]>::to_vec).unwrap_or_default()),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => {
            let r = e.response(class);
            return Ok(auth.cors(r));
        }
    };
    if let Err(r) = auth.require_one_of(&[MANAGE_ACCOUNT]) {
        return Ok(r);
    }
    let Some(rep) = rep else {
        return Err(
            "java.lang.NullPointerException: Cannot invoke \"org.keycloak.representations.account.UserRepresentation.getRawAttributes()\" because \"rep\" is null"
                .into(),
        );
    };
    let mut event = crate::oidc::event::EventBuilder::new(auth.realm, request);
    event
        .event("UPDATE_PROFILE")
        .client(Some(ACCOUNT_CLIENT_ID))
        .user(Some(&auth.user.id))
        .detail("context", Some("ACCOUNT"));
    let users = crate::store::backend()
        .select("user_entity", &[("realm_id", json!(auth.realm.id))])
        .await?;
    let mut lookup = up::Lookup::of_users(&users);
    // `KerberosFederationProvider.getUserByUsername` asks the KDC on a local miss; without a reachable KDC it throws.
    lookup.user_storage_failure = crate::admin::components::enabled_kerberos(auth.realm)
        .await?
        .first()
        .map(|_| "Kerberos unreachable".to_owned());
    // `OrganizationMemberValidator` (ACCOUNT context): a managed member's email stays within its home brokers' domains.
    lookup.organization =
        crate::oidc::organization::member_email_check(auth.realm, &auth.user).await?;
    let profile = account_profile_with(
        auth.realm,
        &auth.user,
        raw_attributes(&rep),
        auth.scopes.clone(),
    )
    .await?;
    let errors = profile.validate(&lookup);
    if let Some(e) = lookup.thrown() {
        return Err(format!("org.keycloak.models.ModelException: {e}"));
    }
    if !errors.is_empty() {
        return validation_failure(auth, &profile, &errors);
    }
    let mut directory_only = Vec::new();
    let writes = update_writes(auth, &profile, &mut event, &mut directory_only);
    if !writes.is_empty() || !directory_only.is_empty() {
        let writes = if crate::providers::custom_storage::storage_id(&auth.user.id).is_some() {
            crate::providers::custom_storage::federate(&auth.user.realm_id, &auth.user.id, writes)
        } else {
            writes
        };
        crate::store::backend().execute(&writes).await?;
        // A `WRITABLE` `ldap` user's changed mapper attributes reach the directory once the update has committed
        // (`LDAPTransaction`, as the admin update does).
        if auth.user.federation_link.is_some()
            && let Some(mut after) = crate::users::imported_uncached(&auth.user.id).await?
        {
            for (name, values) in directory_only {
                after.attributes.retain(|(n, _)| *n != name);
                after
                    .attributes
                    .extend(values.into_iter().map(|v| (name.clone(), v)));
            }
            fn view(u: &User) -> crate::ldap::Registration<'_> {
                crate::ldap::Registration {
                    username: &u.username,
                    email: u.email.as_deref(),
                    first_name: u.first_name.as_deref(),
                    last_name: u.last_name.as_deref(),
                    enabled: u.enabled,
                    email_verified: u.email_verified,
                    attributes: &u.attributes,
                }
            }
            Box::pin(crate::ldap::update_profile(
                auth.realm,
                &auth.user,
                &view(&auth.user),
                &view(&after),
            ))
            .await
            .map_err(|e| {
                if e.cause.is_empty() {
                    e.message
                } else {
                    format!("{}: {}", e.message, e.cause)
                }
            })?;
        }
    }
    event.success();
    event.flush().await;
    let r = Response::new(204).header("Cache-Control", "no-cache");
    Ok(auth.cors(crate::admin::security_headers_by_media_type(
        r,
        request,
        Some(auth.realm),
    )))
}

const ACCOUNT_CLIENT_ID: &str = "account";

/// The answer for a `ValidationException`: `ErrorResponse.errors(errors, status, false)`. The errors are written in the
/// profile's order; any status other than 400 decides it.
fn validation_failure(
    auth: &Auth<'_>,
    profile: &Profile<'_>,
    errors: &[up::ValidationError],
) -> Result<Response, String> {
    if errors.iter().any(|e| e.message == up::MODEL_DUPLICATE) {
        return Err("org.keycloak.models.ModelDuplicateException: duplicate user".into());
    }
    // `ValidationException.getErrors()` walks a `HashMap` keyed by message; its order is not contract, the
    // errors are written in the profile's own order.
    let ordered: Vec<&up::ValidationError> = errors.iter().collect();
    let status = if ordered.iter().any(|e| {
        matches!(
            e.message.as_str(),
            "emailExistsMessage" | "usernameExistsMessage"
        )
    }) {
        409
    } else {
        400
    };
    // `validationErrorParamsToString`: the first parameter is the attribute, shown by its display name.
    let item = |e: &&up::ValidationError| -> String {
        let params: Vec<String> = e
            .params
            .iter()
            .enumerate()
            .map(|(i, p)| match p {
                Json::Null => "null".to_owned(),
                other => {
                    let text = match other {
                        Json::String(s) => s.clone(),
                        Json::Number(n) => n.clone(),
                        Json::Bool(b) => b.to_string(),
                        v => v.value().to_string(),
                    };
                    let shown = if i == 0 {
                        profile.display_name_of(&text).unwrap_or(text)
                    } else {
                        text
                    };
                    up::json_string(&shown)
                }
            })
            .collect();
        format!(
            r#"{{"field":{},"errorMessage":{},"params":[{}]}}"#,
            up::json_string(&e.attribute),
            up::json_string(&e.message),
            params.join(",")
        )
    };
    let items: Vec<String> = ordered.iter().map(item).collect();
    let body = if items.len() == 1 {
        let inner = &items[0];
        format!("{},\"errors\":[{}]}}", &inner[..inner.len() - 1], inner)
    } else {
        format!(r#"{{"errors":[{}]}}"#, items.join(","))
    };
    let r = answer(auth, status, body);
    Ok(if status == 409 {
        r.reason("Conflict")
    } else {
        r
    })
}

/// `create(ACCOUNT, attributes, user)`.
async fn account_profile_with<'a>(
    realm: &'a crate::realm::Realm,
    user: &'a User,
    attributes: Vec<(String, Vec<Option<String>>)>,
    scopes: Vec<String>,
) -> Result<Profile<'a>, String> {
    let storage = match &user.federation_link {
        None => None,
        Some(link) => crate::admin::components::enabled_user_storage(realm)
            .await?
            .into_iter()
            .find(|(id, _)| id == link)
            .map(|(_, factory)| factory),
    };
    Ok(
        Profile::account(realm, user, attributes, storage.as_deref())?
            .with_requested_scopes(scopes),
    )
}

/// `DefaultUserProfile.updateInternal(user, true, EventAuditingAttributeChangeListener)`: the writable attributes by
/// name, each changed one written (a blank value list removes it, else the non-blank values are set) and audited on
/// `event`; a changed email is no longer verified; then the user's attributes the profile no longer holds, unless
/// read-only, are removed. Answers the writes.
fn update_writes(
    auth: &Auth<'_>,
    profile: &Profile<'_>,
    event: &mut crate::oidc::event::EventBuilder,
    directory_only: &mut Vec<(String, Vec<String>)>,
) -> Vec<Write> {
    let realm = auth.realm;
    // A binary `user-attribute-ldap-mapper`'s attribute is written to the directory only
    // (`UserAttributeLDAPStorageMapper.proxy`), never to the database: the update names it in `directory_only`.
    let link = auth.user.federation_link.as_deref();
    let binary =
        |name: &str| link.is_some_and(|l| crate::ldap::is_binary_model_attribute(realm, l, name));
    let mut user = auth.user.clone();
    let user_id = user.id.clone();
    let mut writable = profile.writable();
    writable.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    let mut set: Vec<(&'static str, Value)> = Vec::new();
    let mut writes = Vec::new();
    let put = |set: &mut Vec<(&'static str, Value)>, column: &'static str, value: Value| {
        set.retain(|(c, _)| *c != column);
        set.push((column, value));
    };
    let current_of = |user: &User, name: &str| -> Vec<String> {
        up::user_attributes(user)
            .into_iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v)
            .unwrap_or_default()
    };
    let mut audit = |user: &User, name: &str, previous: &[String]| {
        let previous = previous.join("::");
        let (before, after, value) = match name {
            up::FIRST_NAME => (
                "previous_first_name".to_owned(),
                "updated_first_name".to_owned(),
                user.first_name.clone().unwrap_or_default(),
            ),
            up::LAST_NAME => (
                "previous_last_name".to_owned(),
                "updated_last_name".to_owned(),
                user.last_name.clone().unwrap_or_default(),
            ),
            up::EMAIL => (
                "previous_email".to_owned(),
                "updated_email".to_owned(),
                user.email.clone().unwrap_or_default(),
            ),
            _ => (
                format!("previous_{name}"),
                format!("updated_{name}"),
                current_of(user, name).join("::"),
            ),
        };
        event
            .detail(&before, Some(&previous))
            .detail(&after, Some(&value));
    };
    for (name, updated) in writable {
        let current = current_of(&user, &name);
        if up::collection_equals(&current, &updated) {
            continue;
        }
        let kept: Vec<String> = updated
            .iter()
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .collect();
        let first = kept.first().cloned();
        match name.as_str() {
            up::FIRST_NAME => {
                user.first_name = first;
                put(&mut set, "first_name", json!(user.first_name));
            }
            up::LAST_NAME => {
                user.last_name = first;
                put(&mut set, "last_name", json!(user.last_name));
            }
            up::EMAIL => {
                // `UserAdapter.setEmail`: blank is null, lower-cased; the constraint is the email unless
                // duplicates are allowed.
                user.email = first.map(|e| up::java_lower(&e));
                let constraint = match &user.email {
                    Some(e) if !realm.column_bool("duplicate_emails_allowed") => e.clone(),
                    _ => crate::crypto::uuid_v4(),
                };
                put(&mut set, "email", json!(user.email));
                put(&mut set, "email_constraint", json!(constraint));
            }
            up::USERNAME => {
                if let Some(u) = first {
                    user.username = up::java_lower(&u);
                    put(&mut set, "username", json!(user.username));
                }
            }
            _ if binary(&name) => {
                user.attributes.retain(|(n, _)| *n != name);
                directory_only.push((name.clone(), kept.clone()));
            }
            _ => {
                user.attributes.retain(|(n, _)| *n != name);
                writes.push(Write::Delete {
                    table: "user_attribute",
                    key: vec![("user_id", json!(user_id)), ("name", json!(name))],
                });
                for v in &kept {
                    user.attributes.push((name.clone(), v.clone()));
                    writes.push(Write::Insert {
                        table: "user_attribute",
                        values: crate::admin::users::attribute_row(&user_id, &name, v),
                    });
                }
            }
        }
        if name == up::EMAIL {
            user.email_verified = false;
            put(&mut set, "email_verified", json!(false));
        }
        audit(&user, &name, &current);
    }
    // `removeAttributes`: what the user holds and the profile does not, unless read-only.
    let names = profile.attribute_names();
    let mut stale: Vec<String> = up::user_attributes(&auth.user)
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| !names.contains(n))
        .collect();
    stale.sort();
    for name in stale {
        if profile.is_read_only(&name) {
            continue;
        }
        let current = current_of(&user, &name);
        if up::is_root(&name) {
            match name.as_str() {
                up::FIRST_NAME => {
                    user.first_name = None;
                    put(&mut set, "first_name", Value::Null);
                }
                up::LAST_NAME => {
                    user.last_name = None;
                    put(&mut set, "last_name", Value::Null);
                }
                up::LOCALE => {
                    user.attributes.retain(|(n, _)| *n != name);
                    writes.push(Write::Delete {
                        table: "user_attribute",
                        key: vec![("user_id", json!(user_id)), ("name", json!(name))],
                    });
                }
                _ => {}
            }
        } else if binary(&name) {
            user.attributes.retain(|(n, _)| *n != name);
            directory_only.push((name.clone(), Vec::new()));
        } else {
            user.attributes.retain(|(n, _)| *n != name);
            writes.push(Write::Delete {
                table: "user_attribute",
                key: vec![("user_id", json!(user_id)), ("name", json!(name))],
            });
        }
        audit(&user, &name, &current);
    }
    if !set.is_empty() {
        writes.insert(
            0,
            Write::Update {
                table: "user_entity",
                key: vec![("id", json!(user_id))],
                set,
            },
        );
    }
    writes
}
