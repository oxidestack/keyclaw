//! `UsersResource`, `UserResource` and `UserProfileResource`: user search, count, create, read, update and delete,
//! passwords and credentials, group membership, and the realm's user profile configuration.
//!
//! Users are read from the store on every request (no cache), but answers keep the orders Keycloak's cache gives them:
//! required actions as a `HashSet`, attributes as `HashMap`s. Lists are ordered by username as the JPA query orders
//! them (`ORDER BY username`, in the store's collation: `storage::collation`).

use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

use super::auth::{AdminAuth, Permissions};
use super::events::{AdminEventBuilder, Operation};
use super::realms::query_param;
use super::{FORBIDDEN, METHOD_NOT_ALLOWED, NOT_FOUND, entity, error, error_message_in};
use crate::credential::PasswordPolicy;
use crate::http1::{Request, Response};
use crate::json::{self, BindError, Class, Json, Shape};
use crate::providers::custom_storage;
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::store::{self, Write};
use crate::user_profile::{self as up, Config, Lookup, Profile, ValidationError};
use crate::users::{self, User};

#[path = "user_sessions.rs"]
pub(super) mod user_sessions;

#[path = "federated_identities.rs"]
mod federated_identities;

#[path = "action_emails.rs"]
mod action_emails;

// ---------------------------------------------------------------------------------------------------------------
// Bound representations
// ---------------------------------------------------------------------------------------------------------------

static STRINGS: Shape = Shape::List(&Shape::Str);

pub(crate) static CREDENTIAL_REP: Class = Class {
    name: "CredentialRepresentation",
    properties: &[
        ("id", Shape::Str),
        ("type", Shape::Str),
        ("userLabel", Shape::Str),
        ("createdDate", Shape::Long),
        ("secretData", Shape::Str),
        ("credentialData", Shape::Str),
        ("priority", Shape::Int),
        ("value", Shape::Str),
        ("temporary", Shape::Bool),
        ("device", Shape::Str),
        ("hashedSaltedValue", Shape::Str),
        ("salt", Shape::Str),
        ("hashIterations", Shape::Int),
        ("counter", Shape::Int),
        ("algorithm", Shape::Str),
        ("digits", Shape::Int),
        ("period", Shape::Int),
        ("config", Shape::Map(&STRINGS)),
        ("federationLink", Shape::Str),
    ],
};

/// `UserRepresentation` (superclass fields first), in Jackson's write order.
pub(crate) static USER_REP: Class = Class {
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
        ("self", Shape::Str),
        ("origin", Shape::Str),
        ("createdTimestamp", Shape::Long),
        ("totp", Shape::Bool),
        ("federationLink", Shape::Str),
        ("serviceAccountClientId", Shape::Str),
        ("credentials", Shape::List(&Shape::Class(&CREDENTIAL_REP))),
        ("disableableCredentialTypes", STRINGS),
        ("requiredActions", STRINGS),
        ("federatedIdentities", Shape::List(&Shape::Any)),
        ("realmRoles", STRINGS),
        ("clientRoles", Shape::Map(&STRINGS)),
        ("clientConsents", Shape::List(&Shape::Any)),
        ("notBefore", Shape::Int),
        ("applicationRoles", Shape::Map(&STRINGS)),
        ("socialLinks", Shape::List(&Shape::Any)),
        ("groups", STRINGS),
        ("access", Shape::Map(&Shape::Bool)),
    ],
};

/// A bound `UserRepresentation`: the request's properties (last one wins, as setters do).
struct UserRep(Vec<(String, Json)>);

pub(crate) fn jtext(v: &Json) -> Option<String> {
    match v {
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.clone()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Jackson's `Boolean` from a coercible scalar; `None` for null or an empty string.
pub(crate) fn jbool(v: &Json) -> Option<bool> {
    match v {
        Json::Bool(b) => Some(*b),
        Json::Number(n) => Some(n != "0"),
        Json::String(s) if s.trim().is_empty() => None,
        Json::String(s) => Some(s.trim().eq_ignore_ascii_case("true")),
        _ => None,
    }
}

pub(crate) fn jlong(v: &Json) -> Option<i64> {
    match v {
        Json::Number(n) => n.parse::<f64>().ok().map(|f| f as i64),
        Json::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

impl UserRep {
    fn get(&self, name: &str) -> Option<&Json> {
        self.0
            .iter()
            .rev()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .filter(|v| !matches!(v, Json::Null))
    }

    fn text(&self, name: &str) -> Option<String> {
        self.get(name).and_then(jtext)
    }

    fn bool(&self, name: &str) -> Option<bool> {
        self.get(name).and_then(jbool)
    }

    fn strings(&self, name: &str) -> Option<Vec<String>> {
        match self.get(name)? {
            Json::Array(items) => Some(items.iter().filter_map(jtext).collect()),
            _ => None,
        }
    }

    /// `attributes` as `StringListMapDeserializer` reads them: a `HashMap` of value lists (`asText`), or `None`.
    fn attributes(&self) -> Option<Vec<(String, Vec<Option<String>>)>> {
        let v = self.get("attributes")?;
        let as_text = |v: &Json| match v {
            Json::Null => None,
            Json::Array(_) | Json::Object(_) => Some(String::new()),
            other => jtext(other),
        };
        let mut map = up::LinkedMap::new();
        for (k, v) in v.members().unwrap_or_default() {
            let values = match v {
                Json::Array(items) => items.iter().map(as_text).collect(),
                other => vec![as_text(other)],
            };
            map.insert(k.clone(), values);
        }
        Some(map.into_vec())
    }

    /// `getRawAttributes()`: the attributes plus the root properties that are set.
    fn raw_attributes(&self) -> Vec<(String, Vec<Option<String>>)> {
        let attributes = self.attributes().unwrap_or_default();
        let mut map = up::LinkedMap::sized_for(attributes.len());
        for (k, v) in attributes {
            map.insert(k, v);
        }
        match self.text("username") {
            Some(u) => {
                map.insert(up::USERNAME.to_owned(), vec![Some(u)]);
            }
            None => {
                map.remove(&up::USERNAME.to_owned());
            }
        }
        match self.text("email") {
            Some(e) => {
                map.insert(up::EMAIL.to_owned(), vec![Some(e)]);
            }
            None => {
                map.remove(&up::EMAIL.to_owned());
            }
        }
        if let Some(l) = self.text("lastName") {
            map.insert(up::LAST_NAME.to_owned(), vec![Some(l)]);
        }
        if let Some(f) = self.text("firstName") {
            map.insert(up::FIRST_NAME.to_owned(), vec![Some(f)]);
        }
        map.into_vec()
    }

    fn credentials(&self) -> Vec<Vec<(String, Json)>> {
        match self.get("credentials") {
            Some(Json::Array(items)) => items
                .iter()
                .filter_map(|c| c.members().map(<[_]>::to_vec))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The representation as `JsonSerialization` writes the bound object for the admin event, credentials stripped.
    fn event_json(&self) -> String {
        let mut parts = Vec::new();
        for (name, shape) in USER_REP.properties {
            if *name == "credentials" {
                continue;
            }
            let Some(v) = self.get(name) else { continue };
            let text = match (name, shape) {
                (&"attributes", _) => {
                    let attrs = self.attributes().unwrap_or_default();
                    let items: Vec<String> = attrs
                        .iter()
                        .map(|(k, vs)| {
                            let vs: Vec<String> = vs
                                .iter()
                                .map(|v| v.as_deref().map_or("null".into(), json_string))
                                .collect();
                            format!("{}:[{}]", json_string(k), vs.join(","))
                        })
                        .collect();
                    format!("{{{}}}", items.join(","))
                }
                (_, Shape::Str) => match jtext(v) {
                    Some(s) => json_string(&s),
                    None => continue,
                },
                (_, Shape::Bool) => match jbool(v) {
                    Some(b) => b.to_string(),
                    None => continue,
                },
                (_, Shape::Int | Shape::Long) => match jlong(v) {
                    Some(n) => n.to_string(),
                    None => continue,
                },
                _ => v.to_text(),
            };
            parts.push(format!("{}:{}", json_string(name), text));
        }
        format!("{{{}}}", parts.join(","))
    }
}

fn json_string(s: &str) -> String {
    crate::json::json_string(s)
}

/// A bound `UserRepresentation`; `Ok(None)` for a JSON `null`.
fn bind_user(request: &Request) -> Result<Option<UserRep>, Response> {
    match json::bind(&request.body, &USER_REP) {
        Ok(root) => Ok(Some(UserRep(
            root.members().map(<[_]>::to_vec).unwrap_or_default(),
        ))),
        Err((BindError::Null, _)) => Ok(None),
        Err((e, class)) => Err(e.response(class)),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------------------------------------------

/// `RealmAdminResource.users()`: everything under `/admin/realms/{realm}/users`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<String> = if rest.is_empty() {
        Vec::new()
    } else {
        rest.split('/').map(percent_decode).collect()
    };
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let not_allowed = || error(Some(target), 405, METHOD_NOT_ALLOWED);
    match (segs.as_slice(), method) {
        ([], "GET") => {
            crate::ldap::session::leave_mappings_unread();
            crate::stack::debug_boxed(|| list(request, auth, target)).await
        }
        ([], "POST") => crate::stack::debug_boxed(|| create(request, auth, target)).await,
        ([], _) => not_allowed(),
        (["count"], "GET") => crate::stack::debug_boxed(|| count(request, auth, target)).await,
        (["profile"], "GET") => profile_get(auth, target),
        (["profile"], "PUT") => {
            crate::stack::debug_boxed(|| profile_put(request, auth, target)).await
        }
        (["profile"], _) => not_allowed(),
        (["profile", "metadata"], "GET") => profile_metadata(auth, target),
        (["profile", "metadata"], _) => not_allowed(),
        _ => {
            crate::stack::debug_boxed(|| user_resource(request, auth, target, &segs, method)).await
        }
    }
}

/// `UsersResource.user(id)` and the `UserResource` method the rest of the path selects.
async fn user_resource(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    segs: &[&str],
    method: &str,
) -> Response {
    let not_allowed = || error(Some(target), 405, METHOD_NOT_ALLOWED);
    match segs {
        [] => not_allowed(),
        [id, tail @ ..] => {
            let p = auth.on(target);
            // `getUserById(realm, id)` validates the realm's user only (`users::by_id_in`, `validateUser`).
            // The representation reads the attributes, which a cached user loads on first use.
            let found = if tail.is_empty() && method == "GET" {
                // Neither does it read the user's role or group mappings.
                crate::ldap::session::leave_mappings_unread();
                crate::stack::debug_boxed(|| validated_by_id(&target.id, id, false)).await
            } else {
                crate::stack::debug_boxed(|| users::by_id_in(&target.id, id)).await
            };
            let mut user = match found {
                Ok(Some(u)) => u,
                Ok(_) => {
                    let thrown = if p.can_query_users() {
                        error(Some(target), 404, r#"{"error":"User not found"}"#)
                    } else {
                        error(Some(target), 403, FORBIDDEN)
                    };
                    return thrown.thrown_by("UsersResource", "{user-id}");
                }
                Err(e) => return server_error(&e),
            };
            // `ReadOnlyUserModelDelegate(user, false)`: `isEnabled()` answers false.
            match crate::stack::debug_boxed(|| read_only(target, &user)).await {
                Ok(true) => user.enabled = false,
                Ok(false) => {}
                Err(e) => return server_error(&e),
            }
            if let Some(r) =
                super::consumes::refused(request, Some(target), super::consumes::Scope::User, tail)
            {
                return r;
            }
            // A path `UserResource` serves with another method: 404 for the methods some resource declares, 405
            // otherwise (as the oracle answers).
            let mismatch = || {
                if matches!(method, "GET" | "PUT" | "POST" | "DELETE") {
                    error(Some(target), 404, NOT_FOUND)
                } else {
                    not_allowed()
                }
            };
            // Awaited through `boxed`, as in `admin::sub_resource`: inline arms made this poll frame 166 KB.
            match (tail, method) {
                ([], "GET") => crate::main_plane::boxed(|| get(request, auth, target, &user)).await,
                ([], "PUT") => {
                    crate::main_plane::boxed(|| update(request, auth, target, &user)).await
                }
                ([], "DELETE") => {
                    crate::main_plane::boxed(|| delete(request, auth, target, &user)).await
                }
                ([], "POST") => error(Some(target), 404, NOT_FOUND),
                ([], _) => not_allowed(),
                (["reset-password"], "PUT") => {
                    crate::main_plane::boxed(|| reset_password(request, auth, target, &user)).await
                }
                (["reset-password"], _) => mismatch(),
                (["execute-actions-email"], "PUT") => {
                    crate::main_plane::boxed(|| {
                        action_emails::execute_actions_email(request, auth, target, &user)
                    })
                    .await
                }
                (["execute-actions-email"], _) => mismatch(),
                (["reset-password-email"], "PUT") => {
                    crate::main_plane::boxed(|| {
                        action_emails::reset_password_email(request, auth, target, &user)
                    })
                    .await
                }
                (["reset-password-email"], _) => mismatch(),
                (["send-verify-email"], "PUT") => {
                    crate::main_plane::boxed(|| {
                        action_emails::send_verify_email(request, auth, target, &user)
                    })
                    .await
                }
                (["send-verify-email"], _) => mismatch(),
                (["credentials"], "GET") => Box::pin(credentials(auth, target, &user)).await,
                (["credentials"], _) => mismatch(),
                (["credentials", cid], "DELETE") => {
                    crate::main_plane::boxed(|| {
                        remove_credential(request, auth, target, &user, cid)
                    })
                    .await
                }
                (["credentials", _], _) => mismatch(),
                (["credentials", cid, "userLabel"], "PUT") => {
                    crate::main_plane::boxed(|| credential_label(request, auth, target, &user, cid))
                        .await
                }
                (["credentials", _, "userLabel"], _) => mismatch(),
                (["credentials", cid, "moveToFirst"], "POST") => {
                    crate::main_plane::boxed(|| {
                        move_credential(request, auth, target, &user, cid, None)
                    })
                    .await
                }
                (["credentials", _, "moveToFirst"], _) => mismatch(),
                (["credentials", cid, "moveAfter", after], "POST") => {
                    crate::main_plane::boxed(|| {
                        move_credential(request, auth, target, &user, cid, Some(after))
                    })
                    .await
                }
                (["credentials", _, "moveAfter", _], _) => mismatch(),
                (["groups"], "GET") => {
                    crate::main_plane::boxed(|| groups(request, auth, target, &user)).await
                }
                (["groups"], _) => mismatch(),
                (["groups", "count"], "GET") => {
                    crate::main_plane::boxed(|| groups_count(request, auth, target, &user)).await
                }
                (["groups", gid], "PUT" | "DELETE") => {
                    crate::main_plane::boxed(|| membership(request, auth, target, &user, gid)).await
                }
                (["groups", _], _) => mismatch(),
                (["impersonation"], "POST") => {
                    crate::main_plane::boxed(|| {
                        user_sessions::impersonate(request, auth, target, &user)
                    })
                    .await
                }
                (["impersonation"], _) => mismatch(),
                (["sessions"], "GET") => {
                    crate::main_plane::boxed(|| user_sessions::sessions(auth, target, &user)).await
                }
                (["sessions"], _) => mismatch(),
                (["offline-sessions", client], "GET") => {
                    crate::main_plane::boxed(|| {
                        user_sessions::offline_sessions(auth, target, &user, client)
                    })
                    .await
                }
                (["offline-sessions", _], _) => mismatch(),
                (["consents"], "GET") => {
                    crate::main_plane::boxed(|| user_sessions::consents(auth, target, &user)).await
                }
                (["consents"], _) => mismatch(),
                (["consents", client], "DELETE") => {
                    crate::main_plane::boxed(|| {
                        user_sessions::revoke_consent(request, auth, target, &user, client)
                    })
                    .await
                }
                (["consents", _], _) => mismatch(),
                (["logout"], "POST") => {
                    crate::main_plane::boxed(|| user_sessions::logout(request, auth, target, &user))
                        .await
                }
                (["logout"], _) => mismatch(),
                (["disable-credential-types"], "PUT") => {
                    crate::stack::debug_boxed(|| {
                        user_sessions::disable_credential_types(request, auth, target, &user)
                    })
                    .await
                }
                (["disable-credential-types"], _) => mismatch(),
                (["configured-user-storage-credential-types"], "GET") => {
                    user_sessions::configured_user_storage_credential_types(auth, target, &user)
                }
                (["configured-user-storage-credential-types"], _) => mismatch(),
                (["unmanagedAttributes"], "GET") => {
                    crate::stack::debug_boxed(|| {
                        user_sessions::unmanaged_attributes(auth, target, &user)
                    })
                    .await
                }
                (["unmanagedAttributes"], _) => mismatch(),
                (["federated-identity"], "GET") => {
                    crate::main_plane::boxed(|| federated_identities::get(auth, target, &user))
                        .await
                }
                (["federated-identity"], _) => mismatch(),
                (["federated-identity", alias], "POST") => {
                    crate::main_plane::boxed(|| {
                        federated_identities::add(request, auth, target, &user, alias)
                    })
                    .await
                }
                (["federated-identity", alias], "DELETE") => {
                    crate::main_plane::boxed(|| {
                        federated_identities::remove(request, auth, target, &user, alias)
                    })
                    .await
                }
                (["federated-identity", _], _) => mismatch(),
                (["role-mappings", rest @ ..], _) => {
                    let owner = super::role_mappings::Owner::User(Box::new(user));
                    crate::main_plane::boxed(|| {
                        super::role_mappings::handle(request, auth, target, owner, rest, method)
                    })
                    .await
                }
                _ => error(Some(target), 404, NOT_FOUND),
            }
        }
    }
}

/// An exception no resource catches: `KeycloakErrorHandler`'s ERROR line and 500 (`message` is the exception).
pub(crate) fn server_error(message: &str) -> Response {
    super::uncaught(message)
}

/// A JAX-RS `Integer` query parameter: absent, a number, or a conversion failure (404).
pub(crate) fn int_param(request: &Request, name: &str) -> Result<Option<i64>, ()> {
    match query_param(request, name) {
        None => Ok(None),
        Some(v) => v
            .trim()
            .parse::<i32>()
            .map(|n| Some(i64::from(n)))
            .map_err(|_| ()),
    }
}

/// A JAX-RS `Boolean` query parameter (`Boolean.valueOf`).
pub(crate) fn bool_param(request: &Request, name: &str) -> Option<bool> {
    query_param(request, name).map(|v| v.eq_ignore_ascii_case("true"))
}

// ---------------------------------------------------------------------------------------------------------------
// Representations
// ---------------------------------------------------------------------------------------------------------------

/// The provider ids of the registered required actions, sorted (`updateUserFromRep`).
const REQUIRED_ACTION_IDS: [&str; 14] = [
    "CONFIGURE_RECOVERY_AUTHN_CODES",
    "CONFIGURE_TOTP",
    "TERMS_AND_CONDITIONS",
    "UPDATE_EMAIL",
    "UPDATE_PASSWORD",
    "UPDATE_PROFILE",
    "VERIFY_EMAIL",
    "VERIFY_PROFILE",
    "delete_account",
    "delete_credential",
    "idp_link",
    "update_user_locale",
    "webauthn-register",
    "webauthn-register-passwordless",
];

const TEMP_ADMIN: &str = "is_temporary_admin";
const DISABLED_REASON: &str = "disabledReason";

/// `UserPermissions.getAccess(user)`: six flags in the `HashMap`'s order.
fn access(p: &Permissions, user: &User) -> String {
    let a = p.user_access(user);
    let get = |k: &str| a.iter().find(|(n, _)| *n == k).is_some_and(|(_, v)| *v);
    format!(
        r#"{{"manageGroupMembership":{},"resetPassword":{},"view":{},"mapRoles":{},"impersonate":{},"manage":{}}}"#,
        get("manageGroupMembership"),
        get("resetPassword"),
        get("view"),
        get("mapRoles"),
        get("impersonate"),
        get("manage")
    )
}

/// Which representation of a user to build.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `GET users/{id}`: profile representation with `access`.
    Single,
    /// `GET users`: profile representation, metadata, `access` for listing.
    Listed,
    /// `GET users?briefRepresentation=true`.
    Brief,
}

fn string_list(items: &[String]) -> String {
    let items: Vec<String> = items.iter().map(|s| json_string(s)).collect();
    format!("[{}]", items.join(","))
}

/// The user's representation as the profile and `ModelToRepresentation` build it.
pub(crate) fn representation(
    target: &Realm,
    p: &Permissions,
    user: &User,
    kind: Kind,
    with_metadata: bool,
) -> String {
    let profile = Profile::new(target, Some(user), own_attributes(user));
    representation_with(p, user, kind, with_metadata, None, &profile)
}

/// [`representation`] over the profile `UserStorageManager.decorateUserProfile` decorates (a user of a user storage
/// provider): the ui-ext brute-force user list's `profile.toRepresentation`. An `Err` is the failure message.
pub(crate) async fn decorated_representation(
    target: &Realm,
    p: &Permissions<'_>,
    user: &User,
    kind: Kind,
) -> Result<String, String> {
    let profile =
        crate::stack::debug_boxed(|| decorated_profile(target, user, own_attributes(user))).await?;
    Ok(representation_with(p, user, kind, true, None, &profile))
}

/// `create(USER_API, user)`: the profile input over the user's own attributes.
pub(crate) fn own_attributes(user: &User) -> Vec<(String, Vec<Option<String>>)> {
    up::user_attributes(user)
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().map(Some).collect()))
        .collect()
}

/// The factory id of the enabled user storage provider `user`'s federation link names, for
/// `UserStorageManager.decorateUserProfile`. `providers` is [`super::components::enabled_user_storage`], loaded
/// once per request.
fn storage_of<'a>(providers: &'a [(String, String)], user: &User) -> Option<&'a str> {
    let link = user.federation_link.as_deref()?;
    providers
        .iter()
        .find(|(id, _)| id == link)
        .map(|(_, f)| f.as_str())
}

/// `setSingleAttribute(LDAP_ENTRY_DN, dn)` on the stored user.
pub(crate) fn entry_dn_writes(user_id: &str, dn: &str) -> [Write; 2] {
    let name = crate::ldap::LDAP_ENTRY_DN;
    [
        Write::Delete {
            table: "user_attribute",
            key: vec![("user_id", json!(user_id)), ("name", json!(name))],
        },
        Write::Insert {
            table: "user_attribute",
            values: attribute_row(user_id, name, dn),
        },
    ]
}

/// Whether `user` is answered through `ReadOnlyUserModelDelegate(user, false)`: its federation link names a disabled
/// user storage provider (`UserStorageManager.validateFederatedUser`), or it is a managed member of a disabled
/// organization (`isReadOnlyOrganizationMember`).
pub(crate) async fn read_only(target: &Realm, user: &User) -> Result<bool, String> {
    // Boxed: the login paths call this deep inside their async chains (debug-build stack).
    if crate::main_plane::boxed(|| crate::oidc::organization::read_only_member(target, user))
        .await?
    {
        return Ok(true);
    }
    let Some(link) = user.federation_link.as_deref() else {
        return Ok(false);
    };
    Ok(
        crate::stack::debug_boxed(|| super::components::disabled_user_storage(target))
            .await?
            .iter()
            .any(|id| id == link),
    )
}

/// `ReadOnlyUserModelDelegate.readOnlyException(detail)`.
pub(crate) fn read_only_message(detail: &str, user: &User) -> String {
    format!(
        "The user is read-only. Not possible to write '{detail}' when updating user '{}'.",
        user.username
    )
}

/// A `ReadOnlyException` no resource catches: `KeycloakErrorHandler`'s 500 and ERROR line.
fn read_only_uncaught(detail: &str, user: &User) -> Response {
    server_error(&format!(
        "org.keycloak.storage.ReadOnlyException: {}",
        read_only_message(detail, user)
    ))
}

/// `create(USER_API, user)` with the linked user storage provider's decoration (`Profile::decorated`).
pub(crate) async fn decorated_profile<'a>(
    target: &'a Realm,
    user: &'a User,
    attributes: Vec<(String, Vec<Option<String>>)>,
) -> Result<Profile<'a>, String> {
    if user.federation_link.is_none() {
        return Ok(Profile::new(target, Some(user), attributes));
    }
    let providers =
        crate::stack::debug_boxed(|| super::components::enabled_user_storage(target)).await?;
    Profile::decorated(target, user, attributes, storage_of(&providers, user))
}

/// [`representation`] over `profile` (`create(USER_API, user)`), with `federatedIdentities` (`getUser` when
/// `isIdentityFederationEnabled`), already rendered as a JSON array.
fn representation_with(
    p: &Permissions,
    user: &User,
    kind: Kind,
    with_metadata: bool,
    federated_identities: Option<String>,
    profile: &Profile,
) -> String {
    let readable = profile.readable();
    let mut root: HashMap<&str, String> = HashMap::new();
    // `attributesRep = new HashMap<>(readable)`, empty values and root attributes removed.
    let mut rep_attrs: up::LinkedMap<Vec<String>> = up::LinkedMap::sized_for(readable.len());
    for (k, v) in &readable {
        rep_attrs.insert(k.clone(), v.clone());
    }
    let mut kept: Vec<(String, Vec<String>)> = Vec::new();
    for (name, values) in rep_attrs.into_vec() {
        let values: Vec<String> = values
            .into_iter()
            .filter(|v| !v.trim().is_empty())
            .collect();
        if values.is_empty() {
            continue;
        }
        if up::is_root(&name) {
            if name == up::LOCALE {
                kept.push((name, values));
                continue;
            }
            let unmanaged = profile.unmanaged.iter().any(|(n, _)| *n == name);
            if !unmanaged {
                let key = match name.as_str() {
                    up::USERNAME => "username",
                    up::EMAIL => "email",
                    up::FIRST_NAME => "firstName",
                    _ => "lastName",
                };
                root.insert(key, values[0].clone());
            }
            continue;
        }
        kept.push((name, values));
    }
    // `setAttributeIfExists` for the disabled reason and the temporary-admin flag; `put` keeps the map's order.
    let mut rep_attrs: up::LinkedMap<Vec<String>> = up::LinkedMap::sized_for(readable.len());
    for (k, v) in up::hash_copy(readable.clone()) {
        rep_attrs.insert(k, v);
    }
    let mut final_attrs: up::LinkedMap<Vec<String>> = up::LinkedMap::sized_for(readable.len());
    for (k, v) in &kept {
        final_attrs.insert(k.clone(), v.clone());
    }
    let _ = rep_attrs;
    for special in [DISABLED_REASON, TEMP_ADMIN] {
        let values: Vec<String> = user
            .attributes
            .iter()
            .filter(|(n, _)| n == special)
            .map(|(_, v)| v.clone())
            .collect();
        if !values.is_empty() {
            final_attrs.insert(special.to_owned(), values);
        }
    }
    // `DefaultUserProfile.toRepresentation`: a user that brute force detection locked out permanently is `enabled:
    // false` with `disabledReason: permanentLockout`, though the stored user is still enabled (the failures say so).
    let mut enabled = user.enabled;
    let realm = p.target();
    if super::attack_detection::brute_force_protected(realm)
        && !final_attrs.contains_key(&DISABLED_REASON.to_owned())
        && super::attack_detection::permanently_locked_out(realm, user)
    {
        enabled = false;
        final_attrs.insert(
            DISABLED_REASON.to_owned(),
            vec!["permanentLockout".to_owned()],
        );
    }
    let attributes = final_attrs.into_vec();

    let mut parts: Vec<String> = Vec::new();
    let mut put = |name: &str, value: String| parts.push(format!("\"{name}\":{value}"));
    put("id", json_string(&user.id));
    for key in ["username", "firstName", "lastName", "email"] {
        if let Some(v) = root.get(key) {
            put(key, json_string(v));
        }
    }
    put("emailVerified", user.email_verified.to_string());
    if !attributes.is_empty() {
        let items: Vec<String> = attributes
            .iter()
            .map(|(k, v)| format!("{}:{}", json_string(k), string_list(v)))
            .collect();
        put("attributes", format!("{{{}}}", items.join(",")));
    }
    if with_metadata {
        put("userProfileMetadata", profile.metadata_json());
    }
    put("enabled", enabled.to_string());
    // `UserRepresentation.getOrigin()` (deprecated) answers the federation link; Jackson writes it after `enabled`.
    if let Some(f) = &user.federation_link {
        put("origin", json_string(f));
    }
    if let Some(t) = user.created_timestamp {
        put("createdTimestamp", t.to_string());
    }
    if kind != Kind::Brief {
        // `credentialManager().isConfiguredFor(otp)`: the linked user storage first (`dummy`; a disabled
        // one answers false).
        let totp =
            custom_storage::is_configured_for(profile.realm(), user, "otp", user.otp().is_some());
        put("totp", totp.to_string());
    }
    if let Some(f) = &user.federation_link {
        put("federationLink", json_string(f));
    }
    if kind != Kind::Brief {
        // `getDisableableCredentialTypesStream`: no local credential provider offers one (an OTP credential
        // included, as the oracle answers).
        put(
            "disableableCredentialTypes",
            string_list(&custom_storage::backwards_disableable(user)),
        );
        let actions = up::distinct(user.required_actions.iter().map(String::as_str));
        put("requiredActions", string_list(&actions));
        if let Some(links) = federated_identities {
            put("federatedIdentities", links);
        }
        put("notBefore", not_before_of(user).to_string());
    }
    match kind {
        Kind::Single => put("access", access(p, user)),
        Kind::Listed | Kind::Brief => put(
            "access",
            format!("{{\"manage\":{}}}", p.can_manage_user(user)),
        ),
    }
    format!("{{{}}}", parts.join(","))
}

/// `ModelToRepresentation.toRepresentation(session, realm, user)` (no profile, no `access`): what
/// `GET clients/{id}/service-account-user` answers.
pub(crate) fn basic_representation(target: &Realm, user: &User) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut put = |name: &str, value: String| parts.push(format!("\"{name}\":{value}"));
    put("id", json_string(&user.id));
    put("username", json_string(&user.username));
    for (key, value) in [
        ("firstName", user.first_name.as_deref()),
        ("lastName", user.last_name.as_deref()),
        ("email", user.email.as_deref()),
    ] {
        if let Some(v) = value {
            put(key, json_string(v));
        }
    }
    put("emailVerified", user.email_verified.to_string());
    let attributes: Vec<String> = {
        let mut names: Vec<&String> = Vec::new();
        for (n, _) in &user.attributes {
            if !names.contains(&n)
                && !matches!(n.as_str(), "lastName" | "firstName" | "email" | "username")
            {
                names.push(n);
            }
        }
        names
            .iter()
            .map(|n| {
                let values: Vec<String> = user
                    .attributes
                    .iter()
                    .filter(|(k, _)| k == *n)
                    .map(|(_, v)| v.clone())
                    .collect();
                format!("{}:{}", json_string(n), string_list(&values))
            })
            .collect()
    };
    if !attributes.is_empty() {
        put("attributes", format!("{{{}}}", attributes.join(",")));
    }
    put("enabled", user.enabled.to_string());
    // `UserRepresentation.getOrigin()` (deprecated) answers the federation link; Jackson writes it after `enabled`.
    if let Some(f) = &user.federation_link {
        put("origin", json_string(f));
    }
    if let Some(t) = user.created_timestamp {
        put("createdTimestamp", t.to_string());
    }
    put(
        "totp",
        custom_storage::is_configured_for(target, user, "otp", user.otp().is_some()).to_string(),
    );
    if let Some(f) = &user.federation_link {
        put("federationLink", json_string(f));
    }
    let disableable: Vec<String> = if user.otp().is_some() {
        vec!["otp".into()]
    } else {
        Vec::new()
    };
    put("disableableCredentialTypes", string_list(&disableable));
    let actions = up::distinct(user.required_actions.iter().map(String::as_str));
    put("requiredActions", string_list(&actions));
    put("notBefore", not_before_of(user).to_string());
    format!("{{{}}}", parts.join(","))
}

/// `ModelToRepresentation.toBriefRepresentation(UserModel)`: the root properties, the temporary-admin flag.
pub(crate) fn brief_representation(user: &User) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut put = |name: &str, value: String| parts.push(format!("\"{name}\":{value}"));
    put("id", json_string(&user.id));
    put("username", json_string(&user.username));
    for (key, value) in [
        ("firstName", user.first_name.as_deref()),
        ("lastName", user.last_name.as_deref()),
        ("email", user.email.as_deref()),
    ] {
        if let Some(v) = value {
            put(key, json_string(v));
        }
    }
    put("emailVerified", user.email_verified.to_string());
    let admin: Vec<String> = user
        .attributes
        .iter()
        .filter(|(n, _)| n == TEMP_ADMIN)
        .map(|(_, v)| v.clone())
        .collect();
    if !admin.is_empty() {
        put(
            "attributes",
            format!("{{{}:{}}}", json_string(TEMP_ADMIN), string_list(&admin)),
        );
    }
    put("enabled", user.enabled.to_string());
    // `UserRepresentation.getOrigin()` (deprecated) answers the federation link; Jackson writes it after `enabled`.
    if let Some(f) = &user.federation_link {
        put("origin", json_string(f));
    }
    if let Some(t) = user.created_timestamp {
        put("createdTimestamp", t.to_string());
    }
    if let Some(f) = &user.federation_link {
        put("federationLink", json_string(f));
    }
    format!("{{{}}}", parts.join(","))
}

/// A member of a role or group as `getUsersInRole` / `getMembers` write it: brief, or
/// `ModelToRepresentation.toRepresentation(session, realm, user)`.
fn member_json(target: &Realm, user: &User, brief: bool) -> String {
    if brief {
        brief_representation(user)
    } else {
        basic_representation(target, user)
    }
}

/// The members of a role or group ([`member_json`] each), a page of them after `importValidation`
/// (`getGroupMembersStream`, `getRoleMembersStream`): the members come unvalidated and only the
/// page is validated ([`users::validate_user`]), so a removed user drops out without the page being refilled. A user
/// linked to no component or removed by its `ldap` component drops out, one answered read-only lists as
/// `"enabled":false`, as does a user of a disabled user storage provider (`ReadOnlyUserModelDelegate(user, false)`).
pub(crate) async fn members_json(
    target: &Realm,
    _p: &Permissions<'_>,
    members: &[User],
    brief: bool,
) -> Result<Vec<String>, String> {
    let disabled = if members.iter().any(|u| u.federation_link.is_some()) {
        crate::stack::debug_boxed(|| super::components::disabled_user_storage(target)).await?
    } else {
        Vec::new()
    };
    let mut out = Vec::with_capacity(members.len());
    for u in members {
        let Some(mut u) = crate::stack::debug_boxed(|| users::validate_user(u.clone())).await?
        else {
            continue;
        };
        if u.federation_link
            .as_ref()
            .is_some_and(|l| disabled.contains(l))
            || crate::stack::debug_boxed(|| crate::oidc::organization::read_only_member(target, &u))
                .await?
        {
            u.enabled = false;
        }
        out.push(member_json(target, &u, brief));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------------
// Search and count
// ---------------------------------------------------------------------------------------------------------------

/// A stored user row as the search reads it.
pub(crate) struct Candidate {
    pub(crate) id: String,
    username: String,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    enabled: bool,
    email_verified: bool,
    service_account: bool,
}

/// `AdminPermissionsSchema.isAdminPermissionsEnabled(realm)`.
pub(crate) fn admin_permissions_enabled(target: &Realm) -> bool {
    use crate::authz::admin_permissions as ap;
    ap::v2_enabled() && target.attribute(ap::ENABLED_ATTRIBUTE) == Some("true")
}

/// The direct group memberships of `target`'s users, by user id, read group by group rather than as the whole table
/// ; the groups of a user are in no particular order.
pub(crate) async fn memberships(
    target: &Realm,
) -> Result<std::collections::HashMap<String, Vec<String>>, String> {
    let groups = store::backend()
        .select("keycloak_group", &[("realm_id", json!(target.id))])
        .await?;
    let mut out: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for g in groups.iter() {
        let group = g.str("id");
        for r in store::backend()
            .select("user_group_membership", &[("group_id", json!(group))])
            .await?
            .iter()
        {
            out.entry(r.str("user_id").to_owned())
                .or_default()
                .push(group.to_owned());
        }
    }
    Ok(out)
}

/// v1 `JpaUserPartialEvaluationProvider.getFilters` with `UserModel.GROUPS` set: the users who are direct members of
/// one of `groups` (whose `group.resource.<id>` exists: the ids come from those resources).
async fn v1_group_members(
    users: Vec<Candidate>,
    groups: &HashSet<String>,
) -> Result<Vec<Candidate>, String> {
    let mut members: HashSet<String> = HashSet::new();
    for g in groups {
        for r in store::backend()
            .select("user_group_membership", &[("group_id", json!(g))])
            .await?
            .iter()
        {
            members.insert(r.str("user_id").to_owned());
        }
    }
    Ok(users
        .into_iter()
        .filter(|u| members.contains(&u.id))
        .collect())
}

/// The users query's partial evaluation predicates (`applyAuthorizationFilters(USERS)`), applied ahead of paging.
pub(crate) async fn partially_evaluated(
    p: &Permissions<'_>,
    users: Vec<Candidate>,
) -> Result<Vec<Candidate>, String> {
    let Some(filter) = p.users_filter() else {
        return Ok(users);
    };
    let groups = crate::stack::debug_boxed(|| memberships(p.target())).await?;
    Ok(users
        .into_iter()
        .filter(|u| filter.allows(&u.id, groups.get(&u.id).map_or(&[][..], Vec::as_slice)))
        .collect())
}

async fn candidates(realm_id: &str) -> Result<Vec<Candidate>, String> {
    let rows = store::backend()
        .select("user_entity", &[("realm_id", json!(realm_id))])
        .await?;
    let opt = |v: &Value| v.as_str().map(str::to_owned);
    Ok(rows
        .iter()
        .map(|r| Candidate {
            id: r.str("id").to_owned(),
            username: r.str("username").to_owned(),
            email: opt(r.get("email")),
            first_name: opt(r.get("first_name")),
            last_name: opt(r.get("last_name")),
            enabled: r.get("enabled").as_bool().unwrap_or(false),
            email_verified: r.get("email_verified").as_bool().unwrap_or(false),
            service_account: r.get("service_account_client_link").as_str().is_some(),
        })
        .collect())
}

/// SQL `LIKE` with `%` wildcards and backslash escapes, over an already lower-cased value.
fn like(value: &str, pattern: &str) -> bool {
    #[derive(Debug)]
    enum Tok {
        Any,
        Ch(char),
    }
    let mut toks = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    toks.push(Tok::Ch(n));
                }
            }
            '%' => toks.push(Tok::Any),
            '_' => toks.push(Tok::Ch('\u{0}')), // unescaped `_` matches one character
            c => toks.push(Tok::Ch(c)),
        }
    }
    let v: Vec<char> = value.chars().collect();
    fn m(v: &[char], t: &[Tok]) -> bool {
        match t.first() {
            None => v.is_empty(),
            Some(Tok::Any) => (0..=v.len()).any(|i| m(&v[i..], &t[1..])),
            Some(Tok::Ch('\u{0}')) => !v.is_empty() && m(&v[1..], &t[1..]),
            Some(Tok::Ch(c)) => v.first() == Some(c) && m(&v[1..], &t[1..]),
        }
    }
    m(&v, &toks)
}

/// `getSearchOptionPredicate` for one token of `search`.
fn search_token(c: &Candidate, token: &str) -> bool {
    let value = token.to_lowercase();
    let fields = [
        Some(c.username.clone()),
        c.email.clone(),
        c.first_name.as_ref().map(|s| s.to_lowercase()),
        c.last_name.as_ref().map(|s| s.to_lowercase()),
    ];
    let chars: Vec<char> = value.chars().collect();
    if chars.len() >= 2 && chars[0] == '"' && chars[chars.len() - 1] == '"' {
        let exact: String = chars[1..chars.len() - 1].iter().collect();
        return fields.iter().flatten().any(|f| *f == exact);
    }
    let mut pattern = value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
        .replace('*', "%");
    if !pattern.ends_with('%') {
        pattern.push('%');
    }
    fields.iter().flatten().any(|f| like(f, &pattern))
}

/// `SearchQueryUtils.getFields`.
pub(crate) fn query_fields(query: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = query.trim().chars().collect();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    let read = |i: &mut usize, stop_at_colon: bool| -> String {
        let mut in_quotes = false;
        let mut internal = false;
        let mut s = String::new();
        while *i < chars.len() && !(stop_at_colon && chars[*i] == ':') {
            let c = chars[*i];
            if c == '\\' {
                if chars.get(*i + 1) == Some(&'"') {
                    *i += 1;
                } else if chars.get(*i + 1) == Some(&'\\') {
                    *i += 2;
                    continue;
                }
            } else if c == '"' {
                if !in_quotes && !s.is_empty() {
                    internal = true;
                } else if internal {
                    internal = false;
                } else {
                    in_quotes = !in_quotes;
                    *i += 1;
                    continue;
                }
            } else if c == ' ' && !in_quotes {
                break;
            }
            s.push(chars[*i]);
            *i += 1;
        }
        s
    };
    while i < chars.len() {
        let name = read(&mut i, true);
        if i == chars.len() || chars[i] == ' ' {
            i += 1;
            continue;
        }
        i += 1;
        let value = read(&mut i, false);
        out.retain(|(k, _)| *k != name);
        out.push((name, value));
        i += 1;
    }
    out
}

/// The JPA predicates of `searchForUserStream` / `getUsersCount` over the realm's users.
pub(crate) async fn search(
    target: &Realm,
    params: &[(String, String)],
) -> Result<Vec<Candidate>, String> {
    // `UserModel.EXACT` / `INCLUDE_SERVICE_ACCOUNT` are map keys in Keycloak, so a `q` term can carry them too;
    // the last one wins as in the `HashMap`.
    let params: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| {
            let k = match k.as_str() {
                "keycloak.session.realm.users.query.exact" => "exact",
                "keycloak.session.realm.users.query.include_service_account" => {
                    "includeServiceAccount"
                }
                other => other,
            };
            (k.to_owned(), v.clone())
        })
        .collect();
    let params = params.as_slice();
    let get = |k: &str| {
        params
            .iter()
            .rev()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    };
    let exact = get("exact").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let include_service_accounts =
        get("includeServiceAccount").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let mut users = crate::stack::debug_boxed(|| candidates(&target.id)).await?;
    let mut attribute_filters: Vec<(String, String)> = Vec::new();
    // `root.join("federatedIdentities")`: one join, so every identity provider predicate holds on the same link.
    let mut idp_filters: Vec<(&'static str, String)> = Vec::new();
    for (key, value) in params {
        match key.as_str() {
            "keycloak.session.realm.users.query.search" => {
                for token in value.split_whitespace() {
                    users.retain(|c| search_token(c, token));
                }
            }
            "firstName" | "lastName" => {
                let v = value.to_lowercase();
                users.retain(|c| {
                    let f = if key == "firstName" {
                        &c.first_name
                    } else {
                        &c.last_name
                    };
                    f.as_ref().is_some_and(|f| {
                        let f = f.to_lowercase();
                        if exact { f == v } else { f.contains(&v) }
                    })
                });
            }
            "username" | "email" => {
                let v = value.to_lowercase();
                users.retain(|c| {
                    let f = if key == "username" {
                        Some(&c.username)
                    } else {
                        c.email.as_ref()
                    };
                    f.is_some_and(|f| if exact { *f == v } else { f.contains(&v) })
                });
            }
            "emailVerified" => {
                let b = value.eq_ignore_ascii_case("true");
                users.retain(|c| c.email_verified == b);
            }
            "enabled" => {
                let b = value.eq_ignore_ascii_case("true");
                users.retain(|c| c.enabled == b);
            }
            "keycloak.session.realm.users.query.idp_alias"
            | "keycloak.session.realm.users.query.idp_user_id" => {
                let column = if key.ends_with("idp_alias") {
                    "identity_provider"
                } else {
                    "federated_user_id"
                };
                idp_filters.push((column, value.clone()));
            }
            "exact" | "includeServiceAccount" => {}
            _ => attribute_filters.push((key.clone(), value.clone())),
        }
    }
    if !include_service_accounts {
        users.retain(|c| !c.service_account);
    }
    if !idp_filters.is_empty() {
        let rows = store::backend()
            .select("federated_identity", &[("realm_id", json!(target.id))])
            .await?;
        let linked: std::collections::HashSet<String> = rows
            .iter()
            .filter(|r| {
                idp_filters
                    .iter()
                    .all(|(column, want)| r.get(column).as_str() == Some(want.as_str()))
            })
            .map(|r| r.str("user_id").to_owned())
            .collect();
        users.retain(|c| linked.contains(&c.id));
    }
    if !attribute_filters.is_empty() {
        let attr_exact = get("exact").is_none_or(|v| v.eq_ignore_ascii_case("true"));
        let mut kept = Vec::new();
        for c in users {
            let rows = store::backend()
                .select("user_attribute", &[("user_id", json!(c.id))])
                .await?;
            let values: Vec<(String, String)> = rows
                .iter()
                .map(|r| {
                    let v = r
                        .opt("value")
                        .or(r.value("long_value").as_str())
                        .unwrap_or_default()
                        .to_owned();
                    (r.str("name").to_owned(), v)
                })
                .collect();
            let ok = attribute_filters.iter().all(|(k, want)| {
                let want = want.to_lowercase();
                values.iter().any(|(n, v)| {
                    let v = v.to_lowercase();
                    n == k
                        && if attr_exact || want.chars().count() > 255 {
                            v == want
                        } else {
                            v.contains(&want)
                        }
                })
            });
            if ok {
                kept.push(c);
            }
        }
        users = kept;
    }
    crate::stack::debug_boxed(|| {
        crate::storage::collation::sort_by_key(&mut users, |c| c.username.as_str())
    })
    .await?;
    Ok(users)
}

/// The `ldap` components' entries that are not local yet, imported; without import, served, appended to
/// `out` and kept in `loaded`; `before` users precede them.
async fn ldap_listed(
    target: &Realm,
    params: &[(String, String)],
    before: usize,
    needed: Option<usize>,
    cover: Option<usize>,
    loaded: &mut HashMap<String, User>,
    out: &mut Vec<custom_storage::Listed>,
) -> Result<(), String> {
    for found in
        crate::stack::debug_boxed(|| crate::ldap::searched(target, params, before, needed, cover))
            .await?
    {
        let user = match found {
            crate::ldap::Found::Local(id) => {
                crate::stack::debug_boxed(|| users::imported_uncached(&id)).await?
            }
            // Listed as the search served it: `toRepresentation` asks the directory for nothing more.
            crate::ldap::Found::Federated(u) => {
                loaded.insert(u.id.clone(), (*u).clone());
                Some(*u)
            }
        };
        if let Some(u) = user {
            out.push(custom_storage::Listed {
                id: u.id,
                username: u.username,
                email: u.email,
                first_name: u.first_name,
                last_name: u.last_name,
                enabled: u.enabled,
                email_verified: u.email_verified,
            });
        }
    }
    Ok(())
}

/// A search's users and those of them already loaded and validated, by id.
type Searched = (Vec<Candidate>, HashMap<String, User>);

/// `getUserById` and `UserStorageManager.importValidation` over it, as a local search runs them on each user it
/// streams. A user of an `ldap` component is validated once more, from its rows, when the user cache does not hold
/// it ([`crate::ldap::session::uncached`]), and when this read cached it with a failed validation: the
/// cached user loads its attributes from the storage on first use, which validates again. `None` when a validation
/// removed the user.
async fn searched_by_id(realm_id: &str, id: &str) -> Result<Option<User>, String> {
    validated_by_id(realm_id, id, true).await
}

/// [`searched_by_id`] when `streamed`; without it, the by-id read of the user resource, where no stream validates an
/// uncached user again and only the cached user's lazy attribute load does.
async fn validated_by_id(realm_id: &str, id: &str, streamed: bool) -> Result<Option<User>, String> {
    let held = crate::ldap::session::holds(id);
    let Some(loaded) = crate::stack::debug_boxed(|| users::by_id_in(realm_id, id)).await? else {
        return Ok(None);
    };
    let again = crate::realm::realm_by_id(&loaded.realm_id).is_some_and(|realm| {
        loaded
            .federation_link
            .as_deref()
            .and_then(|l| crate::ldap::provider(&realm, l))
            .is_some_and(|p| {
                if crate::ldap::session::uncached(&p, id) {
                    streamed
                } else {
                    !held && crate::ldap::session::failed(id).is_some()
                }
            })
    });
    if !again {
        return Ok(Some(loaded));
    }
    match crate::stack::debug_boxed(|| users::local_by_id(id)).await? {
        Some(stored) => crate::stack::debug_boxed(|| users::validate_user(stored)).await,
        None => Ok(None),
    }
}

/// `JpaUserProvider.searchForUserStream` streams each local user of the page through `getUserById` and validation
/// before any storage provider is queried ([`searched_by_id`]): those at `page` are loaded into `loaded`, and
/// those a validation removed leave `found`.
async fn validate_local(
    target: &Realm,
    found: &mut Vec<Candidate>,
    page: std::ops::Range<usize>,
    loaded: &mut HashMap<String, User>,
) -> Result<(), String> {
    let end = page.end.min(found.len());
    let mut at = page.start.min(end);
    for _ in at..end {
        let id = &found[at].id;
        match crate::stack::debug_boxed(|| searched_by_id(&target.id, id)).await? {
            Some(u) => {
                loaded.insert(u.id.clone(), u);
                at += 1;
            }
            None => {
                found.remove(at);
            }
        }
    }
    Ok(())
}

/// `UserStorageManager.searchForUserStream`: the local users ([`search`]), then those of the realm's
/// `user-password-map-arq` components (`custom_storage::listed`, which imports with `importEnabled`). `needed` is
/// the page's end (`first + max`): the `ldap` components are not asked once the users before them fill it. With an
/// `ldap` component the local users of the page (`skip` on, up to `needed`) are validated first
/// ([`validate_local`]).
async fn search_with_storage(
    target: &Realm,
    params: &[(String, String)],
    skip: usize,
    needed: Option<usize>,
    cover: Option<usize>,
) -> Result<Searched, String> {
    let mut users = crate::stack::debug_boxed(|| search(target, params)).await?;
    // The storage providers in component priority order (`UserStorageManager.getEnabledStorageProviders`): the custom components each, the `ldap` ones as one block at their lowest priority, after the custom
    // ones on a tie (the order `registrar` uses). Boundary: `ldap` components interleaved with custom ones of
    // priorities between theirs are listed together.
    let ldap_priority = crate::ldap::providers(target)
        .iter()
        .map(|p| {
            crate::realm::keys::get(&p.component.config, "priority")
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(0)
        })
        .min();
    let mut loaded = HashMap::new();
    if ldap_priority.is_some() {
        let page = skip..needed.unwrap_or(usize::MAX);
        crate::stack::debug_boxed(|| validate_local(target, &mut users, page, &mut loaded)).await?;
    }
    let blocks =
        crate::stack::debug_boxed(|| custom_storage::listed_by_component(&target.id, params))
            .await?;
    let mut storage_users: Vec<custom_storage::Listed> = Vec::new();
    let mut ldap_done = ldap_priority.is_none();
    for (priority, listed) in blocks {
        if !ldap_done && ldap_priority.is_some_and(|l| l < priority) {
            ldap_done = true;
            crate::stack::debug_boxed(|| {
                ldap_listed(
                    target,
                    params,
                    users.len() + storage_users.len(),
                    needed,
                    cover,
                    &mut loaded,
                    &mut storage_users,
                )
            })
            .await?;
        }
        storage_users.extend(listed);
    }
    if !ldap_done {
        crate::stack::debug_boxed(|| {
            ldap_listed(
                target,
                params,
                users.len() + storage_users.len(),
                needed,
                cover,
                &mut loaded,
                &mut storage_users,
            )
        })
        .await?;
    }
    for u in storage_users {
        users.push(Candidate {
            id: u.id,
            username: u.username,
            email: u.email,
            first_name: u.first_name,
            last_name: u.last_name,
            enabled: u.enabled,
            email_verified: u.email_verified,
            service_account: false,
        });
    }
    Ok((users, loaded))
}

/// `UsersResource.getUsers` / `getUsersCount`: which search branch the parameters select.
pub(crate) fn search_params(request: &Request, with_exact: bool) -> Option<Vec<(String, String)>> {
    let mut params: Vec<(String, String)> = Vec::new();
    if let Some(search) = query_param(request, "search") {
        params.push((
            "keycloak.session.realm.users.query.search".into(),
            search.trim().into(),
        ));
        for (q, k) in [("enabled", "enabled"), ("emailVerified", "emailVerified")] {
            if let Some(b) = bool_param(request, q) {
                params.push((k.into(), b.to_string()));
            }
        }
        params.push(("includeServiceAccount".into(), "false".into()));
        return Some(params);
    }
    let fields = [
        ("lastName", "lastName"),
        ("firstName", "firstName"),
        ("email", "email"),
        ("username", "username"),
    ];
    let mut any = false;
    for (q, k) in fields {
        if let Some(v) = query_param(request, q) {
            params.push((k.into(), v));
            any = true;
        }
    }
    if let Some(b) = bool_param(request, "emailVerified") {
        params.push(("emailVerified".into(), b.to_string()));
        any = true;
    }
    for (q, k) in [
        ("idpAlias", "keycloak.session.realm.users.query.idp_alias"),
        (
            "idpUserId",
            "keycloak.session.realm.users.query.idp_user_id",
        ),
    ] {
        if let Some(v) = query_param(request, q) {
            if with_exact {
                params.push((k.into(), v));
                any = true;
            } else {
                params.push((k.into(), v));
            }
        }
    }
    if let Some(b) = bool_param(request, "enabled") {
        params.push(("enabled".into(), b.to_string()));
        any = true;
    }
    if with_exact && let Some(b) = bool_param(request, "exact") {
        params.push(("exact".into(), b.to_string()));
        any = true;
    }
    if !with_exact && let Some(b) = bool_param(request, "exact") {
        params.push(("exact".into(), b.to_string()));
    }
    let q = query_param(request, "q")
        .map(|q| query_fields(&q))
        .unwrap_or_default();
    if !q.is_empty() {
        any = true;
    }
    for (k, v) in q {
        params.retain(|(n, _)| *n != k);
        params.push((k, v));
    }
    if any {
        params.push(("includeServiceAccount".into(), "true".into()));
        Some(params)
    } else {
        None
    }
}

/// `GET users`.
async fn list(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_query_users()) {
        return r;
    }
    let first = first.unwrap_or(-1);
    let max = max.unwrap_or(100);
    let brief = bool_param(request, "briefRepresentation").unwrap_or(false);
    // `searchForUser` with v1: the groups whose members the admin may view restrict the query
    // (`session.setAttribute(UserModel.GROUPS, ..)` when there are any), and `toRepresentation` then asks `canView`
    // with `grantIfNoPermission`. The `id:` search does not go through `searchForUser`.
    let by_id = query_param(request, "search").is_some_and(|s| s.starts_with("id:"));
    let v1_groups = if crate::authz::admin_permissions_v1::enabled() && !by_id {
        p.group_ids_with_view_permission()
    } else {
        HashSet::new()
    };
    let mut loaded: HashMap<String, User> = HashMap::new();
    let found: Vec<String> = match query_param(request, "search") {
        Some(s) if s.starts_with("id:") => s["id:".len()..]
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        _ => {
            let params = search_params(request, true)
                .unwrap_or_else(|| vec![("includeServiceAccount".into(), "false".into())]);
            // `queryProviders`' `currentMax`: the end of the page `paginateQuery` asks for, none without a `max`.
            let needed = match (first, max) {
                (f, m) if f >= 0 => Some(f as usize + if m < 0 { 100 } else { m as usize }),
                (_, m) if m >= 0 => Some(m as usize),
                _ => None,
            };
            let skip = usize::try_from(first).unwrap_or(0);
            let cover = usize::try_from(max)
                .map(|m| skip + m)
                .ok()
                .or((first > 0).then_some(skip));
            match crate::stack::debug_boxed(|| {
                search_with_storage(target, &params, skip, needed, cover)
            })
            .await
            {
                Ok((users, validated)) => {
                    loaded = validated;
                    let users =
                        match crate::stack::debug_boxed(|| partially_evaluated(&p, users)).await {
                            Ok(u) => u,
                            Err(e) => return server_error(&e),
                        };
                    let users = if v1_groups.is_empty() {
                        users
                    } else {
                        match crate::stack::debug_boxed(|| v1_group_members(users, &v1_groups))
                            .await
                        {
                            Ok(u) => u,
                            Err(e) => return server_error(&e),
                        }
                    };
                    // `paginateQuery`: an offset caps `max` at 100 when it is negative.
                    let max = if first >= 0 && max < 0 { 100 } else { max };
                    let take = if max >= 0 { max as usize } else { usize::MAX };
                    users
                        .into_iter()
                        .skip(skip)
                        .take(take)
                        .map(|c| c.id)
                        .collect()
                }
                // An importing `user-password-map-arq` component re-imports a name the realm already holds.
                // A paged `ldap` search threw while Jackson wrote the stream: a `JsonMappingException`, which
                // `KeycloakErrorHandler` answers as an unparsable body.
                Err(e) if e == crate::ldap::PAGED_SEARCH_FAILED => {
                    return error(
                        Some(target),
                        400,
                        r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
                    );
                }
                Err(e) if e == custom_storage::DUPLICATE => {
                    return super::error(
                        Some(target),
                        400,
                        r#"{"error":"conflict","error_description":"Cannot parse the JSON"}"#,
                    );
                }
                Err(e) => return server_error(&e),
            }
        }
    };
    // `toRepresentation`: without admin permissions, the type-level `canView`; with them, the `id:` search's
    // per-user `canView` (the query's predicates filter the rest).
    let fgap = admin_permissions_enabled(target);
    // `UserStorageManager.decorateUserProfile`'s provider lookups, once for the listing.
    let mut storage: Option<Vec<(String, String)>> = None;
    let mut disabled: Option<Vec<String>> = None;
    let mut items = Vec::new();
    for id in found {
        let by_id_read = match loaded.remove(&id) {
            Some(u) => Ok(Some(u)),
            None => crate::stack::debug_boxed(|| users::by_id_in(&target.id, &id)).await,
        };
        let mut user = match by_id_read {
            // `importValidation` of the query's users (`users::by_id_in` validates): a removed one drops out of the page.
            Ok(Some(u)) => u,
            Ok(_) => continue,
            Err(e) => return server_error(&e),
        };
        let visible = if fgap {
            !by_id || p.can_view_user(&user)
        } else {
            p.can_view_user_listing(&user, !v1_groups.is_empty())
        };
        if !visible {
            continue;
        }
        let kind = if brief { Kind::Brief } else { Kind::Listed };
        if user.federation_link.is_some() && storage.is_none() {
            match crate::stack::debug_boxed(|| super::components::enabled_user_storage(target))
                .await
            {
                Ok(s) => storage = Some(s),
                Err(e) => return server_error(&e),
            }
            match crate::stack::debug_boxed(|| super::components::disabled_user_storage(target))
                .await
            {
                Ok(d) => disabled = Some(d),
                Err(e) => return server_error(&e),
            }
        }
        // `ReadOnlyUserModelDelegate(user, false)`.
        if let (Some(link), Some(d)) = (user.federation_link.as_deref(), disabled.as_deref())
            && d.iter().any(|id| id == link)
        {
            user.enabled = false;
        }
        // A managed member of a disabled organization (`isReadOnlyOrganizationMember`).
        match crate::stack::debug_boxed(|| {
            crate::oidc::organization::read_only_member(target, &user)
        })
        .await
        {
            Ok(true) => user.enabled = false,
            Ok(false) => {}
            Err(e) => return server_error(&e),
        }
        let provider = storage.as_deref().and_then(|s| storage_of(s, &user));
        let profile = match Profile::decorated(target, &user, own_attributes(&user), provider) {
            Ok(profile) => profile,
            // The exception surfaces while Jackson writes the listing's stream: a `JsonMappingException`,
            // which `KeycloakErrorHandler` answers as an unparsable body, without a log line.
            Err(_) => {
                return error(
                    Some(target),
                    400,
                    r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
                );
            }
        };
        items.push(representation_with(&p, &user, kind, true, None, &profile));
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `GET users/count`.
async fn count(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_query_users()) {
        return r;
    }
    if let Some(s) = query_param(request, "search")
        && let Some(id) = s.strip_prefix("id:")
    {
        let found = match crate::stack::debug_boxed(|| users::by_id_in(&target.id, id.trim())).await
        {
            Ok(u) => u.is_some_and(|u| p.can_view_user(&u)),
            Err(e) => return server_error(&e),
        };
        return entity(Some(target), if found { "1" } else { "0" }.into());
    }
    let params = search_params(request, false)
        .unwrap_or_else(|| vec![("includeServiceAccount".into(), "false".into())]);
    // v1: an admin who may not view all users counts only the members of the groups whose members it may view
    // (`getUsersCount(realm, params, groupIds)`: 0 without any).
    let v1_groups = if crate::authz::admin_permissions_v1::enabled() && !p.can_view_users() {
        let groups = p.group_ids_with_view_permission();
        if groups.is_empty() {
            return entity(Some(target), "0".into());
        }
        Some(groups)
    } else {
        None
    };
    let users = match crate::stack::debug_boxed(|| search(target, &params)).await {
        Ok(users) => crate::stack::debug_boxed(|| partially_evaluated(&p, users)).await,
        Err(e) => Err(e),
    };
    let restricted = v1_groups.is_some();
    let users = match (users, v1_groups) {
        (Ok(users), Some(groups)) => {
            crate::stack::debug_boxed(|| v1_group_members(users, &groups)).await
        }
        (users, None) => users,
        (Err(e), _) => Err(e),
    };
    // `getTotalUserCountWithGracefulDegradation`: the enabled `user-password-map-arq` components' counts added (the
    // group-restricted count asks them for members of the groups: none).
    let storage = if restricted {
        Ok(0)
    } else {
        crate::stack::debug_boxed(|| custom_storage::counted(&target.id, &params)).await
    };
    match (users, storage) {
        (Ok(users), Ok(n)) => entity(Some(target), (users.len() + n).to_string()),
        (Err(e), _) | (_, Err(e)) => server_error(&e),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// One user
// ---------------------------------------------------------------------------------------------------------------

async fn get(request: &Request, auth: &AdminAuth, target: &Realm, user: &User) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    // The credential types of a user of a failing provider ask the provider: `FORCED FAILURE` escapes.
    if let Some(link) = user.federation_link.as_deref()
        && custom_storage::failable_fails_on_read(target, link)
    {
        return server_error(custom_storage::FORCED_FAILURE);
    }
    // `@QueryParam boolean`: `Boolean.parseBoolean`.
    let metadata = bool_param(request, "userProfileMetadata").unwrap_or(false);
    // `realm.isIdentityFederationEnabled()`: the realm has an identity provider.
    let links = if target.identity_providers.is_empty() {
        None
    } else {
        match crate::stack::debug_boxed(|| federated_identities::listed(target, &user.id)).await {
            Ok(links) => {
                let items: Vec<String> =
                    links.iter().map(federated_identities::Link::json).collect();
                Some(format!("[{}]", items.join(",")))
            }
            Err(e) => return server_error(&e),
        }
    };
    let profile =
        match crate::stack::debug_boxed(|| decorated_profile(target, user, own_attributes(user)))
            .await
        {
            Ok(profile) => profile,
            Err(e) => return server_error(&e),
        };
    entity(
        Some(target),
        representation_with(&p, user, Kind::Single, metadata, links, &profile),
    )
}

/// The admin API's answer for profile validation errors (`UserResource.validateUserProfile`).
fn validation_response(target: &Realm, errors: &[ValidationError]) -> Response {
    // A `ModelDuplicateException` escapes validation: `ErrorResponse.exists`.
    if errors.iter().any(|e| e.message == up::MODEL_DUPLICATE) {
        return error_message_in(Some(target), 409, "User exists with same username or email");
    }
    // `ValidationException.getErrors()` walks a `HashMap` keyed by message: these three keys come in this order
    // (buckets 6, 11, 13 of 16; 38, 43, 61 of 64), so a duplicate email is reported before a duplicate username
    // (oracle-verified, scenario `dummy_federation_storage` step 5).
    for (message, status, text) in [
        ("missingUsernameMessage", 400, "User name is missing"),
        ("emailExistsMessage", 409, "User exists with same email"),
        (
            "usernameExistsMessage",
            409,
            "User exists with same username",
        ),
    ] {
        if errors.iter().any(|e| e.message == message) {
            return error_message_in(Some(target), status, text);
        }
    }
    let item = |e: &ValidationError| {
        // Texts of the configuration (a validator's message, its parameters) may hold lone surrogates: Jackson's
        // escape.
        let params: Vec<String> = e.params.iter().map(up::json_text).collect();
        format!(
            r#"{{"field":{},"errorMessage":{},"params":[{}]}}"#,
            up::json_string(&e.attribute),
            up::json_string(&e.message),
            params.join(",")
        )
    };
    let body = if errors.len() == 1 {
        item(&errors[0])
    } else {
        let items: Vec<String> = errors.iter().map(item).collect();
        format!(r#"{{"errors":[{}]}}"#, items.join(","))
    };
    error(Some(target), 400, body)
}

/// The username and email values of `profile`: what its duplicate validators look up.
fn profile_names(profile: &Profile) -> Vec<String> {
    let mut names = profile.get(up::USERNAME).to_vec();
    names.extend_from_slice(profile.get(up::EMAIL));
    names
}

/// The duplicate validators' lookups for one profile: the users holding the profile's username or email (as a
/// username or as an email, the two columns `up-duplicate-username` and `up-duplicate-email` read), through the
/// realm/username and realm/email lookups `getUserByUsername`/`getUserByEmail` make, not a read of every user of the
/// realm. `names` are the profile's username and email values.
async fn lookup(target: &Realm, names: &[String]) -> Result<Lookup, String> {
    // `KerberosFederationProvider.getUserByUsername` asks the KDC (`isUserAvailable`); keyclaw has no Kerberos
    // client, so it answers as Keycloak does without a reachable KDC (`checkKerberosServerAvailable`).
    // `getUserByEmail` answers null without asking.
    let kerberos = crate::stack::debug_boxed(|| super::components::enabled_user_storage(target))
        .await?
        .iter()
        .any(|(_, factory)| factory == "kerberos");
    let mut l = Lookup {
        by_username: HashMap::new(),
        by_email: HashMap::new(),
        user_storage_failure: kerberos.then(|| "Kerberos unreachable".to_owned()),
        thrown: Default::default(),
        organization: None,
    };
    let mut seen: HashSet<String> = HashSet::new();
    for name in names {
        let name = name.to_lowercase();
        if !seen.insert(name.clone()) {
            continue;
        }
        for column in ["username", "email"] {
            let rows = store::backend()
                .select(
                    "user_entity",
                    &[("realm_id", json!(target.id)), (column, json!(name))],
                )
                .await?;
            for r in rows.iter() {
                let id = r.str("id").to_owned();
                // The keys are lower-cased as `Lookup::of_users` keys them.
                l.by_username
                    .insert(r.str("username").to_lowercase(), id.clone());
                if let Some(e) = r.opt("email") {
                    let ids = l.by_email.entry(e.to_lowercase()).or_default();
                    // A row met through both columns is one user.
                    if !ids.contains(&id) {
                        ids.push(id);
                    }
                }
            }
        }
    }
    // An enabled `dummy` component answers the names its factory's map holds past the local users,
    // whatever became of them (`DummyUserFederationProvider.getUserByUsername`; a gone user is
    // [`dummy_stale_lookup`]'s).
    if crate::stack::debug_boxed(|| custom_storage::enabled_user_storages(&target.id))
        .await?
        .iter()
        .any(|c| c.provider_id == custom_storage::DUMMY)
    {
        for (name, id) in custom_storage::dummy_entries() {
            if crate::stack::debug_boxed(|| crate::users::by_id(&id))
                .await?
                .is_some()
            {
                l.by_username.entry(name.to_lowercase()).or_insert(id);
            }
        }
    }
    Ok(l)
}

/// The failure of `getUserByUsername(name)` when the local store lacks the name and an enabled `dummy` component's map
/// holds it for a user gone from the store ([`custom_storage::dummy_stale`]).
async fn dummy_stale_lookup(target: &Realm, name: &str) -> Result<Option<String>, String> {
    if !crate::stack::debug_boxed(|| custom_storage::enabled_user_storages(&target.id))
        .await?
        .iter()
        .any(|c| c.provider_id == custom_storage::DUMMY)
    {
        return Ok(None);
    }
    let Some(id) = custom_storage::dummy_get(name) else {
        return Ok(None);
    };
    let local = store::backend()
        .select(
            "user_entity",
            &[
                ("realm_id", json!(target.id)),
                ("username", json!(name.to_lowercase())),
            ],
        )
        .await?;
    if !local.is_empty()
        || crate::stack::debug_boxed(|| crate::users::by_id(&id))
            .await?
            .is_some()
    {
        return Ok(None);
    }
    Ok(Some(custom_storage::dummy_stale(&id)))
}

/// What a request changes on one user, applied to a copy of its stored state; the writes are the difference.
#[derive(Clone)]
struct State {
    username: String,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    enabled: bool,
    email_verified: bool,
    created_timestamp: Option<i64>,
    federation_link: Option<String>,
    /// Non-root attributes, (name, value) in row order.
    attributes: Vec<(String, String)>,
    /// Names whose rows are rewritten (`setAttribute` deletes and inserts).
    rewritten: Vec<String>,
    required_actions: Vec<String>,
    /// What the first `UserModel` setter call wrote (`ReadOnlyUserModelDelegate`'s detail): a read-only user
    /// refuses it, whether or not the value changes.
    touched: Option<String>,
}

impl State {
    fn of(user: &User) -> State {
        State {
            username: user.username.clone(),
            email: user.email.clone(),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            enabled: user.enabled,
            email_verified: user.email_verified,
            created_timestamp: user.created_timestamp,
            federation_link: user.federation_link.clone(),
            attributes: user.attributes.clone(),
            rewritten: Vec::new(),
            required_actions: user.required_actions.clone(),
            touched: None,
        }
    }

    /// Records a setter call for [`State::touched`].
    fn touch(&mut self, detail: impl FnOnce() -> String) {
        if self.touched.is_none() {
            self.touched = Some(detail());
        }
    }

    fn values(&self, name: &str) -> Vec<String> {
        match name {
            up::USERNAME => vec![self.username.clone()],
            up::EMAIL => self.email.iter().cloned().collect(),
            up::FIRST_NAME => self.first_name.iter().cloned().collect(),
            up::LAST_NAME => self.last_name.iter().cloned().collect(),
            _ => self
                .attributes
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
                .collect(),
        }
    }

    /// `UserModel.setAttribute(name, values)`.
    fn set_attribute(&mut self, name: &str, values: Vec<String>) {
        self.touch(|| format!("attribute({name})"));
        let first = values.first().cloned();
        match name {
            up::FIRST_NAME => self.first_name = first,
            up::LAST_NAME => self.last_name = first,
            up::EMAIL => {
                self.email = first
                    .filter(|e| !e.trim().is_empty())
                    .map(|e| up::java_lower(&e))
            }
            up::USERNAME => self.username = up::java_lower(&first.unwrap_or_default()),
            _ => {
                let mut old: Vec<String> = self.values(name);
                let mut new = values.clone();
                old.sort();
                old.dedup();
                new.sort();
                new.dedup();
                if old == new {
                    return;
                }
                self.attributes.retain(|(n, _)| n != name);
                for v in values {
                    self.attributes.push((name.to_owned(), v));
                }
                if !self.rewritten.iter().any(|n| n == name) {
                    self.rewritten.push(name.to_owned());
                }
            }
        }
    }

    /// `UserModel.removeAttribute(name)`.
    fn remove_attribute(&mut self, name: &str) {
        self.touch(|| format!("attribute({name})"));
        if self.attributes.iter().any(|(n, _)| n == name) {
            self.attributes.retain(|(n, _)| n != name);
            if !self.rewritten.iter().any(|n| n == name) {
                self.rewritten.push(name.to_owned());
            }
            return;
        }
        match name {
            up::FIRST_NAME => self.first_name = None,
            up::LAST_NAME => self.last_name = None,
            up::EMAIL => self.email = None,
            _ => {}
        }
    }

    fn add_required_action(&mut self, action: &str) {
        self.touch(|| format!("required action {action}"));
        if !self.required_actions.iter().any(|a| a == action) {
            self.required_actions.push(action.to_owned());
        }
    }

    fn remove_required_action(&mut self, action: &str) {
        self.touch(|| format!("required action {action}"));
        self.required_actions.retain(|a| a != action);
    }
}

/// `user_attribute` row values for one attribute value: model code (M5), kept under its former name.
pub(crate) use crate::users::attribute_row;

/// `JpaUserProvider.addUser` and the entity's columns.
fn user_entity_row(id: &str, realm: &Realm, s: &State) -> Vec<(&'static str, Value)> {
    vec![
        ("id", json!(id)),
        ("email", s.email.clone().map_or(Value::Null, Value::String)),
        ("email_constraint", json!(email_constraint(realm, &s.email))),
        ("email_verified", json!(s.email_verified)),
        ("enabled", json!(s.enabled)),
        (
            "federation_link",
            s.federation_link.clone().map_or(Value::Null, Value::String),
        ),
        (
            "first_name",
            s.first_name.clone().map_or(Value::Null, Value::String),
        ),
        (
            "last_name",
            s.last_name.clone().map_or(Value::Null, Value::String),
        ),
        ("realm_id", json!(realm.id)),
        ("username", json!(s.username)),
        (
            "created_timestamp",
            s.created_timestamp.map_or(Value::Null, Value::from),
        ),
        ("service_account_client_link", Value::Null),
        ("not_before", json!(0)),
    ]
}

/// `UserEntity.setEmail(email, allowDuplicate)`: the email when duplicates are refused, a fresh id otherwise.
fn email_constraint(realm: &Realm, email: &Option<String>) -> String {
    match email {
        Some(e) if !realm.column_bool("duplicate_emails_allowed") => e.clone(),
        _ => crate::crypto::uuid_v4(),
    }
}

/// `state` without the attributes a binary `user-attribute-ldap-mapper` of its `ldap` link maps: they are written to
/// the directory only (`UserAttributeLDAPStorageMapper.proxy`), never to the database.
fn without_binary(realm: &Realm, state: &State) -> State {
    let mut state = state.clone();
    if let Some(link) = state.federation_link.clone() {
        state
            .attributes
            .retain(|(n, _)| !crate::ldap::is_binary_model_attribute(realm, &link, n));
    }
    state
}

/// The writes that turn `before` (absent for a new user) into `after`.
fn state_writes(user_id: &str, realm: &Realm, before: Option<&State>, after: &State) -> Vec<Write> {
    let mut writes = Vec::new();
    let Some(before) = before else {
        writes.push(Write::Insert {
            table: "user_entity",
            values: user_entity_row(user_id, realm, after),
        });
        for (n, v) in &after.attributes {
            writes.push(Write::Insert {
                table: "user_attribute",
                values: attribute_row(user_id, n, v),
            });
        }
        for a in &after.required_actions {
            writes.push(Write::Insert {
                table: "user_required_action",
                values: vec![("user_id", json!(user_id)), ("required_action", json!(a))],
            });
        }
        return writes;
    };
    let mut set: Vec<(&'static str, Value)> = Vec::new();
    let text = |v: &Option<String>| v.clone().map_or(Value::Null, Value::String);
    if before.username != after.username {
        set.push(("username", json!(after.username)));
    }
    if before.email != after.email {
        set.push(("email", text(&after.email)));
        set.push((
            "email_constraint",
            json!(email_constraint(realm, &after.email)),
        ));
    }
    if before.first_name != after.first_name {
        set.push(("first_name", text(&after.first_name)));
    }
    if before.last_name != after.last_name {
        set.push(("last_name", text(&after.last_name)));
    }
    if before.enabled != after.enabled {
        set.push(("enabled", json!(after.enabled)));
    }
    if before.email_verified != after.email_verified {
        set.push(("email_verified", json!(after.email_verified)));
    }
    if before.federation_link != after.federation_link {
        set.push(("federation_link", text(&after.federation_link)));
    }
    if !set.is_empty() {
        writes.push(Write::Update {
            table: "user_entity",
            key: vec![("id", json!(user_id))],
            set,
        });
    }
    for name in &after.rewritten {
        writes.push(Write::Delete {
            table: "user_attribute",
            key: vec![("user_id", json!(user_id)), ("name", json!(name))],
        });
        for (n, v) in after.attributes.iter().filter(|(n, _)| n == name) {
            writes.push(Write::Insert {
                table: "user_attribute",
                values: attribute_row(user_id, n, v),
            });
        }
    }
    for a in &before.required_actions {
        if !after.required_actions.contains(a) {
            writes.push(Write::Delete {
                table: "user_required_action",
                key: vec![("user_id", json!(user_id)), ("required_action", json!(a))],
            });
        }
    }
    for a in &after.required_actions {
        if !before.required_actions.contains(a) {
            writes.push(Write::Insert {
                table: "user_required_action",
                values: vec![("user_id", json!(user_id)), ("required_action", json!(a))],
            });
        }
    }
    writes
}

/// `DefaultUserProfile.updateInternal`: the writable attributes sorted by name onto `state`; with
/// `remove_attributes`, attributes the profile does not hold are removed unless read-only.
fn apply_profile(
    profile: &Profile,
    state: &mut State,
    remove_attributes: bool,
    user_attribute_names: &[String],
) {
    let mut writable = profile.writable();
    writable.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    for (name, values) in writable {
        let current = state.values(&name);
        if current.len() == values.len() && {
            let (mut a, mut b) = (current.clone(), values.clone());
            a.sort();
            b.sort();
            a == b
        } {
            continue;
        }
        if !up::is_root(&name) && !remove_attributes && values.is_empty() {
            continue;
        }
        if values.iter().all(|v| v.trim().is_empty()) {
            state.remove_attribute(&name);
        } else {
            let kept: Vec<String> = values
                .into_iter()
                .filter(|v| !v.trim().is_empty())
                .collect();
            state.set_attribute(&name, kept);
        }
    }
    if remove_attributes {
        let held: Vec<&str> = profile.attributes.iter().map(|(n, _)| n.as_str()).collect();
        for name in user_attribute_names {
            if held.contains(&name.as_str()) || profile.is_read_only(name) {
                continue;
            }
            match name.as_str() {
                up::FIRST_NAME => {
                    state.touch(|| "firstName".to_owned());
                    state.first_name = None
                }
                up::LAST_NAME => {
                    state.touch(|| "lastName".to_owned());
                    state.last_name = None
                }
                up::USERNAME | up::EMAIL => {}
                _ => state.remove_attribute(name),
            }
        }
    }
}

/// `updateUserFromRep`.
fn apply_rep(rep: &UserRep, state: &mut State, update: bool) {
    if let Some(e) = rep.bool("enabled") {
        state.touch(|| "enabled".to_owned());
        state.enabled = e;
    }
    if let Some(v) = rep.bool("emailVerified") {
        state.touch(|| "emailVerified".to_owned());
        state.email_verified = v;
    }
    if !update && let Some(t) = rep.get("createdTimestamp").and_then(jlong) {
        state.created_timestamp = Some(t);
    }
    if let Some(f) = rep.text("federationLink") {
        state.touch(|| "federationLink".to_owned());
        state.federation_link = Some(f);
    }
    if let Some(actions) = rep.strings("requiredActions") {
        for id in REQUIRED_ACTION_IDS {
            if actions.iter().any(|a| a == id) {
                state.add_required_action(id);
            } else if update {
                state.remove_required_action(id);
            }
        }
    }
    for c in rep.credentials() {
        let get = |k: &str| c.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v);
        if get("type").and_then(jtext).as_deref() == Some("password")
            && get("temporary").and_then(jbool) == Some(true)
        {
            state.add_required_action("UPDATE_PASSWORD");
        }
    }
}

/// `PasswordPolicyManagerProvider.validate(realm, user, password)`: the first failing policy's message key and
/// parameter. `stored` are the user's stored credentials (`passwordHistory` and `passwordAge` compare against the
/// password and its `password-history` rows).
pub(crate) fn password_policy_error(
    realm: &Realm,
    username: &str,
    email: Option<&str>,
    stored: &[users::Credential],
    password: &str,
) -> Option<(String, Vec<String>)> {
    let policy = PasswordPolicy::parse(realm.column_str("password_policy"));
    // `PasswordPolicy.policyConfig` is a `HashMap` keyed by policy id; Java's hash order is not reproduced (which of
    // two simultaneously failing policies is reported follows the realm's configured order here).
    let mut terms = up::LinkedMap::new();
    for (name, value) in &policy.terms {
        terms.insert(name.clone(), value.clone());
    }
    let terms = terms.into_vec();
    let chars: Vec<char> = password.chars().collect();
    let len = password.encode_utf16().count() as i64;
    for (name, value) in terms {
        let n = |default: i64| {
            value
                .as_deref()
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(default)
        };
        // `RegexPatternsPasswordPolicyProvider`: `matcher(password).matches()` against the configured pattern
        // (the error carries the pattern).
        if name == "regexPattern"
            && let Some(pattern) = value.as_deref()
            && let Ok(compiled) = java_compat::regex::Pattern::get(pattern, 0)
            && compiled.matches(password).is_ok_and(|m| m.is_none())
        {
            return Some((
                "invalidPasswordRegexPatternMessage".to_owned(),
                vec![pattern.to_owned()],
            ));
        }
        // `BlacklistPasswordPolicyProvider`: the named list, a Bloom filter hit on the lower-cased password.
        if name == "passwordBlacklist"
            && let Some(list) = value.as_deref().map(str::trim).filter(|n| !n.is_empty())
            && let Some(dir) = crate::realm::features::password_blacklists()
            && let Ok(list) = crate::credential::password_blacklist::resolve(
                &dir,
                list,
                crate::realm::features::password_blacklist_fpp(),
            )
            && list.contains(password)
        {
            return Some(("invalidPasswordBlacklistedMessage".to_owned(), Vec::new()));
        }
        let count = |f: &dyn Fn(char) -> bool| chars.iter().filter(|c| f(**c)).count() as i64;
        let failed = match name.as_str() {
            "length" => (len < n(8)).then(|| ("invalidPasswordMinLengthMessage", Some(n(8)))),
            "maxLength" => (len > n(64)).then(|| ("invalidPasswordMaxLengthMessage", Some(n(64)))),
            "digits" => (count(&|c| c.is_numeric()) < n(1))
                .then(|| ("invalidPasswordMinDigitsMessage", Some(n(1)))),
            "lowerCase" => (count(&char::is_lowercase) < n(1))
                .then(|| ("invalidPasswordMinLowerCaseCharsMessage", Some(n(1)))),
            "upperCase" => (count(&char::is_uppercase) < n(1))
                .then(|| ("invalidPasswordMinUpperCaseCharsMessage", Some(n(1)))),
            "specialChars" => (count(&|c| !c.is_alphanumeric()) < n(1))
                .then(|| ("invalidPasswordMinSpecialCharsMessage", Some(n(1)))),
            "notUsername" => password
                .eq_ignore_ascii_case(username)
                .then_some(("invalidPasswordNotUsernameMessage", None)),
            "notContainsUsername" => password
                .to_lowercase()
                .contains(&username.to_lowercase())
                .then_some(("invalidPasswordNotContainsUsernameMessage", None)),
            "notEmail" => email
                .is_some_and(|e| e.eq_ignore_ascii_case(password))
                .then_some(("invalidPasswordNotEmailMessage", None)),
            // `HistoryPasswordPolicyProvider`: the current password, then the `passwordHistory - 1` most recent
            // history rows (by created date, descending).
            "passwordHistory" => {
                let limit = n(3);
                (limit != -1
                    && (reuses_current(stored, password)
                        || (limit > 0
                            && history_by_date_desc(stored)
                                .into_iter()
                                .take((limit - 1) as usize)
                                .any(|c| matches_stored(password, c)))))
                .then(|| ("invalidPasswordHistoryMessage", Some(limit)))
            }
            // `AgePasswordPolicyProvider`: the current password, then history rows created within `passwordAge`
            // days.
            "passwordAge" => {
                let days = n(30);
                let cutoff = crate::clock::current_time_millis() - days * DAY_MILLIS;
                (days != -1
                    && (reuses_current(stored, password)
                        || (days > 0
                            && stored
                                .iter()
                                .filter(|c| c.kind == PASSWORD_HISTORY)
                                .filter(|c| c.created_date.is_some_and(|d| d > cutoff))
                                .any(|c| matches_stored(password, c)))))
                .then(|| ("invalidPasswordGenericMessage", Some(days)))
            }
            _ => None,
        };
        if let Some((key, param)) = failed {
            return Some((
                key.to_owned(),
                param.map(|p| p.to_string()).into_iter().collect(),
            ));
        }
    }
    None
}

/// `PasswordCredentialModel.PASSWORD_HISTORY`.
pub(crate) const PASSWORD_HISTORY: &str = "password-history";

const DAY_MILLIS: i64 = 24 * 60 * 60 * 1000;

/// `PasswordHashProvider.verify` of the stored credential's algorithm (false for an unknown one).
fn matches_stored(password: &str, c: &users::Credential) -> bool {
    crate::credential::StoredPassword::parse(&c.secret_data, &c.credential_data)
        .is_some_and(|s| crate::credential::verify(password, &s))
}

fn reuses_current(stored: &[users::Credential], password: &str) -> bool {
    stored
        .iter()
        .filter(|c| c.kind == "password")
        .any(|c| matches_stored(password, c))
}

/// The `password-history` rows in priority order, stably sorted by `CredentialModel.comparingByStartDateDesc` (a
/// missing date sorts as `Long.MIN_VALUE`).
fn history_by_date_desc(stored: &[users::Credential]) -> Vec<&users::Credential> {
    let mut rows: Vec<&users::Credential> = stored
        .iter()
        .filter(|c| c.kind == PASSWORD_HISTORY)
        .collect();
    rows.sort_by_key(|c| std::cmp::Reverse(c.created_date.unwrap_or(i64::MIN)));
    rows
}

/// The admin messages bundle (`AdminRoot.getMessages`, English) for password policy keys.
fn admin_message(key: &str, params: &[String]) -> String {
    let template = match key {
        "invalidPasswordMinLengthMessage" => "Invalid password: minimum length {0}.",
        "invalidPasswordRegexPatternMessage" => {
            "Invalid password: fails to match regex pattern(s)."
        }
        "invalidPasswordBlacklistedMessage" => "Invalid password: password is blacklisted.",
        "invalidPasswordMaxLengthMessage" => "Invalid password: maximum length {0}.",
        "invalidPasswordMinLowerCaseCharsMessage" => {
            "Invalid password: must contain at least {0} lower case characters."
        }
        "invalidPasswordMinDigitsMessage" => {
            "Invalid password: must contain at least {0} numerical digits."
        }
        "invalidPasswordMinUpperCaseCharsMessage" => {
            "Invalid password: must contain at least {0} upper case characters."
        }
        "invalidPasswordMinSpecialCharsMessage" => {
            "Invalid password: must contain at least {0} special characters."
        }
        "invalidPasswordNotUsernameMessage" => {
            "Invalid password: must not be equal to the username."
        }
        "invalidPasswordNotContainsUsernameMessage" => {
            "Invalid password: Can not contain the username."
        }
        "invalidPasswordNotEmailMessage" => "Invalid password: must not be equal to the email.",
        "invalidPasswordHistoryMessage" => {
            "Invalid password: must not be equal to any of last {0} passwords."
        }
        "invalidPasswordGenericMessage" => {
            "Invalid password: new password does not match password policies."
        }
        other => other,
    };
    let mut out = template.to_owned();
    for (i, p) in params.iter().enumerate() {
        out = out.replace(&format!("{{{i}}}"), p);
    }
    out
}

/// The `ModelException` a failed password policy throws (`PolicyError.getMessage()`, the message key), as the log
/// prints it.
fn model_exception(key: &str) -> String {
    format!("org.keycloak.models.ModelException: {key}")
}

/// `RepresentationToModel.createCredentials`' `PasswordPolicyNotMetException` around the policy's `ModelException`, as
/// the log prints it.
fn policy_not_met_exception(key: &str) -> String {
    format!(
        "org.keycloak.policy.PasswordPolicyNotMetException: {key}\nCaused by: {}",
        model_exception(key)
    )
}

fn policy_response(target: &Realm, key: &str, params: &[String]) -> Response {
    error(
        Some(target),
        400,
        format!(
            r#"{{"error":{},"error_description":{}}}"#,
            json_string(key),
            json_string(&admin_message(key, params))
        ),
    )
}

/// `PasswordCredentialProvider.createCredential` for a new password: the stored password row is updated (the old one
/// kept as history, [`password_history_writes`]), or a new one appended after the user's last credential. `existing`
/// follows the writes.
fn password_writes(
    realm: &Realm,
    user_id: &str,
    existing: &mut Vec<users::Credential>,
    password: &str,
) -> Vec<Write> {
    let policy = PasswordPolicy::parse(realm.column_str("password_policy"));
    let (secret, data) = crate::credential::encode(&policy, password);
    let now = crate::clock::current_time_millis();
    match existing.iter().find(|c| c.kind == "password").cloned() {
        Some(old) => {
            let w = Write::Update {
                table: "credential",
                key: vec![("id", json!(old.id))],
                set: vec![
                    ("created_date", json!(now)),
                    ("user_label", Value::Null),
                    ("type", json!("password")),
                    ("secret_data", json!(secret)),
                    ("credential_data", json!(data)),
                    ("version", json!(old.version + 1)),
                ],
            };
            mirror_credential_write(existing, &w);
            let mut writes = vec![w];
            writes.extend(password_history_writes(&policy, user_id, &old, existing));
            writes
        }
        None => {
            let priority = existing
                .iter()
                .map(|c| c.priority)
                .max()
                .map_or(10, |p| p + 10);
            let w = Write::Insert {
                table: "credential",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("type", json!("password")),
                    ("user_id", json!(user_id)),
                    ("created_date", json!(now)),
                    ("user_label", Value::Null),
                    ("secret_data", json!(secret)),
                    ("credential_data", json!(data)),
                    ("priority", json!(priority)),
                    ("version", json!(0)),
                ],
            };
            mirror_credential_write(existing, &w);
            vec![w]
        }
    }
}

/// `PasswordCredentialProvider.createCredential` steps 2 and 3, once the stored password `old` has been replaced:
/// under `passwordHistory` > 1 or `passwordAge` > 0 the old password is stored again as a `password-history` row
/// (new id, no label, appended after the last credential); then the history rows beyond the `passwordHistory - 1`
/// most recent that are also older than `passwordAge` days are removed, except that new row
/// (`JpaUserCredentialStore.removeCredentialEntity`: the credentials after each removed one move up a place, their
/// `@Version` going up with it). `existing` (already showing the replaced password) follows the writes.
pub(crate) fn password_history_writes(
    policy: &PasswordPolicy,
    user_id: &str,
    old: &users::Credential,
    existing: &mut Vec<users::Credential>,
) -> Vec<Write> {
    let term = |name: &str, default: i64| {
        policy.terms.iter().find(|(n, _)| n == name).map(|(_, v)| {
            v.as_deref()
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(default)
        })
    };
    let expired_passwords = term("passwordHistory", 3).unwrap_or(-1);
    let age_days = term("passwordAge", 30).unwrap_or(-1).max(0);
    let mut writes = Vec::new();
    // `finalOldPassword`: the new history row, or the password itself when none is written.
    let mut kept = old.id.clone();
    if expired_passwords > 1 || age_days > 0 {
        let priority = existing
            .iter()
            .map(|c| c.priority)
            .max()
            .map_or(CREDENTIAL_PRIORITY_DIFFERENCE, |p| {
                p + CREDENTIAL_PRIORITY_DIFFERENCE
            });
        let row = users::Credential {
            id: crate::crypto::uuid_v4(),
            kind: PASSWORD_HISTORY.to_owned(),
            user_label: None,
            priority,
            version: 0,
            ..old.clone()
        };
        writes.push(Write::Insert {
            table: "credential",
            values: vec![
                ("id", json!(row.id)),
                ("type", json!(PASSWORD_HISTORY)),
                ("user_id", json!(user_id)),
                (
                    "created_date",
                    row.created_date.map_or(Value::Null, Value::from),
                ),
                ("user_label", Value::Null),
                ("secret_data", json!(row.secret_data)),
                ("credential_data", json!(row.credential_data)),
                ("priority", json!(row.priority)),
                ("version", json!(0)),
            ],
        });
        kept = row.id.clone();
        existing.push(row);
    }
    let max_size = (expired_passwords - 1).max(0) as usize;
    let max_age = crate::clock::current_time_millis() - age_days * DAY_MILLIS;
    let removed: Vec<String> = history_by_date_desc(existing)
        .into_iter()
        .skip(max_size)
        .filter(|c| c.id != kept)
        .filter(|c| c.created_date.unwrap_or(i64::MIN) < max_age)
        .map(|c| c.id.clone())
        .collect();
    for id in removed {
        let Some(at) = existing.iter().position(|c| c.id == id) else {
            continue;
        };
        let current = existing.remove(at).priority;
        for c in existing.iter_mut().filter(|c| c.priority > current) {
            writes.push(credential_priority(
                c,
                c.priority - CREDENTIAL_PRIORITY_DIFFERENCE,
            ));
            c.priority -= CREDENTIAL_PRIORITY_DIFFERENCE;
            c.version += 1;
        }
        writes.push(Write::Delete {
            table: "credential",
            key: vec![("id", json!(id))],
        });
    }
    existing.sort_by_key(|c| c.priority);
    writes
}

/// What `UserCredentialManager.updateCredential` does with a password `value` for a user linked to `link`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueUpdate {
    /// The local password provider stores it.
    Stored,
    /// `false` before any credential provider sees it: the link names no enabled user storage provider.
    Refused,
    /// The linked provider throws `ReadOnlyException` with this message (Kerberos: [`KERBEROS_READ_ONLY`]; `ldap`
    /// under `READ_ONLY`: [`crate::ldap::READ_ONLY_MESSAGE`]).
    ReadOnly(&'static str),
    /// The linked `ldap` component under `WRITABLE` writes it to the directory (`LDAPStorageProvider.updateCredential`);
    /// nothing is stored locally. `validatePasswordPolicy` runs the realm policy first.
    Ldap { validate_policy: bool },
    /// The linked `user-password-map-arq` component keeps it in its map (`UserMapStorage.updateCredential`); nothing
    /// is stored locally.
    Map,
}

/// `KerberosFederationProvider.updateCredential`'s `ReadOnlyException` under `editMode: READ_ONLY`.
const KERBEROS_READ_ONLY: &str =
    "Can't change password in Keycloak database. Change password with your Kerberos server";

/// `LDAPStorageProvider.addUser`: the user registered in the directory of `link` from the profile `state` holds,
/// then `LDAP_ID` and `LDAP_ENTRY_DN` set on it. `Err` is the `ModelException` message.
async fn ldap_register(
    target: &Realm,
    link: &str,
    state: &mut State,
) -> Result<(), crate::ldap::WriteError> {
    let Some(p) = crate::ldap::provider(target, link) else {
        return Ok(());
    };
    let (uuid, dn) = p.register(&ldap_view(state)).await?;
    state
        .attributes
        .retain(|(n, _)| !crate::ldap::is_binary_model_attribute(target, link, n));
    state
        .attributes
        .retain(|(n, _)| n != crate::ldap::LDAP_ID && n != crate::ldap::LDAP_ENTRY_DN);
    state
        .attributes
        .push((crate::ldap::LDAP_ID.to_owned(), uuid));
    state
        .attributes
        .push((crate::ldap::LDAP_ENTRY_DN.to_owned(), dn));
    Ok(())
}

/// `LDAPStorageProvider.addUser`'s proxy calls for the user `id` just registered from `state`:
/// `proxy.grantRole(realm.getDefaultRole())`, then `realm.getDefaultGroupsStream().forEach(proxy::joinGroup)`
/// , through [`crate::ldap::grant_default_role`] and [`crate::ldap::join_default_groups`].
/// `Err` is the `ModelException` message.
async fn ldap_proxy_defaults(target: &Realm, id: &str, state: &State) -> Result<(), String> {
    let defaults = crate::stack::debug_boxed(|| default_groups(target)).await?;
    let user = User {
        id: id.to_owned(),
        realm_id: target.id.clone(),
        username: state.username.clone(),
        federation_link: state.federation_link.clone(),
        attributes: state.attributes.clone(),
        ..User::default()
    };
    crate::stack::debug_boxed(|| crate::ldap::grant_default_role(target, &user)).await?;
    crate::stack::debug_boxed(|| crate::ldap::join_default_groups(target, &user, &defaults)).await
}

/// The realm's default groups (`realm.getDefaultGroupsStream()`), for [`crate::ldap::join_default_groups`].
pub(crate) async fn default_groups(
    target: &Realm,
) -> Result<Vec<super::groups::GroupData>, String> {
    let rows = store::backend()
        .select("realm_default_groups", &[("realm_id", json!(target.id))])
        .await?;
    let mut groups = Vec::new();
    for row in rows.iter() {
        if let Some(group) =
            crate::stack::debug_boxed(|| super::groups::load_group(target, row.str("group_id")))
                .await?
        {
            groups.push(group);
        }
    }
    Ok(groups)
}

/// `UsersResource.createUser`'s `catch (ModelException me)`: 400 `Could not create user`.
fn could_not_create(target: &Realm, e: &str) -> Response {
    super::warn(&format!(
        "Could not create user: org.keycloak.models.ModelException: {e}"
    ));
    error_message_in(Some(target), 400, "Could not create user")
}

/// The answer to a failed [`ldap_register`]: `UsersResource.createUser`'s `catch (ModelException)` (400 `Could not
/// create user`), or, for mandatory attributes left empty, `LDAPTransaction.commitImpl`'s `ModelValidationException`
/// at the commit, which `KeycloakErrorHandler` answers with 400 `unknown_error`. Nothing is kept.
fn ldap_register_failed(target: &Realm, e: crate::ldap::WriteError) -> Response {
    if e.validation {
        return super::error(Some(target), 400, r#"{"error":"unknown_error"}"#);
    }
    let e = if e.cause.is_empty() {
        e.message
    } else {
        format!("{}: {}", e.message, e.cause)
    };
    super::warn(&format!(
        "Could not create user: org.keycloak.models.ModelException: {e}"
    ));
    error_message_in(Some(target), 400, "Could not create user")
}

/// The model as the `ldap` mappers see it (`UserModel`'s properties and attributes).
fn ldap_view(state: &State) -> crate::ldap::Registration<'_> {
    crate::ldap::Registration {
        username: &state.username,
        email: state.email.as_deref(),
        first_name: state.first_name.as_deref(),
        last_name: state.last_name.as_deref(),
        enabled: state.enabled,
        email_verified: state.email_verified,
        attributes: &state.attributes,
    }
}

/// `user.credentialManager().isConfiguredFor(type)` for the account REST API (`AccountCredentialResource`): the
/// linked user storage provider decides when it holds the type, else the stored credentials do. Kept here so that the
/// account module reaches the storage providers through the item this module already uses.
pub(crate) fn credential_configured(
    realm: &Realm,
    user: &User,
    credential_type: &str,
    configured_locally: bool,
) -> bool {
    custom_storage::is_configured_for(realm, user, credential_type, configured_locally)
}

/// `crate::ldap::update_profile` for an update from `before` to `after`; `Err` is the `ModelException` text. A
/// renamed entry's DN becomes the user's `LDAP_ENTRY_DN` (`LDAPStorageProvider.checkDNChanged`, which upstream runs
/// when the user is next loaded).
async fn ldap_profile(
    target: &Realm,
    user: &User,
    before: &State,
    after: &State,
) -> Result<(), String> {
    let renamed = crate::ldap::update_profile(target, user, &ldap_view(before), &ldap_view(after))
        .await
        .map_err(|e| {
            if e.cause.is_empty() {
                e.message
            } else {
                format!("{}: {}", e.message, e.cause)
            }
        })?;
    let Some(dn) = renamed else {
        return Ok(());
    };
    store::backend()
        .execute(&entry_dn_writes(&user.id, &dn))
        .await
        .map_err(|e| e.to_string())
}

/// `RepresentationToModel.createCredentials`' password `value` for a `WRITABLE` `ldap` user
/// (`LDAPStorageProvider.updateCredential`): the realm policy when `validatePasswordPolicy` holds, then the
/// directory. `Err` is the `ModelException` message the caller's `catch` turns into its answer.
async fn ldap_password(
    target: &Realm,
    values: ValueUpdate,
    rep: &UserRep,
    user: &User,
) -> Result<(), String> {
    let ValueUpdate::Ldap { validate_policy } = values else {
        return Ok(());
    };
    let Some(password) = rep_password(rep) else {
        return Ok(());
    };
    if validate_policy
        && let Some((key, _)) = password_policy_error(
            target,
            &user.username,
            user.email.as_deref(),
            &user.credentials,
            &password,
        )
    {
        return Err(key);
    }
    Box::pin(crate::ldap::update_password(target, user, &password))
        .await
        .map(|_| ())
        .map_err(|e| format!("{}: {}", e.message, e.cause))
}

async fn credential_updates(target: &Realm, link: Option<&str>) -> Result<ValueUpdate, String> {
    let Some(link) = link else {
        return Ok(ValueUpdate::Stored);
    };
    // An enabled `ldap` component answers first (`LDAPStorageProvider.updateCredential`).
    match crate::ldap::password_update(target, Some(link)) {
        crate::ldap::PasswordUpdate::ReadOnly => {
            return Ok(ValueUpdate::ReadOnly(crate::ldap::READ_ONLY_MESSAGE));
        }
        crate::ldap::PasswordUpdate::Directory { validate_policy } => {
            return Ok(ValueUpdate::Ldap { validate_policy });
        }
        crate::ldap::PasswordUpdate::Local => return Ok(ValueUpdate::Stored),
        crate::ldap::PasswordUpdate::NotLdap => {}
    }
    let Some((_, provider)) =
        crate::stack::debug_boxed(|| super::components::enabled_user_storage(target))
            .await?
            .into_iter()
            .find(|(id, _)| id == link)
    else {
        return Ok(ValueUpdate::Refused);
    };
    if custom_storage::is_map(&provider) && custom_storage::deployed() {
        return Ok(ValueUpdate::Map);
    }
    // The provider is asked first when it supports the type (`supportsCredentialType`: Kerberos supports passwords
    // with `allowPasswordAuthentication`), and refuses under `READ_ONLY`; otherwise it answers `false`.
    let read_only = crate::stack::debug_boxed(|| super::components::enabled_kerberos(target))
        .await?
        .iter()
        .any(|p| p.id == link && p.read_only && p.allow_password_authentication);
    Ok(if read_only {
        ValueUpdate::ReadOnly(KERBEROS_READ_ONLY)
    } else {
        ValueUpdate::Stored
    })
}

/// The credential types whose `CredentialProvider.createCredential` stamps a missing `createdDate` with the current
/// time (`PasswordCredentialProvider`, `OTPCredentialProvider`, `WebAuthnCredentialProvider` and its passwordless
/// subclass).
pub(crate) const CREATED_DATE_STAMPED: [&str; 4] =
    ["password", "otp", "webauthn", "webauthn-passwordless"];

/// `RepresentationToModel.createCredentials`: passwords through the policy, other credentials stored as given. A
/// `value` goes through `updateCredential` ([`credential_updates`]), which stores nothing when refused and throws for
/// a read-only Kerberos user (`ReadOnlyException`, 400 with its message).
fn credential_writes(
    target: &Realm,
    user_id: &str,
    username: &str,
    email: Option<&str>,
    existing: &[users::Credential],
    rep: &UserRep,
    values: ValueUpdate,
) -> Result<Vec<Write>, Response> {
    let mut writes = Vec::new();
    let mut existing = existing.to_vec();
    // `convertDeprecatedCredentialsFormat`, over every credential before any is stored; the rewritten properties
    // are appended, so they win as the later setter call does.
    let rep_username = rep.text("username");
    let mut credentials = rep.credentials();
    for c in &mut credentials {
        let converted = {
            let get = |k: &str| {
                c.iter()
                    .rev()
                    .find(|(n, _)| n == k)
                    .map(|(_, v)| v)
                    .filter(|v| !matches!(v, Json::Null))
            };
            crate::realm::import::users::convert_deprecated_credential(
                rep_username.as_deref(),
                &|k| get(k).and_then(jtext),
                &|k| get(k).and_then(jlong),
            )
        };
        match converted {
            Ok(crate::realm::import::users::DeprecatedCredential::Converted {
                kind,
                credential_data,
                secret_data,
            }) => {
                c.push(("type".to_owned(), Json::String(kind)));
                c.push(("credentialData".to_owned(), Json::String(credential_data)));
                c.push(("secretData".to_owned(), Json::String(secret_data)));
            }
            Ok(crate::realm::import::users::DeprecatedCredential::Kept) => {}
            Err(e) => return Err(server_error(&e)),
        }
    }
    for c in credentials {
        let get = |k: &str| {
            c.iter()
                .rev()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v)
                .filter(|v| !matches!(v, Json::Null))
        };
        if let Some(id) = get("id").and_then(jtext)
            && existing.iter().any(|e| e.id == id)
        {
            continue;
        }
        let value = get("value").and_then(jtext).filter(|v| !v.is_empty());
        if let Some(value) = value {
            match values {
                ValueUpdate::Refused | ValueUpdate::Map => continue,
                ValueUpdate::ReadOnly(message) => {
                    return Err(error_message_in(Some(target), 400, message));
                }
                // The directory takes it ([`ldap_password`]).
                ValueUpdate::Ldap { .. } => continue,
                ValueUpdate::Stored => {}
            }
            if let Some((key, params)) =
                password_policy_error(target, username, email, &existing, &value)
            {
                super::warn(&super::with_exception(
                    &format!("Password policy not met for user {username}"),
                    &policy_not_met_exception(&key),
                ));
                return Err(policy_response(target, &key, &params));
            }
            writes.extend(password_writes(target, user_id, &mut existing, &value));
        } else if get("type").and_then(jtext).as_deref() == Some(PASSWORD_HISTORY) {
            // `createCredentialThroughProvider`: no `CredentialProvider` supports the type, so nothing is stored.
            continue;
        } else if get("type").and_then(jtext).as_deref() == Some("password")
            && let Some(old) = existing.iter().find(|e| e.kind == "password").cloned()
        {
            // `PasswordCredentialProvider.createCredential`: a password exists, so it is updated in place (its id and
            // priority kept, `JpaUserCredentialStore.updateCredential`'s columns from the new one).
            let text = |k: &str| get(k).and_then(jtext).map_or(Value::Null, Value::String);
            let w = Write::Update {
                table: "credential",
                key: vec![("id", json!(old.id))],
                set: vec![
                    (
                        "created_date",
                        json!(
                            get("createdDate")
                                .and_then(jlong)
                                .unwrap_or_else(crate::clock::current_time_millis)
                        ),
                    ),
                    ("user_label", text("userLabel")),
                    ("type", json!("password")),
                    ("secret_data", text("secretData")),
                    ("credential_data", text("credentialData")),
                    ("version", json!(old.version + 1)),
                ],
            };
            mirror_credential_write(&mut existing, &w);
            writes.push(w);
            let policy = PasswordPolicy::parse(target.column_str("password_policy"));
            writes.extend(password_history_writes(
                &policy,
                user_id,
                &old,
                &mut existing,
            ));
        } else {
            let priority = existing
                .iter()
                .map(|e| e.priority)
                .max()
                .map_or(10, |p| p + 10);
            let text = |k: &str| get(k).and_then(jtext).map_or(Value::Null, Value::String);
            let w = Write::Insert {
                table: "credential",
                values: vec![
                    (
                        "id",
                        get("id")
                            .and_then(jtext)
                            .map_or_else(|| json!(crate::crypto::uuid_v4()), Value::String),
                    ),
                    ("type", text("type")),
                    ("user_id", json!(user_id)),
                    (
                        "created_date",
                        match get("createdDate").and_then(jlong) {
                            Some(t) => Value::from(t),
                            None if get("type")
                                .and_then(jtext)
                                .is_some_and(|t| CREATED_DATE_STAMPED.contains(&t.as_str())) =>
                            {
                                json!(crate::clock::current_time_millis())
                            }
                            None => Value::Null,
                        },
                    ),
                    ("user_label", text("userLabel")),
                    ("secret_data", text("secretData")),
                    ("credential_data", text("credentialData")),
                    ("priority", json!(priority)),
                    ("version", json!(0)),
                ],
            };
            mirror_credential_write(&mut existing, &w);
            writes.push(w);
        }
    }
    Ok(writes)
}

/// Keeps [`credential_writes`]' view of the user's credentials in step with a write it emits, so a later credential
/// of the same request sees (and updates by id) one written before it.
fn mirror_credential_write(existing: &mut Vec<users::Credential>, w: &Write) {
    let col = |cols: &[(&str, Value)], name: &str| {
        cols.iter()
            .find(|(c, _)| *c == name)
            .map(|(_, v)| v.clone())
    };
    let text = |v: Option<Value>| v.and_then(|v| v.as_str().map(str::to_owned));
    match w {
        Write::Insert {
            table: "credential",
            values,
        } => existing.push(users::Credential {
            id: text(col(values, "id")).unwrap_or_default(),
            kind: text(col(values, "type")).unwrap_or_default(),
            secret_data: text(col(values, "secret_data")).unwrap_or_default(),
            credential_data: text(col(values, "credential_data")).unwrap_or_default(),
            priority: col(values, "priority")
                .and_then(|v| v.as_i64())
                .unwrap_or(0),
            created_date: col(values, "created_date").and_then(|v| v.as_i64()),
            version: col(values, "version").and_then(|v| v.as_i64()).unwrap_or(0),
            user_label: text(col(values, "user_label")),
        }),
        Write::Update {
            table: "credential",
            key,
            set,
        } => {
            let id = text(col(key, "id"));
            if let Some(c) = existing.iter_mut().find(|c| Some(&c.id) == id.as_ref()) {
                if let Some(v) = col(set, "version").and_then(|v| v.as_i64()) {
                    c.version = v;
                }
                c.user_label = text(col(set, "user_label"));
                c.created_date = col(set, "created_date").and_then(|v| v.as_i64());
                c.secret_data = text(col(set, "secret_data")).unwrap_or_default();
                c.credential_data = text(col(set, "credential_data")).unwrap_or_default();
            }
        }
        _ => {}
    }
}

/// A realm group (type 0) by id: (id, name, parent, description).
async fn group_row(target: &Realm, id: &str) -> Result<Option<GroupRow>, String> {
    let rows = store::backend()
        .select(
            "keycloak_group",
            &[("id", json!(id)), ("realm_id", json!(target.id))],
        )
        .await?;
    Ok(rows.first().and_then(|g| {
        (g.value("type").as_i64().unwrap_or(0) == 0).then(|| GroupRow {
            id: g.str("id").to_owned(),
            name: g.str("name").to_owned(),
            parent: g
                .opt("parent_group")
                .filter(|p| !p.trim().is_empty())
                .map(str::to_owned),
            description: g.opt("description").map(str::to_owned),
        })
    }))
}

#[derive(Clone)]
struct GroupRow {
    id: String,
    name: String,
    parent: Option<String>,
    description: Option<String>,
}

/// `KeycloakModelUtils.findGroupByPath` (`groups::find_id_by_path`).
async fn group_by_path(target: &Realm, path: &str) -> Result<Option<String>, String> {
    let rows = store::backend()
        .select("keycloak_group", &[("realm_id", json!(target.id))])
        .await?;
    let groups: Vec<(String, String, Option<String>, i64)> = rows
        .iter()
        .map(|g| {
            (
                g.str("id").to_owned(),
                g.str("name").to_owned(),
                g.opt("parent_group")
                    .filter(|p| !p.trim().is_empty())
                    .map(str::to_owned),
                g.value("type").as_i64().unwrap_or(0),
            )
        })
        .collect();
    Ok(super::groups::find_id_by_path(path, |parent, name| {
        groups
            .iter()
            .find(|(_, n, p, t)| n == name && p.as_deref() == parent && *t == 0)
            .map(|(id, ..)| id.clone())
    }))
}

/// The admin event of a user operation, when the realm stores admin events.
fn event(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    resource: &str,
    op: Operation,
    path: &str,
) -> AdminEventBuilder {
    AdminEventBuilder::new(target, auth, request)
        .resource(resource)
        .operation(op)
        .resource_path(&[path])
}

/// The request path relative to the realm's admin root (`resourcePath(uriInfo)`).
fn relative_path(request: &Request, target: &Realm) -> String {
    let path = request.path();
    let prefix = format!(
        "/admin/realms/{}/",
        crate::realm::http::path_segment(&target.name)
    );
    path.strip_prefix(&prefix)
        .map(str::to_owned)
        .unwrap_or_else(|| {
            path.rsplit_once("/users")
                .map(|(_, r)| format!("users{r}"))
                .unwrap_or_default()
        })
}

async fn commit(writes: &[Write]) -> Result<(), Response> {
    crate::stack::debug_boxed(|| store::backend().execute(writes))
        .await
        .map_err(|e| {
            if super::unique_violation(&e) {
                return error_message_in(None, 409, "User exists with same username or email");
            }
            server_error(&e)
        })
}

/// `POST users`.
async fn create(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let rep = match bind_user(request) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return super::uncaught_null(
                None,
                "org.keycloak.representations.idm.UserRepresentation.getUsername()",
                "rep",
            );
        }
        Err(r) => return r,
    };
    let p = auth.on(target);
    // `requireManage()`, or `canCreateGroupMembers(rep)`: manage-members and manage-membership of every group the
    // representation names (paths that do not resolve are left out; none left is a refusal).
    if !p.can_manage_users() {
        let mut groups = Vec::new();
        for path in rep.strings("groups").unwrap_or_default() {
            match crate::stack::debug_boxed(|| group_by_path(target, &path)).await {
                Ok(Some(gid)) => groups.push(gid),
                Ok(None) => {}
                Err(e) => return server_error(&e),
            }
        }
        let allowed = !groups.is_empty()
            && groups
                .iter()
                .all(|g| p.can_manage_members(g) && p.can_manage_membership(g));
        if let Err(r) = p.require(allowed) {
            return r;
        }
    }
    let profile = Profile::new(target, None, rep.raw_attributes()).with_request(request);
    // `DuplicateUsernameValidator` through a `dummy` component whose map holds the name of a user gone from the
    // local store: the JPA adapter fails, uncaught (oracle-verified).
    if let Some(name) = profile.get(up::USERNAME).first() {
        match crate::stack::debug_boxed(|| dummy_stale_lookup(target, name)).await {
            Ok(Some(e)) => return server_error(&e),
            Ok(None) => {}
            Err(e) => return server_error(&e),
        }
    }
    let mut lookup = match lookup(target, &profile_names(&profile)).await {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    // The duplicate validators' `getUserByUsername`/`getUserByEmail` ask the `ldap` components after a local miss,
    // which import the directory's entry (oracle: 409 for a user not yet imported).
    let name = profile.get(up::USERNAME).first().cloned();
    let email = profile.get(up::EMAIL).first().cloned();
    if let Some(name) = name
        && !lookup.by_username.contains_key(&name.to_lowercase())
    {
        match Box::pin(crate::ldap::lookup_username(&target.id, &name)).await {
            Ok(Some(f)) => {
                lookup
                    .by_username
                    .insert(name.to_lowercase(), f.id().to_owned());
            }
            Ok(None) => {}
            Err(crate::users::UserError::Duplicate(_)) => {
                return error_message_in(
                    Some(target),
                    409,
                    "User exists with same username or email",
                );
            }
            Err(crate::users::UserError::Failed(e)) => return server_error(&e),
        }
    }
    if let Some(email) = email
        && !lookup.by_email.contains_key(&email.to_lowercase())
    {
        match Box::pin(crate::ldap::lookup_email(&target.id, &email)).await {
            Ok(Some(f)) => {
                lookup
                    .by_email
                    .entry(email.to_lowercase())
                    .or_default()
                    .push(f.id().to_owned());
            }
            Ok(None) => {}
            Err(crate::users::UserError::Duplicate(_)) => {
                return error_message_in(
                    Some(target),
                    409,
                    "User exists with same username or email",
                );
            }
            Err(crate::users::UserError::Failed(e)) => return server_error(&e),
        }
    }
    let errors = profile.validate(&lookup);
    if let Some(e) = lookup.thrown() {
        // `catch (ModelException me)`.
        super::warn(&format!(
            "Could not create user: org.keycloak.models.ModelException: {e}"
        ));
        return error_message_in(Some(target), 400, "Could not create user");
    }
    if !errors.is_empty() {
        return validation_response(target, &errors);
    }
    let username = profile
        .get(up::USERNAME)
        .first()
        .cloned()
        .unwrap_or_default();
    // `UserStorageManager.addUser`: a `user-password-map-arq` component takes the user; without import
    // it is a federated user `f:<component>:<username>` kept in the `fed_user_*` tables. A `dummy` component creates the local user linked to itself and keeps it in its factory's map.
    // the registration providers by priority (`custom` and `ldap` alike).
    let (registering, ldap_link) =
        match crate::stack::debug_boxed(|| crate::ldap::registrar(target, &username)).await {
            Ok(Some(crate::ldap::Registrar::Custom(c))) => (Some(c), None),
            Ok(Some(crate::ldap::Registrar::Ldap(p))) => (None, Some(p.component.id.clone())),
            Ok(None) => (None, None),
            Err(e) => return server_error(&e),
        };
    let dummy = registering
        .as_ref()
        .is_some_and(|c| c.provider_id == custom_storage::DUMMY);
    if let Some(c) = registering
        .as_ref()
        .filter(|c| !dummy && !c.import_enabled())
    {
        return crate::stack::debug_boxed(|| {
            create_federated(request, auth, target, &rep, &profile, c, &username)
        })
        .await;
    }
    // `LDAPStorageProvider.addUser` without import: the `InMemoryUserAdapter` under
    // `f:<component>:<username>`, registered in the directory and kept nowhere else.
    if let Some(link) = ldap_link.as_deref()
        && crate::ldap::provider(target, link).is_some_and(|p| !p.import_enabled())
    {
        return crate::stack::debug_boxed(|| {
            create_ldap_federated(request, auth, target, &rep, &profile, link, &username)
        })
        .await;
    }
    // `LDAPStorageProvider.addUser`: an `ldap` component with `syncRegistrations` under `WRITABLE`
    // registers the user in the directory and links the local user to itself.
    let id = crate::crypto::uuid_v4();
    let now = crate::clock::current_time_millis();
    let mut state = State {
        username: up::java_lower(&username),
        email: None,
        first_name: None,
        last_name: None,
        enabled: false,
        email_verified: false,
        created_timestamp: Some(now),
        // `UserMapStorage.createUser` with import, `DummyUserFederationProvider.addUser`:
        // `setFederationLink(model.getId())`.
        federation_link: registering
            .as_ref()
            .map(|c| c.id.clone())
            .or(ldap_link.clone()),
        attributes: Vec::new(),
        rewritten: Vec::new(),
        required_actions: Vec::new(),
        touched: None,
    };
    // `addUser`: default required actions of the realm.
    for a in &target.required_actions {
        if a.enabled && a.default_action {
            state.add_required_action(&a.alias);
        }
    }
    apply_profile(&profile, &mut state, false, &[]);
    apply_rep(&rep, &mut state, false);
    if let Some(link) = ldap_link.as_deref() {
        if let Err(e) = Box::pin(ldap_register(target, link, &mut state)).await {
            return ldap_register_failed(target, e);
        }
        // The database's mapping and memberships are written below, as `JpaUserProvider.addUser` grants and joins
        // them as well.
        if let Err(e) = crate::stack::debug_boxed(|| ldap_proxy_defaults(target, &id, &state)).await
        {
            return could_not_create(target, &e);
        }
    }
    let mut writes = state_writes(&id, target, None, &state);
    // `RepresentationToModel.createFederatedIdentities`: one link per entry, as given (no token).
    if let Some(Json::Array(identities)) = rep.get("federatedIdentities") {
        for identity in identities {
            let field = |name: &str| match identity {
                Json::Object(members) => members
                    .iter()
                    .rev()
                    .find(|(k, _)| k == name)
                    .and_then(|(_, v)| jtext(v)),
                _ => None,
            };
            writes.push(Write::Insert {
                table: "federated_identity",
                values: vec![
                    ("identity_provider", json!(field("identityProvider"))),
                    ("realm_id", json!(target.id)),
                    ("federated_user_id", json!(field("userId"))),
                    ("federated_username", json!(field("userName"))),
                    ("token", Value::Null),
                    ("user_id", json!(id)),
                ],
            });
        }
    }
    // Default role and default groups.
    if let Some(role) = target.column_str("default_role") {
        writes.push(Write::Insert {
            table: "user_role_mapping",
            values: vec![("role_id", json!(role)), ("user_id", json!(id))],
        });
    }
    let mut group_ids: Vec<String> = match store::backend()
        .select("realm_default_groups", &[("realm_id", json!(target.id))])
        .await
    {
        Ok(rows) => rows.iter().map(|r| r.str("group_id").to_owned()).collect(),
        Err(e) => return server_error(&e),
    };
    for path in rep.strings("groups").unwrap_or_default() {
        match crate::stack::debug_boxed(|| group_by_path(target, &path)).await {
            Ok(Some(gid)) => {
                if !group_ids.contains(&gid) {
                    group_ids.push(gid);
                }
            }
            Ok(None) => {
                return server_error(&format!("Unable to find group specified by path: {path}"));
            }
            Err(e) => return server_error(&e),
        }
    }
    for gid in &group_ids {
        writes.push(Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(gid)),
                ("user_id", json!(id)),
                ("membership_type", json!("UNMANAGED")),
            ],
        });
    }
    let values = match crate::stack::debug_boxed(|| {
        credential_updates(target, state.federation_link.as_deref())
    })
    .await
    {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    match credential_writes(
        target,
        &id,
        &state.username,
        state.email.as_deref(),
        &[],
        &rep,
        values,
    ) {
        Ok(w) => writes.extend(w),
        Err(r) => return r,
    }
    let path = format!(
        "{}/{}",
        relative_path(request, target).trim_end_matches('/'),
        id
    );
    let ev = event(request, auth, target, "USER", Operation::Create, &path);
    if let Some(r) = ev.uri_failure() {
        return r;
    }
    if let Some(w) = ev
        .representation(rep.event_json())
        .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    // Workflows: the role and group events of `addUser`, then the admin event's `USER_CREATED`.
    let created =
        crate::workflows::ResourceEvent::new(crate::workflows::Operation::UserCreated, &id, None);
    let workflow_events = match crate::stack::debug_boxed(|| {
        crate::workflows::engine::prepare(target, &writes, vec![created])
    })
    .await
    {
        Ok(e) => e,
        Err(r) => return r,
    };
    let registered = User {
        id: id.clone(),
        realm_id: target.id.clone(),
        username: state.username.clone(),
        email: state.email.clone(),
        federation_link: state.federation_link.clone(),
        attributes: state.attributes.clone(),
        ..User::default()
    };
    if let Err(e) =
        crate::stack::debug_boxed(|| ldap_password(target, values, &rep, &registered)).await
    {
        super::warn(&format!(
            "Could not create user: org.keycloak.models.ModelException: {e}"
        ));
        return error_message_in(Some(target), 400, "Could not create user");
    }
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    if dummy {
        custom_storage::dummy_put(&state.username, &target.id, &id);
    } else if registering.is_some() {
        custom_storage::map_add(&state.username);
    }
    if values == ValueUpdate::Map
        && let Some(password) = rep_password(&rep)
    {
        custom_storage::map_set_password(&state.username, &password);
    }
    if let Err(r) = crate::workflows::engine::submit_or_timeout(&target.id, workflow_events).await {
        return r;
    }
    let location = super::location::below(request, &id);
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

/// `UserMapStorage.createUser` with import: `JpaUserProvider.addUser(realm, username)` (lower-cased username, creation
/// time, the default role, default groups and default required actions), then `setEnabled(true)` and
/// `setFederationLink`. A duplicate username fails the commit (the store's unique violation:
/// `ModelDuplicateException`).
pub(crate) async fn import_writes(
    target: &Realm,
    id: &str,
    username: &str,
    link: &str,
) -> Result<Vec<Write>, String> {
    crate::stack::debug_boxed(|| {
        import_profile_writes(target, id, username, link, [None, None, None])
    })
    .await
}

/// [`import_writes`] for a provider that also sets the new user's `[first name, last name, email]` before the link
/// (`FailableHardcodedStorageProvider.getUserByUsername`).
pub(crate) async fn import_profile_writes(
    target: &Realm,
    id: &str,
    username: &str,
    link: &str,
    [first_name, last_name, email]: [Option<String>; 3],
) -> Result<Vec<Write>, String> {
    let mut state = State {
        username: up::java_lower(username),
        email,
        first_name,
        last_name,
        enabled: true,
        email_verified: false,
        created_timestamp: Some(crate::clock::current_time_millis()),
        federation_link: Some(link.to_owned()),
        attributes: Vec::new(),
        rewritten: Vec::new(),
        required_actions: Vec::new(),
        touched: None,
    };
    for a in &target.required_actions {
        if a.enabled && a.default_action {
            state.add_required_action(&a.alias);
        }
    }
    let mut writes = state_writes(id, target, None, &state);
    if let Some(role) = target.column_str("default_role") {
        writes.push(Write::Insert {
            table: "user_role_mapping",
            values: vec![("role_id", json!(role)), ("user_id", json!(id))],
        });
    }
    for r in store::backend()
        .select("realm_default_groups", &[("realm_id", json!(target.id))])
        .await?
        .iter()
    {
        writes.push(Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(r.str("group_id"))),
                ("user_id", json!(id)),
                ("membership_type", json!("UNMANAGED")),
            ],
        });
    }
    Ok(writes)
}

/// `LDAPStorageProvider.importUserFromLDAP` with import: `userLocalStorage().addUser(realm, username)` (defaults as
/// [`import_writes`]) and `doImportUser`'s profile, link and attributes.
pub(crate) async fn ldap_import_writes(
    target: &Realm,
    id: &str,
    link: &str,
    user: &crate::ldap::Imported,
) -> Result<Vec<Write>, String> {
    let mut state = State {
        username: up::java_lower(&user.username),
        email: user.email.clone(),
        first_name: user.first_name.clone(),
        last_name: user.last_name.clone(),
        enabled: true,
        email_verified: user.email_verified,
        created_timestamp: Some(crate::clock::current_time_millis()),
        federation_link: Some(link.to_owned()),
        attributes: user.attributes.clone(),
        rewritten: Vec::new(),
        required_actions: Vec::new(),
        touched: None,
    };
    for a in &target.required_actions {
        if a.enabled && a.default_action {
            state.add_required_action(&a.alias);
        }
    }
    let mut writes = state_writes(id, target, None, &state);
    if let Some(role) = target.column_str("default_role") {
        writes.push(Write::Insert {
            table: "user_role_mapping",
            values: vec![("role_id", json!(role)), ("user_id", json!(id))],
        });
    }
    for r in store::backend()
        .select("realm_default_groups", &[("realm_id", json!(target.id))])
        .await?
        .iter()
    {
        writes.push(Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(r.str("group_id"))),
                ("user_id", json!(id)),
                ("membership_type", json!("UNMANAGED")),
            ],
        });
    }
    Ok(writes)
}

/// The last non-empty credential `value` of a representation: the password `UserMapStorage.updateCredential` keeps.
fn rep_password(rep: &UserRep) -> Option<String> {
    rep.credentials()
        .iter()
        .filter_map(|c| {
            c.iter()
                .rev()
                .find(|(n, _)| n == "value")
                .and_then(|(_, v)| jtext(v))
                .filter(|v| !v.is_empty())
        })
        .last()
}

/// `POST users` taken by an `ldap` component without import (`LDAPStorageProvider.addUser`'s `InMemoryUserAdapter`
/// under `new StorageId(model.getId(), username)`): the entry is registered with the profile the mappers write, then
/// the password `value` reaches the directory. What the adapter holds besides (enabled, required actions, the
/// default role and groups `addUser` grants it) dies with the request: nothing is stored locally, and the user is
/// answered from the directory afterwards (`getUserById`, with `addDefaults`).
async fn create_ldap_federated(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rep: &UserRep,
    profile: &Profile<'_>,
    link: &str,
    username: &str,
) -> Response {
    let username = up::java_lower(username);
    let id = custom_storage::keycloak_id(link, &username);
    let mut state = State {
        username,
        email: None,
        first_name: None,
        last_name: None,
        enabled: false,
        email_verified: false,
        created_timestamp: None,
        federation_link: Some(link.to_owned()),
        attributes: Vec::new(),
        rewritten: Vec::new(),
        required_actions: Vec::new(),
        touched: None,
    };
    apply_profile(profile, &mut state, false, &[]);
    apply_rep(rep, &mut state, false);
    if let Err(e) = Box::pin(ldap_register(target, link, &mut state)).await {
        return ldap_register_failed(target, e);
    }
    if let Err(e) = crate::stack::debug_boxed(|| ldap_proxy_defaults(target, &id, &state)).await {
        return could_not_create(target, &e);
    }
    let values = match crate::stack::debug_boxed(|| credential_updates(target, Some(link))).await {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    let registered = User {
        id: id.clone(),
        realm_id: target.id.clone(),
        username: state.username.clone(),
        email: state.email.clone(),
        federation_link: state.federation_link.clone(),
        attributes: state.attributes.clone(),
        ..User::default()
    };
    if let Err(e) =
        crate::stack::debug_boxed(|| ldap_password(target, values, rep, &registered)).await
    {
        super::warn(&format!(
            "Could not create user: org.keycloak.models.ModelException: {e}"
        ));
        return error_message_in(Some(target), 400, "Could not create user");
    }
    let path = format!(
        "{}/{}",
        relative_path(request, target).trim_end_matches('/'),
        id
    );
    let ev = event(request, auth, target, "USER", Operation::Create, &path);
    if let Some(r) = ev.uri_failure() {
        return r;
    }
    let mut writes = Vec::new();
    if let Some(w) = ev
        .representation(rep.event_json())
        .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    let created =
        crate::workflows::ResourceEvent::new(crate::workflows::Operation::UserCreated, &id, None);
    let workflow_events = match crate::stack::debug_boxed(|| {
        crate::workflows::engine::prepare(target, &writes, vec![created])
    })
    .await
    {
        Ok(e) => e,
        Err(r) => return r,
    };
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    if let Err(r) = crate::workflows::engine::submit_or_timeout(&target.id, workflow_events).await {
        return r;
    }
    let location = super::location::below(request, &id);
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

/// `POST users` taken by a `user-password-map-arq` component without import (`UserMapStorage.addUser`, then
/// `AbstractUserAdapterFederatedStorage` over `JpaUserFederatedStorageProvider`): the map gets the name, the profile
/// and representation go to `fed_user_attribute` (`FIRST_NAME`, `LAST_NAME`, `EMAIL`, `ENABLED`, `EMAIL_VERIFIED`
/// and the other attributes) and `fed_user_required_action`, hashed credentials to `fed_user_credential`; a password
/// `value` is the map's (`UserMapStorage.updateCredential`). No created timestamp, default role or default group is
/// stored (`getRoleMappingsStream` appends the default role's composites when read).
async fn create_federated(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    rep: &UserRep,
    profile: &Profile<'_>,
    component: &custom_storage::StorageComponent,
    username: &str,
) -> Response {
    let username = up::java_lower(username);
    let id = custom_storage::keycloak_id(&component.id, &username);
    let mut state = State {
        username: username.clone(),
        email: None,
        first_name: None,
        last_name: None,
        enabled: true,
        email_verified: false,
        created_timestamp: None,
        federation_link: Some(component.id.clone()),
        attributes: Vec::new(),
        rewritten: Vec::new(),
        required_actions: Vec::new(),
        touched: None,
    };
    apply_profile(profile, &mut state, false, &[]);
    apply_rep(rep, &mut state, false);
    let mut writes = Vec::new();
    match crate::stack::debug_boxed(|| custom_storage::index_write(&target.id, &id)).await {
        Ok(w) => writes.extend(w),
        Err(e) => return server_error(&e),
    }
    let mut attributes: Vec<(&str, String)> = Vec::new();
    for (name, value) in [
        (custom_storage::EMAIL, &state.email),
        (custom_storage::FIRST_NAME, &state.first_name),
        (custom_storage::LAST_NAME, &state.last_name),
    ] {
        if let Some(v) = value {
            attributes.push((name, v.clone()));
        }
    }
    if rep.bool("enabled").is_some() {
        attributes.push((custom_storage::ENABLED, state.enabled.to_string()));
    }
    if rep.bool("emailVerified").is_some() {
        attributes.push((
            custom_storage::EMAIL_VERIFIED,
            state.email_verified.to_string(),
        ));
    }
    for (name, value) in &attributes {
        writes.push(custom_storage::attribute_row(&target.id, &id, name, value));
    }
    for (name, value) in &state.attributes {
        writes.push(custom_storage::attribute_row(&target.id, &id, name, value));
    }
    let mut local = Vec::new();
    for a in &state.required_actions {
        local.push(Write::Insert {
            table: "user_required_action",
            values: vec![("user_id", json!(id)), ("required_action", json!(a))],
        });
    }
    // Hashed credentials are stored; a `value` goes to the map instead (`Refused` here: nothing stored locally).
    match credential_writes(
        target,
        &id,
        &state.username,
        state.email.as_deref(),
        &[],
        rep,
        ValueUpdate::Refused,
    ) {
        Ok(w) => local.extend(w),
        Err(r) => return r,
    }
    writes.extend(custom_storage::federate(&target.id, &id, local));
    let password = rep_password(rep);
    let path = format!(
        "{}/{}",
        relative_path(request, target).trim_end_matches('/'),
        id
    );
    let ev = event(request, auth, target, "USER", Operation::Create, &path);
    if let Some(r) = ev.uri_failure() {
        return r;
    }
    if let Some(w) = ev
        .representation(rep.event_json())
        .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    custom_storage::map_add(&username);
    if let Some(password) = password {
        custom_storage::map_set_password(&username, &password);
    }
    let location = super::location::below(request, &id);
    super::security_headers_only(Response::new(201).header("Location", location), request)
}

/// `UserManager.removeUser` / `JpaUserProvider.removeUser`: the user's rows, dependents first.
pub(crate) async fn removal_writes(user_id: &str) -> Result<Vec<Write>, String> {
    let backend = store::backend();
    let key = |t: &'static str| Write::Delete {
        table: t,
        key: vec![("user_id", json!(user_id))],
    };
    let consents: Vec<String> = match backend
        .select("user_consent", &[("user_id", json!(user_id))])
        .await
    {
        Ok(rows) => rows.iter().map(|r| r.str("id").to_owned()).collect(),
        Err(e) => return Err(e),
    };
    let sessions: Vec<String> = match backend
        .select("offline_user_session", &[("user_id", json!(user_id))])
        .await
    {
        Ok(rows) => rows
            .iter()
            .map(|r| r.str("user_session_id").to_owned())
            .collect(),
        Err(e) => return Err(e),
    };
    Ok(vec![
        key("user_role_mapping"),
        key("user_group_membership"),
        Write::DeleteIn {
            table: "user_consent_client_scope",
            column: "user_consent_id",
            values: consents,
        },
        key("user_consent"),
        key("user_attribute"),
        key("credential"),
        key("user_required_action"),
        key("federated_identity"),
        Write::DeleteIn {
            table: "offline_client_session",
            column: "user_session_id",
            values: sessions,
        },
        key("offline_user_session"),
        Write::Delete {
            table: "user_entity",
            key: vec![("id", json!(user_id))],
        },
        // `UserRemovedEvent` (`JpaWorkflowStateProviderFactory`).
        crate::workflows::engine::user_removed(user_id),
    ])
}

/// `PUT users/{id}`.
async fn update(request: &Request, auth: &AdminAuth, target: &Realm, user: &User) -> Response {
    let rep = match bind_user(request) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    // `rep.isEnabled()` of a JSON `null`, inside `updateUser`'s `try`: `catch (Exception me)`.
    let Some(rep) = rep else {
        super::warn(&super::with_exception(
            "Could not update user!",
            &super::null_pointer(
                "org.keycloak.representations.idm.UserRepresentation.isEnabled()",
                "rep",
            ),
        ));
        return error_message_in(Some(target), 400, "Could not update user!");
    };
    // `enabled:true` on a disabled or temporarily locked user removes its login failures (with a USER_LOGIN_FAILURE
    // event), and a permanent lockout is cleaned up after the representation is applied (`cleanUpPermanentLockout`).
    // The failures go once the update commits: a failed validation rolls their removal back.
    use super::attack_detection;
    let enable = rep.bool("enabled") == Some(true);
    let clears_failures = enable
        && (!user.enabled || attack_detection::temporarily_disabled(target, &user.id))
        && attack_detection::get(target, &user.id).is_some();
    let was_permanently_locked_out = enable
        && if clears_failures {
            !user.enabled
                && user.first_attribute(DISABLED_REASON).as_deref() == Some("permanentLockout")
        } else {
            attack_detection::permanently_locked_out(target, user)
        };
    // The `USER_LOGIN_FAILURE` event is sent before validation, inside `updateUser`'s `try`: its `getUri()` failing
    // is caught there (400 "Could not update user!", rolled back).
    let failure_event = if clears_failures {
        let ev = event(
            request,
            auth,
            target,
            "USER_LOGIN_FAILURE",
            Operation::Delete,
            &relative_path(request, target),
        );
        if ev.uri_failure().is_some() {
            return could_not_update(target);
        }
        ev.success(target.column_bool("admin_events_details_enabled"))
    } else {
        None
    };
    let mut attributes = rep.raw_attributes();
    let has_attributes = rep.get("attributes").is_some();
    // Existing attributes join in when the body has none, so validation sees the whole user.
    let user_attribute_names: Vec<String> = {
        let mut names: Vec<String> = Vec::new();
        for n in [up::USERNAME, up::FIRST_NAME, up::LAST_NAME, up::EMAIL] {
            if !user
                .attribute_values(n)
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .is_empty()
            {
                names.push(n.to_owned());
            }
        }
        for (n, _) in &user.attributes {
            if !names.contains(n) {
                names.push(n.clone());
            }
        }
        names
    };
    if !has_attributes {
        let mut map = up::LinkedMap::sized_for(attributes.len());
        for (k, v) in attributes {
            map.insert(k, v);
        }
        for name in &user_attribute_names {
            if !map.contains_key(name) {
                let values = user.attribute_values(name);
                map.insert(name.clone(), values);
            }
        }
        attributes = map.into_vec();
    }
    let profile =
        match crate::stack::debug_boxed(|| decorated_profile(target, user, attributes)).await {
            Ok(profile) => profile.with_request(request),
            // `catch (Exception me)`: "Could not update user!" (WARN).
            Err(_) => return could_not_update(target),
        };
    let mut lookup = match lookup(target, &profile_names(&profile)).await {
        Ok(l) => l,
        Err(e) => return server_error(&e),
    };
    // The duplicate validators' `getUserByUsername`/`getUserByEmail` ask the `ldap` components after a local miss and
    // import the entry, so a new username or email of a not yet imported directory user is a duplicate.
    let name = profile.get(up::USERNAME).first().cloned();
    let email = profile.get(up::EMAIL).first().cloned();
    if let Some(name) = name
        && !lookup.by_username.contains_key(&name.to_lowercase())
    {
        match Box::pin(crate::ldap::lookup_username(&target.id, &name)).await {
            Ok(Some(f)) => {
                lookup
                    .by_username
                    .insert(name.to_lowercase(), f.id().to_owned());
            }
            Ok(None) => {}
            Err(crate::users::UserError::Duplicate(_)) => {
                return error_message_in(
                    Some(target),
                    409,
                    "User exists with same username or email",
                );
            }
            Err(crate::users::UserError::Failed(e)) => return server_error(&e),
        }
    }
    if let Some(email) = email
        && !lookup.by_email.contains_key(&email.to_lowercase())
    {
        match Box::pin(crate::ldap::lookup_email(&target.id, &email)).await {
            Ok(Some(f)) => {
                lookup
                    .by_email
                    .entry(email.to_lowercase())
                    .or_default()
                    .push(f.id().to_owned());
            }
            Ok(None) => {}
            Err(crate::users::UserError::Duplicate(_)) => {
                return error_message_in(
                    Some(target),
                    409,
                    "User exists with same username or email",
                );
            }
            Err(crate::users::UserError::Failed(e)) => return server_error(&e),
        }
    }
    match crate::stack::debug_boxed(|| crate::oidc::organization::member_email_check(target, user))
        .await
    {
        Ok(check) => lookup.organization = check,
        Err(e) => return server_error(&e),
    }
    let errors = profile.validate(&lookup);
    if let Some(e) = lookup.thrown() {
        // `catch (ModelException me)`.
        super::warn(&format!(
            "Could not update user!:org.keycloak.models.ModelException: {e}"
        ));
        return error_message_in(Some(target), 400, "Could not update user!");
    }
    if !errors.is_empty() {
        return validation_response(target, &errors);
    }
    let before = State::of(user);
    let mut state = before.clone();
    apply_profile(&profile, &mut state, has_attributes, &user_attribute_names);
    apply_rep(&rep, &mut state, true);
    // `catch (ReadOnlyException re)`: the first setter a read-only user refuses. A user whose validation threw
    // (`UserStorageManager.validateFederatedUser`) is refused with the provider-unavailable message.
    if state.touched.is_some()
        && let Some(name) = crate::ldap::session::failed(&user.id)
    {
        return error_message_in(
            Some(target),
            400,
            &format!(
                "The user is read-only. The user storage provider '{name}' is currently unavailable. Check the server logs for more details."
            ),
        );
    }
    match crate::stack::debug_boxed(|| read_only(target, user)).await {
        Ok(true) => {
            if let Some(detail) = &state.touched {
                return error_message_in(Some(target), 400, &read_only_message(detail, user));
            }
        }
        Ok(false) => {}
        Err(e) => return server_error(&e),
    }
    // A federated user of an `ldap` component without import: the profile setters reach the directory
    // (`LDAPWritesOnlyUserModelDelegate` under the mappers' proxies, [`ldap_profile`] below), a required action is
    // refused by `ReadOnlyUserModelDelegate`, and nothing is stored locally (`InMemoryUserAdapter`).
    let in_memory = crate::ldap::in_memory(target, user);
    // `UpdateOnlyChangeUserModelDelegate` passes on the setters that change a value, the mappers' proxies
    // take the ones they write to the directory, and `LDAPWritesOnlyUserModelDelegate`'s `ReadOnlyUserModelDelegate`
    // refuses the first other one: the profile's attributes (by name), then `enabled` and `emailVerified`.
    if in_memory && let Some(detail) = unmapped_write(target, user, &before, &state) {
        return error_message_in(Some(target), 400, &read_only_message(&detail, user));
    }
    let added = state
        .required_actions
        .iter()
        .find(|a| !before.required_actions.contains(a));
    let removed = before
        .required_actions
        .iter()
        .find(|a| !state.required_actions.contains(a));
    if in_memory && let Some(action) = added.or(removed) {
        let detail = format!("required action {action}");
        return error_message_in(Some(target), 400, &read_only_message(&detail, user));
    }
    if was_permanently_locked_out {
        state.attributes.retain(|(n, _)| n != DISABLED_REASON);
        if !state.rewritten.iter().any(|n| n == DISABLED_REASON) {
            state.rewritten.push(DISABLED_REASON.to_owned());
        }
    }
    let mut writes = Vec::new();
    if let Some(w) = failure_event {
        writes.push(w);
    }
    let mut user_writes = state_writes(
        &user.id,
        target,
        Some(&without_binary(target, &before)),
        &without_binary(target, &state),
    );
    // `UserCredentialManager.updateCredential`: a service account's credentials are not managed.
    if user.service_account_client_link.is_some() && !rep.credentials().is_empty() {
        const MESSAGE: &str = "You can not manage credentials for this user";
        return error(
            Some(target),
            400,
            format!(r#"{{"error":"{MESSAGE}","error_description":"{MESSAGE}"}}"#),
        );
    }
    let values = match crate::stack::debug_boxed(|| {
        credential_updates(target, state.federation_link.as_deref())
    })
    .await
    {
        Ok(r) => r,
        Err(e) => return server_error(&e),
    };
    match credential_writes(
        target,
        &user.id,
        &state.username,
        state.email.as_deref(),
        &user.credentials,
        &rep,
        values,
    ) {
        Ok(w) => user_writes.extend(w),
        Err(r) => return r,
    }
    // A federated user (`AbstractUserAdapterFederatedStorage`) writes the `fed_user_*` tables; an `ldap` one without
    // import stores nothing.
    if in_memory {
        user_writes.clear();
    } else if custom_storage::storage_id(&user.id).is_some() {
        user_writes = custom_storage::federate(&target.id, &user.id, user_writes);
    }
    writes.extend(user_writes);
    let ev = event(
        request,
        auth,
        target,
        "USER",
        Operation::Update,
        &relative_path(request, target),
    );
    if ev.uri_failure().is_some() {
        return could_not_update(target);
    }
    if let Some(w) = ev
        .representation(rep.event_json())
        .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    if let Err(e) = crate::stack::debug_boxed(|| ldap_password(target, values, &rep, user)).await {
        super::warn(&format!(
            "Could not update user!: org.keycloak.models.ModelException: {e}"
        ));
        return could_not_update(target);
    }
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    // `FailableHardcodedStorageProvider.Delegate`: the setters also write the provider's static fields.
    if user
        .federation_link
        .as_deref()
        .is_some_and(|link| custom_storage::is_failable(target, link))
        && let Ok(Some(written)) =
            crate::stack::debug_boxed(|| crate::users::local_by_id(&user.id)).await
    {
        custom_storage::failable_write_through(target, &written);
    }
    // A `WRITABLE` `ldap` user's changed mapper attributes: `LDAPTransaction`, enlisted after completion, modifies
    // the entry once the update has committed.
    if let Err(e) = Box::pin(ldap_profile(target, user, &before, &state)).await {
        return server_error(&e);
    }
    if values == ValueUpdate::Map
        && let Some(password) = rep_password(&rep)
    {
        custom_storage::map_set_password(&state.username, &password);
    }
    if clears_failures
        || (was_permanently_locked_out && !attack_detection::temporarily_disabled(target, &user.id))
    {
        attack_detection::remove(target, &user.id);
    }
    super::no_content(request, Some(target))
}

/// The detail of the first write [`State`] changes that no mapper of the user's `ldap` provider takes
/// ([`crate::ldap::writes_through`]): an attribute in `DefaultUserProfile.updateInternal`'s name order
/// (`attribute(<name>)`), then `enabled`, then `emailVerified`.
fn unmapped_write(target: &Realm, user: &User, before: &State, after: &State) -> Option<String> {
    let link = user.federation_link.as_deref()?;
    let mut names: Vec<&str> = [up::USERNAME, up::EMAIL, up::FIRST_NAME, up::LAST_NAME]
        .into_iter()
        .chain(before.attributes.iter().map(|(n, _)| n.as_str()))
        .chain(after.attributes.iter().map(|(n, _)| n.as_str()))
        .collect();
    names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    names.dedup();
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let changed = names
        .into_iter()
        .find(|n| {
            sorted(before.values(n)) != sorted(after.values(n))
                && !crate::ldap::writes_through(target, link, n)
        })
        .map(|n| format!("attribute({n})"));
    changed
        .or_else(|| {
            (before.enabled != after.enabled
                && !crate::ldap::writes_through(target, link, "enabled"))
            .then(|| "enabled".to_owned())
        })
        .or_else(|| {
            (before.email_verified != after.email_verified
                && !crate::ldap::writes_through(target, link, "emailVerified"))
            .then(|| "emailVerified".to_owned())
        })
}

/// `updateUser`'s `catch (Exception)`: what an admin event's `getUri()` throws there becomes a 400, rolled back.
fn could_not_update(target: &Realm) -> Response {
    super::warn("Could not update user!");
    error_message_in(Some(target), 400, "Could not update user!")
}

/// `DELETE users/{id}` (`UserManager.removeUser`): the user's rows, sessions and consents.
async fn delete(request: &Request, auth: &AdminAuth, target: &Realm, user: &User) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    // `UserStorageManager.removeUser`: a disabled provider has no `UserRegistrationProvider` instance, so the link
    // is not removed and the removal answers false (rolled back).
    match crate::stack::debug_boxed(|| read_only(target, user)).await {
        Ok(true) => return error_message_in(Some(target), 400, "User couldn't be deleted"),
        Ok(false) => {}
        Err(e) => return server_error(&e),
    }
    // A `failable-hardcoded-storage` user: its provider is no `UserRegistrationProvider`, the removal answers false.
    if let Some(link) = user.federation_link.as_deref()
        && custom_storage::is_failable(target, link)
    {
        return error_message_in(Some(target), 400, "User couldn't be deleted");
    }
    let federated = custom_storage::storage_id(&user.id).is_some();
    // `UserStorageManager.removeUser` asks a linked `dummy` component first: its `removeUser` drops the
    // name from the factory's map at once, and a name the map lacks (renamed since, or dropped already) makes the
    // removal false, rolled back.
    if let Some(link) = user.federation_link.as_deref().filter(|_| !federated) {
        match crate::stack::debug_boxed(|| custom_storage::is_dummy(link)).await {
            Ok(true) if !custom_storage::dummy_remove(&user.username) => {
                return error_message_in(Some(target), 400, "User couldn't be deleted");
            }
            Ok(_) => {}
            Err(e) => return server_error(&e),
        }
    }
    // `LDAPStorageProvider.removeUser`: `WRITABLE` removes the entry; `false` (the entry is gone and
    // `removeInvalidUsersEnabled`) fails the removal. A user without import (`f:`) is the provider's own:
    // `UserStorageManager.removeUser` hands it to `registry.removeUser`.
    if !federated || crate::ldap::in_memory(target, user) {
        match Box::pin(crate::ldap::remove_user(target, user)).await {
            Ok(true) => {}
            Ok(false) => return error_message_in(Some(target), 400, "User couldn't be deleted"),
            Err(e) => {
                return server_error(&format!(
                    "org.keycloak.models.ModelException: {}: {}",
                    e.message, e.cause
                ));
            }
        }
    }
    let removal = if federated {
        crate::stack::debug_boxed(|| custom_storage::removal_writes(&user.id)).await
    } else {
        crate::stack::debug_boxed(|| removal_writes(&user.id)).await
    };
    let mut writes = match removal {
        Ok(w) => w,
        Err(e) => return server_error(&e),
    };
    // `UserRemovedEvent` -> `UserSynchronizer`.
    match crate::authz::stored::object_removal_writes(
        target,
        &[crate::authz::stored::Removed::User(&user.id)],
    )
    .await
    {
        Ok(w) => writes.extend(w),
        Err(e) => return server_error(&e),
    }
    let representation = format!(
        r#"{{"id":{},"username":{}}}"#,
        json_string(&user.id),
        json_string(&user.username)
    );
    // `resourcePath(session.getContext().getUri())`: uncaught where the realm's base does not build (500).
    if let Err(r) = super::location::require_context_uri(request, target) {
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
    .representation(representation)
    .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    // An imported user linked to an enabled `user-password-map-arq` component is removed there too
    // (`UserStorageManager.removeUser` asks the linked provider first).
    let linked = match user.federation_link.as_deref() {
        Some(link) if !federated => {
            match crate::stack::debug_boxed(|| custom_storage::is_user_map(link)).await {
                Ok(m) => m,
                Err(e) => return server_error(&e),
            }
        }
        _ => false,
    };
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    // `UserMapStorage.removeUser`: the name leaves the (server-wide) map.
    if federated || linked {
        custom_storage::map_remove(&user.username);
    }
    super::attack_detection::user_removed(target, &user.id);
    super::no_content_with(request, Some(target), true)
}

fn bad_request(target: &Realm, message: &str) -> Response {
    error(
        Some(target),
        400,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

/// `PUT users/{id}/reset-password`.
async fn reset_password(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    let cred = match json::bind(&request.body, &CREDENTIAL_REP) {
        Ok(root) => Some(root.members().map(<[_]>::to_vec).unwrap_or_default()),
        Err((BindError::Null, _)) => None,
        Err((e, class)) => return e.response(class),
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_reset_password(user)) {
        return r;
    }
    let get = |k: &str| {
        cred.as_ref()
            .and_then(|c| c.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
            .filter(|v| !matches!(v, Json::Null))
    };
    let Some(value) = get("value").and_then(|v| jtext(&v)) else {
        return bad_request(target, "No password provided");
    };
    if value.trim().is_empty() {
        return bad_request(target, "Empty password not allowed");
    }
    // `updateCredential` asks a read-only Kerberos provider before the password policy runs.
    let values = match crate::stack::debug_boxed(|| {
        credential_updates(target, user.federation_link.as_deref())
    })
    .await
    {
        Ok(ValueUpdate::ReadOnly(_)) => {
            return bad_request(target, "Can't reset password as account is read only");
        }
        Ok(v) => v,
        Err(e) => return server_error(&e),
    };
    // A `WRITABLE` `ldap` user's password goes to the directory (its `validatePasswordPolicy` check a
    // `ModelException`); `false` there (the entry is gone) leaves it to the local password provider.
    let mut to_directory = false;
    if let ValueUpdate::Ldap { validate_policy } = values {
        if validate_policy
            && let Some((key, params)) = password_policy_error(
                target,
                &user.username,
                user.email.as_deref(),
                &user.credentials,
                &value,
            )
        {
            super::warn(&super::with_exception(
                "Could not update user password.",
                &model_exception(&key),
            ));
            return policy_response(target, &key, &params);
        }
        match Box::pin(crate::ldap::update_password(target, user, &value)).await {
            Ok(done) => to_directory = done,
            Err(e) => {
                // `catch (ModelException e)`: WARN, then `ErrorResponseException(message, message, 400)`.
                super::warn(&format!(
                    "Could not update user password.: org.keycloak.models.ModelException: {}: {}",
                    e.message, e.cause
                ));
                return error(
                    Some(target),
                    400,
                    format!(
                        r#"{{"error":{},"error_description":{}}}"#,
                        json_string(&e.message),
                        json_string(&e.message)
                    ),
                );
            }
        }
    }
    if !to_directory
        && let Some((key, params)) = password_policy_error(
            target,
            &user.username,
            user.email.as_deref(),
            &user.credentials,
            &value,
        )
    {
        // `updateCredential` throws the policy's `ModelException`, caught as `ModelException` here (oracle).
        super::warn(&super::with_exception(
            "Could not update user password.",
            &model_exception(&key),
        ));
        return policy_response(target, &key, &params);
    }
    // `UserMapStorage.updateCredential`: a map user's password goes to the map; nothing is stored.
    let to_map = match user.federation_link.as_deref() {
        Some(link) => match crate::stack::debug_boxed(|| custom_storage::is_user_map(link)).await {
            Ok(m) => m,
            Err(e) => return server_error(&e),
        },
        None => false,
    };
    let mut writes = if to_map || to_directory {
        Vec::new()
    } else {
        let w = password_writes(target, &user.id, &mut user.credentials.clone(), &value);
        // A storage provider without `CredentialInputUpdater` (`UserPropertyFileStorage`) leaves the password to the
        // federated storage: `fed_user_credential`, not `credential` (a foreign key on `user_entity`).
        if custom_storage::storage_id(&user.id).is_some() {
            custom_storage::federate(&target.id, &user.id, w)
        } else {
            w
        }
    };
    let before = State::of(user);
    let mut state = before.clone();
    if get("temporary").and_then(|v| jbool(&v)) == Some(true) {
        state.add_required_action("UPDATE_PASSWORD");
    } else {
        state.remove_required_action("UPDATE_PASSWORD");
    }
    // A read-only user's `ReadOnlyException` is uncaught here.
    match crate::stack::debug_boxed(|| read_only(target, user)).await {
        Ok(true) => {
            let detail = state.touched.clone().unwrap_or_default();
            return read_only_uncaught(&detail, user);
        }
        Ok(false) => {}
        Err(e) => return server_error(&e),
    }
    let mut user_writes = state_writes(&user.id, target, Some(&before), &state);
    if custom_storage::storage_id(&user.id).is_some() {
        user_writes = custom_storage::federate(&target.id, &user.id, user_writes);
    }
    writes.extend(user_writes);
    // `resourcePath(session.getContext().getUri())`: uncaught where the realm's base does not build (500).
    if let Err(r) = super::location::require_context_uri(request, target) {
        return r;
    }
    if let Some(w) = event(
        request,
        auth,
        target,
        "USER",
        Operation::Action,
        &relative_path(request, target),
    )
    .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    if to_map {
        custom_storage::map_set_password(&user.username, &value);
    }
    super::no_content(request, Some(target))
}

/// `GET users/{id}/credentials` (`SubjectCredentialManager.getCredentials`): stored credentials by priority, secret
/// data left out, then the user storage provider's own (`getFederatedCredentialsStream`: an `ldap` user's password
/// entry).
async fn credentials(auth: &AdminAuth, target: &Realm, user: &User) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    let federated = match crate::stack::debug_boxed(|| {
        crate::ldap::federated_credentials(target, user)
    })
    .await
    {
        Ok(f) => f,
        Err(e) => return server_error(&e),
    };
    let mut items: Vec<String> = user
        .credentials
        .iter()
        .map(|c| {
            let mut parts = vec![
                format!("\"id\":{}", json_string(&c.id)),
                format!("\"type\":{}", json_string(&c.kind)),
            ];
            if let Some(l) = &c.user_label {
                parts.push(format!("\"userLabel\":{}", json_string(l)));
            }
            if let Some(d) = c.created_date {
                parts.push(format!("\"createdDate\":{d}"));
            }
            // `getCredentialForPresentationFromModel`: a WebAuthn credential's known authenticator provider.
            let (data, _) = crate::credential::webauthn_presentation(&c.kind, &c.credential_data);
            parts.push(format!("\"credentialData\":{}", json_string(&data)));
            format!("{{{}}}", parts.join(","))
        })
        .collect();
    // `ModelToRepresentation.toRepresentation` of a model without id, label or data.
    items.extend(federated.iter().map(|f| {
        format!(
            "{{\"type\":\"password\",\"createdDate\":{},\"federationLink\":{}}}",
            f.created_date,
            json_string(&f.federation_link)
        )
    }));
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `DELETE users/{id}/credentials/{credentialId}`.
async fn remove_credential(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    cid: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    if !user.credentials.iter().any(|c| c.id == cid) {
        return if p.can_query_users() {
            error(Some(target), 404, r#"{"error":"Credential not found"}"#)
        } else {
            error(Some(target), 403, FORBIDDEN)
        };
    }
    // `JpaUserCredentialStore.removeCredentialEntity`: the credentials after it move up one place.
    let current = user
        .credentials
        .iter()
        .find(|c| c.id == cid)
        .map_or(0, |c| c.priority);
    let mut writes: Vec<Write> = user
        .credentials
        .iter()
        .filter(|c| c.priority > current)
        .map(|c| credential_priority(c, c.priority - CREDENTIAL_PRIORITY_DIFFERENCE))
        .collect();
    writes.push(Write::Delete {
        table: "credential",
        key: vec![("id", json!(cid))],
    });
    // `resourcePath(session.getContext().getUri())`: uncaught where the realm's base does not build (500).
    if let Err(r) = super::location::require_context_uri(request, target) {
        return r;
    }
    if let Some(w) = event(
        request,
        auth,
        target,
        "USER",
        Operation::Action,
        &relative_path(request, target),
    )
    .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

/// `JpaUserCredentialStore.PRIORITY_DIFFERENCE`.
const CREDENTIAL_PRIORITY_DIFFERENCE: i64 = 10;

/// A credential row's new priority (the entity's `@Version` goes up with it).
fn credential_priority(c: &users::Credential, priority: i64) -> Write {
    Write::Update {
        table: "credential",
        key: vec![("id", json!(c.id))],
        set: vec![
            ("priority", json!(priority)),
            ("version", json!(c.version + 1)),
        ],
    }
}

/// The answer to a credential id the user does not have (`we do this to make sure somebody can't phish ids`).
fn credential_not_found(p: &Permissions, target: &Realm) -> Response {
    if p.can_query_users() {
        error(Some(target), 404, r#"{"error":"Credential not found"}"#)
    } else {
        error(Some(target), 403, FORBIDDEN)
    }
}

/// `PUT users/{id}/credentials/{credentialId}/userLabel` (`setCredentialUserLabel`): the plain-text body becomes the
/// label as sent; blank is a 400, another credential of the same type with that label (ignoring case, trimmed) a 409
/// (`validateDuplicateCredential`). No admin event.
async fn credential_label(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    cid: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_reset_password(user)) {
        return r;
    }
    let Some(credential) = user.credentials.iter().find(|c| c.id == cid) else {
        return credential_not_found(&p, target);
    };
    let label = String::from_utf8_lossy(&request.body).into_owned();
    if label.trim().is_empty() {
        return error(
            Some(target),
            400,
            r#"{"error":"missingCredentialLabel","error_description":"Credential label must not be empty"}"#,
        );
    }
    if credential.user_label.as_deref() != Some(label.as_str())
        && user.credentials.iter().any(|c| {
            c.id != cid
                && c.kind == credential.kind
                && c.user_label
                    .as_deref()
                    .is_some_and(|l| java_equals_ignore_case(l, label.trim()))
        })
    {
        return error(
            Some(target),
            409,
            r#"{"error":"Device already exists with the same name"}"#,
        );
    }
    let mut writes = vec![Write::Update {
        table: "credential",
        key: vec![("id", json!(cid))],
        set: vec![
            ("user_label", json!(label)),
            ("version", json!(credential.version + 1)),
        ],
    }];
    if custom_storage::storage_id(&user.id).is_some() {
        writes = custom_storage::federate(&target.id, &user.id, writes);
    }
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    super::no_content_with(request, Some(target), false)
}

/// `String.equalsIgnoreCase`: same length, and each pair of characters equal, equal upper-cased, or equal lower-cased
/// after upper-casing (single-character case mappings, as `Character.toUpperCase` / `toLowerCase`).
fn java_equals_ignore_case(a: &str, b: &str) -> bool {
    fn single(mut it: impl Iterator<Item = char>, c: char) -> char {
        match (it.next(), it.next()) {
            (Some(m), None) => m,
            _ => c,
        }
    }
    let upper = |c: char| single(c.to_uppercase(), c);
    let lower = |c: char| single(c.to_lowercase(), c);
    a.chars().count() == b.chars().count()
        && a.chars()
            .zip(b.chars())
            .all(|(x, y)| x == y || upper(x) == upper(y) || lower(upper(x)) == lower(upper(y)))
}

/// `POST users/{id}/credentials/{credentialId}/moveToFirst` and `.../moveAfter/{newPreviousCredentialId}`
/// (`JpaUserCredentialStore.moveCredentialTo`): the credential is reinserted and every credential whose priority is not
/// its new place times ten is renumbered. An unknown previous credential changes nothing. No admin event.
async fn move_credential(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    cid: &str,
    after: Option<&str>,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_user(user)) {
        return r;
    }
    let Some(ours) = user.credentials.iter().position(|c| c.id == cid) else {
        return credential_not_found(&p, target);
    };
    let mut list: Vec<&users::Credential> = user.credentials.iter().collect();
    let previous = after.map(|a| list.iter().position(|c| c.id == a && c.id != cid));
    let to = match previous {
        None => 0,
        Some(None) => return super::no_content_with(request, Some(target), false),
        Some(Some(i)) => i + 1,
    };
    let moved = list[ours];
    list.insert(to, moved);
    list.remove(if to < ours { ours + 1 } else { ours });
    let writes: Vec<Write> = list
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            let expected = (i as i64 + 1) * CREDENTIAL_PRIORITY_DIFFERENCE;
            (c.priority != expected).then(|| credential_priority(c, expected))
        })
        .collect();
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    super::no_content_with(request, Some(target), false)
}

/// `ModelToRepresentation.toRepresentation(group, full)`.
async fn group_json(
    target: &Realm,
    g: &users::Group,
    description: Option<&str>,
    full: bool,
) -> Result<String, String> {
    let mut parts = vec![
        format!("\"id\":{}", json_string(&g.id)),
        format!("\"name\":{}", json_string(&g.name)),
    ];
    if let Some(d) = description {
        parts.push(format!("\"description\":{}", json_string(d)));
    }
    parts.push(format!("\"path\":{}", json_string(&g.path)));
    if let Some(p) = &g.parent {
        parts.push(format!("\"parentId\":{}", json_string(p)));
    }
    parts.push("\"subGroups\":[]".into());
    if full {
        let attrs = store::backend()
            .select("group_attribute", &[("group_id", json!(g.id))])
            .await?;
        let mut map: up::LinkedMap<Vec<String>> = up::LinkedMap::new();
        for a in attrs.iter() {
            let (n, v) = (a.str("name").to_owned(), a.str("value").to_owned());
            match map.get_mut(&n) {
                Some(vs) => vs.push(v),
                None => {
                    map.insert(n, vec![v]);
                }
            }
        }
        let items: Vec<String> = map
            .into_vec()
            .iter()
            .map(|(k, v)| format!("{}:{}", json_string(k), string_list(v)))
            .collect();
        parts.push(format!("\"attributes\":{{{}}}", items.join(",")));
        let mut realm_roles = Vec::new();
        let mut client_roles: up::LinkedMap<Vec<String>> = up::LinkedMap::new();
        let roles = up::distinct(g.role_ids.iter().map(String::as_str));
        for id in roles {
            let Some(role) = target.roles.get(&id) else {
                continue;
            };
            match &role.client {
                None => realm_roles.push(role.name.clone()),
                Some(c) => {
                    let client_id = target
                        .client_by_id(c)
                        .map(|c| c.client_id.clone())
                        .unwrap_or_default();
                    match client_roles.get_mut(&client_id) {
                        Some(v) => v.push(role.name.clone()),
                        None => {
                            client_roles.insert(client_id, vec![role.name.clone()]);
                        }
                    }
                }
            }
        }
        parts.push(format!("\"realmRoles\":{}", string_list(&realm_roles)));
        let items: Vec<String> = client_roles
            .into_vec()
            .iter()
            .map(|(k, v)| format!("{}:{}", json_string(k), string_list(v)))
            .collect();
        parts.push(format!("\"clientRoles\":{{{}}}", items.join(",")));
    }
    Ok(format!("{{{}}}", parts.join(",")))
}

/// `GET users/{id}/groups`: direct memberships by name, `search` a case-insensitive substring of the name.
async fn groups(request: &Request, auth: &AdminAuth, target: &Realm, user: &User) -> Response {
    let (Ok(first), Ok(max)) = (int_param(request, "first"), int_param(request, "max")) else {
        return error(Some(target), 404, NOT_FOUND);
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    // The group mappers' lazy proxy raises the directory's error when the groups are read.
    if let Some(e) = &user.proxy_groups_error {
        return server_error(e);
    }
    let brief =
        query_param(request, "briefRepresentation").is_none_or(|v| v.eq_ignore_ascii_case("true"));
    let search = query_param(request, "search").map(|s| s.to_lowercase());
    let mut list: Vec<&users::Group> = user
        .groups
        .iter()
        .filter(|g| {
            search
                .as_ref()
                .is_none_or(|s| g.name.to_lowercase().contains(s))
        })
        .collect();
    list.sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));
    let skip = first.filter(|f| *f >= 0).unwrap_or(0) as usize;
    let take = max.filter(|m| *m >= 0).map_or(usize::MAX, |m| m as usize);
    let mut items = Vec::new();
    for g in list.into_iter().skip(skip).take(take) {
        if !p.can_view_group(&g.id) {
            continue;
        }
        let description = match crate::stack::debug_boxed(|| group_row(target, &g.id)).await {
            Ok(r) => r.and_then(|r| r.description),
            Err(e) => return server_error(&e),
        };
        match crate::stack::debug_boxed(|| group_json(target, g, description.as_deref(), !brief))
            .await
        {
            Ok(j) => items.push(j),
            Err(e) => return server_error(&e),
        }
    }
    entity(Some(target), format!("[{}]", items.join(",")))
}

/// `GET users/{id}/groups/count`.
async fn groups_count(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_view_user(user)) {
        return r;
    }
    let search = query_param(request, "search").map(|s| s.to_lowercase());
    let n = user
        .groups
        .iter()
        .filter(|g| {
            search
                .as_ref()
                .is_none_or(|s| g.name.to_lowercase().contains(s))
        })
        .count();
    // `UserAdapter.getGroupsCount`: every membership row, organization groups' included; only with the
    // `organization` feature enabled are the user's organizations subtracted.
    let n = if search.is_none() && !crate::realm::features::enabled("organization") {
        match store::backend()
            .select("user_group_membership", &[("user_id", json!(user.id))])
            .await
        {
            Ok(rows) => rows.iter().count(),
            Err(e) => return server_error(&e),
        }
    } else {
        n
    };
    entity(Some(target), format!(r#"{{"count":{n}}}"#))
}

/// `PUT` / `DELETE users/{id}/groups/{groupId}`.
async fn membership(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    user: &User,
    gid: &str,
) -> Response {
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_group_membership(user)) {
        return r;
    }
    let (group, organization) = match crate::stack::debug_boxed(|| group_row(target, gid)).await {
        Ok(Some(g)) => (g, false),
        Ok(None) => {
            match crate::stack::debug_boxed(|| super::groups::load_organization_group(target, gid))
                .await
            {
                Ok(Some(g)) => (
                    GroupRow {
                        id: g.id,
                        name: g.name,
                        parent: g.parent,
                        description: g.description,
                    },
                    true,
                ),
                // With the `organization` feature disabled `Organizations.canManageOrganizationGroup` answers true: the
                // group is served, and its membership events are no longer refused.
                Ok(None) => {
                    match crate::stack::debug_boxed(|| super::groups::load_group(target, gid)).await
                    {
                        Ok(Some(g)) => (
                            GroupRow {
                                id: g.id,
                                name: g.name,
                                parent: g.parent,
                                description: g.description,
                            },
                            true,
                        ),
                        Ok(None) => {
                            return error(Some(target), 404, r#"{"error":"Group not found"}"#);
                        }
                        Err(e) => return server_error(&e),
                    }
                }
                Err(e) => return server_error(&e),
            }
        }
        Err(e) => return server_error(&e),
    };
    let refused = organization && crate::realm::features::enabled("organization");
    let mut organization_write = false;
    if let Err(r) = p.require(p.can_manage_membership(&group.id)) {
        return r;
    }
    let join = request.method == "PUT";
    if organization {
        // An organization's group is not among the user's groups (`getGroupsStream` filters it), so `joinGroup` and
        // `isMemberOf` look at the membership row itself. A new membership or a removed one fires
        // `GroupMemberJoinEvent` / `GroupMemberLeaveEvent`, which `JpaOrganizationProviderFactory.handleEvents`
        // refuses: `joinGroup` lets the `ModelValidationException` through (`KeycloakErrorHandler`), `removeMembership`
        // turns it into an `ErrorResponseException`. Joining an existing membership writes nothing, fires nothing, and
        // still records the admin event.
        let member = match store::backend()
            .select(
                "user_group_membership",
                &[("group_id", json!(group.id)), ("user_id", json!(user.id))],
            )
            .await
        {
            Ok(rows) => !rows.is_empty(),
            Err(e) => return server_error(&e),
        };
        match (join, member) {
            (true, false) | (false, true) if !refused => organization_write = true,
            (true, false) => return super::groups::organization_group_event_refused(target),
            (false, true) => {
                const REFUSED: &str = "Can not update organization group";
                return error(
                    Some(target),
                    400,
                    format!(
                        r#"{{"error":{0},"error_description":{0}}}"#,
                        json_string(REFUSED)
                    ),
                );
            }
            (false, false) => return super::no_content_with(request, Some(target), true),
            (true, true) => {}
        }
    } else {
        let member = user.groups.iter().any(|g| g.id == group.id);
        if member == join {
            return super::no_content_with(request, Some(target), true);
        }
    }
    // The LDAP group mappers' proxy: `LDAP_ONLY` changes the directory (`joinGroup` / `leaveGroup`), `READ_ONLY`
    // refuses to leave a group the directory holds (a `ModelException`, the 400 of `removeMembership`).
    let mut mapper_done = false;
    if !organization {
        let data = super::groups::GroupData {
            id: group.id.clone(),
            name: group.name.clone(),
            parent: group.parent.clone(),
            description: group.description.clone(),
        };
        if let Some(routed) =
            crate::stack::debug_boxed(|| crate::ldap::route_group(target, user, &data, join)).await
        {
            match routed {
                Ok(crate::ldap::Routed::Database) => {}
                Ok(crate::ldap::Routed::Done) => mapper_done = true,
                Ok(crate::ldap::Routed::Refused(m)) => {
                    return error(
                        Some(target),
                        400,
                        format!(
                            r#"{{"error":{0},"error_description":{0}}}"#,
                            json_string(&m)
                        ),
                    );
                }
                Err(e) => return server_error(&e),
            }
        }
    }
    // `joinGroup` / `leaveGroup` on a read-only user (a federated user of an `ldap` component without import among
    // them): an uncaught `ReadOnlyException`.
    // A write the mappers' proxy did not take (`mapper_done`) reaches the read-only delegate below them.
    let refused = crate::stack::debug_boxed(|| read_only(target, user))
        .await
        .map(|r| r || crate::ldap::in_memory(target, user));
    match refused.map(|r| r && !mapper_done) {
        Ok(true) => {
            return read_only_uncaught(&format!("group mapping for group {}", group.name), user);
        }
        Ok(false) => {}
        Err(e) => return server_error(&e),
    }
    // An organization's group reaches here to join an existing membership (nothing to write), or, with the feature
    // disabled, to change one.
    let mut writes = Vec::new();
    // `UserMapStorage`'s federated adapter joins through the map (`userGroups`), after the commit below.
    let federated = custom_storage::storage_id(&user.id).is_some();
    let is_map = match user.federation_link.as_deref() {
        Some(link) if federated => {
            match crate::stack::debug_boxed(|| custom_storage::is_user_map(link)).await {
                Ok(m) => m,
                Err(e) => return server_error(&e),
            }
        }
        _ => false,
    };
    let map_join = join && !organization && is_map;
    if organization && !organization_write || map_join || mapper_done {
        // Nothing written.
    } else if join {
        writes.push(Write::Insert {
            table: "user_group_membership",
            values: vec![
                ("group_id", json!(group.id)),
                ("user_id", json!(user.id)),
                ("membership_type", json!("UNMANAGED")),
            ],
        });
    } else {
        writes.push(Write::Delete {
            table: "user_group_membership",
            key: vec![("group_id", json!(group.id)), ("user_id", json!(user.id))],
        });
    }
    // A federated user of another provider (`UserPropertyFileStorage` with `federatedStorage`) joins through the
    // federated storage: `fed_user_group_membership` (`AbstractUserAdapterFederatedStorage.joinGroup`).
    if federated && !is_map {
        writes = custom_storage::federate(&target.id, &user.id, writes);
    }
    let model = match crate::stack::debug_boxed(|| users::by_id(&user.id)).await {
        Ok(_) => crate::users::Group {
            id: group.id.clone(),
            name: group.name.clone(),
            parent: group.parent.clone(),
            role_ids: match store::backend()
                .select("group_role_mapping", &[("group_id", json!(group.id))])
                .await
            {
                Ok(rows) => rows.iter().map(|r| r.str("role_id").to_owned()).collect(),
                Err(e) => return server_error(&e),
            },
            // An organization's group is top-level and invisible to `group_path`.
            path: if organization {
                super::groups::build_path(std::slice::from_ref(&group.name))
            } else {
                match crate::stack::debug_boxed(|| group_path(target, &group.id)).await {
                    Ok(p) => p,
                    Err(e) => return server_error(&e),
                }
            },
        },
        Err(e) => return server_error(&e),
    };
    let representation = match crate::stack::debug_boxed(|| {
        group_json(target, &model, group.description.as_deref(), true)
    })
    .await
    {
        Ok(j) => j,
        Err(e) => return server_error(&e),
    };
    let op = if join {
        Operation::Create
    } else {
        Operation::Delete
    };
    // `resourcePath(session.getContext().getUri())`: uncaught where the realm's base does not build (500).
    if let Err(r) = super::location::require_context_uri(request, target) {
        return r;
    }
    if let Some(w) = event(
        request,
        auth,
        target,
        "GROUP_MEMBERSHIP",
        op,
        &relative_path(request, target),
    )
    .representation(representation)
    .detail(up::USERNAME, Some(&user.username))
    .detail(up::EMAIL, user.email.as_deref())
    .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    let workflow_events = match crate::stack::debug_boxed(|| {
        crate::workflows::engine::prepare(target, &writes, Vec::new())
    })
    .await
    {
        Ok(e) => e,
        Err(r) => return r,
    };
    if let Err(r) = crate::stack::debug_boxed(|| commit(&writes)).await {
        return r;
    }
    if map_join {
        custom_storage::map_join_group(&target.id, &user.username, &group.id);
    }
    if let Err(r) = crate::workflows::engine::submit_or_timeout(&target.id, workflow_events).await {
        return r;
    }
    super::no_content_with(request, Some(target), true)
}

async fn group_path(target: &Realm, id: &str) -> Result<String, String> {
    let mut names = Vec::new();
    let mut next = Some(id.to_owned());
    while let Some(gid) = next.take() {
        let Some(g) = crate::stack::debug_boxed(|| group_row(target, &gid)).await? else {
            break;
        };
        names.push(g.name);
        next = g.parent;
        if names.len() > 100 {
            break;
        }
    }
    names.reverse();
    Ok(super::groups::build_path(&names))
}

// ---------------------------------------------------------------------------------------------------------------
// User profile configuration
// ---------------------------------------------------------------------------------------------------------------

/// `GET users/profile`: any admin role of the realm.
fn profile_get(auth: &AdminAuth, target: &Realm) -> Response {
    if !auth.is_admin_of(target) {
        return error(Some(target), 403, FORBIDDEN);
    }
    super::entity_with(Some(target), Config::of(target).to_json(true), false)
}

/// `GET users/profile/metadata`.
fn profile_metadata(auth: &AdminAuth, target: &Realm) -> Response {
    if !auth.is_admin_of(target) {
        return error(Some(target), 403, FORBIDDEN);
    }
    let profile = Profile::new(target, None, Vec::new());
    super::entity_with(Some(target), profile.metadata_json(), false)
}

/// A `200` with an explicit `application/json` type (no charset), as `PUT users/profile` answers.
fn plain_json(target: &Realm, body: String) -> Response {
    let chunked = body.len() > super::OUTPUT_BUFFER_SIZE;
    let r = if chunked {
        Response::new(200).header("transfer-encoding", "chunked")
    } else {
        Response::new(200).header("content-length", body.len().to_string())
    };
    let r = crate::realm::http::security_headers(
        r.header("Content-Type", "application/json"),
        Some(target),
        true,
    );
    if chunked {
        r.body(super::chunk(&body))
    } else {
        r.body(body)
    }
}

/// `PUT users/profile` (`UserProfileResource.update`).
pub(crate) async fn profile_put(request: &Request, auth: &AdminAuth, target: &Realm) -> Response {
    let config = match Config::bind(&request.body) {
        Ok(c) => Some(c),
        Err(up::ConfigError::Bind(BindError::Null, _)) => None,
        Err(up::ConfigError::Bind(e, class)) => return e.response(class),
    };
    let p = auth.on(target);
    if let Err(r) = p.require(p.can_manage_realm()) {
        return r;
    }
    let current = Config::of(target);
    if let Some(c) = &config
        && *c == current
    {
        return plain_json(target, c.to_json(false));
    }
    if let Some(c) = &config {
        let errors = c.validate(target);
        if !errors.is_empty() {
            return error_message_in(Some(target), 400, &format!("[{}]", errors.join(", ")));
        }
    }
    let backend = store::backend();
    let components = match backend
        .select(
            "component",
            &[
                ("realm_id", json!(target.id)),
                ("provider_type", json!(up::COMPONENT_TYPE)),
            ],
        )
        .await
    {
        Ok(rows) => rows
            .iter()
            .filter(|r| r.str("provider_id") == up::PROVIDER_ID)
            .map(|r| r.str("id").to_owned())
            .collect::<Vec<_>>(),
        Err(e) => return server_error(&e),
    };
    let mut writes = Vec::new();
    match (&config, components.first()) {
        (None, None) => {}
        (None, Some(id)) => {
            writes.push(Write::Delete {
                table: "component_config",
                key: vec![("component_id", json!(id))],
            });
            writes.push(Write::Delete {
                table: "component",
                key: vec![("id", json!(id))],
            });
        }
        (Some(c), existing) => {
            let id = match existing {
                Some(id) => {
                    writes.push(Write::Delete {
                        table: "component_config",
                        key: vec![("component_id", json!(id))],
                    });
                    id.clone()
                }
                None => {
                    let id = crate::crypto::uuid_v4();
                    writes.push(Write::Insert {
                        table: "component",
                        values: vec![
                            ("id", json!(id)),
                            ("name", Value::Null),
                            ("parent_id", json!(target.id)),
                            ("provider_id", json!(up::PROVIDER_ID)),
                            ("provider_type", json!(up::COMPONENT_TYPE)),
                            ("realm_id", json!(target.id)),
                            ("sub_type", Value::Null),
                        ],
                    });
                    id
                }
            };
            writes.push(Write::Insert {
                table: "component_config",
                values: vec![
                    ("id", json!(crate::crypto::uuid_v4())),
                    ("component_id", json!(id)),
                    ("name", json!(up::CONFIG_KEY)),
                    ("value", json!(c.to_json(false))),
                ],
            });
        }
    }
    let representation = config
        .as_ref()
        .map(|c| c.to_json(false))
        .unwrap_or_default();
    // `resourcePath(session.getContext().getUri())`: uncaught where the realm's base does not build (500).
    if let Err(r) = super::location::require_context_uri(request, target) {
        return r;
    }
    if let Some(w) = event(
        request,
        auth,
        target,
        "USER_PROFILE",
        Operation::Update,
        &relative_path(request, target),
    )
    .representation(representation)
    .success(target.column_bool("admin_events_details_enabled"))
    {
        writes.push(w);
    }
    if let Err(e) = crate::stack::debug_boxed(|| backend.execute(&writes)).await {
        return server_error(&e);
    }
    if let Err(e) = crate::realm::reload_realms(&[&target.id]).await {
        super::warn(&e);
    }
    let realm = crate::realm::realm_by_id(&target.id);
    let stored = realm
        .as_deref()
        .map(Config::of)
        .unwrap_or_else(Config::default_config);
    plain_json(target, stored.to_json(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_tokens_follow_the_jpa_predicates() {
        let c = Candidate {
            id: "1".into(),
            username: "alice".into(),
            email: Some("alice@example.com".into()),
            first_name: Some("Alice".into()),
            last_name: Some("Liddell".into()),
            enabled: true,
            email_verified: false,
            service_account: false,
        };
        assert!(search_token(&c, "ali"));
        assert!(!search_token(&c, "lic"));
        assert!(search_token(&c, "*lic*"));
        assert!(search_token(&c, "\"alice\""));
        assert!(!search_token(&c, "\"ali\""));
        assert!(search_token(&c, "LIDD"));
        assert!(like("a_b", "a\\_b%"));
        assert!(!like("axb", "a\\_b%"));
    }

    #[test]
    fn query_fields_split_like_search_query_utils() {
        assert_eq!(
            query_fields(r#"tenant:t1 "dept name":"r and d""#),
            [
                ("tenant".to_owned(), "t1".to_owned()),
                ("dept name".to_owned(), "r and d".to_owned())
            ]
        );
    }

    #[test]
    fn password_policies_answer_with_the_admin_messages() {
        assert_eq!(
            admin_message("invalidPasswordMinLengthMessage", &["12".into()]),
            "Invalid password: minimum length 12."
        );
    }
}

/// The representation's `notBefore`: a transient user's is its creation time in milliseconds as an `int`
/// (`ModelToRepresentation.toRepresentation`'s `getCreatedTimestamp().intValue()`).
fn not_before_of(user: &User) -> i64 {
    if crate::lightweight::is_id(&user.id) {
        i64::from(user.created_timestamp.unwrap_or(0) as i32)
    } else {
        user.not_before
    }
}
