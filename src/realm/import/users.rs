//! Users: `JpaUserProvider.addUser` and `DefaultExportImportManager.createUser` (attributes, required actions,
//! credentials, federated identities, role mappings, service account link, groups).

use serde_json::{Value, json};

use super::{Failure, boolean, field, int, roles, string_lists, strings, text};
use crate::realm::rows::Staging;

/// `Time.currentTimeMillis()`.
fn now_millis() -> i64 {
    crate::clock::current_time_millis()
}

/// `UserModel.RequiredAction`: the names `getDefaultRequiredActionCaseInsensitively` upper-cases to.
const REQUIRED_ACTIONS: [&str; 8] = [
    "VERIFY_EMAIL",
    "UPDATE_PROFILE",
    "CONFIGURE_TOTP",
    "CONFIGURE_RECOVERY_AUTHN_CODES",
    "UPDATE_PASSWORD",
    "TERMS_AND_CONDITIONS",
    "VERIFY_PROFILE",
    "UPDATE_EMAIL",
];

/// `JpaUserProvider.addUser`: the entity (lower-cased username, creation time, a generated email constraint), and
/// with `defaults` the realm's default role, default groups and default required actions.
pub fn add_user(
    st: &mut Staging,
    realm_id: &str,
    id: Option<String>,
    username: &str,
    defaults: bool,
) -> String {
    let id = id.unwrap_or_else(crate::crypto::uuid_v4);
    st.insert(
        "user_entity",
        vec![
            ("id", json!(id)),
            ("email", Value::Null),
            ("email_constraint", json!(crate::crypto::uuid_v4())),
            ("email_verified", json!(false)),
            ("enabled", json!(false)),
            ("federation_link", Value::Null),
            ("first_name", Value::Null),
            ("last_name", Value::Null),
            ("realm_id", json!(realm_id)),
            ("username", json!(username.to_lowercase())),
            ("created_timestamp", json!(now_millis())),
            ("service_account_client_link", Value::Null),
            ("not_before", json!(0)),
        ],
    );
    if defaults {
        let default_role = st
            .find("realm", &[("id", realm_id)])
            .and_then(|r| r.opt("default_role").map(str::to_owned));
        if let Some(role) = default_role {
            grant_role(st, &id, &role);
        }
        let groups: Vec<String> = st
            .rows("realm_default_groups")
            .iter()
            .filter(|r| r.str("realm_id") == realm_id)
            .map(|r| r.str("group_id").to_owned())
            .collect();
        for g in groups {
            join_group(st, &id, &g);
        }
        let actions: Vec<String> = st
            .rows("required_action_provider")
            .iter()
            .filter(|r| {
                r.str("realm_id") == realm_id
                    && r.value("enabled").as_bool() == Some(true)
                    && r.value("default_action").as_bool() == Some(true)
            })
            .map(|r| r.str("alias").to_owned())
            .collect();
        for a in actions {
            add_required_action(st, &id, &a);
        }
    }
    id
}

/// `UserAdapter.grantRole`.
pub fn grant_role(st: &mut Staging, user: &str, role: &str) {
    if st
        .find("user_role_mapping", &[("user_id", user), ("role_id", role)])
        .is_none()
    {
        st.insert(
            "user_role_mapping",
            vec![("role_id", json!(role)), ("user_id", json!(user))],
        );
    }
}

/// `UserAdapter.joinGroup`.
pub fn join_group(st: &mut Staging, user: &str, group: &str) {
    if st
        .find(
            "user_group_membership",
            &[("user_id", user), ("group_id", group)],
        )
        .is_none()
    {
        st.insert(
            "user_group_membership",
            vec![
                ("group_id", json!(group)),
                ("user_id", json!(user)),
                ("membership_type", json!("UNMANAGED")),
            ],
        );
    }
}

/// `UserAdapter.addRequiredAction`.
pub fn add_required_action(st: &mut Staging, user: &str, action: &str) {
    if st
        .find(
            "user_required_action",
            &[("user_id", user), ("required_action", action)],
        )
        .is_none()
    {
        st.insert(
            "user_required_action",
            vec![("user_id", json!(user)), ("required_action", json!(action))],
        );
    }
}

fn set_user(st: &mut Staging, user: &str, column: &'static str, value: Value) {
    if let Some(i) = st.position("user_entity", |r| r.str("id") == user) {
        st.set("user_entity", i, column, value);
    }
}

/// `UserAdapter.setEmail`: lower-cased; the constraint is the email unless duplicates are allowed.
fn set_email(st: &mut Staging, realm_id: &str, user: &str, email: Option<String>) {
    let email = email
        .filter(|e| !e.trim().is_empty())
        .map(|e| crate::user_profile::java_lower(&e));
    let duplicates = st
        .find("realm", &[("id", realm_id)])
        .is_some_and(|r| r.value("duplicate_emails_allowed").as_bool() == Some(true));
    let constraint = match &email {
        Some(e) if !duplicates => e.clone(),
        _ => crate::crypto::uuid_v4(),
    };
    set_user(st, user, "email", email.map_or(Value::Null, Value::String));
    set_user(st, user, "email_constraint", json!(constraint));
}

/// `UserAdapter.setAttribute(name, values)` on a new user: the root attributes go to their columns with `values.get(0)`
/// (`first`, a null element included); other attributes store the non-null values (`filter(Objects::nonNull)`,
/// `UserAdapter.java:212`).
/// `AbstractUserRepresentation.attributes` as `StringListMapDeserializer` binds it: an array as its elements, any other
/// value as a one-element list (`"old-email": "bburke@redhat.com"` in upstream's `model/testrealm.json`, read back by
/// `ExportImportTest.testSingleFileRealmWithoutBuiltinsImport`); null keys and null elements left out, as before.
/// Each entry carries its first value (the profile attributes `firstName`, `lastName`, `email`, `username` take it).
fn user_attributes(v: Option<&Value>) -> Vec<(String, Option<String>, Vec<String>)> {
    let Some(Value::Object(m)) = v else {
        return Vec::new();
    };
    m.iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| match v {
            Value::Array(items) => {
                let first = items.first().and_then(|i| text(Some(i)));
                (k.clone(), first, strings(Some(v)))
            }
            scalar => {
                let value = text(Some(scalar));
                (k.clone(), value.clone(), value.into_iter().collect())
            }
        })
        .collect()
}

fn set_attribute(
    st: &mut Staging,
    realm_id: &str,
    user: &str,
    name: &str,
    first: Option<String>,
    values: &[String],
) {
    match name {
        "firstName" => set_user(
            st,
            user,
            "first_name",
            first.map_or(Value::Null, Value::String),
        ),
        "lastName" => set_user(
            st,
            user,
            "last_name",
            first.map_or(Value::Null, Value::String),
        ),
        "email" => set_email(st, realm_id, user, first),
        "username" => {
            if let Some(u) = first {
                set_user(
                    st,
                    user,
                    "username",
                    json!(crate::user_profile::java_lower(&u)),
                );
            }
        }
        _ => {
            for v in values {
                st.insert(
                    "user_attribute",
                    crate::admin::users::attribute_row(user, name, v),
                );
            }
        }
    }
}

/// Whether `UserCredentialManager.updateCredential` answers `false` for the user: it is federated and its link names
/// no enabled user storage provider among the staged components (a realm import's, or the realm's stored ones in a
/// partial import's snapshot). A staging without a `component` table cannot tell and stores the credential.
fn credential_updates_refused(st: &Staging, link: Option<&str>) -> bool {
    let Some(link) = link else {
        return false;
    };
    if st.tables.table("component").is_none() {
        return false;
    }
    let enabled = st.rows("component").iter().any(|c| {
        c.str("id") == link
            && c.str("provider_type") == "org.keycloak.storage.UserStorageProvider"
            && st
                .rows("component_config")
                .iter()
                .find(|r| r.str("component_id") == link && r.str("name") == "enabled")
                .is_none_or(|r| r.str("value").eq_ignore_ascii_case("true"))
    });
    !enabled
}

/// Whether the user's link names a staged, enabled Kerberos provider under `editMode: READ_ONLY` that supports
/// passwords (`allowPasswordAuthentication`): `KerberosFederationProvider.updateCredential` throws
/// `ReadOnlyException` for a `value`, which nothing in the import catches.
fn kerberos_read_only(st: &Staging, link: Option<&str>) -> bool {
    let Some(link) = link else {
        return false;
    };
    if st.tables.table("component").is_none() {
        return false;
    }
    let config = |name: &str| {
        st.rows("component_config")
            .iter()
            .find(|r| r.str("component_id") == link && r.str("name") == name)
            .map(|r| r.str("value").to_owned())
    };
    st.rows("component").iter().any(|c| {
        c.str("id") == link
            && c.str("provider_type") == "org.keycloak.storage.UserStorageProvider"
            && c.str("provider_id") == "kerberos"
    }) && config("enabled").is_none_or(|v| v.eq_ignore_ascii_case("true"))
        && config("editMode").as_deref() == Some("READ_ONLY")
        && config("allowPasswordAuthentication").is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `PasswordCredentialProvider.createCredential` over an existing password: `JpaUserCredentialStore.updateCredential`'s
/// columns from the new credential, the id and priority kept, the entity's `@Version` bumped.
fn update_password(
    st: &mut Staging,
    i: usize,
    created: Value,
    label: Value,
    secret: Value,
    data: Value,
) {
    let version = st.rows("credential")[i]
        .value("version")
        .as_i64()
        .unwrap_or(0);
    st.set("credential", i, "created_date", created);
    st.set("credential", i, "user_label", label);
    st.set("credential", i, "type", json!("password"));
    st.set("credential", i, "secret_data", secret);
    st.set("credential", i, "credential_data", data);
    st.set("credential", i, "version", json!(version + 1));
}

/// The user's staged credentials, by priority.
fn staged_credentials(st: &Staging, user: &str) -> Vec<crate::users::Credential> {
    let mut rows: Vec<crate::users::Credential> = st
        .rows("credential")
        .iter()
        .filter(|r| r.str("user_id") == user)
        .map(|r| crate::users::Credential {
            id: r.str("id").to_owned(),
            kind: r.str("type").to_owned(),
            secret_data: r.str("secret_data").to_owned(),
            credential_data: r.str("credential_data").to_owned(),
            priority: r.value("priority").as_i64().unwrap_or(0),
            created_date: r.value("created_date").as_i64(),
            version: r.value("version").as_i64().unwrap_or(0),
            user_label: r.value("user_label").as_str().map(str::to_owned),
        })
        .collect();
    rows.sort_by_key(|c| c.priority);
    rows
}

/// `PasswordCredentialProvider.createCredential` after the password in `before` (the user's credentials before the
/// update) was replaced: [`crate::admin::users::password_history_writes`] applied to the staging.
fn keep_history(
    st: &mut Staging,
    realm: &crate::realm::Realm,
    user: &str,
    before: &[crate::users::Credential],
) {
    let Some(old) = before.iter().find(|c| c.kind == "password") else {
        return;
    };
    let policy = crate::credential::PasswordPolicy::parse(realm.column_str("password_policy"));
    let mut existing = staged_credentials(st, user);
    for w in crate::admin::users::password_history_writes(&policy, user, old, &mut existing) {
        match w {
            crate::store::Write::Insert { table, values } => {
                st.insert(table, values);
            }
            crate::store::Write::Update { table, key, set } => {
                let id = key
                    .iter()
                    .find(|(c, _)| *c == "id")
                    .and_then(|(_, v)| v.as_str())
                    .unwrap_or_default();
                if let Some(i) = st.position(table, |r| r.str("id") == id) {
                    for (column, value) in set {
                        st.set(table, i, column, value);
                    }
                }
            }
            crate::store::Write::Delete { table, key } => {
                let id = key
                    .iter()
                    .find(|(c, _)| *c == "id")
                    .and_then(|(_, v)| v.as_str())
                    .unwrap_or_default();
                if let Some(i) = st.position(table, |r| r.str("id") == id) {
                    st.remove(table, i);
                }
            }
            _ => {}
        }
    }
}

/// What `RepresentationToModel.convertDeprecatedCredentialsFormat` makes of one credential representation.
#[derive(Debug, PartialEq)]
pub(crate) enum DeprecatedCredential {
    /// Left as it is: not in the pre-12 format, or (after the warning) of a type the conversion does not know.
    Kept,
    /// Rewritten from `hashedSaltedValue`, `salt`, `hashIterations`, `algorithm`, `digits`, `counter`, `period`.
    Converted {
        kind: String,
        credential_data: String,
        secret_data: String,
    },
}

/// `RepresentationToModel.convertDeprecatedCredentialsFormat` for one credential of the user `username` (as the
/// representation gives it): a credential without `value` that lacks `credentialData` or `secretData` logs the
/// deprecation warning; `password` / `password-history` get `PasswordCredentialData` and a hand-written secret (no
/// escaping, `null` concatenated as Java does), `totp` / `hotp` become `otp` with `OTPCredentialData` /
/// `OTPSecretData`, serialized as `JsonSerialization` does (`NON_NULL`). `text` and `int` read the credential's
/// non-null properties. The `Err` is the `NullPointerException` message of a missing `int` the DTO constructors
/// unbox.
pub(crate) fn convert_deprecated_credential(
    username: Option<&str>,
    text: &dyn Fn(&str) -> Option<String>,
    int: &dyn Fn(&str) -> Option<i64>,
) -> Result<DeprecatedCredential, String> {
    if (text("credentialData").is_some() && text("secretData").is_some()) || text("value").is_some()
    {
        return Ok(DeprecatedCredential::Kept);
    }
    let thread = super::log_thread();
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.models.utils.RepresentationToModel",
        logger_class: "org.jboss.logging.Logger",
        thread_id: if thread == "main" { 1 } else { 0 },
        thread: &thread,
        message: &format!(
            "Using deprecated 'credentials' format in JSON representation for user '{}'. It will be removed in future \
             versions",
            username.unwrap_or("null")
        ),
    });
    let unboxed = |name: &str, getter: &str| {
        int(name).ok_or_else(|| {
            format!(
                "java.lang.NullPointerException: Cannot invoke \"java.lang.Integer.intValue()\" because the return \
                 value of \"org.keycloak.representations.idm.CredentialRepresentation.{getter}()\" is null"
            )
        })
    };
    let quoted = |v: &str| serde_json::to_string(v).expect("a string serializes");
    let algorithm =
        text("algorithm").map_or_else(String::new, |a| format!(",\"algorithm\":{}", quoted(&a)));
    let kind = text("type");
    match kind.as_deref() {
        Some(k @ ("password" | "password-history")) => {
            let iterations = unboxed("hashIterations", "getHashIterations")?;
            let java = |v: Option<String>| v.unwrap_or_else(|| "null".to_owned());
            Ok(DeprecatedCredential::Converted {
                kind: k.to_owned(),
                credential_data: format!(
                    "{{\"hashIterations\":{}{algorithm},\"additionalParameters\":{{}}}}",
                    iterations as i32
                ),
                secret_data: format!(
                    "{{\"value\":\"{}\",\"salt\":\"{}\"}}",
                    java(text("hashedSaltedValue")),
                    java(text("salt"))
                ),
            })
        }
        Some(k @ ("totp" | "hotp")) => {
            let digits = unboxed("digits", "getDigits")?;
            let counter = unboxed("counter", "getCounter")?;
            let period = unboxed("period", "getPeriod")?;
            Ok(DeprecatedCredential::Converted {
                kind: "otp".to_owned(),
                credential_data: format!(
                    "{{\"subType\":{},\"digits\":{},\"counter\":{},\"period\":{}{algorithm}}}",
                    quoted(k),
                    digits as i32,
                    counter as i32,
                    period as i32
                ),
                secret_data: text("hashedSaltedValue").map_or_else(
                    || "{}".to_owned(),
                    |v| format!("{{\"value\":{}}}", quoted(&v)),
                ),
            })
        }
        _ => Ok(DeprecatedCredential::Kept),
    }
}

/// [`convert_deprecated_credential`] over every credential of a user representation, before any is stored.
fn convert_deprecated_credentials(
    rep: &Value,
    credentials: &[Value],
) -> Result<Vec<Value>, Failure> {
    let username = text(field(rep, "username"));
    credentials
        .iter()
        .map(|c| {
            let converted =
                convert_deprecated_credential(username.as_deref(), &|k| text(field(c, k)), &|k| {
                    int(field(c, k))
                })
                .map_err(Failure::Server)?;
            let mut c = c.clone();
            if let (
                DeprecatedCredential::Converted {
                    kind,
                    credential_data,
                    secret_data,
                },
                Value::Object(m),
            ) = (converted, &mut c)
            {
                m.insert("type".into(), json!(kind));
                m.insert("credentialData".into(), json!(credential_data));
                m.insert("secretData".into(), json!(secret_data));
            }
            Ok(c)
        })
        .collect()
}

/// `RepresentationToModel.createCredentials` (not an admin request): the deprecated format converted first, then a
/// `value` goes through the realm's password policy and hashing, stored credentials are kept as given.
fn create_credentials(
    st: &mut Staging,
    realm: &crate::realm::Realm,
    user: &str,
    username: &str,
    email: Option<&str>,
    rep: &Value,
) -> Result<(), Failure> {
    let Some(Value::Array(credentials)) = field(rep, "credentials") else {
        return Ok(());
    };
    let credentials = convert_deprecated_credentials(rep, credentials)?;
    let values_refused =
        credential_updates_refused(st, text(field(rep, "federationLink")).as_deref());
    for c in &credentials {
        // A credential whose id the user already has is skipped (`getStoredCredentialById`).
        if let Some(id) = text(field(c, "id"))
            && st
                .find("credential", &[("id", id.as_str()), ("user_id", user)])
                .is_some()
        {
            continue;
        }
        let priority = |st: &Staging| {
            st.rows("credential")
                .iter()
                .filter(|r| r.str("user_id") == user)
                .filter_map(|r| r.value("priority").as_i64())
                .max()
                .map_or(10, |p| p + 10)
        };
        if let Some(value) = text(field(c, "value")).filter(|v| !v.is_empty()) {
            if values_refused {
                continue;
            }
            if kerberos_read_only(st, text(field(rep, "federationLink")).as_deref()) {
                return Err(Failure::Server(
                    "org.keycloak.storage.ReadOnlyException: Can't change password in Keycloak database. Change \
                     password with your Kerberos server"
                        .into(),
                ));
            }
            let stored = staged_credentials(st, user);
            if let Some((key, _)) =
                crate::admin::users::password_policy_error(realm, username, email, &stored, &value)
            {
                return Err(Failure::PasswordPolicy {
                    user: username.to_owned(),
                    key,
                });
            }
            let policy =
                crate::credential::PasswordPolicy::parse(realm.column_str("password_policy"));
            let (secret, data) = crate::credential::encode(&policy, &value);
            match st.position("credential", |r| {
                r.str("user_id") == user && r.str("type") == "password"
            }) {
                Some(i) => {
                    update_password(
                        st,
                        i,
                        json!(now_millis()),
                        Value::Null,
                        json!(secret),
                        json!(data),
                    );
                    keep_history(st, realm, user, &stored);
                }
                None => {
                    let p = priority(st);
                    st.insert(
                        "credential",
                        vec![
                            ("id", json!(crate::crypto::uuid_v4())),
                            ("type", json!("password")),
                            ("user_id", json!(user)),
                            ("created_date", json!(now_millis())),
                            ("user_label", Value::Null),
                            ("secret_data", json!(secret)),
                            ("credential_data", json!(data)),
                            ("priority", json!(p)),
                            ("version", json!(0)),
                        ],
                    );
                }
            }
        } else if text(field(c, "type")).as_deref() == Some("password")
            && let Some(i) = st.position("credential", |r| {
                r.str("user_id") == user && r.str("type") == "password"
            })
        {
            // `PasswordCredentialProvider.createCredential`: a password exists, so it is updated in place.
            let s = |k: &str| text(field(c, k)).map_or(Value::Null, Value::String);
            let created =
                int(field(c, "createdDate")).map_or_else(|| json!(now_millis()), Value::from);
            let stored = staged_credentials(st, user);
            update_password(
                st,
                i,
                created,
                s("userLabel"),
                s("secretData"),
                s("credentialData"),
            );
            keep_history(st, realm, user, &stored);
        } else if text(field(c, "type")).as_deref() == Some(crate::admin::users::PASSWORD_HISTORY) {
            // `createCredentialThroughProvider`: no `CredentialProvider` supports the type, so nothing is stored.
            continue;
        } else {
            let p = priority(st);
            let s = |k: &str| text(field(c, k)).map_or(Value::Null, Value::String);
            st.insert(
                "credential",
                vec![
                    (
                        "id",
                        text(field(c, "id"))
                            .map_or_else(|| json!(crate::crypto::uuid_v4()), Value::String),
                    ),
                    ("type", s("type")),
                    ("user_id", json!(user)),
                    (
                        "created_date",
                        match int(field(c, "createdDate")) {
                            Some(t) => Value::from(t),
                            None if text(field(c, "type")).is_some_and(|t| {
                                crate::admin::users::CREATED_DATE_STAMPED.contains(&t.as_str())
                            }) =>
                            {
                                json!(now_millis())
                            }
                            None => Value::Null,
                        },
                    ),
                    ("user_label", s("userLabel")),
                    ("secret_data", s("secretData")),
                    ("credential_data", s("credentialData")),
                    ("priority", json!(p)),
                    ("version", json!(0)),
                ],
            );
        }
    }
    Ok(())
}

/// `KeycloakModelUtils.findGroupByPath` over the staged rows (`admin::groups::find_id_by_path`).
pub fn group_by_path(st: &Staging, realm_id: &str, path: &str) -> Option<String> {
    let groups = st.rows("keycloak_group");
    crate::admin::groups::find_id_by_path(path, |parent, name| {
        let parent = parent.unwrap_or(" ");
        groups
            .iter()
            .find(|g| {
                g.str("realm_id") == realm_id
                    && g.value("type").as_i64().unwrap_or(0) == 0
                    && g.str("parent_group") == parent
                    && g.str("name") == name
            })
            .map(|g| g.str("id").to_owned())
    })
}

/// `DefaultExportImportManager.createUser`.
pub fn create_user(
    st: &mut Staging,
    realm: &crate::realm::Realm,
    rep: &Value,
) -> Result<String, Failure> {
    let realm_id = realm.id.as_str();
    let username = text(field(rep, "username")).ok_or_else(|| {
        Failure::Server(
            "Cannot invoke \"String.toLowerCase()\" because \"username\" is null".into(),
        )
    })?;
    let user = add_user(st, realm_id, text(field(rep, "id")), &username, false);
    set_user(
        st,
        &user,
        "enabled",
        json!(boolean(field(rep, "enabled")) == Some(true)),
    );
    if let Some(t) = int(field(rep, "createdTimestamp")) {
        set_user(st, &user, "created_timestamp", json!(t));
    }
    let email = text(field(rep, "email"));
    set_email(st, realm_id, &user, email.clone());
    if let Some(v) = boolean(field(rep, "emailVerified")) {
        set_user(st, &user, "email_verified", json!(v));
    }
    set_user(
        st,
        &user,
        "first_name",
        text(field(rep, "firstName")).map_or(Value::Null, Value::String),
    );
    set_user(
        st,
        &user,
        "last_name",
        text(field(rep, "lastName")).map_or(Value::Null, Value::String),
    );
    set_user(
        st,
        &user,
        "federation_link",
        text(field(rep, "federationLink")).map_or(Value::Null, Value::String),
    );
    // Sorted by name (`Map.Entry.comparingByKey`).
    let mut attributes = user_attributes(field(rep, "attributes"));
    attributes.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    for (name, first, values) in attributes {
        set_attribute(st, realm_id, &user, &name, first, &values);
    }
    for action in strings(field(rep, "requiredActions")) {
        let upper = action.to_uppercase();
        let action = if REQUIRED_ACTIONS.contains(&upper.as_str()) {
            upper
        } else {
            action
        };
        add_required_action(st, &user, &action);
    }
    let stored_username = username.to_lowercase();
    let stored_email = st
        .find("user_entity", &[("id", &user)])
        .and_then(|r| r.opt("email").map(str::to_owned));
    create_credentials(
        st,
        realm,
        &user,
        &stored_username,
        stored_email.as_deref(),
        rep,
    )?;
    if let Some(Value::Array(identities)) = field(rep, "federatedIdentities") {
        for i in identities {
            st.insert(
                "federated_identity",
                vec![
                    (
                        "identity_provider",
                        text(field(i, "identityProvider")).map_or(Value::Null, Value::String),
                    ),
                    ("realm_id", json!(realm_id)),
                    (
                        "federated_user_id",
                        text(field(i, "userId")).map_or(Value::Null, Value::String),
                    ),
                    (
                        "federated_username",
                        text(field(i, "userName")).map_or(Value::Null, Value::String),
                    ),
                    ("token", Value::Null),
                    ("user_id", json!(user)),
                ],
            );
        }
    }
    // `createRoleMappings`.
    for name in strings(field(rep, "realmRoles")) {
        let role = roles::realm_role_or_add(st, realm_id, name.trim())?;
        grant_role(st, &user, &role);
    }
    for (client_id, names) in string_lists(field(rep, "clientRoles")) {
        let client = roles::client_by_client_id(st, realm_id, &client_id).ok_or_else(|| {
            Failure::Server(format!(
                "Unable to find client role mappings for client: {client_id}"
            ))
        })?;
        for name in names {
            let role = roles::client_role_or_add(st, realm_id, &client, name.trim())?;
            grant_role(st, &user, &role);
        }
    }
    if let Some(n) = int(field(rep, "notBefore")) {
        set_user(st, &user, "not_before", json!(n));
    }
    if let Some(client_id) = text(field(rep, "serviceAccountClientId")) {
        let client = roles::client_by_client_id(st, realm_id, &client_id).ok_or_else(|| {
            Failure::Server(format!(
                "Unable to find client specified for service account link. Client: {client_id}"
            ))
        })?;
        set_user(st, &user, "service_account_client_link", json!(client));
    }
    for path in strings(field(rep, "groups")) {
        let group = group_by_path(st, realm_id, &path).ok_or_else(|| {
            Failure::Server(format!("Unable to find group specified by path: {path}"))
        })?;
        join_group(st, &user, &group);
    }
    Ok(user)
}

/// `RepresentationToModel.toModel(realm, UserConsentRepresentation)`: the consent's client (by `clientId`) and granted
/// scopes (by name as a client scope, else as a client's clientId; then the client's optional `offline_access` scope
/// when `grantedRealmRoles` holds `offline_access`).
pub fn resolve_consent(
    st: &Staging,
    realm_id: &str,
    consent: &Value,
) -> Result<(String, Vec<String>), Failure> {
    let client_id = text(field(consent, "clientId"));
    let client = client_id
        .as_deref()
        .and_then(|c| roles::client_by_client_id(st, realm_id, c))
        .ok_or_else(|| {
            Failure::Server(format!(
                "Unable to find client consent mappings for client: {}",
                client_id.as_deref().unwrap_or("null")
            ))
        })?;
    let mut scopes: Vec<String> = Vec::new();
    for name in strings(field(consent, "grantedClientScopes")) {
        // `KeycloakModelUtils.getClientScopeByName`: the realm's client scope of that name, else the client with
        // that clientId (a client granted as a scope).
        let scope = super::clients::client_scope_by_name(st, realm_id, &name)
            .map(|(id, _)| id)
            .or_else(|| roles::client_by_client_id(st, realm_id, &name))
            .ok_or_else(|| {
                Failure::Server(format!(
                    "Unable to find client scope referenced in consent mappings of user. Client scope name: {name}"
                ))
            })?;
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    if strings(field(consent, "grantedRealmRoles"))
        .iter()
        .any(|r| r == "offline_access")
    {
        // `client.getClientScopes(false).get(OFFLINE_ACCESS)`: the client's optional scope of that name.
        let offline =
            super::clients::attached(st, &client)
                .into_iter()
                .find_map(|(scope, default)| {
                    (!default
                        && st
                            .find("client_scope", &[("id", &scope)])
                            .is_some_and(|r| r.str("name") == "offline_access"))
                    .then_some(scope)
                });
        match offline {
            Some(scope) => {
                if !scopes.contains(&scope) {
                    scopes.push(scope);
                }
            }
            None => {
                crate::admin::warn(
                    "Unable to find offline_access scope referenced in grantedRoles of user",
                );
                // `addConsent` reads the null scope's id.
                return Err(Failure::Server("java.lang.NullPointerException".into()));
            }
        }
    }
    Ok((client, scopes))
}

/// `DefaultExportImportManager.createUser`'s `clientConsents`: each `RepresentationToModel.toModel(realm, consentRep)`
/// (the client by `clientId`, the granted scopes by name, `grantedRealmRoles` holding `offline_access` granting the
/// client's optional `offline_access` scope) added by `JpaUserProvider.addConsent`, which dates the consent now (the
/// representation's dates are ignored). A second consent to the same client is the unique key `uk_local_consent` at
/// the flush: the commit answers it (409 `Duplicate resource error`, the store mapping the driver's unique violation) on the stores that have the key; the H2 schema has none, so the oracle's dev stores keep both rows.
pub fn create_consents(
    st: &mut Staging,
    realm_id: &str,
    user: &str,
    rep: &Value,
) -> Result<(), Failure> {
    let Some(Value::Array(consents)) = field(rep, "clientConsents") else {
        return Ok(());
    };
    for consent in consents {
        let (client, scopes) = resolve_consent(st, realm_id, consent)?;
        let id = crate::crypto::uuid_v4();
        let now = now_millis();
        st.insert(
            "user_consent",
            vec![
                ("id", json!(id)),
                ("client_id", json!(client)),
                ("user_id", json!(user)),
                ("created_date", json!(now)),
                ("last_updated_date", json!(now)),
                ("client_storage_provider", Value::Null),
                ("external_client_id", Value::Null),
            ],
        );
        for scope in scopes {
            st.insert(
                "user_consent_client_scope",
                vec![("user_consent_id", json!(id)), ("scope_id", json!(scope))],
            );
        }
    }
    Ok(())
}
