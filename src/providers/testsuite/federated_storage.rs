//! The old suite's `FederatedStorageExportImportTest`: its run-on-server lambdas create a realm through
//! `RealmManager.createRealm(name)`, give it a role and a group, and write and read a federated user (`f:1:…`) through
//! `UserStorageUtil.userFederatedStorage(session)`, which is `JpaUserFederatedStorageProvider` (26.5.3):
//!
//! - every write but a removal first makes the user's index row (`createIndex`: `FEDERATED_USER`, once per id);
//! - each row carries the realm and the id's storage provider (`StorageId.getProviderId()`: `1` for `f:1:path`);
//! - attributes and required actions are read by user and realm, credentials, role mappings and groups by user alone;
//! - `setNotBeforeForUser` is the attribute `fedNotBefore`;
//! - a credential is refused (`ModelDuplicateException`, "Device already exists with the same name") when another
//!   credential of the user has the same label, trimmed and compared ignoring case; a new one goes last
//!   (`priority` of the last plus `JpaUserCredentialStore.PRIORITY_DIFFERENCE`).
//!
//! The JPA entity manager flushes before each query, so the provider's reads see its own writes: here each write is
//! executed at once. Boundary: a body that fails half-way keeps the writes made before the failure, where Keycloak
//! rolls the transaction back; the ported bodies fail only on a test's own assertion.

use serde_json::{Value, json};

use crate::providers::custom_storage;
use crate::providers::lambdas::Stop;
use crate::providers::run_on_server::Thrown;
use crate::realm::Realm;
use crate::store::{self, Write};

/// `JpaUserCredentialStore.PRIORITY_DIFFERENCE`.
const PRIORITY_DIFFERENCE: i64 = 10;

/// `JpaUserFederatedStorageProvider.setNotBeforeForUser`'s attribute.
const NOT_BEFORE: &str = "fedNotBefore";

/// `ModelDuplicateException`'s message for a credential label taken (`validateDuplicateUserCredential`).
pub(super) const DUPLICATE_LABEL: &str = "Device already exists with the same name";

/// A failure of a provider call the test catches: `ModelDuplicateException` with its message.
#[derive(Debug, PartialEq)]
pub(super) struct Duplicate(pub(super) &'static str);

/// `RealmManager.createRealm(name)`: the realm set up as the import of a representation naming only the realm sets
/// it up (`setupRealmDefaults`, the default role, the built-in clients, flows, required actions and client scopes).
/// Boundary: `createRealm` and `importRealm` differ in details no test of this class reads (the import also applies
/// the representation's defaults); an existing name is a server failure here, a constraint violation in Keycloak.
pub(super) async fn create_realm(name: &str) -> Result<std::sync::Arc<Realm>, Stop> {
    let body = serde_json::to_vec(&json!({ "realm": name })).map_err(|e| e.to_string())?;
    crate::admin::realms::import(&body)
        .await
        .map_err(|r| Stop::Server(format!("realm creation refused ({})", r.status)))?;
    crate::realm::realm(name).ok_or(Stop::Thrown(Thrown::NullPointer))
}

/// `realm.addRole(name)`: a realm role (`JpaRealmProvider.addRealmRole`), the realm's model refreshed; its id.
pub(super) async fn add_role(realm: &Realm, name: &str) -> Result<String, Stop> {
    let id = crate::crypto::uuid_v4();
    let writes = vec![Write::Insert {
        table: "keycloak_role",
        values: vec![
            ("id", json!(id)),
            ("client_realm_constraint", json!(realm.id)),
            ("client_role", json!(false)),
            ("description", Value::Null),
            ("name", json!(name)),
            ("realm_id", json!(realm.id)),
            ("client", Value::Null),
            ("realm", Value::Null),
        ],
    }];
    store::backend().execute(&writes).await?;
    if crate::realm::model_reads(&writes) {
        crate::realm::apply_writes(&realm.id, &writes).await?;
    }
    Ok(id)
}

/// `realm.createGroup(name)`: a top-level realm group (`JpaRealmProvider.createGroup`); its id.
pub(super) async fn create_group(realm: &Realm, name: &str) -> Result<String, Stop> {
    let id = crate::crypto::uuid_v4();
    let writes = vec![Write::Insert {
        table: "keycloak_group",
        values: vec![
            ("id", json!(id)),
            ("name", json!(name)),
            ("parent_group", json!(crate::admin::groups::TOP_PARENT)),
            ("realm_id", json!(realm.id)),
            ("type", json!(0)),
            ("description", Value::Null),
        ],
    }];
    store::backend().execute(&writes).await?;
    if crate::realm::model_reads(&writes) {
        crate::realm::apply_writes(&realm.id, &writes).await?;
    }
    Ok(id)
}

/// `realm.getRole(name)`: the realm role's id.
pub(super) async fn realm_role(realm: &Realm, name: &str) -> Result<Option<String>, Stop> {
    let rows = store::backend()
        .select(
            "keycloak_role",
            &[("realm_id", json!(realm.id)), ("name", json!(name))],
        )
        .await?;
    Ok(rows
        .iter()
        .find(|r| r.value("client_role").as_bool() != Some(true))
        .map(|r| r.str("id").to_owned()))
}

/// `realm.getGroupById(id)`: whether the realm has that group.
pub(super) async fn group_exists(realm: &Realm, id: &str) -> Result<bool, Stop> {
    let rows = store::backend()
        .select(
            "keycloak_group",
            &[("id", json!(id)), ("realm_id", json!(realm.id))],
        )
        .await?;
    Ok(!rows.is_empty())
}

/// `StorageId.getProviderId()` of a user id: null for a local id.
fn provider(user_id: &str) -> Value {
    custom_storage::storage_id(user_id).map_or(Value::Null, |(p, _)| json!(p))
}

/// The user's realm and storage provider columns of a `FED_USER_*` row.
fn owner(realm: &Realm, user_id: &str) -> [(&'static str, Value); 3] {
    [
        ("user_id", json!(user_id)),
        ("realm_id", json!(realm.id)),
        ("storage_provider_id", provider(user_id)),
    ]
}

/// `createIndex(realm, userId)`.
async fn create_index(realm: &Realm, user_id: &str) -> Result<(), Stop> {
    if let Some(w) = custom_storage::index_write(&realm.id, user_id).await? {
        store::backend().execute(&[w]).await?;
    }
    Ok(())
}

/// `setAttribute(realm, userId, name, values)`: the attribute's values replaced.
pub(super) async fn set_attribute(
    realm: &Realm,
    user_id: &str,
    name: &str,
    values: &[&str],
) -> Result<(), Stop> {
    create_index(realm, user_id).await?;
    // `deleteUserFederatedAttributesByUserAndName`.
    let mut writes = vec![Write::Delete {
        table: "fed_user_attribute",
        key: vec![
            ("user_id", json!(user_id)),
            ("realm_id", json!(realm.id)),
            ("name", json!(name)),
        ],
    }];
    for v in values {
        writes.push(custom_storage::attribute_row(&realm.id, user_id, name, v));
    }
    store::backend().execute(&writes).await?;
    Ok(())
}

/// `setSingleAttribute(realm, userId, name, value)`.
pub(super) async fn set_single_attribute(
    realm: &Realm,
    user_id: &str,
    name: &str,
    value: &str,
) -> Result<(), Stop> {
    set_attribute(realm, user_id, name, &[value]).await
}

/// `setNotBeforeForUser(realm, userId, notBefore)`: "tracked as attribute for now".
pub(super) async fn set_not_before(
    realm: &Realm,
    user_id: &str,
    not_before: i32,
) -> Result<(), Stop> {
    set_single_attribute(realm, user_id, NOT_BEFORE, &not_before.to_string()).await
}

/// `getAttributes(realm, userId)`: (name, values) in the order of the rows, each name once.
pub(super) async fn attributes(
    realm: &Realm,
    user_id: &str,
) -> Result<Vec<(String, Vec<String>)>, Stop> {
    let rows = store::backend()
        .select(
            "fed_user_attribute",
            &[("user_id", json!(user_id)), ("realm_id", json!(realm.id))],
        )
        .await?;
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for r in rows.iter() {
        let value = r
            .opt("value")
            .or(r.value("long_value").as_str())
            .unwrap_or_default()
            .to_owned();
        match out.iter_mut().find(|(n, _)| n == r.str("name")) {
            Some((_, values)) => values.push(value),
            None => out.push((r.str("name").to_owned(), vec![value])),
        }
    }
    Ok(out)
}

/// `getNotBeforeOfUser(realm, userId)`: the `fedNotBefore` attribute, 0 without it.
pub(super) async fn not_before(realm: &Realm, user_id: &str) -> Result<i64, Stop> {
    let attrs = attributes(realm, user_id).await?;
    match attrs
        .iter()
        .find(|(n, _)| n == NOT_BEFORE)
        .and_then(|(_, v)| v.first())
    {
        None => Ok(0),
        Some(v) => v.parse::<i32>().map(i64::from).map_err(|_| {
            Stop::Server(format!(
                "java.lang.NumberFormatException: For input string: \"{v}\""
            ))
        }),
    }
}

/// `addRequiredAction(realm, userId, action)`: once per (user, action).
pub(super) async fn add_required_action(
    realm: &Realm,
    user_id: &str,
    action: &str,
) -> Result<(), Stop> {
    let existing = store::backend()
        .select(
            "fed_user_required_action",
            &[
                ("user_id", json!(user_id)),
                ("required_action", json!(action)),
            ],
        )
        .await?;
    if !existing.is_empty() {
        return Ok(());
    }
    create_index(realm, user_id).await?;
    let mut values = owner(realm, user_id).to_vec();
    values.push(("required_action", json!(action)));
    store::backend()
        .execute(&[Write::Insert {
            table: "fed_user_required_action",
            values,
        }])
        .await?;
    Ok(())
}

/// `getRequiredActionsStream(realm, userId)`: distinct.
pub(super) async fn required_actions(realm: &Realm, user_id: &str) -> Result<Vec<String>, Stop> {
    let rows = store::backend()
        .select(
            "fed_user_required_action",
            &[("user_id", json!(user_id)), ("realm_id", json!(realm.id))],
        )
        .await?;
    let mut out: Vec<String> = Vec::new();
    for r in rows.iter() {
        let a = r.str("required_action").to_owned();
        if !out.contains(&a) {
            out.push(a);
        }
    }
    Ok(out)
}

/// `grantRole(realm, userId, role)`.
pub(super) async fn grant_role(realm: &Realm, user_id: &str, role_id: &str) -> Result<(), Stop> {
    create_index(realm, user_id).await?;
    let mut values = owner(realm, user_id).to_vec();
    values.push(("role_id", json!(role_id)));
    store::backend()
        .execute(&[Write::Insert {
            table: "fed_user_role_mapping",
            values,
        }])
        .await?;
    Ok(())
}

/// `getRoleMappingsStream(realm, userId)`: the mapped role ids (by user alone).
pub(super) async fn role_mappings(user_id: &str) -> Result<Vec<String>, Stop> {
    let rows = store::backend()
        .select("fed_user_role_mapping", &[("user_id", json!(user_id))])
        .await?;
    Ok(rows.iter().map(|r| r.str("role_id").to_owned()).collect())
}

/// `joinGroup(realm, userId, group)`.
pub(super) async fn join_group(realm: &Realm, user_id: &str, group_id: &str) -> Result<(), Stop> {
    create_index(realm, user_id).await?;
    let mut values = owner(realm, user_id).to_vec();
    values.push(("group_id", json!(group_id)));
    store::backend()
        .execute(&[Write::Insert {
            table: "fed_user_group_membership",
            values,
        }])
        .await?;
    Ok(())
}

/// `getGroupsStream(realm, userId)`: the member group ids (by user alone).
pub(super) async fn groups(user_id: &str) -> Result<Vec<String>, Stop> {
    let rows = store::backend()
        .select("fed_user_group_membership", &[("user_id", json!(user_id))])
        .await?;
    Ok(rows.iter().map(|r| r.str("group_id").to_owned()).collect())
}

/// `getStoredUsersCount(realm)`: the realm's index rows.
pub(super) async fn stored_users_count(realm: &Realm) -> Result<i64, Stop> {
    let rows = store::backend()
        .select("federated_user", &[("realm_id", json!(realm.id))])
        .await?;
    Ok(rows.iter().count() as i64)
}

/// A `CredentialModel` of the federated storage.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Credential {
    pub(super) id: Option<String>,
    pub(super) kind: String,
    pub(super) user_label: Option<String>,
    pub(super) created_date: Option<i64>,
    pub(super) secret_data: String,
    pub(super) credential_data: String,
}

/// A stored credential row: (id, label, priority), as the duplicate check and the priority read it.
#[derive(Debug, Clone)]
struct Stored {
    id: String,
    user_label: Option<String>,
    priority: i64,
}

/// `PasswordHashProvider.encodedCredential(rawPassword, policy.getHashIterations())` of
/// `FederatedStorageExportImportTest.getHashProvider(session, realm.getPasswordPolicy())`: the policy's algorithm, else
/// the default provider (`argon2`); a `password` credential without created date or label.
pub(super) fn encoded_password(realm: &Realm, raw: &str) -> Credential {
    let policy = crate::credential::PasswordPolicy::parse(realm.column_str("password_policy"));
    let (secret_data, credential_data) = crate::credential::encode(&policy, raw);
    Credential {
        id: None,
        kind: "password".into(),
        user_label: None,
        created_date: None,
        secret_data,
        credential_data,
    }
}

/// `PasswordHashProvider.verify(rawPassword, PasswordCredentialModel.createFromCredentialModel(credential))`.
pub(super) fn verify_password(raw: &str, credential: &Credential) -> bool {
    crate::credential::StoredPassword::parse(&credential.secret_data, &credential.credential_data)
        .is_some_and(|stored| crate::credential::verify(raw, &stored))
}

/// `String.trim()`: every leading and trailing char at or below U+0020.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// `String.equalsIgnoreCase`: the same length and each pair of chars equal, equal upper-cased, or equal lower-cased
/// after upper-casing (per UTF-16 unit; chars here).
fn java_equals_ignore_case(a: &str, b: &str) -> bool {
    if a.encode_utf16().count() != b.encode_utf16().count() {
        return false;
    }
    let single = |c: char, f: fn(char) -> Vec<char>| match f(c).as_slice() {
        [one] => *one,
        _ => c,
    };
    let upper = |c: char| single(c, |c| c.to_uppercase().collect());
    let lower = |c: char| single(c, |c| c.to_lowercase().collect());
    a.chars()
        .zip(b.chars())
        .all(|(x, y)| x == y || upper(x) == upper(y) || lower(upper(x)) == lower(upper(y)))
}

/// `validateDuplicateUserCredential(userId, userLabel, credentialId)` over the user's stored credentials.
fn duplicate_label(
    stored: &[Stored],
    label: Option<&str>,
    excluding: Option<&str>,
) -> Result<(), Duplicate> {
    let Some(label) = label else {
        return Ok(());
    };
    let taken = stored.iter().any(|s| {
        s.user_label
            .as_deref()
            .is_some_and(|l| java_equals_ignore_case(java_trim(l), java_trim(label)))
            && excluding.is_none_or(|id| s.id != id)
    });
    if taken {
        Err(Duplicate(DUPLICATE_LABEL))
    } else {
        Ok(())
    }
}

/// `federatedUserCredentialByUser`: the user's credentials (any realm) by priority.
async fn stored_rows(user_id: &str) -> Result<Vec<(Stored, Credential)>, Stop> {
    let rows = store::backend()
        .select("fed_user_credential", &[("user_id", json!(user_id))])
        .await?;
    let mut out: Vec<(Stored, Credential)> = rows
        .iter()
        .map(|r| {
            let label = r.value("user_label").as_str().map(str::to_owned);
            (
                Stored {
                    id: r.str("id").to_owned(),
                    user_label: label.clone(),
                    priority: r.value("priority").as_i64().unwrap_or(0),
                },
                Credential {
                    id: Some(r.str("id").to_owned()),
                    kind: r.opt("type").unwrap_or_default().to_owned(),
                    user_label: label,
                    created_date: r.value("created_date").as_i64(),
                    secret_data: r.opt("secret_data").unwrap_or_default().to_owned(),
                    credential_data: r.opt("credential_data").unwrap_or_default().to_owned(),
                },
            )
        })
        .collect();
    out.sort_by_key(|(s, _)| s.priority);
    Ok(out)
}

/// `getStoredCredentialsStream(realm, userId)`.
pub(super) async fn stored_credentials(user_id: &str) -> Result<Vec<Credential>, Stop> {
    Ok(stored_rows(user_id)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .collect())
}

/// `createCredential(realm, userId, cred)`: refused for a label taken, else stored last; its id.
pub(super) async fn create_credential(
    realm: &Realm,
    user_id: &str,
    cred: &Credential,
) -> Result<Result<String, Duplicate>, Stop> {
    let stored: Vec<Stored> = stored_rows(user_id)
        .await?
        .into_iter()
        .map(|(s, _)| s)
        .collect();
    if let Err(d) = duplicate_label(&stored, cred.user_label.as_deref(), None) {
        return Ok(Err(d));
    }
    create_index(realm, user_id).await?;
    let id = cred.id.clone().unwrap_or_else(crate::crypto::uuid_v4);
    let priority = stored
        .last()
        .map_or(PRIORITY_DIFFERENCE, |s| s.priority + PRIORITY_DIFFERENCE);
    let mut values = owner(realm, user_id).to_vec();
    values.extend([
        ("id", json!(id)),
        ("created_date", json!(cred.created_date)),
        ("type", json!(cred.kind)),
        ("credential_data", json!(cred.credential_data)),
        ("secret_data", json!(cred.secret_data)),
        ("user_label", json!(cred.user_label)),
        ("priority", json!(priority)),
    ]);
    store::backend()
        .execute(&[Write::Insert {
            table: "fed_user_credential",
            values,
        }])
        .await?;
    Ok(Ok(id))
}

/// `moveCredentialTo(realm, userId, id, newPreviousCredentialId)` (the same rules as
/// `JpaUserCredentialStore.moveCredentialTo`): `false` for a credential the user lacks, or a previous one it lacks; the
/// others renumbered to their place times `PRIORITY_DIFFERENCE`.
pub(super) async fn move_credential_to(
    user_id: &str,
    id: &str,
    previous: Option<&str>,
) -> Result<bool, Stop> {
    let rows = stored_rows(user_id).await?;
    let Some(ours) = rows.iter().position(|(s, _)| s.id == id) else {
        return Ok(false);
    };
    let to = match previous {
        None => 0,
        Some(p) => match rows.iter().position(|(s, _)| s.id == p) {
            Some(i) => i + 1,
            None => return Ok(false),
        },
    };
    let mut list: Vec<&Stored> = rows.iter().map(|(s, _)| s).collect();
    list.insert(to, &rows[ours].0);
    list.remove(if to < ours { ours + 1 } else { ours });
    let writes: Vec<Write> = list
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            let expected = (i as i64 + 1) * PRIORITY_DIFFERENCE;
            (s.priority != expected).then(|| Write::Update {
                table: "fed_user_credential",
                key: vec![("id", json!(s.id))],
                set: vec![("priority", json!(expected))],
            })
        })
        .collect();
    if !writes.is_empty() {
        store::backend().execute(&writes).await?;
    }
    Ok(true)
}

/// `removeStoredCredential(realm, userId, id)`: `false` for a credential the user lacks; the others keep their
/// priorities (the federated provider does not close the gap).
pub(super) async fn remove_credential(user_id: &str, id: &str) -> Result<bool, Stop> {
    let rows = stored_rows(user_id).await?;
    if !rows.iter().any(|(s, _)| s.id == id) {
        return Ok(false);
    }
    store::backend()
        .execute(&[Write::Delete {
            table: "fed_user_credential",
            key: vec![("id", json!(id))],
        }])
        .await?;
    Ok(true)
}

/// `updateCredential(realm, userId, cred)`: nothing for another user's or no credential; refused for a label another
/// credential of the user has.
pub(super) async fn update_credential(
    realm: &Realm,
    user_id: &str,
    cred: &Credential,
) -> Result<Result<(), Duplicate>, Stop> {
    let Some(id) = cred.id.as_deref() else {
        return Ok(Ok(()));
    };
    let entity = store::backend()
        .select("fed_user_credential", &[("id", json!(id))])
        .await?;
    if entity
        .first()
        .is_none_or(|e| e.opt("user_id") != Some(user_id))
    {
        return Ok(Ok(()));
    }
    let stored: Vec<Stored> = stored_rows(user_id)
        .await?
        .into_iter()
        .map(|(s, _)| s)
        .collect();
    if let Err(d) = duplicate_label(&stored, cred.user_label.as_deref(), Some(id)) {
        return Ok(Err(d));
    }
    create_index(realm, user_id).await?;
    store::backend()
        .execute(&[Write::Update {
            table: "fed_user_credential",
            key: vec![("id", json!(id))],
            set: vec![
                ("created_date", json!(cred.created_date)),
                ("type", json!(cred.kind)),
                ("credential_data", json!(cred.credential_data)),
                ("secret_data", json!(cred.secret_data)),
                ("user_label", json!(cred.user_label)),
            ],
        }])
        .await?;
    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(id: &str, label: Option<&str>) -> Stored {
        Stored {
            id: id.into(),
            user_label: label.map(str::to_owned),
            priority: 10,
        }
    }

    #[test]
    fn a_label_is_taken_trimmed_and_ignoring_case() {
        let s = [stored("a", Some(" MyDevice\t")), stored("b", None)];
        assert_eq!(
            duplicate_label(&s, Some("mydevice"), None),
            Err(Duplicate(DUPLICATE_LABEL))
        );
        assert_eq!(duplicate_label(&s, Some("other"), None), Ok(()));
        assert_eq!(duplicate_label(&s, None, None), Ok(()));
        // An update keeps its own label.
        assert_eq!(duplicate_label(&s, Some("MyDevice"), Some("a")), Ok(()));
        assert_eq!(
            duplicate_label(&s, Some("MYDEVICE"), Some("b")),
            Err(Duplicate(DUPLICATE_LABEL))
        );
    }

    #[test]
    fn java_string_helpers() {
        assert_eq!(java_trim("\u{1}  x y \n"), "x y");
        assert!(java_equals_ignore_case("DeviceOne", "deviceone"));
        assert!(!java_equals_ignore_case("DeviceOne", "DeviceTwo"));
        assert!(!java_equals_ignore_case("a", "ab"));
        // `toUpperCase` of the dotless i and of i meet at I.
        assert!(java_equals_ignore_case("\u{131}", "i"));
    }

    #[test]
    fn the_storage_provider_is_the_ids_middle_part() {
        assert_eq!(provider("f:1:path"), json!("1"));
        assert_eq!(provider("local"), Value::Null);
    }
}
