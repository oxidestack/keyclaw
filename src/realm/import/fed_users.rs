//! `federatedUsers`: `DefaultExportImportManager.importFederatedUser` for each, after the users and in the same batch,
//! through `JpaUserFederatedStorageProvider`: an index row (`FEDERATED_USER`, `createIndex`) and the user's attributes,
//! required actions, credentials, role mappings, groups, identity links (`BROKER_LINK`), consents and not-before in
//! the `FED_USER_*` tables, each row carrying the realm and the user id's storage provider (`StorageId`).
//!
//! The batch's entity manager flushes only where the provider asks (`setAttribute`, `addConsent` and each granted
//! scope): a credential sees the user's credentials staged before the last flush (for its duplicate label check and
//! its priority), as the provider's query does. The provider's lookups are by user id alone, so they also see what
//! the store holds for a federated user of another realm with the same id ([`Stored`], loaded before the import:
//! the index row, required actions and credentials).

use serde_json::{Value, json};

use super::{Failure, field, int, roles, string_lists, text};
use crate::realm::rows::Staging;

/// `JpaUserCredentialStore.PRIORITY_DIFFERENCE`.
const PRIORITY_DIFFERENCE: i64 = 10;

/// `FederatedUserAttributeEntity.setValue`: a value over 2024 UTF-16 units goes to `long_value` with its hashes.
fn attribute_values(user: &str, name: &str, value: Option<&str>) -> Vec<(&'static str, Value)> {
    match value {
        Some(v) if v.encode_utf16().count() > 2024 => {
            crate::admin::users::attribute_row(user, name, v)
        }
        v => vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("name", json!(name)),
            ("user_id", json!(user)),
            ("value", v.map_or(Value::Null, |v| json!(v))),
        ],
    }
}

/// What the store holds for the representation's federated user ids (any realm).
#[derive(Debug, Clone, Default)]
pub struct Stored {
    /// `FEDERATED_USER` ids.
    pub index: Vec<String>,
    /// `FED_USER_REQUIRED_ACTION` (user id, action).
    pub required_actions: Vec<(String, String)>,
    /// `FED_USER_CREDENTIAL` (user id, user label, priority).
    pub credentials: Vec<(String, Option<String>, Option<i64>)>,
}

tokio::task_local! {
    static STORED: Stored;
}

/// The stored rows of the federated users `rep` names, for [`with_stored`].
pub async fn load_stored(rep: &Value) -> Result<Stored, String> {
    let mut stored = Stored::default();
    let ids: Vec<String> = field(rep, "federatedUsers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|u| text(field(u, "id")))
        .collect();
    let backend = crate::store::backend();
    for id in ids {
        if stored.index.contains(&id) {
            continue;
        }
        let key = [("id", json!(id))];
        if !backend.select("federated_user", &key).await?.is_empty() {
            stored.index.push(id.clone());
        }
        let key = [("user_id", json!(id))];
        for r in backend
            .select("fed_user_required_action", &key)
            .await?
            .iter()
        {
            stored
                .required_actions
                .push((id.clone(), r.str("required_action").to_owned()));
        }
        for r in backend.select("fed_user_credential", &key).await?.iter() {
            stored.credentials.push((
                id.clone(),
                r.opt("user_label").map(str::to_owned),
                r.value("priority").as_i64(),
            ));
        }
    }
    Ok(stored)
}

/// Runs `f` (the import) with `stored` as what [`import`] finds in the store.
pub fn with_stored<R>(stored: Stored, f: impl FnOnce() -> R) -> R {
    STORED.sync_scope(stored, f)
}

/// The import of one realm's federated users: the staged rows and the batch's flush point.
struct FedUsers<'a> {
    st: &'a mut Staging,
    realm_id: &'a str,
    /// `fed_user_credential` rows staged before the last flush.
    flushed_credentials: usize,
    stored: Stored,
}

impl FedUsers<'_> {
    fn flush(&mut self) {
        self.flushed_credentials = self.st.rows("fed_user_credential").len();
    }

    /// The realm and storage provider columns every `FED_USER_*` row has.
    fn scoped(
        &self,
        user: &str,
        mut values: Vec<(&'static str, Value)>,
    ) -> Vec<(&'static str, Value)> {
        values.push(("realm_id", json!(self.realm_id)));
        values.push((
            "storage_provider_id",
            json!(crate::providers::custom_storage::storage_id(user).map(|(p, _)| p)),
        ));
        values
    }

    /// `createIndex`: the `FEDERATED_USER` row, once per user. A representation without an id fails here (the
    /// entity manager's `find` with a null id), which the import answers as a failed database operation.
    fn index<'u>(&mut self, user: Option<&'u str>) -> Result<&'u str, Failure> {
        let user = user.ok_or_else(|| Failure::BadRequest("Database operation failed".into()))?;
        if !self.stored.index.iter().any(|i| i == user)
            && self.st.find("federated_user", &[("id", user)]).is_none()
        {
            let values = self.scoped(user, vec![("id", json!(user))]);
            self.st.insert("federated_user", values);
        }
        Ok(user)
    }

    /// `setAttribute(realm, userId, name, values)`: the user's values of `name` replaced (and flushed).
    fn set_attribute(
        &mut self,
        user: Option<&str>,
        name: &str,
        values: &[Option<String>],
    ) -> Result<(), Failure> {
        let user = self.index(user)?;
        while let Some(i) = self.st.position("fed_user_attribute", |r| {
            r.str("user_id") == user && r.str("realm_id") == self.realm_id && r.str("name") == name
        }) {
            self.st.remove("fed_user_attribute", i);
        }
        self.flush();
        for v in values {
            let row = self.scoped(user, attribute_values(user, name, v.as_deref()));
            self.st.insert("fed_user_attribute", row);
        }
        Ok(())
    }

    /// `addRequiredAction`: once per user and action.
    fn add_required_action(&mut self, user: Option<&str>, action: &str) -> Result<(), Failure> {
        // `em.find(FederatedUserRequiredActionEntity.class, new Key(userId, action))`: the key is global.
        if let Some(u) = user
            && (self
                .stored
                .required_actions
                .iter()
                .any(|(su, a)| su == u && a == action)
                || self
                    .st
                    .find(
                        "fed_user_required_action",
                        &[("user_id", u), ("required_action", action)],
                    )
                    .is_some())
        {
            return Ok(());
        }
        let user = self.index(user)?;
        let row = self.scoped(
            user,
            vec![("required_action", json!(action)), ("user_id", json!(user))],
        );
        self.st.insert("fed_user_required_action", row);
        Ok(())
    }

    /// `createCredential(realm, userId, RepresentationToModel.toModel(cred))`.
    fn create_credential(&mut self, user: Option<&str>, cred: &Value) -> Result<(), Failure> {
        // `getStoredCredentialEntitiesStream(userId)`: the stored rows of that user id, then the flushed staged ones.
        let mut visible: Vec<(Option<String>, Option<i64>)> = self
            .stored
            .credentials
            .iter()
            .filter(|(u, ..)| Some(u.as_str()) == user)
            .map(|(_, l, p)| (l.clone(), *p))
            .collect();
        visible.extend(
            self.st.rows("fed_user_credential")[..self.flushed_credentials]
                .iter()
                .filter(|r| Some(r.str("user_id")) == user)
                .map(|r| {
                    (
                        r.opt("user_label").map(str::to_owned),
                        r.value("priority").as_i64(),
                    )
                }),
        );
        let label = text(field(cred, "userLabel"));
        // `validateDuplicateUserCredential`.
        if let Some(l) = &label
            && visible.iter().any(|(e, _)| {
                e.as_deref().is_some_and(|e| {
                    crate::user_profile::java_lower(e.trim())
                        == crate::user_profile::java_lower(l.trim())
                })
            })
        {
            return Err(Failure::Conflict(Some(
                "Device already exists with the same name".into(),
            )));
        }
        let user = self.index(user)?;
        // The last credential by priority, plus the difference.
        let priority = visible
            .iter()
            .filter_map(|(_, p)| *p)
            .max()
            .map_or(PRIORITY_DIFFERENCE, |p| p + PRIORITY_DIFFERENCE);
        let opt = |name: &str| text(field(cred, name)).map_or(Value::Null, |v| json!(v));
        let id = text(field(cred, "id")).unwrap_or_else(crate::crypto::uuid_v4);
        let row = self.scoped(
            user,
            vec![
                ("id", json!(id)),
                (
                    "created_date",
                    int(field(cred, "createdDate")).map_or(Value::Null, |d| json!(d)),
                ),
                ("type", opt("type")),
                ("credential_data", opt("credentialData")),
                ("secret_data", opt("secretData")),
                ("user_label", opt("userLabel")),
                ("user_id", json!(user)),
                ("priority", json!(priority)),
            ],
        );
        self.st.insert("fed_user_credential", row);
        Ok(())
    }

    /// `grantRole`.
    fn grant_role(&mut self, user: Option<&str>, role: &str) -> Result<(), Failure> {
        let user = self.index(user)?;
        let row = self.scoped(
            user,
            vec![("user_id", json!(user)), ("role_id", json!(role))],
        );
        self.st.insert("fed_user_role_mapping", row);
        Ok(())
    }

    /// `createFederatedRoleMappings`: realm roles by trimmed name (added when missing), then client roles of each
    /// client by `clientId`.
    fn role_mappings(&mut self, user: Option<&str>, rep: &Value) -> Result<(), Failure> {
        for name in super::strings(field(rep, "realmRoles")) {
            let role = roles::realm_role_or_add(self.st, self.realm_id, name.trim())?;
            self.grant_role(user, &role)?;
        }
        for (client_id, names) in string_lists(field(rep, "clientRoles")) {
            let client = roles::client_by_client_id(self.st, self.realm_id, &client_id)
                .ok_or_else(|| {
                    Failure::Server(format!(
                        "Unable to find client role mappings for client: {client_id}"
                    ))
                })?;
            for name in names {
                let role = roles::client_role_or_add(self.st, self.realm_id, &client, name.trim())?;
                self.grant_role(user, &role)?;
            }
        }
        Ok(())
    }

    /// `addConsent`: a second consent to the same client is a `ModelDuplicateException`; dated now; flushed, then
    /// each granted scope persisted and flushed.
    fn add_consent(&mut self, user: Option<&str>, consent: &Value) -> Result<(), Failure> {
        let (client, scopes) = super::users::resolve_consent(self.st, self.realm_id, consent)?;
        let user = self.index(user)?;
        if self
            .st
            .find(
                "fed_user_consent",
                &[("user_id", user), ("client_id", &client)],
            )
            .is_some()
        {
            return Err(Failure::Conflict(Some(format!(
                "Consent already exists for client [{client}] and user [{user}]"
            ))));
        }
        let id = crate::crypto::uuid_v4();
        let now = crate::clock::current_time_millis();
        let row = self.scoped(
            user,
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
        self.st.insert("fed_user_consent", row);
        self.flush();
        for scope in scopes {
            self.st.insert(
                "fed_user_consent_cl_scope",
                vec![("user_consent_id", json!(id)), ("scope_id", json!(scope))],
            );
            self.flush();
        }
        Ok(())
    }

    /// `importFederatedUser(session, newRealm, userRep)`.
    fn import_user(&mut self, rep: &Value) -> Result<(), Failure> {
        let id = text(field(rep, "id"));
        let user = id.as_deref();
        if let Some(Value::Object(attributes)) = field(rep, "attributes") {
            for (name, values) in attributes {
                // Jackson binds a single value (`null` included, measured on the oracle: one row with a null
                // value) as a one-element list.
                let values: Vec<Option<String>> = match values {
                    Value::Array(values) => values.iter().map(|v| text(Some(v))).collect(),
                    other => vec![text(Some(other))],
                };
                self.set_attribute(user, name, &values)?;
            }
        }
        for action in super::strings(field(rep, "requiredActions")) {
            self.add_required_action(user, &action)?;
        }
        for cred in field(rep, "credentials")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            self.create_credential(user, cred)?;
        }
        self.role_mappings(user, rep)?;
        for path in super::strings(field(rep, "groups")) {
            let group =
                super::users::group_by_path(self.st, self.realm_id, &path).ok_or_else(|| {
                    Failure::Server(format!("Unable to find group specified by path: {path}"))
                })?;
            let user = self.index(user)?;
            let row = self.scoped(
                user,
                vec![("group_id", json!(group)), ("user_id", json!(user))],
            );
            self.st.insert("fed_user_group_membership", row);
        }
        for identity in field(rep, "federatedIdentities")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let user = self.index(user)?;
            let opt = |name: &str| text(field(identity, name)).map_or(Value::Null, |v| json!(v));
            let row = self.scoped(
                user,
                vec![
                    ("identity_provider", opt("identityProvider")),
                    ("broker_user_id", opt("userId")),
                    ("broker_username", opt("userName")),
                    ("token", Value::Null),
                    ("user_id", json!(user)),
                ],
            );
            self.st.insert("broker_link", row);
        }
        for consent in field(rep, "clientConsents")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            self.add_consent(user, consent)?;
        }
        if let Some(not_before) = int(field(rep, "notBefore")) {
            // `setNotBeforeForUser`: the `fedNotBefore` attribute.
            self.set_attribute(
                user,
                "fedNotBefore",
                &[Some((not_before as i32).to_string())],
            )?;
        }
        Ok(())
    }
}

/// The representation's `federatedUsers`, in order.
pub fn import(st: &mut Staging, realm_id: &str, rep: &Value) -> Result<(), Failure> {
    let Some(users) = field(rep, "federatedUsers").and_then(Value::as_array) else {
        return Ok(());
    };
    let flushed_credentials = st.rows("fed_user_credential").len();
    let stored = STORED.try_with(Stored::clone).unwrap_or_default();
    let mut fed = FedUsers {
        st,
        realm_id,
        flushed_credentials,
        stored,
    };
    for u in users {
        fed.import_user(u)?;
    }
    Ok(())
}
