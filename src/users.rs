//! Users as the token endpoint reads them (`UserModel` over the JPA rows): lookup by username or email, attributes,
//! required actions, role mappings, group memberships and credentials, read from the store on every request.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::store::{self, Rows};

#[derive(Debug, Clone)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub parent: Option<String>,
    pub role_ids: Vec<String>,
    /// `/parent/child`.
    pub path: String,
}

/// `KeycloakModelUtils.resolveAttribute(GroupModel, name, aggregateAttrs)` over a group's lineage, the group's own
/// (name, value) pairs first and the top-level group's last: each level's values, the next level's added while they are
/// empty (or always, aggregating). A `HashSet` upstream; sorted here.
fn resolve_group_attribute(
    lineage: &[Vec<(String, String)>],
    name: &str,
    aggregate: bool,
) -> BTreeSet<String> {
    let mut values = BTreeSet::new();
    for attrs in lineage {
        values.extend(
            attrs
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.clone()),
        );
        if !values.is_empty() && !aggregate {
            break;
        }
    }
    values
}

#[derive(Debug, Clone)]
pub struct Credential {
    pub id: String,
    pub kind: String,
    pub secret_data: String,
    pub credential_data: String,
    pub priority: i64,
    pub created_date: Option<i64>,
    pub version: i64,
    pub user_label: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct User {
    pub id: String,
    pub realm_id: String,
    pub username: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub enabled: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub created_timestamp: Option<i64>,
    pub federation_link: Option<String>,
    pub service_account_client_link: Option<String>,
    pub not_before: i64,
    /// (name, value) in stored order.
    pub attributes: Vec<(String, String)>,
    pub required_actions: Vec<String>,
    pub role_ids: Vec<String>,
    /// Realm groups the user is a direct member of, sorted by name (`UserAdapter.getGroupsStream` of the cache).
    pub groups: Vec<Group>,
    /// For each of `groups`, by index: the group's attributes, then its parent's, up to the top-level group's.
    pub group_attributes: Vec<Vec<Vec<(String, String)>>>,
    /// Ordered by priority.
    pub credentials: Vec<Credential>,
    /// The directory error of the role mappers' `proxy` of this user (an LDAP query the directory refused): the
    /// user loads and lists, and reading the role mappings answers it (500), as upstream's lazy proxy does.
    pub proxy_roles_error: Option<String>,
    /// Likewise for the group mappers and the user's groups.
    pub proxy_groups_error: Option<String>,
    /// The roles the role mappers' `proxy` mapped the user to, as the realm model holds them now: the proxy may have
    /// created one after the request took its realm.
    pub directory_roles: Vec<crate::realm::model::Role>,
    /// A directory role or group of the user is not in the database yet, the request not reading the mappings
    /// (`ldap::session::leave_mappings_unread`).
    pub mappings_unread: bool,
    /// The values `getAttributeStream` answers for a root attribute that an `always.read.value.from.ldap` mapper reads
    /// with several values; the field above holds the first.
    pub proxy_values: Vec<(&'static str, Vec<String>)>,
}

impl User {
    /// `getAttributeStream(name)`: the root attributes come from the entity's columns.
    pub fn attribute_values(&self, name: &str) -> Vec<Option<String>> {
        match name {
            "firstName" => vec![self.first_name.clone()],
            "lastName" => vec![self.last_name.clone()],
            "email" => vec![self.email.clone()],
            "username" => vec![Some(self.username.clone())],
            _ => self
                .attributes
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| Some(v.clone()))
                .collect(),
        }
    }

    /// `KeycloakModelUtils.resolveAttribute(UserModel, name, aggregateAttrs)`: the user's own values when present and
    /// not aggregating; otherwise the first group (in `getGroupsStream` order) resolving to any values, or,
    /// aggregating, the user's and every group's values merged (a `HashSet` upstream, sorted here per the collection-order rule).
    pub fn resolve_attribute(&self, name: &str, aggregate: bool) -> Vec<Option<String>> {
        let own = match self.proxy_values.iter().find(|(n, _)| *n == name) {
            Some((_, values)) => values.iter().cloned().map(Some).collect(),
            None => self.attribute_values(name),
        };
        if !own.is_empty() && !aggregate {
            return own;
        }
        let groups = self
            .group_attributes
            .iter()
            .map(|lineage| resolve_group_attribute(lineage, name, aggregate));
        if !aggregate {
            let first = groups
                .into_iter()
                .find(|v| !v.is_empty())
                .unwrap_or_default();
            return first.into_iter().map(Some).collect();
        }
        let mut merged: BTreeSet<Option<String>> = own.into_iter().collect();
        for values in groups {
            merged.extend(values.into_iter().map(Some));
        }
        merged.into_iter().collect()
    }

    pub fn first_attribute(&self, name: &str) -> Option<String> {
        self.attribute_values(name).into_iter().next().flatten()
    }

    /// `ProtocolMapperUtils.getUserModelValue`: the `UserModel` getter named by the property, as a string.
    pub fn property(&self, name: &str) -> Option<String> {
        let mut chars = name.chars();
        let first = chars.next()?.to_ascii_lowercase();
        let property: String = std::iter::once(first).chain(chars).collect();
        match property.as_str() {
            "id" => Some(self.id.clone()),
            "username" => Some(self.username.clone()),
            "email" => self.email.clone(),
            "firstName" => self.first_name.clone(),
            "lastName" => self.last_name.clone(),
            "emailVerified" => Some(self.email_verified.to_string()),
            "enabled" => Some(self.enabled.to_string()),
            "createdTimestamp" => self.created_timestamp.map(|t| t.to_string()),
            "federationLink" => self.federation_link.clone(),
            "serviceAccountClientLink" => self.service_account_client_link.clone(),
            _ => None,
        }
    }

    pub fn password(&self) -> Option<&Credential> {
        self.credentials.iter().find(|c| c.kind == "password")
    }

    pub fn otp(&self) -> Option<&Credential> {
        self.credentials.iter().find(|c| c.kind == "otp")
    }
}

fn opt(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

/// The field of a `ModelDuplicateException` a user lookup failed with: what
/// `AbstractUsernameFormAuthenticator.validateUser` tells apart (`email`, or anything else as the username).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duplicate {
    Email,
    Username,
}

/// The `ModelDuplicateException` an `ldap` import refuses a user with: `checkDuplicateEmail`'s
/// (`duplicateFieldName` `email`) or `getUserByEmail`'s local-username conflict (no field, [`Duplicate::Username`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelDuplicate {
    pub field: Duplicate,
    /// The exception's message.
    pub message: String,
}

impl std::fmt::Display for ModelDuplicate {
    /// The exception as Java prints it (`Throwable.toString`): its class, then its message.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "org.keycloak.models.ModelDuplicateException: {}",
            self.message
        )
    }
}

/// A user lookup's failure through the user storage providers ([`lookup_username`] / [`lookup_email`]): a [`ModelDuplicate`] a caller may answer (the login forms, the direct grant), or any other failure.
/// A caller that answers neither turns it into its text with `?` (`From<UserError> for String`).
#[derive(Debug)]
pub enum UserError {
    Duplicate(ModelDuplicate),
    Failed(String),
}

impl From<String> for UserError {
    fn from(message: String) -> Self {
        UserError::Failed(message)
    }
}

impl From<UserError> for String {
    fn from(e: UserError) -> Self {
        match e {
            UserError::Duplicate(d) => d.to_string(),
            UserError::Failed(m) => m,
        }
    }
}

/// A future built in its own frame and boxed: a debug build keeps an `async fn`'s future as a temporary in its caller's
/// frame, so the lookup chains of a request (`organization` -> `find_user` -> `by_username`) stay within a worker's
/// stack (the same as `main_plane::boxed`, which a module below the main plane cannot name).
pub(crate) fn boxed<F: std::future::Future>(start: impl FnOnce() -> F) -> std::pin::Pin<Box<F>> {
    Box::pin(start())
}

async fn select(table: &str, key: &[(&str, Value)]) -> Result<Rows, String> {
    crate::stack::debug_boxed(|| store::backend().select(table, key)).await
}

/// `getUserByUsername`: [`lookup_username`] for a caller that answers an `ldap` import's duplicate as any other
/// failure.
pub async fn by_username(realm_id: &str, username: &str) -> Result<Option<User>, String> {
    Ok(crate::stack::debug_boxed(|| lookup_username(realm_id, username)).await?)
}

/// `getUserByUsername`: usernames are stored lower-cased; on a local miss the user storage providers are asked
/// (`crate::providers::custom_storage::user_by_username`, then the `ldap` components, which import the entry and may
/// refuse it with a `ModelDuplicateException`, [`UserError::Duplicate`]).
pub async fn lookup_username(realm_id: &str, username: &str) -> Result<Option<User>, UserError> {
    // `session.users()`: the request's session creates its user cache.
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::UserCache);
    let rows = select(
        "user_entity",
        &[
            ("realm_id", json!(realm_id)),
            ("username", json!(username.to_lowercase())),
        ],
    )
    .await?;
    if let Some(r) = rows.first()
        && let loaded = boxed(|| load(&rows, r.str("id"))).await?
        && let Some(user) =
            boxed(|| by_attribute(loaded, |u| u.username.eq_ignore_ascii_case(username))).await?
    {
        return Ok(Some(user));
    }
    match boxed(|| crate::providers::custom_storage::user_by_username(realm_id, username)).await? {
        Some(user) => Ok(Some(user)),
        None => {
            let hit = boxed(|| crate::ldap::lookup_username(realm_id, username)).await?;
            Ok(boxed(|| found(hit)).await?)
        }
    }
}

/// What an `ldap` lookup answered: the user it imported ([`imported`]), or the federated user of a component without
/// import as served.
async fn found(found: Option<crate::ldap::Found>) -> Result<Option<User>, String> {
    match found {
        Some(crate::ldap::Found::Local(id)) => crate::stack::debug_boxed(|| imported(&id)).await,
        Some(crate::ldap::Found::Federated(user)) => Ok(Some(*user)),
        None => Ok(None),
    }
}

/// `UserStorageManager.getUserByAttribute`'s local hit: `validateUser` (a federation link of no component, then the
/// `ldap` component's `ImportedUserValidation`, [`ldap_validated`]) and the attribute check on what it answers
/// (`attributeValidator`: an always-read email may no longer be the one looked up). `None` sends the lookup on to the
/// user storage providers (`tryResolveFederatedUser`).
///
/// The check reads `getUsername()` / `getEmail()` as the model answers them (`Provider::model_username_email`): a
/// user whose username or email changed in the directory is refused under the old value once the user cache let go
/// of it (`LDAPExternalChangesTest`).
async fn by_attribute(user: User, matches: impl Fn(&User) -> bool) -> Result<Option<User>, String> {
    Ok(boxed(|| cached_user(user)).await?.filter(|u| {
        let Some(p) = crate::realm::realm_by_id(&u.realm_id).and_then(|realm| {
            let link = u.federation_link.as_deref()?;
            crate::ldap::provider(&realm, link).map(|p| p.model_username_email(u))
        }) else {
            return matches(u);
        };
        let (username, email) = p;
        if username == u.username && email == u.email {
            return matches(u);
        }
        matches(&User {
            username,
            email,
            ..u.clone()
        })
    }))
}

/// `UserCacheSession`'s `getUserById` / `getUserByUsername` / `getUserByEmail` over `UserStorageManager`: a user of an `ldap` component that the user cache holds (`crate::ldap::session::cached`) is answered as it
/// was cached, without `validateUser`; otherwise [`validate_user`], and what it answers is cached
/// (`cacheUser`). Searches and member listings validate below the cache, every time ([`validate_user`]).
async fn cached_user(user: User) -> Result<Option<User>, String> {
    let Some(user) = crate::stack::debug_boxed(|| validated(user)).await? else {
        return Ok(None);
    };
    let Some(realm) = crate::realm::realm_by_id(&user.realm_id) else {
        return Ok(Some(user));
    };
    let Some(p) = user
        .federation_link
        .as_deref()
        .and_then(|l| crate::ldap::provider(&realm, l))
    else {
        return crate::stack::debug_boxed(|| ldap_validated(&realm, user)).await;
    };
    if let Some(hit) = crate::ldap::session::cached(&p, &user) {
        return Ok(Some(hit));
    }
    let mut stored = user.clone();
    let answered = crate::stack::debug_boxed(|| ldap_validated(&realm, user)).await?;
    if let Some(u) = &answered {
        // `checkDNChanged` stored the entry's DN.
        let dn = u.first_attribute(crate::ldap::LDAP_ENTRY_DN);
        if dn.is_some() && dn != stored.first_attribute(crate::ldap::LDAP_ENTRY_DN) {
            stored
                .attributes
                .retain(|(n, _)| n != crate::ldap::LDAP_ENTRY_DN);
            stored.attributes.push((
                crate::ldap::LDAP_ENTRY_DN.to_owned(),
                dn.unwrap_or_default(),
            ));
        }
        crate::ldap::session::put(&p, &stored, u);
    }
    Ok(answered)
}

/// `UserStorageManager.validateUser`: a federation link of no component removes the user ([`validated`]), a user
/// of an enabled `ldap` component goes through its `ImportedUserValidation` ([`ldap_validated`]).
pub(crate) async fn validate_user(user: User) -> Result<Option<User>, String> {
    let Some(user) = Box::pin(validated(user)).await? else {
        return Ok(None);
    };
    // `ImportedUserValidation.validate` of an enabled `user-password-map-arq` component: a user the
    // provider's map no longer holds is removed, as `UserStorageDirtyDeletionUnsyncedImportTest` shows. Only the
    // member listings ([`validate_user`]) run it: a by-username lookup answers from the user cache (`custom_storage_import`
    // keeps the removed name's imported user) and a search lists the stored user as it is.
    if let Some(link) = user.federation_link.as_deref()
        && crate::stack::debug_boxed(|| {
            crate::providers::custom_storage::imported_user_gone(
                link,
                &user.realm_id,
                &user.username,
            )
        })
        .await?
    {
        Box::pin(remove_invalid(&user)).await?;
        return Ok(None);
    }
    let Some(realm) = crate::realm::realm_by_id(&user.realm_id) else {
        return Ok(Some(user));
    };
    Box::pin(ldap_validated(&realm, user)).await
}

/// The user a provider lookup just imported (`importUserFromLDAP` answers its proxied user without a second
/// validation).
///
/// `importUserFromLDAP` adds the user below the user cache, so `UserCacheSession` caches what it answers.
async fn imported(id: &str) -> Result<Option<User>, String> {
    let user = crate::stack::debug_boxed(|| imported_uncached(id)).await?;
    if let Some(u) = &user
        && let Some(realm) = crate::realm::realm_by_id(&u.realm_id)
        && let Some(p) = u
            .federation_link
            .as_deref()
            .and_then(|l| crate::ldap::provider(&realm, l))
    {
        crate::ldap::session::put(&p, u, u);
    }
    Ok(user)
}

/// [`imported`] without the cache fill: what a search streams. `searchForUserStream` answers the users
/// `importUserFromLDAP` returned and the user cache does not cache a search's users, so the first
/// by-id read after an admin search is a cache miss that validates (and proxies) the user again.
pub(crate) async fn imported_uncached(id: &str) -> Result<Option<User>, String> {
    let Some(user) = crate::stack::debug_boxed(|| local_by_id(id)).await? else {
        return Ok(None);
    };
    let mut user = crate::stack::debug_boxed(|| validated(user)).await?;
    if let Some(u) = user.as_mut()
        && let Some(realm) = crate::realm::realm_by_id(&u.realm_id)
    {
        crate::stack::debug_boxed(|| crate::ldap::proxy_imported(&realm, u)).await;
    }
    Ok(user)
}

/// `UserStorageManager.validateFederatedUser` of a user linked to an enabled `ldap` component (
/// see `crate::ldap::validate`): `None` when `deleteFederatedUser` removed it (`removeInvalidUsersEnabled`),
/// otherwise the user as loaded: proxied, with a changed `LDAP_ENTRY_DN` stored (`checkDNChanged`), or with `enabled`
/// false when it is answered through `ReadOnlyUserModelDelegate(user, false)`.
pub(crate) async fn ldap_validated(
    realm: &crate::realm::Realm,
    mut user: User,
) -> Result<Option<User>, String> {
    use crate::ldap::Validation;
    if let Some(link) = user.federation_link.as_deref()
        && !crate::providers::custom_storage::failable_validate(realm, link)
    {
        // `importValidation` of a disabled provider: `ReadOnlyUserModelDelegate` with `isEnabled() == false`.
        user.enabled = false;
        return Ok(Some(user));
    }
    match Box::pin(crate::ldap::validate(realm, &mut user)).await {
        None | Some(Validation::Valid { dn: None }) => Ok(Some(user)),
        Some(Validation::Valid { dn: Some(dn) }) => {
            Box::pin(
                store::backend().execute(&crate::admin::users::entry_dn_writes(&user.id, &dn)),
            )
            .await?;
            Ok(Some(user))
        }
        Some(Validation::Invalid { remove: true }) => {
            Box::pin(remove_invalid(&user)).await?;
            Ok(None)
        }
        Some(Validation::Invalid { remove: false } | Validation::Failed) => {
            user.enabled = false;
            Ok(Some(user))
        }
    }
}

/// `getUserByEmail`: [`lookup_email`] for a caller that answers an `ldap` import's duplicate as any other failure.
pub async fn by_email(realm_id: &str, email: &str) -> Result<Result<Option<User>, ()>, String> {
    Ok(crate::stack::debug_boxed(|| lookup_email(realm_id, email)).await?)
}

/// `getUserByEmail`: two local users with the email (`JpaUserProvider`'s duplicate) are `Ok(Err(()))`; on a local
/// miss the `ldap` components import the entry and may refuse it ([`UserError::Duplicate`]).
pub async fn lookup_email(
    realm_id: &str,
    email: &str,
) -> Result<Result<Option<User>, ()>, UserError> {
    // `session.users()`: the request's session creates its user cache.
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::UserCache);
    let rows = select(
        "user_entity",
        &[
            ("realm_id", json!(realm_id)),
            ("email", json!(email.to_lowercase())),
        ],
    )
    .await?;
    let ids: Vec<String> = rows.iter().map(|r| r.str("id").to_owned()).collect();
    match ids.as_slice() {
        // A local miss asks the `ldap` components (`LDAPStorageProvider.getUserByEmail`), which import the entry.
        [] => Ok(Ok(
            found(crate::ldap::lookup_email(realm_id, email).await?).await?
        )),
        [id] => match by_attribute(load(&rows, id).await?, |u| {
            u.email
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(email))
        })
        .await?
        {
            Some(user) => Ok(Ok(Some(user))),
            None => Ok(Ok(
                found(crate::ldap::lookup_email(realm_id, email).await?).await?
            )),
        },
        _ => Ok(Err(())),
    }
}

/// `getServiceAccount(client)`: the user whose `service_account_client_link` is the client's id. Upstream asks the
/// local storage only (`UserStorageManager.getServiceAccount`), so no `ImportedUserValidation` runs (a service account linked to a missing directory entry still gets its client_credentials token).
pub async fn service_account(
    realm_id: &str,
    client_internal_id: &str,
) -> Result<Option<User>, String> {
    // `session.users()`: the request's session creates its user cache.
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::UserCache);
    let rows = select(
        "user_entity",
        &[
            ("realm_id", json!(realm_id)),
            ("service_account_client_link", json!(client_internal_id)),
        ],
    )
    .await?;
    match rows.first() {
        Some(r) => validated(load(&rows, r.str("id")).await?).await,
        None => Ok(None),
    }
}

/// `StorageId`: `f:<provider>:<external id>` split. The same as `providers::custom_storage::storage_id`, held here so
/// that this module's upward uses stay as they were (one exists for `UserMapStorage.validate`).
fn storage_id(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix("f:")?;
    let i = rest.find(':')?;
    Some((&rest[..i], &rest[i + 1..]))
}

/// `getUserById` through `UserStorageManager`: a storage id (`f:<provider>:<external>`) asks its provider (an `ldap`
/// component, `crate::ldap::by_storage_id`, else `crate::providers::custom_storage`); otherwise [`local_by_id`], then `validateUser` ([`validate_user`]). Every `getUserById` caller validates this way, `getUserByFederatedIdentity`'s local hit and the token
/// refresh's user among them; a user the user cache holds is not validated again ([`cached_user`]).
pub async fn by_id(id: &str) -> Result<Option<User>, String> {
    // `session.users()`: the request's session creates its user cache.
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::UserCache);
    if crate::lightweight::is_id(id) {
        return Ok(crate::stack::debug_boxed(|| crate::lightweight::load(id))
            .await?
            .map(|l| l.user));
    }
    if let Some((provider, external)) = storage_id(id) {
        if let crate::ldap::ById::Ldap(answer) =
            crate::stack::debug_boxed(|| crate::ldap::by_storage_id(provider, external)).await?
        {
            return crate::stack::debug_boxed(|| found(answer)).await;
        }
        return crate::stack::debug_boxed(|| {
            crate::providers::custom_storage::user_by_storage_id(provider, external)
        })
        .await;
    }
    match crate::stack::debug_boxed(|| local_by_id(id)).await? {
        Some(user) => crate::stack::debug_boxed(|| cached_user(user)).await,
        None => Ok(None),
    }
}

/// `UserStorageManager.getUserById(realm, id)` scoped to `realm_id` before it validates:
/// `JpaUserProvider.getUserById` answers no user for another realm's id, so `validateUser` never touches that user.
/// [`by_id`] validates in the user's own realm and leaves the realm check to its callers; a by-id request naming
/// another realm's invalid user would remove it there.
pub async fn by_id_in(realm_id: &str, id: &str) -> Result<Option<User>, String> {
    // `session.users()`: the request's session creates its user cache.
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::UserCache);
    if crate::lightweight::is_id(id) {
        return Ok(crate::stack::debug_boxed(|| crate::lightweight::load(id))
            .await?
            .map(|l| l.user)
            .filter(|u| u.realm_id == realm_id));
    }
    if storage_id(id).is_some() {
        return Ok(crate::stack::debug_boxed(|| by_id(id))
            .await?
            .filter(|u| u.realm_id == realm_id));
    }
    match crate::stack::debug_boxed(|| local_by_id(id)).await? {
        Some(user) if user.realm_id == realm_id => {
            crate::stack::debug_boxed(|| cached_user(user)).await
        }
        _ => Ok(None),
    }
}

/// `JpaUserProvider.getUserById(realm, id)`: the stored user of `realm_id` without the storage manager's validation
/// . `getGroupMembersStream` / `getRoleMembersStream` load their members this way and validate only the
/// page they answer (`importValidation`, [`validate_user`]).
pub(crate) async fn stored_in(realm_id: &str, id: &str) -> Result<Option<User>, String> {
    Ok(Box::pin(local_by_id(id))
        .await?
        .filter(|u| u.realm_id == realm_id))
}

/// `UserStoragePrivateUtil.userLocalStorage(session).getUserById`: the stored user without the storage manager's
/// validation.
pub(crate) async fn local_by_id(id: &str) -> Result<Option<User>, String> {
    // The user's row and everything `load` reads of it: one round trip on PostgreSQL.
    let id_key = [("id", json!(id))];
    let key = [("user_id", json!(id))];
    let mut queries: Vec<(&str, &[(&str, Value)])> = vec![("user_entity", &id_key[..])];
    queries.extend(CHILD_TABLES.map(|t| (t, &key[..])));
    let mut answers = store::backend().select_many(&queries).await?.into_iter();
    let rows = answers.next().ok_or("user query answered nothing")?;
    if rows.is_empty() {
        return Ok(None);
    }
    Ok(Some(
        Box::pin(assemble(&rows, id, answers.collect())).await?,
    ))
}

/// The tables `load` reads by `user_id`, in the order [`assemble`] takes them.
const CHILD_TABLES: [&str; 5] = [
    "user_attribute",
    "user_required_action",
    "user_role_mapping",
    "credential",
    "user_group_membership",
];

/// `UserStorageManager.validateUser` -> `validateFederatedUser` -> `getUserStorageProviderModel`: a user whose
/// federation link names no component of its realm (`realm.getComponent`) is removed (`deleteInvalidUser`, its own
/// transaction, `UserManager.removeUser` over the local storage) and the lookup answers no user. A user of a disabled
/// provider stays (`ReadOnlyUserModelDelegate`); its read-only handling is the callers'.
async fn validated(user: User) -> Result<Option<User>, String> {
    let Some(link) = user.federation_link.as_deref() else {
        return Ok(Some(user));
    };
    let component = Box::pin(select(
        "component",
        &[("id", json!(link)), ("realm_id", json!(user.realm_id))],
    ))
    .await?;
    if !component.is_empty() {
        return Ok(Some(user));
    }
    storage_debug(&format!(
        "Removed user with federation link of unknown storage provider '{}'",
        user.username
    ));
    Box::pin(remove_invalid(&user)).await?;
    Ok(None)
}

/// `UserStorageManager.deleteInvalidUser`: `UserManager.removeUser` of the stored user, as `DELETE users/{id}` removes
/// it but without an admin event.
async fn remove_invalid(user: &User) -> Result<(), String> {
    let Some(realm) = crate::realm::realm_by_id(&user.realm_id) else {
        return Ok(());
    };
    let mut writes = Box::pin(crate::admin::users::removal_writes(&user.id)).await?;
    writes.extend(
        Box::pin(crate::authz::stored::object_removal_writes(
            &realm,
            &[crate::authz::stored::Removed::User(&user.id)],
        ))
        .await?,
    );
    Box::pin(store::backend().execute(&writes)).await?;
    crate::admin::attack_detection::user_removed(&realm, &user.id);
    storage_debug(&format!("Removed invalid user '{}'", user.username));
    Ok(())
}

/// A DEBUG line of `org.keycloak.storage.UserStorageManager`.
fn storage_debug(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Debug,
        category: "org.keycloak.storage.UserStorageManager",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

async fn load(rows: &Rows, id: &str) -> Result<User, String> {
    let key = [("user_id", json!(id))];
    let tables = CHILD_TABLES.map(|t| (t, &key[..]));
    let children = crate::stack::debug_boxed(|| store::backend().select_many(&tables)).await?;
    assemble(rows, id, children).await
}

/// A user from its `user_entity` rows and the rows of [`CHILD_TABLES`] (in that order) for it.
async fn assemble(rows: &Rows, id: &str, children: Vec<Rows>) -> Result<User, String> {
    let r = rows
        .iter()
        .find(|r| r.str("id") == id)
        .ok_or("user vanished")?;
    let [
        attribute_rows,
        action_rows,
        role_rows,
        credential_rows,
        membership_rows,
    ] = <[Rows; 5]>::try_from(children).map_err(|_| "user child rows missing")?;
    let attributes = attribute_rows
        .iter()
        .map(|a| {
            let value = a
                .opt("value")
                .or(a.value("long_value").as_str())
                .unwrap_or_default()
                .to_owned();
            (a.str("name").to_owned(), value)
        })
        .collect();
    let required_actions = action_rows
        .iter()
        .map(|a| a.str("required_action").to_owned())
        .collect();
    let role_ids = role_rows
        .iter()
        .map(|a| a.str("role_id").to_owned())
        .collect();
    let mut credentials: Vec<Credential> = credential_rows
        .iter()
        .map(|c| Credential {
            id: c.str("id").to_owned(),
            kind: c.str("type").to_owned(),
            secret_data: c.str("secret_data").to_owned(),
            credential_data: c.str("credential_data").to_owned(),
            priority: c.get("priority").as_i64().unwrap_or(0),
            created_date: c.get("created_date").as_i64(),
            version: c.value("version").as_i64().unwrap_or(0),
            user_label: c.value("user_label").as_str().map(str::to_owned),
        })
        .collect();
    credentials.sort_by_key(|c| c.priority);

    let realm_id = r.str("realm_id").to_owned();
    let mut groups = Vec::new();
    for m in membership_rows.iter() {
        if let Some(g) = group(m.str("group_id")).await? {
            groups.push(g);
        }
    }
    groups.sort_by(|a, b| a.name.cmp(&b.name));
    let mut group_attributes = Vec::with_capacity(groups.len());
    for g in &groups {
        group_attributes.push(crate::stack::debug_boxed(|| lineage_attributes(g)).await?);
    }

    Ok(User {
        id: id.to_owned(),
        realm_id,
        username: r.str("username").to_owned(),
        email: opt(r.get("email")),
        email_verified: r.get("email_verified").as_bool().unwrap_or(false),
        enabled: r.get("enabled").as_bool().unwrap_or(false),
        first_name: opt(r.get("first_name")),
        last_name: opt(r.get("last_name")),
        created_timestamp: r.get("created_timestamp").as_i64(),
        federation_link: opt(r.get("federation_link")),
        service_account_client_link: opt(r.get("service_account_client_link")),
        not_before: r.get("not_before").as_i64().unwrap_or(0),
        attributes,
        required_actions,
        role_ids,
        groups,
        group_attributes,
        credentials,
        ..User::default()
    })
}

/// The realm's default groups (`realm.getDefaultGroupsStream()`) as a user that joined them holds them: sorted by
/// name, with each one's lineage attributes ([`User::groups`], [`User::group_attributes`]).
pub(crate) async fn default_groups(
    realm_id: &str,
) -> Result<(Vec<Group>, Vec<Vec<Vec<(String, String)>>>), String> {
    let mut groups = Vec::new();
    for r in select("realm_default_groups", &[("realm_id", json!(realm_id))])
        .await?
        .iter()
    {
        if let Some(g) = crate::stack::debug_boxed(|| group(r.str("group_id"))).await? {
            groups.push(g);
        }
    }
    groups.sort_by(|a, b| a.name.cmp(&b.name));
    let mut attributes = Vec::with_capacity(groups.len());
    for g in &groups {
        attributes.push(crate::stack::debug_boxed(|| lineage_attributes(g)).await?);
    }
    Ok((groups, attributes))
}

/// A realm group (type 0) with its path; organization groups are left out as the cache adapter does.
/// A federated user's groups (`fed_user_group_membership`, `AbstractUserAdapterFederatedStorage.getGroupsStream`), sorted
/// by name, with each one's lineage attributes.
pub(crate) async fn federated_groups(
    key: &[(&str, Value)],
) -> Result<(Vec<Group>, Vec<Vec<Vec<(String, String)>>>), String> {
    let mut groups = Vec::new();
    for m in crate::stack::debug_boxed(|| select("fed_user_group_membership", key))
        .await?
        .iter()
    {
        if let Some(g) = crate::stack::debug_boxed(|| group(m.str("group_id"))).await? {
            groups.push(g);
        }
    }
    groups.sort_by(|a, b| a.name.cmp(&b.name));
    let mut attributes = Vec::with_capacity(groups.len());
    for g in &groups {
        attributes.push(crate::stack::debug_boxed(|| lineage_attributes(g)).await?);
    }
    Ok((groups, attributes))
}

async fn group(id: &str) -> Result<Option<Group>, String> {
    let mut chain = Vec::new();
    let mut next = Some(id.to_owned());
    let mut first: Option<(String, i64, Option<String>)> = None;
    while let Some(gid) = next.take() {
        let rows = select("keycloak_group", &[("id", json!(gid))]).await?;
        let Some(g) = rows.first() else { break };
        let parent = g
            .opt("parent_group")
            .filter(|p| !p.trim().is_empty())
            .map(str::to_owned);
        if first.is_none() {
            first = Some((
                g.str("name").to_owned(),
                g.value("type").as_i64().unwrap_or(0),
                parent.clone(),
            ));
        }
        chain.push(g.str("name").to_owned());
        next = parent;
        if chain.len() > 100 {
            break;
        }
    }
    let Some((name, kind, parent)) = first else {
        return Ok(None);
    };
    if kind != 0 {
        return Ok(None);
    }
    chain.reverse();
    let role_ids = select("group_role_mapping", &[("group_id", json!(id))])
        .await?
        .iter()
        .map(|m| m.str("role_id").to_owned())
        .collect();
    Ok(Some(Group {
        id: id.to_owned(),
        name,
        parent,
        role_ids,
        path: crate::admin::groups::build_path(&chain),
    }))
}

/// A realm group as a user holds it, with its lineage attributes (the LDAP group mapper's proxy).
pub(crate) async fn group_with_lineage(
    id: &str,
) -> Result<Option<(Group, Vec<Vec<(String, String)>>)>, String> {
    let Some(g) = crate::stack::debug_boxed(|| group(id)).await? else {
        return Ok(None);
    };
    let lineage = crate::stack::debug_boxed(|| lineage_attributes(&g)).await?;
    Ok(Some((g, lineage)))
}

/// The `group_attribute` rows of a group, then of each ancestor up to the top-level group.
async fn lineage_attributes(g: &Group) -> Result<Vec<Vec<(String, String)>>, String> {
    let mut lineage = Vec::new();
    let mut next = Some(g.id.clone());
    while let Some(id) = next.take() {
        let rows = select("group_attribute", &[("group_id", json!(id))]).await?;
        lineage.push(
            rows.iter()
                .map(|a| (a.str("name").to_owned(), a.str("value").to_owned()))
                .collect(),
        );
        let parent = select("keycloak_group", &[("id", json!(id))]).await?;
        next = parent.first().and_then(|p| {
            p.opt("parent_group")
                .filter(|p| !p.trim().is_empty())
                .map(str::to_owned)
        });
        if lineage.len() > 100 {
            break;
        }
    }
    Ok(lineage)
}

/// Role ids of a group and its ancestors (`RoleUtils.addGroupRoles`).
pub async fn group_role_ids_with_parents(g: &Group) -> Result<Vec<String>, String> {
    let mut ids = g.role_ids.clone();
    let mut parent = g.parent.clone();
    let mut depth = 0;
    while let Some(pid) = parent.take() {
        let Some(p) = crate::stack::debug_boxed(|| group(&pid)).await? else {
            break;
        };
        ids.extend(p.role_ids.iter().cloned());
        parent = p.parent.clone();
        depth += 1;
        if depth > 100 {
            break;
        }
    }
    Ok(ids)
}

/// `(consent table, scope table)` of `user_id`: `UserConsentManager` keeps a non-local user's consents in
/// `UserStorageUtil.userFederatedStorage` (`fed_user_consent`), a local user's in `user_consent`.
pub fn consent_tables(user_id: &str) -> (&'static str, &'static str) {
    if storage_id(user_id).is_some() {
        ("fed_user_consent", "fed_user_consent_cl_scope")
    } else {
        ("user_consent", "user_consent_client_scope")
    }
}

/// The writes that add a consent row `id` of `user_id` to `client_id` (`addConsent`): for a federated user the
/// `federated_user` index row (`JpaUserFederatedStorageProvider.createIndex`) and the consent with its `realm_id` and
/// `storage_provider_id`.
pub async fn consent_insert(
    realm_id: &str,
    user_id: &str,
    id: &str,
    client_id: &str,
    now: i64,
) -> Result<Vec<store::Write>, String> {
    let (table, _) = consent_tables(user_id);
    let mut writes = Vec::new();
    let mut values = vec![
        ("id", json!(id)),
        ("client_id", json!(client_id)),
        ("user_id", json!(user_id)),
        ("created_date", json!(now)),
        ("last_updated_date", json!(now)),
        ("client_storage_provider", Value::Null),
        ("external_client_id", Value::Null),
    ];
    if let Some((provider, _)) = storage_id(user_id) {
        writes.extend(
            crate::stack::debug_boxed(|| {
                crate::providers::custom_storage::index_write(realm_id, user_id)
            })
            .await?,
        );
        values.push(("realm_id", json!(realm_id)));
        values.push(("storage_provider_id", json!(provider)));
    }
    writes.push(store::Write::Insert { table, values });
    Ok(writes)
}

/// `user_attribute` row values for one attribute value (`UserAttributeEntity`): long values (over 255 UTF-16 units)
/// go to `long_value` with their SHA-512 hashes (`JpaHashUtils`). Model code, named by the services and admin layers
/// alike (M5: `admin::users::attribute_row` is this function's former home).
pub fn attribute_row(user_id: &str, name: &str, value: &str) -> Vec<(&'static str, Value)> {
    use sha2::{Digest, Sha512};
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let long = value.encode_utf16().count() > 255;
    let mut row = vec![
        ("id", json!(crate::crypto::uuid_v4())),
        ("name", json!(name)),
        ("user_id", json!(user_id)),
    ];
    if long {
        let hash = Sha512::digest(value.as_bytes());
        let lower = Sha512::digest(value.to_lowercase().as_bytes());
        row.push(("value", Value::Null));
        row.push(("long_value", json!(value)));
        row.push(("long_value_hash", json!(format!("\\x{}", hex(&hash)))));
        row.push((
            "long_value_hash_lower_case",
            json!(format!("\\x{}", hex(&lower))),
        ));
    } else {
        row.push(("value", json!(value)));
    }
    row
}

/// The system property `component.provider.exists.disabled` (`RealmAdapter.COMPONENT_PROVIDER_EXISTS_DISABLED`, which
/// `BrokenUserStorageTest` sets): the admin components API tolerates a component whose factory is missing while it holds.
/// Held in the model layer so the admin layer can read it; the test provider sets it.
static COMPONENT_PROVIDER_EXISTS_DISABLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_component_provider_exists_disabled(on: bool) {
    COMPONENT_PROVIDER_EXISTS_DISABLED.store(on, std::sync::atomic::Ordering::SeqCst);
}

pub fn component_provider_exists_disabled() -> bool {
    COMPONENT_PROVIDER_EXISTS_DISABLED.load(std::sync::atomic::Ordering::SeqCst)
}

/// What `UserMapStorage` counts in its static `realmRemovals` / `groupRemovals` / `roleRemovals`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    Realm,
    Group,
    Role,
}

static REMOVALS: [std::sync::atomic::AtomicI64; 3] = [
    std::sync::atomic::AtomicI64::new(0),
    std::sync::atomic::AtomicI64::new(0),
    std::sync::atomic::AtomicI64::new(0),
];

/// `UserStorageManager.preRemove(realm[, group | role])`: every enabled `user-password-map-arq` component of the realm
/// counts one removal (`UserMapStorage.preRemove`). Called by the admin removal of a realm, a group or a role, before
/// the entity goes.
pub fn pre_remove(realm_id: &str, what: Removal) {
    let Some(realm) = crate::realm::realm_by_id(realm_id) else {
        return;
    };
    let n = realm
        .components
        .iter()
        .filter(|c| {
            c.provider_type.as_deref() == Some("org.keycloak.storage.UserStorageProvider")
                && c.provider_id.as_deref() == Some("user-password-map-arq")
                && crate::realm::keys::get(&c.config, "enabled")
                    .is_none_or(|v| v.eq_ignore_ascii_case("true"))
        })
        .count() as i64;
    REMOVALS[what as usize].fetch_add(n, std::sync::atomic::Ordering::SeqCst);
}

/// The removals counted so far.
pub fn removals(what: Removal) -> i64 {
    REMOVALS[what as usize].load(std::sync::atomic::Ordering::SeqCst)
}

/// `UserMapStorage.<what>Removals.set(value)`.
pub fn set_removals(what: Removal, value: i64) {
    REMOVALS[what as usize].store(value, std::sync::atomic::Ordering::SeqCst);
}
