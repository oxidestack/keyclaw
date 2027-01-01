//! `LDAPStorageProviderFactory` as an `ImportSynchronization`: `sync` (full), `syncSince` (changed
//! users), `syncImpl` and `importLdapUsers` (`federation/ldap/src/main/java/org/keycloak/storage/ldap/
//! LDAPStorageProviderFactory.java:531-743`). [`crate::user_storage_sync`] runs them from the timer and the admin
//! `user-storage/{id}/sync` action.
//!
//! - A full sync queries every user entry (`LDAPUtils.createQueryForUserSearch`: `usersDn`, the scope, the object
//!   classes and the custom filter); a changed sync adds `(|(createTimestamp>=T)(modifyTimestamp>=T))` with `T` the
//!   last sync (`LDAPUtil.formatDate`, `yyyyMMddHHmmss.0Z` in UTC).
//! - Each entry is processed on its own (`runJobInTransaction` per user): an entry neither a local user's `LDAP_ID`
//!   nor a local username is imported (`added`); a local user linked to the component with the entry's `LDAP_ID` is
//!   updated through the mappers' `onImportUserFromLDAP(isCreate=false)` (`updated`); any other match is a WARN and
//!   `failed`, as is an entry that throws (no username, no UUID, the import refused).
//! - `syncMappers`: each mapper's `syncDataFromFederationProviderToKeycloak` runs first ([`super::mappers`]: the
//!   group and role mappers sync, every other mapper answers an empty result and logs nothing).
//! - With `pagination`, upstream reads pages of `batchSizeForSync` (1000 by default, RFC 2696 paged results) and imports
//!   page by page (`syncImpl`): the same here, each page read after the previous one's imports; without it
//!   one read of everything.

use serde_json::{Value, json};

use super::directory::Entry;
use super::{
    LDAP_ID, Mapping, Provider, attribute_as_string, is_user_property, local_by_ldap_id, log_as,
};
use crate::logging::Level;
use crate::store::{self, Write};
use crate::user_storage_sync::{BoxFuture, ImportSynchronization, ProviderModel, SyncResult};

const CATEGORY: &str = "org.keycloak.storage.ldap.LDAPStorageProviderFactory";

/// The `ldap` factory.
pub struct Factory;

pub static FACTORY: Factory = Factory;

impl ImportSynchronization for Factory {
    fn sync(
        &'static self,
        realm_id: String,
        model: ProviderModel,
    ) -> BoxFuture<Result<SyncResult, String>> {
        Box::pin(async move { sync(&realm_id, &model, None).await })
    }

    fn sync_since(
        &'static self,
        last_sync: i64,
        realm_id: String,
        model: ProviderModel,
    ) -> BoxFuture<Result<SyncResult, String>> {
        Box::pin(async move { sync(&realm_id, &model, Some(last_sync)).await })
    }
}

/// `sync` (`since` absent) or `syncSince(new Date(since * 1000))`.
async fn sync(
    realm_id: &str,
    model: &ProviderModel,
    since: Option<i64>,
) -> Result<SyncResult, String> {
    let realm = crate::realm::realm_by_id(realm_id)
        .ok_or_else(|| format!("Realm with id {realm_id} not found"))?;
    let component = realm
        .components
        .iter()
        .find(|c| c.id == model.id)
        .ok_or_else(|| format!("Component with id {} not found", model.id))?;
    let p = Provider {
        component,
        realm: &realm,
    };
    register_store(&p);
    Box::pin(sync_mappers(&p)).await?;
    let conditions = match since {
        None => {
            info(&format!(
                "Sync all users from LDAP to local store: realm: {realm_id}, federation provider: {}",
                model.name
            ));
            String::new()
        }
        Some(t) => {
            info(&format!(
                "Sync changed users from LDAP to local store: realm: {realm_id}, federation provider: {}, last sync \
                 time: {}",
                model.name,
                java_date(t)
            ));
            let d = format_date(t);
            format!("(|(createTimestamp>={d})(modifyTimestamp>={d}))")
        }
    };
    let result = Box::pin(sync_impl(&p, &conditions)).await?;
    info(&format!(
        "Sync {} users finished: {}",
        if since.is_none() { "all" } else { "changed" },
        result.status()
    ));
    Ok(result)
}

/// The `LDAPIdentityStoreRegistry` cache: per component id, the `LDAPConfig` text the store was last created for.
static STORES: std::sync::Mutex<Vec<(String, String)>> = std::sync::Mutex::new(Vec::new());

/// `LDAPIdentityStoreRegistry.getLdapStore`: the first use of a provider, or its first use after its configuration (or
/// a mapper's binary attribute) changed, logs `Creating new LDAP Store ...` with `LDAPConfig.toString` (the
/// configuration without `bindCredential`, then `binaryAttributes`). Java prints the map in its `HashMap` order, which
/// is no contract: here it is in key order, and the process harness compares such a map as a set.
pub(super) fn register_store(p: &Provider<'_>) {
    let mut config: Vec<&(String, Vec<String>)> = p
        .component
        .config
        .iter()
        .filter(|(k, _)| k != "bindCredential")
        .collect();
    config.sort_by(|a, b| a.0.cmp(&b.0));
    let map = config
        .iter()
        .map(|(k, v)| format!("{k}=[{}]", v.join(", ")))
        .collect::<Vec<_>>()
        .join(", ");
    // `UserAttributeLDAPStorageMapperFactory.updateLDAPConfig`: a binary-attribute mapper's LDAP attribute.
    let mut binary: Vec<String> = p
        .realm
        .components
        .iter()
        .filter(|c| {
            c.parent_id.as_deref() == Some(p.component.id.as_str())
                && c.provider_id.as_deref() == Some("user-attribute-ldap-mapper")
        })
        .filter(|c| {
            crate::realm::keys::get(&c.config, "is.binary.attribute")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        })
        .filter_map(|c| crate::realm::keys::get(&c.config, "ldap.attribute").map(str::to_owned))
        .collect();
    binary.sort();
    binary.dedup();
    let text = format!("{{{map}}}, binaryAttributes: [{}]", binary.join(", "));
    {
        let mut stores = STORES.lock().unwrap_or_else(|e| e.into_inner());
        match stores.iter_mut().find(|(id, _)| id == &p.component.id) {
            Some((_, cached)) if *cached == text => return,
            Some((_, cached)) => *cached = text.clone(),
            None => stores.push((p.component.id.clone(), text.clone())),
        }
    }
    log_as(
        Level::Info,
        "org.keycloak.storage.ldap.LDAPIdentityStoreRegistry",
        &format!(
            "Creating new LDAP Store for the LDAP storage provider: '{}', LDAP Configuration: {text}",
            p.name()
        ),
    );
}

/// `LDAPObject.getAttributes().toString()` as the no-username error prints it: the attributes the search returned but
/// the object class and the UUID attribute (`populateAttributedType`), `name=[values]` pairs in braces. Java prints
/// them in `HashMap` order (not contract, compared as a set by the process harness) and with the directory's own
/// attribute-name case, which this entry has lost: names are lower-case here.
pub(super) fn java_attributes(entry: &Entry, uuid_attribute: &str) -> String {
    let uuid = uuid_attribute.to_lowercase();
    let pairs: Vec<String> = entry
        .attributes
        .iter()
        .filter(|(k, _)| k.as_str() != "objectclass" && **k != uuid)
        .map(|(k, v)| format!("{k}=[{}]", v.join(", ")))
        .collect();
    format!("{{{}}}", pairs.join(", "))
}

/// `syncImpl`: with `pagination`, pages of `batchSizeForSync` entries each read and then imported in turn (a page's
/// imports stay when a later page's read fails); without it one read of everything. A failing query is
/// `ModelException("Querying of LDAP failed " + query)` (`LDAPIdentityStore.fetchQueryResults`).
async fn sync_impl(p: &Provider<'_>, conditions: &str) -> Result<SyncResult, String> {
    let failed = |e: super::directory::Failure| format!("Querying of LDAP failed: {}", e.message());
    if !p.paginated() {
        let entries = Box::pin(p.query(conditions)).await.map_err(failed)?;
        return Ok(Box::pin(import_ldap_users(p, &entries)).await);
    }
    let page_size = match p.get("batchSizeForSync") {
        None => 1000,
        Some(v) => v
            .parse::<i32>()
            .map_err(|_| format!("For input string: \"{v}\""))?,
    };
    let mut query = Box::pin(p.query_paged(conditions, page_size))
        .await
        .map_err(failed)?;
    let mut total = SyncResult::empty();
    let outcome = loop {
        let entries = match Box::pin(query.next_page()).await {
            Ok(e) => e,
            Err(e) => break Err(failed(e)),
        };
        let page = Box::pin(import_ldap_users(p, &entries)).await;
        total.added += page.added;
        total.updated += page.updated;
        total.removed += page.removed;
        total.failed += page.failed;
        if !query.has_next_page() {
            break Ok(total);
        }
    };
    Box::pin(query.close()).await;
    outcome
}

/// `syncMappers`: each of the provider's mappers synchronises from the directory first; one that has something to
/// report is an INFO line, one that throws ends the sync.
async fn sync_mappers(p: &Provider<'_>) -> Result<(), String> {
    let mut mappers: Vec<&crate::realm::model::Component> = p
        .realm
        .components
        .iter()
        .filter(|c| {
            c.parent_id.as_deref() == Some(p.component.id.as_str())
                && c.provider_type.as_deref() == Some(super::MAPPER_TYPE)
        })
        .collect();
    // Upstream walks the cached realm's components in `HashMap` order of their ids (random UUIDs: no contract); in id
    // order here, which is also the oracle's order for the scenario's fixed ids.
    mappers.sort_by(|a, b| a.id.cmp(&b.id));
    for mapper in mappers {
        let done = Box::pin(super::mappers::sync_from_federation(p, mapper))
            .await
            .map_err(|e| e.message)?;
        let r = done.result;
        if r.added > 0 || r.updated > 0 || r.removed > 0 || r.failed > 0 {
            info(&format!(
                "Sync of federation mapper '{}' finished. Status: UserFederationSyncResult [ {} ]",
                mapper.name.as_deref().unwrap_or(""),
                done.status
            ));
        }
    }
    Ok(())
}

/// What one entry did.
enum Outcome {
    Added,
    Updated,
    NotLinked,
}

/// `importLdapUsers`.
async fn import_ldap_users(p: &Provider<'_>, entries: &[Entry]) -> SyncResult {
    let mut result = SyncResult::empty();
    for entry in entries {
        match Box::pin(import_one(p, entry)).await {
            Ok(Outcome::Added) => result.added += 1,
            Ok(Outcome::Updated) => result.updated += 1,
            Ok(Outcome::NotLinked) => {
                let uuid = p.uuid(entry).unwrap_or_default();
                log_as(
                    Level::Warn,
                    CATEGORY,
                    &format!(
                        "User with ID '{uuid}' is not updated during sync as he already exists in Keycloak database \
                         but is not linked to federation provider '{}'",
                        p.name()
                    ),
                );
                result.failed += 1;
            }
            Err(e) => {
                // The per-user transaction rolled back, so a user this entry was being imported into is not stored
                // and the cleanup's `getUserByUsername` finds nothing to remove.
                log_as(
                    Level::Error,
                    CATEGORY,
                    &format!(
                        "Failed during import user from LDAP: org.keycloak.models.ModelException: {e}"
                    ),
                );
                result.failed += 1;
            }
        }
    }
    result
}

/// The stored user `id` as the sync compares it: its federation link and first `LDAP_ID`.
struct Local {
    id: String,
    federation_link: Option<String>,
}

async fn local_user(realm_id: &str, column: &str, value: &str) -> Result<Option<Local>, String> {
    let rows = Box::pin(store::backend().select(
        "user_entity",
        &[("realm_id", json!(realm_id)), (column, json!(value))],
    ))
    .await?;
    Ok(rows.first().map(|r| Local {
        id: r.str("id").to_owned(),
        federation_link: r.opt("federation_link").map(str::to_owned),
    }))
}

async fn first_attribute(user_id: &str, name: &str) -> Result<Option<String>, String> {
    let rows = Box::pin(store::backend().select(
        "user_attribute",
        &[("user_id", json!(user_id)), ("name", json!(name))],
    ))
    .await?;
    Ok(rows.first().and_then(|r| r.opt("value")).map(str::to_owned))
}

/// One `runJobInTransaction` of `importLdapUsers`.
async fn import_one(p: &Provider<'_>, entry: &Entry) -> Result<Outcome, String> {
    // `LDAPUtils.getUsername`: lower-cased with import.
    let username_attr = p.username_attribute();
    let Some(raw) = entry.first(&username_attr) else {
        return Err(format!(
            "User returned from LDAP has null username! Check configuration of your LDAP mappings. Mapped username \
             LDAP attribute: {username_attr}, user DN: {}, attributes from LDAP: {}",
            entry.dn,
            java_attributes(entry, &p.uuid_attribute())
        ));
    };
    let username = if p.import_enabled() {
        raw.to_lowercase()
    } else {
        raw.to_owned()
    };
    let uuid = p.uuid(entry)?;
    // `userLocalStorage.getUserByUsername` (lower-cased by `JpaUserProvider`) and the first user by `LDAP_ID`.
    let by_username = Box::pin(local_user(
        &p.realm.id,
        "username",
        &crate::user_profile::java_lower(&username),
    ))
    .await?;
    let by_ldap_id = match Box::pin(local_by_ldap_id(&p.realm.id, &uuid)).await? {
        Some(id) => Box::pin(local_user(&p.realm.id, "id", &id)).await?,
        None => None,
    };
    let Some(current) = by_ldap_id.or(by_username) else {
        Box::pin(p.found(entry, true)).await?;
        return Ok(Outcome::Added);
    };
    let linked = current.federation_link.as_deref() == Some(p.component.id.as_str())
        && Box::pin(first_attribute(&current.id, LDAP_ID))
            .await?
            .as_deref()
            == Some(uuid.as_str());
    if !linked {
        return Ok(Outcome::NotLinked);
    }
    let writes = Box::pin(update_writes(p, &current.id, entry)).await?;
    if !writes.is_empty() {
        Box::pin(store::backend().execute(&writes)).await?;
    }
    log_as(
        Level::Debug,
        CATEGORY,
        &format!("Updated user from LDAP: {username}"),
    );
    Ok(Outcome::Updated)
}

/// The mappers' `onImportUserFromLDAP(ldapUser, user, realm, false)` in `LDAPMappersComparator.sortDesc` order on
/// the stored user `user_id`, as writes of what changed.
async fn update_writes(
    p: &Provider<'_>,
    user_id: &str,
    entry: &Entry,
) -> Result<Vec<Write>, String> {
    let backend = store::backend();
    let rows = Box::pin(backend.select("user_entity", &[("id", json!(user_id))])).await?;
    let Some(row) = rows.first() else {
        return Ok(Vec::new());
    };
    let text = |c: &str| row.opt(c).map(str::to_owned);
    let bool_of = |c: &str| row.get(c).as_bool().unwrap_or(false);
    let before = Profile {
        username: text("username"),
        email: text("email"),
        first_name: text("first_name"),
        last_name: text("last_name"),
        enabled: bool_of("enabled"),
        email_verified: bool_of("email_verified"),
    };
    let mut after = before.clone();
    // Attribute name to the values it is set to (`None`: removed), in mapper order, the last mapper winning.
    let mut attributes: Vec<(String, Option<Vec<String>>)> = Vec::new();
    // Whether a mapper sets the `email` property (`checkDuplicateEmail` runs before it does).
    let mut email_mapped = false;
    let mut mappers = p.mappers();
    mappers.reverse();
    for m in mappers {
        match m {
            // `onImportUserFromLDAP` returns at once for a binary attribute.
            Mapping::Attribute { binary: true, .. } => {}
            Mapping::Attribute { model, ldap, .. } => {
                let property = model.to_lowercase();
                let value = is_user_property(&property)
                    .then(|| attribute_as_string(entry, &ldap).map(str::to_owned))
                    .flatten();
                // `userModelProperties`: the `UserModel` properties of type `String` or `boolean`.
                match property.as_str() {
                    "username" => {
                        after.username = value.map(|v| crate::user_profile::java_lower(&v));
                    }
                    "email" => {
                        email_mapped = true;
                        after.email = value.map(|v| crate::user_profile::java_lower(&v));
                    }
                    "firstname" => after.first_name = value,
                    "lastname" => after.last_name = value,
                    // `Boolean.valueOf`; a null value sets null, which a primitive setter refuses.
                    "enabled" => {
                        if let Some(v) = value {
                            after.enabled = v.eq_ignore_ascii_case("true");
                        }
                    }
                    "emailverified" => {
                        if let Some(v) = value {
                            after.email_verified = v.eq_ignore_ascii_case("true");
                        }
                    }
                    // Not `String` or `boolean` properties: the "Don't know how to set" WARN, nothing set.
                    "createdtimestamp" | "federationlink" | "serviceaccountclientlink" => {}
                    _ => {
                        let values = entry.values(&ldap).map(<[String]>::to_vec);
                        attributes.retain(|(n, _)| n != &model);
                        attributes.push((model, values));
                    }
                }
            }
            Mapping::FullName {
                write_only: true, ..
            } => {}
            Mapping::FullName { ldap, .. } => {
                if let Some(full) = attribute_as_string(entry, &ldap) {
                    let full = full.trim();
                    if !full.is_empty() {
                        match full.rfind(' ') {
                            None => after.last_name = Some(full.to_owned()),
                            Some(i) => {
                                after.first_name = Some(full[..i].to_owned());
                                after.last_name = Some(full[i + 1..].to_owned());
                            }
                        }
                    }
                }
            }
            Mapping::Hardcoded { .. } | Mapping::HardcodedAttribute { .. } | Mapping::Other => {}
        }
    }
    if email_mapped {
        Box::pin(check_duplicate_email(p, user_id, after.email.as_deref())).await?;
    }
    let mut writes = Vec::new();
    let mut set: Vec<(&'static str, Value)> = Vec::new();
    let opt = |v: &Option<String>| v.clone().map_or(Value::Null, Value::String);
    if after.username != before.username {
        // A null username is refused by `UserEntity.setUsername`'s lower-casing; keep the stored one.
        if let Some(u) = &after.username {
            set.push(("username", json!(u)));
        }
    }
    if after.email != before.email {
        set.push(("email", opt(&after.email)));
        // `UserEntity.setEmail(email, allowDuplicate)`.
        let constraint = match &after.email {
            Some(e) if !p.realm.column_bool("duplicate_emails_allowed") => e.clone(),
            _ => crate::crypto::uuid_v4(),
        };
        set.push(("email_constraint", json!(constraint)));
    }
    if after.first_name != before.first_name {
        set.push(("first_name", opt(&after.first_name)));
    }
    if after.last_name != before.last_name {
        set.push(("last_name", opt(&after.last_name)));
    }
    if after.enabled != before.enabled {
        set.push(("enabled", json!(after.enabled)));
    }
    if after.email_verified != before.email_verified {
        set.push(("email_verified", json!(after.email_verified)));
    }
    if !set.is_empty() {
        writes.push(Write::Update {
            table: "user_entity",
            key: vec![("id", json!(user_id))],
            set,
        });
    }
    for (name, values) in attributes {
        let stored: Vec<String> = Box::pin(backend.select(
            "user_attribute",
            &[("user_id", json!(user_id)), ("name", json!(name))],
        ))
        .await?
        .iter()
        .map(|r| {
            r.opt("value")
                .or(r.opt("long_value"))
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
        let wanted = values.unwrap_or_default();
        if stored == wanted {
            continue;
        }
        writes.push(Write::Delete {
            table: "user_attribute",
            key: vec![("user_id", json!(user_id)), ("name", json!(name))],
        });
        for v in &wanted {
            writes.push(Write::Insert {
                table: "user_attribute",
                values: crate::users::attribute_row(user_id, &name, v),
            });
        }
    }
    Ok(writes)
}

/// `UserAttributeLDAPStorageMapper.checkDuplicateEmail` as the sync's `onImportUserFromLDAP(isCreate=false)` runs it
/// : another local user holding the (lower-cased) email is looked up again through the storage manager's
/// `getUserById`, whose validation removes a user the directory no longer has; one that is still there refuses the
/// update (`ModelDuplicateException`, so the entry counts as failed).
async fn check_duplicate_email(
    p: &Provider<'_>,
    user_id: &str,
    email: Option<&str>,
) -> Result<(), String> {
    let Some(email) = email else {
        return Ok(());
    };
    if p.realm.column_bool("duplicate_emails_allowed") {
        return Ok(());
    }
    let rows = Box::pin(store::backend().select(
        "user_entity",
        &[("realm_id", json!(p.realm.id)), ("email", json!(email))],
    ))
    .await?;
    let Some(that) = rows.iter().find(|r| r.str("id") != user_id) else {
        return Ok(());
    };
    let Some(stored) = Box::pin(crate::users::stored_in(&p.realm.id, that.str("id"))).await? else {
        return Ok(());
    };
    let Some(that) = Box::pin(crate::users::validate_user(stored)).await? else {
        return Ok(());
    };
    let username = Box::pin(store::backend().select("user_entity", &[("id", json!(user_id))]))
        .await?
        .first()
        .map(|r| r.str("username").to_owned())
        .unwrap_or_default();
    Err(format!(
        "Can't import user '{username}' from LDAP because email '{email}' already exists in Keycloak. Existing user \
         with this email is '{}'",
        that.username
    ))
}

/// The `UserModel` properties a mapper sets.
#[derive(Clone, PartialEq)]
struct Profile {
    username: Option<String>,
    email: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
    enabled: bool,
    email_verified: bool,
}

fn info(message: &str) {
    log_as(Level::Info, CATEGORY, message);
}

/// `LDAPUtil.formatDate`: `yyyyMMddHHmmss'.0Z'` in UTC.
fn format_date(secs: i64) -> String {
    let c = crate::crypto::civil(secs);
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}.0Z",
        c.year, c.month, c.day, c.hour, c.minute, c.second
    )
}

/// `Date.toString()` in UTC (the oracle image's zone): `Tue Nov 10 12:00:00 UTC 2026`.
fn java_date(secs: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let c = crate::crypto::civil(secs);
    format!(
        "{} {} {:02} {:02}:{:02}:{:02} UTC {}",
        DAYS[secs.div_euclid(86_400).rem_euclid(7) as usize],
        MONTHS[(c.month as usize).saturating_sub(1) % 12],
        c.day,
        c.hour,
        c.minute,
        c.second,
        c.year
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_format_as_ldap_util_and_java_date() {
        // 2026-11-10T12:34:56Z, a Tuesday.
        let t = 1_794_314_096;
        assert_eq!(format_date(t), "20261110123456.0Z");
        assert_eq!(java_date(t), "Tue Nov 10 12:34:56 UTC 2026");
        assert_eq!(format_date(0), "19700101000000.0Z");
        assert_eq!(java_date(0), "Thu Jan 01 00:00:00 UTC 1970");
    }
}
