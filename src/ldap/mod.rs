//! The `ldap` user storage provider's directory side: `LDAPStorageProvider`
//! (`federation/ldap/src/main/java/org/keycloak/storage/ldap/LDAPStorageProvider.java`) over `LDAPIdentityStore` /
//! `LDAPOperationManager` ([`directory`]). The component and its mappers come from the realm model; nothing here
//! caches a directory answer.
//!
//! Covered: user lookup by username and email with import (`getUserByUsername`, `getUserByEmail`), the admin
//! search with import (`searchForUserStream`: `search` and attribute searches), password validation by a bind as the
//! user's DN (`validPassword`), the `UserProfileDecorator` attributes, and `testLDAPConnection` ([`test_connection`]).
//! Unavailable directories degrade as `UserStorageManager` makes them: lookups and searches answer nothing (a
//! `StorageUnavailableException` WARN), the rest fails the request.
//!
//! The entries a request loaded and the user cache's skipped validations are [`session`]'s.
//!
//! Full and changed-users sync (`ImportSynchronization`) are [`sync`]'s.
//!
//! Not yet: "always read value from LDAP" proxies, writes (`WRITABLE`: add user, password update,
//! removal), and the group / role / hardcoded mappers.

pub mod directory;
pub mod mappers;
pub mod session;
pub mod sync;
pub mod test_connection;

use serde_json::json;

use crate::realm::Realm;
use crate::realm::keys::{self, Config};
use crate::realm::model::Component;
use crate::store;
use crate::users::User;
use directory::{Entry, Failure, Settings};

pub const PROVIDER_ID: &str = "ldap";
const USER_STORAGE: &str = "org.keycloak.storage.UserStorageProvider";
const MAPPER_TYPE: &str = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper";
/// `LDAPConstants.LDAP_ID`, `LDAP_ENTRY_DN`.
pub const LDAP_ID: &str = "LDAP_ID";
pub const LDAP_ENTRY_DN: &str = "LDAP_ENTRY_DN";
/// `LDAPConfig.DEFAULT_CONNECTION_TIMEOUT`.
const DEFAULT_CONNECTION_TIMEOUT: u64 = 5000;

/// One `ldap` component of a realm (`LDAPStorageProvider` + its `LDAPConfig`).
pub struct Provider<'a> {
    pub component: &'a Component,
    realm: &'a Realm,
}

fn first<'a>(config: &'a Config, key: &str) -> Option<&'a str> {
    keys::get(config, key)
}

/// `ComponentModel.get(name, default)` for a boolean.
fn flag(config: &Config, key: &str, default: bool) -> bool {
    first(config, key).map_or(default, |v| v.trim().eq_ignore_ascii_case("true"))
}

/// `UserAttributeLDAPStorageMapper.getAttributeDefaultValue`: `attribute.default.value` when not blank, else
/// `LDAPConstants.EMPTY_ATTRIBUTE_VALUE` (a space) unless `force.default` is false.
fn attribute_default(config: &Config) -> Option<String> {
    let configured = first(config, "attribute.default.value").filter(|v| !v.trim().is_empty());
    match configured {
        Some(v) => Some(v.to_owned()),
        // `FORCE_DEFAULT_VALUE`.
        None if flag(config, "attribute.force.default", true) => Some(" ".to_owned()),
        None => None,
    }
}

fn millis(v: Option<&str>) -> Option<std::time::Duration> {
    v.and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .map(std::time::Duration::from_millis)
}

/// The connection half of an `LDAPConfig` map.
pub(crate) fn settings(config: &Config, default_timeout: u64) -> Settings {
    let urls = first(config, "connectionUrl")
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let auth = first(config, "authType").unwrap_or("simple");
    let bind = (auth != "none").then(|| {
        (
            first(config, "bindDn").unwrap_or("").to_owned(),
            first(config, "bindCredential").unwrap_or("").to_owned(),
        )
    });
    Settings {
        urls,
        bind,
        connect_timeout: millis(Some(
            first(config, "connectionTimeout").unwrap_or(&default_timeout.to_string()),
        ))
        .or(Some(std::time::Duration::from_millis(default_timeout))),
        read_timeout: millis(first(config, "readTimeout")),
        start_tls: flag(config, "startTls", false),
        use_truststore_spi: first(config, "useTruststoreSpi").map(str::to_owned),
        binary: Vec::new(),
        manage_dsa_it: !matches!(first(config, "referral"), Some("follow" | "throw")),
    }
}

/// A user's attributes as one LDAP mapper imports them.
enum Mapping {
    /// `user-attribute-ldap-mapper`: `user.model.attribute` from `ldap.attribute`; `is.mandatory.in.ldap`, the
    /// default it then writes (`getAttributeDefaultValue`) and `read.only`.
    Attribute {
        model: String,
        ldap: String,
        mandatory: bool,
        default: Option<String>,
        read_only: bool,
        /// `always.read.value.from.ldap`: the loaded user answers the entry's values (`proxy`).
        always_read: bool,
        /// `is.binary.attribute`: the LDAP attribute holds bytes, read as base64 and never imported or stored in the
        /// database (`onImportUserFromLDAP` returns at once, `proxy` skips the database write).
        binary: bool,
    },
    /// `full-name-ldap-mapper`: first and last name from `ldap.full.name.attribute`; `write.only` imports nothing
    /// (`onImportUserFromLDAP` returns at once).
    FullName { ldap: String, write_only: bool },
    /// `hardcoded-ldap-attribute-mapper`: `ldap.attribute.name` set to `ldap.attribute.value` when a user is
    /// registered (`${RANDOM}` replaced by a random value), read-only afterwards (`proxy`).
    Hardcoded { ldap: String, value: String },
    /// `hardcoded-attribute-mapper`: the user model attribute (or property) `user.model.attribute` set to
    /// `attribute.value` on import (`HardcodedAttributeMapper.onImportUserFromLDAP`).
    HardcodedAttribute { model: String, value: String },
    /// A mapper that imports nothing here (kerberos principal, hardcoded, group, role, ...).
    Other,
}

/// What an import writes for one directory entry (`doImportUser`).
#[derive(Debug, Default)]
pub(crate) struct Imported {
    pub username: String,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email_verified: bool,
    /// What an `enabled` mapper read (`setEnabled`); `None` leaves `doImportUser`'s `setEnabled(true)`.
    pub enabled: Option<bool>,
    pub attributes: Vec<(String, String)>,
}

impl<'a> Provider<'a> {
    fn config(&self) -> &Config {
        &self.component.config
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        first(self.config(), key)
    }

    /// `get` for an attribute name whose value may be null (`LDAPRule`'s `usernameLDAPAttribute`, `rdnLDAPAttribute`: a
    /// `COMPONENT_CONFIG` row with a NULL `VALUE`): Keycloak's `config.getFirst(..) == null` default applies to it,
    /// while an empty value is a set one.
    fn get_set(&self, key: &str) -> Option<&str> {
        let null = self
            .component
            .nulls
            .iter()
            .any(|(name, at)| name == key && *at == 0);
        self.get(key).filter(|_| !null)
    }

    pub fn name(&self) -> &str {
        self.component.name.as_deref().unwrap_or("")
    }

    /// `LDAPConfig.isPagination`.
    fn paginated(&self) -> bool {
        flag(self.config(), "pagination", false)
    }

    /// `CacheableStorageProviderModel.isEnabled`.
    fn enabled(&self) -> bool {
        self.get("enabled")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }

    fn priority(&self) -> i64 {
        self.get("priority")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    }

    pub fn component_id(&self) -> &str {
        &self.component.id
    }

    /// `LDAPProviderKerberosConfig` when `allowKerberosAuthentication` is on: the keytab, the server principal and the
    /// provider's Kerberos realm, and its priority.
    pub fn kerberos_settings(&self) -> Option<KerberosSettings> {
        self.get("allowKerberosAuthentication")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            .then(|| KerberosSettings {
                id: self.component.id.clone(),
                key_tab: self.get("keyTab").map(str::to_owned),
                server_principal: self.get("serverPrincipal").map(str::to_owned),
                priority: self.priority(),
            })
    }

    /// `LDAPStorageProvider.findOrCreateAuthenticatedUser` for the principal `prefix@REALM` an SPNEGO login
    /// authenticated: the local user holding it (by the `KERBEROS_PRINCIPAL` attribute when `krbPrincipalAttribute`
    /// is set, else by the username `prefix`), or the entry of the directory imported. `None`: no such user, or one of
    /// another provider.
    pub async fn kerberos_user(
        &self,
        prefix: &str,
        principal: &str,
    ) -> Result<Option<Found>, UserError> {
        let attr = self.get("krbPrincipalAttribute");
        let local = match attr {
            Some(_) => {
                let rows = store::backend()
                    .select(
                        "user_attribute",
                        &[
                            ("name", json!("KERBEROS_PRINCIPAL")),
                            ("value", json!(principal)),
                        ],
                    )
                    .await?;
                match rows.first() {
                    Some(r) => crate::users::by_id_in(&self.realm.id, r.str("user_id")).await?,
                    None => None,
                }
            }
            None => {
                let rows = store::backend()
                    .select(
                        "user_entity",
                        &[
                            ("realm_id", json!(self.realm.id)),
                            ("username", json!(prefix.to_lowercase())),
                        ],
                    )
                    .await?;
                match rows.first() {
                    Some(r) => crate::users::by_id_in(&self.realm.id, r.str("id")).await?,
                    None => None,
                }
            }
        };
        if let Some(user) = local {
            if user.federation_link.as_deref() != Some(self.component.id.as_str()) {
                warn(&format!(
                    "User with username [{}] already exists, but is not linked to provider [{}]. Kerberos principal is [{principal}]",
                    user.username,
                    self.name()
                ));
                return Ok(None);
            }
            return Ok(Some(Found::Local(user.id)));
        }
        let entry = match attr {
            Some(attr) => {
                let found = self
                    .first_result(&format!("({attr}={})", directory::escape(principal)))
                    .await;
                match found {
                    Ok(Some(e)) => e,
                    Ok(None) => {
                        warn(&format!(
                            "Not found LDAP user with kerberos principal [{principal}]. Kerberos principal attribute is [{attr}]."
                        ));
                        return Ok(None);
                    }
                    Err(Lookup::Unavailable(m, _) | Lookup::Error(m)) => {
                        return Err(UserError::Failed(m));
                    }
                }
            }
            None => match self.by_username(prefix).await {
                Ok(Some(e)) => e,
                Ok(None) => return Ok(None),
                Err(Lookup::Unavailable(m, _) | Lookup::Error(m)) => {
                    return Err(UserError::Failed(m));
                }
            },
        };
        self.found(&entry, true).await
    }

    /// `UserStorageProviderModel.isImportEnabled`.
    pub fn import_enabled(&self) -> bool {
        self.get("importEnabled")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }

    /// `LDAPConfig.getEditMode`.
    pub fn read_only(&self) -> bool {
        matches!(self.get("editMode"), None | Some("READ_ONLY"))
    }

    fn settings(&self) -> Settings {
        // Every use of the provider goes through `LDAPStorageProviderFactory.create`, which asks the store registry.
        sync::register_store(self);
        let mut s = settings(self.config(), DEFAULT_CONNECTION_TIMEOUT);
        s.binary = self.binary_attributes();
        // `LDAPContextManager.getVaultSecret`: `session.vault().getStringSecret(bindCredential)`, the stored value
        // when the vault has no such secret (`LDAPVaultCredentialsTest`).
        if let Some((_, credential)) = s.bind.as_mut() {
            *credential = crate::realm::keys::vault_secret(credential, &self.realm.name);
        }
        s
    }

    fn active_directory(&self) -> bool {
        self.get("vendor") == Some("ad")
    }

    /// `LDAPConfig.getUsernameLdapAttribute`.
    pub(crate) fn username_attribute(&self) -> String {
        self.get_set("usernameLDAPAttribute")
            .map(str::to_owned)
            .unwrap_or_else(|| if self.active_directory() { "cn" } else { "uid" }.to_owned())
    }

    /// `LDAPConfig.getUuidLDAPAttributeName` (`LDAPConstants.getUuidAttributeName(vendor)` without one).
    fn uuid_attribute(&self) -> String {
        if let Some(a) = self.get_set("uuidLDAPAttribute") {
            return a.to_owned();
        }
        match self.get("vendor") {
            Some("ad") => "objectGUID",
            Some("rhds") => "nsuniqueid",
            Some("tivoli") => "uniqueidentifier",
            Some("edirectory") => "guid",
            _ => "entryUUID",
        }
        .to_owned()
    }

    fn users_dn(&self) -> String {
        self.get("usersDn")
            .or(self.get("userDnSuffix"))
            .unwrap_or("")
            .to_owned()
    }

    /// `LDAPConfig.getSearchScope`: subtree (2) when unset.
    fn search_scope(&self) -> i32 {
        self.get("searchScope")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(2)
    }

    /// `LDAPConfig.getUserObjectClasses`.
    fn object_classes(&self) -> Vec<String> {
        let configured = self
            .get("userObjectClasses")
            .map(str::trim)
            .filter(|v| !v.is_empty());
        configured
            .unwrap_or("inetOrgPerson,organizationalPerson")
            .split(',')
            .map(|c| c.trim().to_owned())
            .collect()
    }

    /// The provider's mappers in `LDAPMappersComparator.sortAsc` order.
    fn mappers(&self) -> Vec<Mapping> {
        let mut found: Vec<&Component> = self
            .realm
            .components
            .iter()
            .filter(|c| {
                c.parent_id.as_deref() == Some(self.component.id.as_str())
                    && c.provider_type.as_deref() == Some(MAPPER_TYPE)
            })
            .collect();
        // `LDAPMappersComparator.ImportantFirstComparator`: user-attribute mappers first, the `username` ones among
        // them first (the one on the provider's username attribute before the others), then the component id.
        let username_attribute = self.username_attribute();
        let key = |c: &Component| {
            let attribute = c.provider_id.as_deref() == Some("user-attribute-ldap-mapper");
            let username = attribute
                && first(&c.config, "user.model.attribute")
                    .is_some_and(|m| m.eq_ignore_ascii_case("username"));
            let on_username_attribute = username
                && first(&c.config, "ldap.attribute")
                    .is_some_and(|l| l.eq_ignore_ascii_case(&username_attribute));
            (!attribute, !username, !on_username_attribute, c.id.clone())
        };
        found.sort_by_key(|c| key(c));
        found
            .into_iter()
            .map(|c| match c.provider_id.as_deref() {
                Some("user-attribute-ldap-mapper") => {
                    match (
                        first(&c.config, "user.model.attribute"),
                        first(&c.config, "ldap.attribute"),
                    ) {
                        (Some(m), Some(l)) => Mapping::Attribute {
                            model: m.to_owned(),
                            ldap: l.to_owned(),
                            mandatory: flag(&c.config, "is.mandatory.in.ldap", false),
                            default: attribute_default(&c.config),
                            read_only: flag(&c.config, "read.only", false),
                            always_read: flag(&c.config, "always.read.value.from.ldap", false),
                            binary: flag(&c.config, "is.binary.attribute", false),
                        },
                        _ => Mapping::Other,
                    }
                }
                Some("full-name-ldap-mapper") => Mapping::FullName {
                    ldap: first(&c.config, "ldap.full.name.attribute")
                        .unwrap_or("cn")
                        .to_owned(),
                    write_only: flag(&c.config, "write.only", false),
                },
                Some("hardcoded-ldap-attribute-mapper") => match (
                    first(&c.config, "ldap.attribute.name"),
                    first(&c.config, "ldap.attribute.value"),
                ) {
                    (Some(l), Some(v)) => Mapping::Hardcoded {
                        ldap: l.to_owned(),
                        value: v.to_owned(),
                    },
                    _ => Mapping::Other,
                },
                Some("hardcoded-attribute-mapper") => match (
                    first(&c.config, "user.model.attribute"),
                    first(&c.config, "attribute.value"),
                ) {
                    (Some(m), Some(v)) => Mapping::HardcodedAttribute {
                        model: m.to_owned(),
                        value: v.to_owned(),
                    },
                    _ => Mapping::Other,
                },
                _ => Mapping::Other,
            })
            .collect()
    }

    /// `LDAPConfig.getBinaryAttributeNames`: the LDAP attributes of the binary `user-attribute-ldap-mapper`s.
    fn binary_attributes(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .mappers()
            .into_iter()
            .filter_map(|m| match m {
                Mapping::Attribute {
                    ldap, binary: true, ..
                } => Some(ldap),
                _ => None,
            })
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// The LDAP attribute a model attribute maps to (`LDAPQueryConditionsBuilder` names go through the mappers'
    /// `beforeLDAPQuery`); `None` when no mapper maps it.
    fn ldap_name(&self, model: &str) -> Option<String> {
        self.mappers().into_iter().find_map(|m| match m {
            Mapping::Attribute { model: m, ldap, .. } if m.eq_ignore_ascii_case(model) => {
                Some(ldap)
            }
            Mapping::FullName { ldap, .. } if model == "firstName" || model == "lastName" => {
                Some(ldap)
            }
            _ => None,
        })
    }

    /// The model attributes the mappers manage (`LDAPStorageMapper.getUserAttributes`).
    fn user_attributes(&self) -> Vec<String> {
        self.mappers()
            .into_iter()
            .flat_map(|m| match m {
                Mapping::Attribute { model, .. } => vec![model],
                Mapping::FullName { .. } => vec!["firstName".to_owned(), "lastName".to_owned()],
                Mapping::Hardcoded { .. } | Mapping::HardcodedAttribute { .. } | Mapping::Other => {
                    Vec::new()
                }
            })
            .collect()
    }

    /// `LDAPUtils.createQueryForUserSearch`'s returned attributes: the mappers' LDAP attributes, the UUID, username
    /// and RDN attributes, the Kerberos principal attribute and the password change time.
    fn returned_attributes(&self) -> Vec<String> {
        let mut attrs = vec![self.uuid_attribute(), self.username_attribute()];
        if let Some(rdn) = self.get_set("rdnLDAPAttribute") {
            attrs.push(rdn.to_owned());
        }
        for m in self.mappers() {
            match m {
                Mapping::Attribute { ldap, .. } | Mapping::FullName { ldap, .. } => {
                    attrs.push(ldap)
                }
                Mapping::Hardcoded { .. } | Mapping::HardcodedAttribute { .. } | Mapping::Other => {
                }
            }
        }
        if let Some(k) = self.get("krbPrincipalAttribute") {
            attrs.push(k.to_owned());
        }
        attrs.push(
            if self.active_directory() {
                "pwdLastSet"
            } else {
                "pwdChangedTime"
            }
            .to_owned(),
        );
        attrs.extend(mappers::user_query_attributes(self));
        // `LDAPOperationManager.getReturningAttributes` asks for `objectclass` last.
        attrs.push("objectclass".to_owned());
        let mut seen = std::collections::HashSet::new();
        attrs.retain(|a| seen.insert(a.to_lowercase()));
        attrs
    }

    /// `LDAPQuery.getReturningLdapAttributes` of a user query, as an `LdapOperation`'s `toString()` prints it: the Kerberos principal attribute and the password change time (`createQueryForUserSearch`), then each
    /// mapper's LDAP attribute (`beforeLDAPQuery`) in `LDAPMappersComparator.sortAsc` order, each once.
    fn query_attributes(&self) -> Vec<String> {
        let mut attrs = Vec::new();
        if let Some(k) = self.get("krbPrincipalAttribute") {
            attrs.push(k.to_owned());
        }
        attrs.push(
            if self.active_directory() {
                "pwdLastSet"
            } else {
                "pwdChangedTime"
            }
            .to_owned(),
        );
        let username_attr = self.username_attribute();
        let mut found: Vec<&Component> = self
            .realm
            .components
            .iter()
            .filter(|c| {
                c.parent_id.as_deref() == Some(self.component.id.as_str())
                    && c.provider_type.as_deref() == Some(MAPPER_TYPE)
            })
            .collect();
        // `ImportantFirstComparator`: attribute mappers first, of them the username one, of those the one on the
        // provider's username attribute; otherwise by id.
        found.sort_by_key(|c| {
            let attribute = c.provider_id.as_deref() == Some("user-attribute-ldap-mapper");
            let username = attribute
                && first(&c.config, "user.model.attribute")
                    .is_some_and(|m| m.eq_ignore_ascii_case("username"));
            let on_username = username
                && first(&c.config, "ldap.attribute")
                    .is_some_and(|l| l.eq_ignore_ascii_case(&username_attr));
            (!attribute, !username, !on_username, c.id.clone())
        });
        for c in found {
            let ldap = match c.provider_id.as_deref() {
                Some("user-attribute-ldap-mapper") => first(&c.config, "ldap.attribute"),
                Some("full-name-ldap-mapper") => {
                    Some(first(&c.config, "ldap.full.name.attribute").unwrap_or("cn"))
                }
                _ => None,
            };
            if let Some(l) = ldap
                && !attrs.iter().any(|a| a == l)
            {
                attrs.push(l.to_owned());
            }
        }
        // `beforeUserLDAPQuery` of the `memberOf` strategies (the group and role mappers sort after the attribute ones).
        for m in mappers::user_query_attributes(self) {
            if !attrs.iter().any(|a| *a == m) {
                attrs.push(m);
            }
        }
        attrs
    }

    /// The custom user search filter, in parentheses (`addCustomLDAPFilter`).
    fn custom_filter(&self) -> Option<String> {
        self.get("customUserSearchFilter")
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(|custom| {
                if custom.starts_with('(') {
                    custom.to_owned()
                } else {
                    format!("({custom})")
                }
            })
    }

    /// The user search's filter around `conditions` (`createIdentityTypeSearchFilter`: the query's conditions, the
    /// custom filter first, then the object classes).
    fn user_filter(&self, conditions: &str) -> String {
        let mut f = String::from("(&");
        if let Some(custom) = self.custom_filter() {
            f.push_str(&custom);
        }
        f.push_str(conditions);
        for c in self.object_classes() {
            f.push_str(&format!("(objectclass={c})"));
        }
        f.push(')');
        f
    }

    /// `LDAPQuery.getResultList` under `usersDn` with the provider's scope.
    async fn query(&self, conditions: &str) -> Result<Vec<Entry>, Failure> {
        self.query_at(&self.users_dn(), self.search_scope(), conditions)
            .await
    }

    async fn query_at(
        &self,
        base: &str,
        scope: i32,
        conditions: &str,
    ) -> Result<Vec<Entry>, Failure> {
        let filter = self.user_filter(conditions);
        let operation = format!(
            "LdapOperation: search\n baseDn: {base}\n filter: {filter}\n searchScope: {scope}\n returningAttrs: \
             [{}]\n resultSize: 0",
            self.query_attributes().join(", ")
        );
        self.search(base, scope, &filter, operation).await
    }

    /// `LDAPQuery.getResultList` with `setLimit(page_size)` repeated until `PaginationContext.hasNextPage` is false
    /// (`syncImpl`): the pages of a paged search on one connection, `next_page` reading each in turn.
    async fn query_paged(&self, conditions: &str, page_size: i32) -> Result<PagedQuery, Failure> {
        let base = self.users_dn();
        let filter = self.user_filter(conditions);
        let connection = directory::connect(&self.settings()).await?;
        Ok(self.paged_query(connection, base, self.search_scope(), filter, page_size))
    }

    /// The paged search of `filter` under `base` over `connection`.
    fn paged_query(
        &self,
        connection: directory::Connection,
        base: String,
        scope: i32,
        filter: String,
        page_size: i32,
    ) -> PagedQuery {
        let operation = format!(
            "LdapOperation: searchPaginated\n baseDn: {base}\n filter: {filter}\n searchScope: {scope}\n \
             returningAttrs: [{}]\n limit: {page_size}\n resultSize: 0",
            self.query_attributes().join(", ")
        );
        PagedQuery {
            connection,
            base,
            scope,
            filter,
            attributes: self.returned_attributes(),
            size: page_size,
            cookie: Vec::new(),
            more: true,
            operation,
        }
    }

    /// One search on a connection of its own (`LDAPOperationManager.execute` with a new `LDAPContextManager`).
    async fn search(
        &self,
        base: &str,
        scope: i32,
        filter: &str,
        operation: String,
    ) -> Result<Vec<Entry>, Failure> {
        let settings = self.settings();
        let found = match directory::connect(&settings).await {
            Ok(mut c) => {
                let found = c
                    .search(base, scope, filter, &self.returned_attributes(), operation)
                    .await;
                c.close().await;
                found
            }
            Err(e) => Err(e),
        };
        if let Err(e) = &found {
            self.log_query_failure(base, filter, e);
        }
        found
    }

    /// `LDAPOperationManager.search`: `logger.errorf(e, "Could not query server using DN [%s] and filter [%s]")`.
    fn log_query_failure(&self, base: &str, filter: &str, e: &Failure) {
        log_as(
            crate::logging::Level::Error,
            "org.keycloak.storage.ldap.idm.store.ldap.LDAPOperationManager",
            &format!(
                "Could not query server using DN [{base}] and filter [{filter}]: {}",
                self.java_chain(e)
            ),
        );
    }

    /// The failure's `toString()` and its `Caused by:` lines ([`Failure::java_text`]).
    fn java_chain(&self, e: &Failure) -> String {
        let settings = self.settings();
        let address = host_port(settings.urls.first().map_or("", String::as_str));
        e.java_text(&address, settings.start_tls)
            .join("\nCaused by: ")
    }

    /// The user search of `paginatedSearchLDAP` with `pagination`, its pages of `page_size` entries read on demand.
    /// `initPagination` opens the connection: a `CommunicationException` or `NameNotFoundException` there is logged
    /// and answers nothing (`Ok(None)`); any other failure, and every failure of the search itself, is thrown (`Err`)
    /// while Jackson writes the answer.
    async fn paged_user_search(
        &self,
        base: String,
        scope: i32,
        conditions: &str,
        page_size: i32,
    ) -> Result<Option<PagedQuery>, ()> {
        let settings = self.settings();
        match directory::connect(&settings).await {
            Ok(c) => {
                let filter = self.user_filter(conditions);
                Ok(Some(self.paged_query(c, base, scope, filter, page_size)))
            }
            // A StartTLS handshake fails as an `AuthenticationException`.
            Err(e)
                if e.ends_paged_search()
                    && !(settings.start_tls && matches!(e, Failure::SslHandshake(_))) =>
            {
                log_as(
                    crate::logging::Level::Error,
                    "org.keycloak.storage.ldap.LDAPStorageProvider",
                    &format!(
                        "Failed to init LDAP query pagination \
                         org.keycloak.storage.ldap.idm.query.internal.LDAPQuery@{QUERY_HASH:x}: {}",
                        self.java_chain(&e)
                    ),
                );
                Ok(None)
            }
            Err(_) => Err(()),
        }
    }

    /// `LDAPQuery.getFirstResult`; several entries are a `ModelDuplicateException`.
    async fn first_result(&self, conditions: &str) -> Result<Option<Entry>, Lookup> {
        let mut found = self
            .query(conditions)
            .await
            .map_err(|e| self.lookup_failure(e))?;
        match found.len() {
            0 => Ok(None),
            1 => Ok(found.pop()),
            _ => Err(Lookup::Error(
                "Error - multiple LDAP objects found but expected just one".into(),
            )),
        }
    }

    fn lookup_failure(&self, e: Failure) -> Lookup {
        if e.unavailable() {
            Lookup::Unavailable(
                format!("LDAP server is unavailable for provider [{}]", self.name()),
                e,
            )
        } else {
            Lookup::Error(format!(
                "Failed to fetch results from the LDAP [{}] provider: {}",
                self.name(),
                e.message()
            ))
        }
    }

    /// `loadLDAPUserByUsername`.
    async fn by_username(&self, username: &str) -> Result<Option<Entry>, Lookup> {
        let attr = self.username_attribute();
        self.first_result(&format!("({attr}={})", directory::escape(username)))
            .await
    }

    /// `loadLDAPUserByUuid`: a query on the UUID attribute is `LDAPOperationManager.lookupById` (`fetchQueryResults`),
    /// the UUID condition with the custom filter, no object classes, the first entry found.
    async fn by_uuid(&self, uuid: &str) -> Result<Option<Entry>, Lookup> {
        let filter = self.uuid_filter(uuid);
        let base = self.users_dn();
        let scope = self.search_scope();
        let operation = format!(
            "LdapOperation: lookupById\n baseDN: {base}\n filter: {filter}\n searchScope: {scope}\n returningAttrs: \
             [{}]",
            self.query_attributes().join(", ")
        );
        let settings = self.settings();
        // `lookupById` wraps a failure in a `ModelException` and logs nothing.
        let found = match directory::connect(&settings).await {
            Ok(mut c) => {
                let found = c
                    .search(
                        &base,
                        scope,
                        &filter,
                        &self.returned_attributes(),
                        operation,
                    )
                    .await;
                c.close().await;
                found
            }
            Err(e) => Err(e),
        };
        let mut found = found.map_err(|e| self.lookup_failure(e))?;
        Ok((!found.is_empty()).then(|| found.swap_remove(0)))
    }

    /// `getFilterById`: the UUID condition with the custom filter.
    fn uuid_filter(&self, uuid: &str) -> String {
        let condition = format!("({}={})", self.uuid_attribute(), directory::escape(uuid));
        match self.custom_filter() {
            Some(custom) => format!("(&{condition}{custom})"),
            None => condition,
        }
    }

    /// `queryByEmail`: the email mapper's LDAP attribute.
    async fn by_email(&self, email: &str) -> Result<Option<Entry>, Lookup> {
        let attr = self
            .ldap_name("email")
            .unwrap_or_else(|| "email".to_owned());
        self.first_result(&format!("({attr}={})", directory::escape(email)))
            .await
    }

    /// `doImportUser` + the mappers' `onImportUserFromLDAP`.
    fn imported(&self, entry: &Entry) -> Result<Imported, String> {
        let username_attr = self.username_attribute();
        // `LDAPUtils.getUsername`, which `importUserFromLDAP` reads before the mappers run.
        let Some(username) = attribute_as_string(entry, &username_attr) else {
            return Err(format!(
                "User returned from LDAP has null username! Check configuration of your LDAP mappings. Mapped \
                 username LDAP attribute: {username_attr}, user DN: {}, attributes from LDAP: {}",
                entry.dn,
                sync::java_attributes(entry, &self.uuid_attribute())
            ));
        };
        let uuid = self.uuid(entry)?;
        let mut user = Imported {
            username: crate::user_profile::java_lower(username),
            email_verified: self
                .get("trustEmail")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
            ..Imported::default()
        };
        // `importUserFromLDAP` runs the mappers in `sortDesc` order: a username mapper on the configured username
        // attribute runs last and wins over other username mappers (`username-cn`), and an attribute mapper wins
        // over the full-name mapper.
        for m in self.mappers().into_iter().rev() {
            match m {
                // "We won't update binary attributes to Keycloak DB. They might be too big."
                Mapping::Attribute { binary: true, .. } => {}
                Mapping::Attribute { model, ldap, .. } => {
                    let property = model.to_lowercase();
                    let value = is_user_property(&property)
                        .then(|| attribute_as_string(entry, &ldap).map(str::to_owned))
                        .flatten();
                    match property.as_str() {
                        "username" => {
                            if let Some(v) = value {
                                user.username = crate::user_profile::java_lower(&v);
                            }
                        }
                        "email" => user.email = value.map(|v| crate::user_profile::java_lower(&v)),
                        "firstname" => user.first_name = value,
                        "lastname" => user.last_name = value,
                        // `setPropertyOnUserModel`: `Boolean.valueOf` of the value; `trustEmail` still
                        // verifies the email after the mappers (`importUserFromLDAP`).
                        "enabled" => {
                            if let Some(v) = value {
                                user.enabled = Some(v.eq_ignore_ascii_case("true"));
                            }
                        }
                        "emailverified" => {
                            if let Some(v) = value {
                                user.email_verified = v.eq_ignore_ascii_case("true")
                                    || self
                                        .get("trustEmail")
                                        .is_some_and(|t| t.eq_ignore_ascii_case("true"));
                            }
                        }
                        "createdtimestamp" | "federationlink" | "serviceaccountclientlink" => {}
                        _ => {
                            if let Some(values) = entry.values(&ldap) {
                                user.attributes.retain(|(n, _)| n != &model);
                                for v in values {
                                    user.attributes.push((model.clone(), v.clone()));
                                }
                            }
                        }
                    }
                }
                Mapping::FullName {
                    write_only: true, ..
                } => {}
                Mapping::FullName { ldap, .. } => {
                    if let Some(full) = attribute_as_string(entry, &ldap) {
                        let full = full.trim();
                        match full.rfind(' ') {
                            None => user.last_name = Some(full.to_owned()),
                            Some(i) => {
                                user.first_name = Some(full[..i].to_owned());
                                user.last_name = Some(full[i + 1..].to_owned());
                            }
                        }
                    }
                }
                // `HardcodedAttributeMapper.onImportUserFromLDAP`: a `UserModel` property takes the value
                // (`setEnabled`, `setEmailVerified`, …), any other name becomes the attribute.
                Mapping::HardcodedAttribute { model, value } => match model.to_lowercase().as_str()
                {
                    "enabled" => user.enabled = Some(value.eq_ignore_ascii_case("true")),
                    "emailverified" => user.email_verified = value.eq_ignore_ascii_case("true"),
                    "firstname" => user.first_name = Some(value),
                    "lastname" => user.last_name = Some(value),
                    "username" | "email" => {}
                    _ => {
                        user.attributes.retain(|(n, _)| n != &model);
                        user.attributes.push((model, value));
                    }
                },
                Mapping::Hardcoded { .. } | Mapping::Other => {}
            }
        }
        // `importUserAttributes`: the Kerberos principal of the entry, its realm upper-cased (`KerberosPrincipal`).
        if self
            .get("allowKerberosAuthentication")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            && let Some(attr) = self.get("krbPrincipalAttribute")
        {
            match entry.first(attr) {
                None => warn(&format!(
                    "Kerberos principal attribute not found on LDAP user [{}]. Configured kerberos principal \
                     attribute name is [{attr}]",
                    entry.dn
                )),
                Some(principal) => {
                    let mut parts = principal.split('@');
                    if let (Some(prefix), Some(realm), None) =
                        (parts.next(), parts.next(), parts.next())
                    {
                        user.attributes.retain(|(n, _)| n != "KERBEROS_PRINCIPAL");
                        user.attributes.push((
                            "KERBEROS_PRINCIPAL".to_owned(),
                            format!("{prefix}@{}", realm.to_uppercase()),
                        ));
                    }
                }
            }
        }
        user.attributes.push((LDAP_ID.to_owned(), uuid));
        user.attributes
            .push((LDAP_ENTRY_DN.to_owned(), entry.dn.clone()));
        Ok(user)
    }

    /// `LDAPUtils.checkUuid`.
    fn uuid(&self, entry: &Entry) -> Result<String, String> {
        let attr = self.uuid_attribute();
        entry.first(&attr).map(str::to_owned).ok_or_else(|| {
            format!(
                "User returned from LDAP has null uuid! Check configuration of your LDAP settings. UUID Attribute \
                 must be unique among your LDAP records and available on all the LDAP user records. If your LDAP \
                 server really doesn't support the notion of UUID, you can use any other attribute, which is \
                 supposed to be unique among LDAP users in tree. For example 'uid' or 'entryDN'. Mapped UUID LDAP \
                 attribute: {attr}, user DN: {}",
                entry.dn
            )
        })
    }

    /// `importUserFromLDAP`: an entry already imported (a local user with its `LDAP_ID`) answers that user unless
    /// `forced` is false (`NOT_FORCED_RETURN_NULL`); otherwise a new local user linked to the component.
    async fn import(&self, entry: &Entry, forced: bool) -> Result<Option<String>, UserError> {
        let existing = match entry.first(&self.uuid_attribute()) {
            Some(uuid) => local_by_ldap_id(&self.realm.id, uuid).await?,
            None => None,
        };
        // The mappers run, and log, only for a user that is imported: not for one already there, whose username the
        // search's filter of local users still reads (`LDAPUtils.getUsername`).
        if existing.is_some()
            && !forced
            && attribute_as_string(entry, &self.username_attribute()).is_some()
        {
            return Ok(None);
        }
        let user = self.imported(entry)?;
        let uuid = self.uuid(entry)?;
        if let Some(existing) = existing {
            if !forced {
                return Ok(None);
            }
            self.check_duplicate_email(&user.username, user.email.as_deref(), Some(&existing))
                .await?;
            // The forced import evicts the existing user from the user cache, `doImportUser` rewrites its profile
            // from the entry (a username changed in the directory renames the local user), then
            // `proxy` manages the entry.
            session::evict(&existing);
            store::backend()
                .execute(&reimport_writes(self.realm, &existing, &user))
                .await?;
            session::set_managed(&self.component.id, &existing, entry);
            return Ok(Some(existing));
        }
        // The email mapper's `onImportUserFromLDAP` runs `checkDuplicateEmail` before anything is kept.
        self.check_duplicate_email(&user.username, user.email.as_deref(), None)
            .await?;
        let id = crate::crypto::uuid_v4();
        let writes =
            crate::admin::users::ldap_import_writes(self.realm, &id, &self.component.id, &user)
                .await?;
        store::backend().execute(&writes).await?;
        if user.enabled == Some(false) {
            // An `enabled` mapper's `setEnabled(false)` after `doImportUser`'s `setEnabled(true)`.
            store::backend()
                .execute(&[store::Write::Update {
                    table: "user_entity",
                    key: vec![("id", json!(id))],
                    set: vec![("enabled", json!(false))],
                }])
                .await?;
        }
        // The mappers' `onImportUserFromLDAP(.., isCreate = true)`.
        mappers::on_import(self, &id, &user.username, entry).await?;
        debug(&format!(
            "Imported new user from LDAP to Keycloak DB. Username: [{}], Email: [{}], LDAP_ID: [{}], LDAP Entry DN: [{}]",
            user.username,
            user.email.as_deref().unwrap_or("null"),
            uuid,
            entry.dn
        ));
        // `proxy`: the session's `LDAPStorageUserManager` manages the entry it imported.
        session::set_managed(&self.component.id, &id, entry);
        Ok(Some(id))
    }

    /// `loadAndValidateUser`'s load: the entry this request's session already manages for `user`, otherwise
    /// `loadLDAPUserByUuid`, which the session then manages (before the UUID check, as `setManagedLDAPObject`).
    async fn load_managed(&self, user: &str, uuid: &str) -> Result<Option<Entry>, Lookup> {
        if let Some(entry) = session::managed(&self.component.id, user) {
            return Ok(Some(entry));
        }
        let found = self.by_uuid(uuid).await?;
        if let Some(entry) = &found {
            session::set_managed(&self.component.id, user, entry);
        }
        Ok(found)
    }
}

/// `doImportUser` on a user the import found by its `LDAP_ID`: `setEnabled(true)`, the mappers'
/// `onImportUserFromLDAP(.., isCreate = false)` (username, email, names and the mapped attributes as the entry has
/// them), `LDAP_ID` and `LDAP_ENTRY_DN`, and `setEmailVerified(true)` with `trustEmail`.
fn reimport_writes(realm: &Realm, id: &str, user: &Imported) -> Vec<store::Write> {
    let email = user.email.as_deref().map(crate::user_profile::java_lower);
    let constraint = match &email {
        Some(e) if !realm.column_bool("duplicate_emails_allowed") => e.clone(),
        _ => crate::crypto::uuid_v4(),
    };
    let mut set = vec![
        ("username", json!(user.username)),
        ("email", json!(email)),
        ("email_constraint", json!(constraint)),
        ("first_name", json!(user.first_name)),
        ("last_name", json!(user.last_name)),
        ("enabled", json!(user.enabled.unwrap_or(true))),
    ];
    if user.email_verified {
        set.push(("email_verified", json!(true)));
    }
    let mut writes = vec![store::Write::Update {
        table: "user_entity",
        key: vec![("id", json!(id))],
        set,
    }];
    let mut names: Vec<&str> = Vec::new();
    for (n, _) in &user.attributes {
        if !names.contains(&n.as_str()) {
            names.push(n);
        }
    }
    for n in names {
        writes.push(store::Write::Delete {
            table: "user_attribute",
            key: vec![("user_id", json!(id)), ("name", json!(n))],
        });
        for (_, v) in user.attributes.iter().filter(|(a, _)| a == n) {
            writes.push(store::Write::Insert {
                table: "user_attribute",
                values: crate::users::attribute_row(id, n, v),
            });
        }
    }
    writes
}

/// Why a provider lookup failed.
enum Lookup {
    /// `StorageUnavailableException`: the caller degrades.
    Unavailable(String, Failure),
    /// `ModelException` and friends: the request fails.
    Error(String),
}

/// What `LDAPProviderKerberosConfig` gives the SPNEGO acceptor.
pub struct KerberosSettings {
    pub id: String,
    pub key_tab: Option<String>,
    pub server_principal: Option<String>,
    pub priority: i64,
}

/// The realm's enabled `ldap` components, by priority (`UserStorageManager.getEnabledStorageProviders`).
pub fn providers(realm: &Realm) -> Vec<Provider<'_>> {
    let mut found: Vec<Provider<'_>> = realm
        .components
        .iter()
        .filter(|c| {
            c.provider_type.as_deref() == Some(USER_STORAGE)
                && c.provider_id.as_deref() == Some(PROVIDER_ID)
                && c.parent_id.as_deref() == Some(realm.id.as_str())
        })
        .map(|component| Provider { component, realm })
        .filter(Provider::enabled)
        .collect();
    found.sort_by_key(Provider::priority);
    found
}

/// The `ldap` component `id` of the realm, enabled or not (`session.getProvider(UserStorageProvider.class, model)`).
pub fn provider_any<'a>(realm: &'a Realm, id: &str) -> Option<Provider<'a>> {
    realm
        .components
        .iter()
        .find(|c| {
            c.id == id
                && c.provider_type.as_deref() == Some(USER_STORAGE)
                && c.provider_id.as_deref() == Some(PROVIDER_ID)
        })
        .map(|component| Provider { component, realm })
}

/// The enabled `ldap` component `link` of the realm.
pub fn provider<'a>(realm: &'a Realm, link: &str) -> Option<Provider<'a>> {
    providers(realm)
        .into_iter()
        .find(|p| p.component.id == link)
}

/// The `ldap` components of the realm with `importEnabled` false (enabled or not): Keycloak keeps none of their users
/// in `USER_ENTITY`, they are the federated users `f:<component>:<LDAP username>` ([`Provider::federated`]).
pub fn no_import_links(realm: &Realm) -> Vec<&str> {
    realm
        .components
        .iter()
        .filter(|c| {
            c.provider_type.as_deref() == Some(USER_STORAGE)
                && c.provider_id.as_deref() == Some(PROVIDER_ID)
                && c.parent_id.as_deref() == Some(realm.id.as_str())
        })
        .filter(|component| !(Provider { component, realm }).import_enabled())
        .map(|c| c.id.as_str())
        .collect()
}

/// What `ImportedUserValidation.validate` of an `ldap` component made of a stored user linked to it
/// (`UserStorageManager.validateFederatedUser`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Validation {
    /// `validate` answered the proxied user: the user now reads as `proxy` wraps it (the always-read mappers'
    /// values); `dn` is the entry's DN when it differs from the stored `LDAP_ENTRY_DN` (`checkDNChanged`, which
    /// writes it).
    Valid { dn: Option<String> },
    /// `validate` answered null (no entry with the user's `LDAP_ID`, or an entry whose UUID differs):
    /// `deleteFederatedUser` removes the user with `removeInvalidUsersEnabled` (`remove`), and otherwise answers it
    /// as `ReadOnlyUserModelDelegate(user, false)`.
    Invalid { remove: bool },
    /// `validate` threw (the directory unreachable, an entry without UUID): `ReadOnlyUserModelDelegate(user, false)`
    /// with the provider-unavailable message.
    Failed,
}

/// `LDAPStorageProvider.validate(realm, user)` for a user linked to an enabled `ldap` component of `realm`; `None`
/// for any other user. It runs when the user is loaded and not in the user cache (`crate::users`, [`session`]); the
/// entry comes from the request's session when it already loaded it (`loadAndValidateUser`).
/// A `Valid` user is changed in place as the mappers' `proxy` makes it read.
pub(crate) async fn validate(realm: &Realm, user: &mut User) -> Option<Validation> {
    let link = user.federation_link.as_deref()?;
    let p = provider(realm, link)?;
    session::set_failed(&user.id, None);
    let failed = |message: &str| {
        session::set_failed(&user.id, Some(&p.name()));
        log_as(
            crate::logging::Level::Warn,
            "org.keycloak.storage.UserStorageManager",
            &format!(
                "User storage provider {} failed during federated user validation: {message}",
                p.name()
            ),
        );
        Some(Validation::Failed)
    };
    let invalid = || {
        Some(Validation::Invalid {
            remove: flag(p.config(), "removeInvalidUsersEnabled", true),
        })
    };
    // `loadLDAPUserByUuid`: null for a user without `LDAP_ID`.
    let Some(local_uuid) = user.first_attribute(LDAP_ID) else {
        return invalid();
    };
    let entry = match p.load_managed(&user.id, &local_uuid).await {
        Ok(Some(entry)) => entry,
        Ok(None) => return invalid(),
        Err(Lookup::Unavailable(message, cause)) => {
            let filter = p.uuid_filter(&local_uuid);
            return failed(&p.unavailable_text(&message, &cause, Some(&filter)));
        }
        Err(Lookup::Error(message)) => return failed(&message),
    };
    // `LDAPUtils.checkUuid`, then the comparison with the stored `LDAP_ID`.
    let uuid = match p.uuid(&entry) {
        Ok(uuid) => uuid,
        Err(message) => return failed(&message),
    };
    if uuid != local_uuid {
        log_as(
            crate::logging::Level::Warn,
            "org.keycloak.storage.ldap.LDAPStorageProvider",
            &format!(
                "LDAP User invalid. ID doesn't match. ID from LDAP [{uuid}], LDAP ID from local DB: [{local_uuid}]"
            ),
        );
        return invalid();
    }
    // `checkDNChanged`.
    let dn =
        (user.first_attribute(LDAP_ENTRY_DN).as_deref() != Some(entry.dn.as_str())).then(|| {
            user.attributes.retain(|(n, _)| n != LDAP_ENTRY_DN);
            user.attributes
                .push((LDAP_ENTRY_DN.to_owned(), entry.dn.clone()));
            entry.dn.clone()
        });
    for m in p.mappers() {
        if let Mapping::Attribute {
            model,
            ldap,
            always_read: true,
            ..
        } = m
        {
            always_read(user, &model, &ldap, &entry);
        }
    }
    // The group and role mappers' `proxy`.
    if mappers::proxies(&p) {
        mappers::proxy(&p, user, &entry).await;
    }
    Some(Validation::Valid { dn })
}

/// The provider of `user` when its group or role mappers proxy the user (a mapper in `READ_ONLY` or `LDAP_ONLY` mode).
fn proxying<'a>(realm: &'a Realm, user: &User) -> Option<Provider<'a>> {
    let p = provider(realm, user.federation_link.as_deref()?)?;
    mappers::proxies(&p).then_some(p)
}

/// Whether the group and role mappers proxy the user's role and group mappings (the user's `role_ids` and `groups`
/// then hold what the directory adds, [`validate`]).
pub fn proxied(realm_id: &str, user: &User) -> bool {
    crate::realm::realm_by_id(realm_id).is_some_and(|r| proxying(&r, user).is_some())
}

pub use mappers::Routed;

/// `getRoleMembersStream` (`group` `None`) or `getGroupMembersStream` of every enabled `ldap` component, in priority
/// order (`UserStorageManager.query`): the members the group and role mappers load from the directory.
pub async fn mapper_members(
    realm: &Realm,
    name: &str,
    group: Option<&str>,
    role: bool,
) -> Result<Vec<User>, String> {
    let mut users = Vec::new();
    for p in providers(realm) {
        match mappers::members(&p, role, name, group).await {
            Ok(found) => users.extend(found),
            Err(e) => return Err(e.message),
        }
    }
    Ok(users)
}

/// `grantRole` (`grant`) or `deleteRoleMapping` of the user's proxy for the role `name` of the client `client` (its
/// internal id; `None`: a realm role): `None` for a user no mapper proxies.
pub(crate) async fn route_role(
    realm: &Realm,
    user: &User,
    name: &str,
    client: Option<&str>,
    grant: bool,
) -> Option<Result<Routed, String>> {
    let p = proxying(realm, user)?;
    let routed = if grant {
        mappers::grant_role(&p, user, name, client).await
    } else {
        mappers::delete_role_mapping(&p, user, name, client).await
    };
    Some(routed.map_err(|e| e.message))
}

/// `joinGroup` (`join`) or `leaveGroup` of the user's proxy: `None` for a user no mapper proxies.
pub(crate) async fn route_group(
    realm: &Realm,
    user: &User,
    group: &crate::admin::groups::GroupData,
    join: bool,
) -> Option<Result<Routed, String>> {
    let p = proxying(realm, user)?;
    let routed = if join {
        mappers::join_group(&p, user, group).await
    } else {
        mappers::leave_group(&p, user, group).await
    };
    Some(routed.map_err(|e| e.message))
}

/// `LDAPStorageProvider.addUser`'s `proxy.grantRole(realm.getDefaultRole())` for the user just registered: an `LDAP_ONLY` realm-role mapper makes the user a member of the directory role
/// `default-roles-<realm>`, creating it when missing. Any other mapper leaves the grant to the database, which the
/// caller writes with import (`JpaUserProvider.addUser`) and nobody keeps without (`InMemoryUserAdapter`).
/// `Err` is the `ModelException` message.
pub(crate) async fn grant_default_role(realm: &Realm, user: &User) -> Result<(), String> {
    let Some(name) = realm
        .column_str("default_role")
        .and_then(|rid| realm.roles.values().find(|r| r.id == rid))
        .map(|r| r.name.as_str())
    else {
        return Ok(());
    };
    match route_role(realm, user, name, None, true).await {
        Some(Err(e) | Ok(Routed::Refused(e))) => Err(e),
        Some(Ok(Routed::Done | Routed::Database)) | None => Ok(()),
    }
}

/// `LDAPStorageProvider.addUser`'s `realm.getDefaultGroupsStream().forEach(proxy::joinGroup)` for the user just
/// registered: an `LDAP_ONLY` group mapper whose groups path holds a default group makes the user
/// a member of the directory group, syncing the group there when missing (`addGroupMappingInLDAP`). Any other group is
/// left to the database, which the caller writes with import (`JpaUserProvider.addUser`) and nobody keeps without
/// (`InMemoryUserAdapter`). `defaults` are the realm's default groups ([`crate::admin::users::default_groups`]).
/// `Err` is the `ModelException` message.
pub(crate) async fn join_default_groups(
    realm: &Realm,
    user: &User,
    defaults: &[crate::admin::groups::GroupData],
) -> Result<(), String> {
    for group in defaults {
        match route_group(realm, user, group, true).await {
            Some(Err(e) | Ok(Routed::Refused(e))) => return Err(e),
            Some(Ok(Routed::Done | Routed::Database)) => {}
            // No mapper proxies the user: no group mapper takes any default group.
            None => return Ok(()),
        }
    }
    Ok(())
}

/// The mappers' `proxy` of a user the provider just imported: the entry the session manages for it.
pub(crate) async fn proxy_imported(realm: &Realm, user: &mut User) {
    let Some(link) = user.federation_link.as_deref() else {
        return;
    };
    let Some(p) = provider(realm, link) else {
        return;
    };
    let Some(entry) = session::managed(&p.component.id, &user.id) else {
        return;
    };
    // The import left the first of several values; the proxy's `getAttributeStream` answers them all.
    p.read_all_values(user, &entry);
    if mappers::proxies(&p) {
        mappers::proxy(&p, user, &entry).await;
    }
}

/// `getAttributeStream` of the same delegate for a root attribute: every value of the entry ([`User::proxy_values`]).
fn read_values(user: &mut User, model: &str, ldap: &str, entry: &Entry) {
    let Some(name) = ["username", "email", "firstName", "lastName"]
        .into_iter()
        .find(|n| model.eq_ignore_ascii_case(n))
    else {
        return;
    };
    user.proxy_values.retain(|(n, _)| *n != name);
    if let Some(values) = entry.values(ldap).filter(|v| v.len() > 1) {
        user.proxy_values.push((name, values.to_vec()));
    }
}

/// `UserAttributeLDAPStorageMapper.proxy`'s delegate for `always.read.value.from.ldap`: the model attribute `model`
/// reads the entry's `ldap` values (`getEmail`, `getFirstName`, `getLastName`, `isEnabled`, `isEmailVerified`, and
/// `getAttributes` for any other name; `username` shows the entry's value to the user profile).
fn always_read(user: &mut User, model: &str, ldap: &str, entry: &Entry) {
    let first = entry.first(ldap).map(str::to_owned);
    read_values(user, model, ldap, entry);
    // `Boolean.parseBoolean`.
    let boolean = |v: &Option<String>| v.as_deref().is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if model.eq_ignore_ascii_case("email") {
        user.email = first;
    } else if model.eq_ignore_ascii_case("firstName") {
        user.first_name = first;
    } else if model.eq_ignore_ascii_case("lastName") {
        user.last_name = first;
    } else if model.eq_ignore_ascii_case("enabled") {
        user.enabled = boolean(&first);
    } else if model.eq_ignore_ascii_case("emailVerified") {
        user.email_verified = boolean(&first);
    } else if model.eq_ignore_ascii_case("username") {
        // `getUsername` is not overridden, but the user profile reads `username` through `getAttributes` /
        // `getFirstAttribute`, which answer the LDAP value as the entry holds it (`LDAPUserProfileTest
        // .testUsernameRespectFormatFromExternalStore`: `JOHNKEYCLOAK3` keeps its case).
        if let Some(v) = first {
            user.username = v;
        }
    } else {
        // `getAttributes`: `attrs.put(userModelAttrName, ldap values)`, or `remove` without any.
        user.attributes.retain(|(n, _)| n != model);
        for v in entry.values(ldap).unwrap_or_default() {
            user.attributes.push((model.to_owned(), v.clone()));
        }
    }
}

async fn local_by_ldap_id(realm_id: &str, uuid: &str) -> Result<Option<String>, String> {
    let rows = store::backend()
        .select(
            "user_attribute",
            &[("name", json!(LDAP_ID)), ("value", json!(uuid))],
        )
        .await?;
    for r in rows.iter() {
        let user = r.str("user_id");
        let owner = store::backend()
            .select("user_entity", &[("id", json!(user))])
            .await?;
        if owner.first().is_some_and(|u| u.str("realm_id") == realm_id) {
            return Ok(Some(user.to_owned()));
        }
    }
    Ok(None)
}

fn debug(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Debug,
        category: "org.keycloak.storage.ldap.LDAPStorageProvider",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// The `host:port` JNDI names for a connection URL (`ldap://127.0.0.1:1/` is `127.0.0.1:1`; the scheme's default port
/// when the URL has none).
fn host_port(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("ldap", url));
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains(':') && !authority.ends_with(']') {
        authority.to_owned()
    } else {
        let port = if scheme.eq_ignore_ascii_case("ldaps") {
            636
        } else {
            389
        };
        format!("{authority}:{port}")
    }
}

/// The identity hash Java prints for an `LDAPQuery` (any value: it differs from run to run).
const QUERY_HASH: u32 = 0x4510_f7aa;

impl Provider<'_> {
    /// A `StorageUnavailableException` as `logger.warnf(e, ...)` prints it: its own line, then the causes: the
    /// `ModelException` of `LDAPQuery.getResultList`, that of `lookupById` (`lookup` holds its filter), and the
    /// `NamingException` with its own causes.
    fn unavailable_text(&self, message: &str, e: &Failure, lookup: Option<&str>) -> String {
        let mut out = format!(
            "org.keycloak.storage.StorageUnavailableException: {message}\nCaused by: \
             org.keycloak.models.ModelException: Querying of LDAP failed \
             org.keycloak.storage.ldap.idm.query.internal.LDAPQuery@{QUERY_HASH:x}"
        );
        if let Some(filter) = lookup {
            out.push_str(&format!(
                "\nCaused by: org.keycloak.models.ModelException: Could not query server using DN [{}] and filter \
                 [{filter}]",
                self.users_dn()
            ));
        }
        out.push_str("\nCaused by: ");
        out.push_str(&self.java_chain(e));
        out
    }
}

/// `UserStorageManager`'s graceful degradation WARN for a provider that threw.
fn degraded(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.storage.UserStorageManager",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// What a lookup asks every provider for.
#[derive(Clone, Copy)]
enum By<'s> {
    Username(&'s str),
    Email(&'s str),
}

/// What a provider lookup answers: the local user an entry was imported into (or already was), or, for a component
/// without import, the federated user served from the entry under its `f:` id with nothing stored.
pub enum Found {
    Local(String),
    Federated(Box<User>),
}

impl Found {
    /// The user's id: the local row's, or the `f:<component>:<LDAP username>` of a federated user.
    pub fn id(&self) -> &str {
        match self {
            Found::Local(id) => id,
            Found::Federated(u) => &u.id,
        }
    }
}

impl Provider<'_> {
    /// `importUserFromLDAP` with `ImportType.FORCED`, or without import the federated user.
    async fn found(&self, entry: &Entry, forced: bool) -> Result<Option<Found>, UserError> {
        let found = if self.import_enabled() {
            self.import(entry, forced)
                .await
                .map(|id| id.map(Found::Local))
        } else {
            self.federated(entry)
                .await
                .map(|u| Some(Found::Federated(Box::new(u))))
        };
        match found {
            // `catch (ModelDuplicateException e)`: logged; an import that is not forced answers null
            // (a search skips the entry), a forced one rethrows.
            Err(UserError::Duplicate(e)) => {
                log_as(
                    crate::logging::Level::Warn,
                    "org.keycloak.storage.ldap.LDAPStorageProvider",
                    &format!(
                        "Duplicated user importing from LDAP. LDAP Entry DN: [{}], LDAP_ID: [{}]: {e}",
                        entry.dn,
                        self.uuid(entry).unwrap_or_default()
                    ),
                );
                if forced {
                    Err(UserError::Duplicate(e))
                } else {
                    Ok(None)
                }
            }
            other => other,
        }
    }

    /// `UserAttributeLDAPStorageMapper.checkDuplicateEmail` as `onImportUserFromLDAP` runs it on a user being imported
    /// (with import, or into the `InMemoryUserAdapter` without): another local user holding the
    /// lower-cased email, still there after the storage manager's `getUserById` validates it, refuses the import with
    /// a `ModelDuplicateException` on `email` ([`ModelDuplicate`]). `own` is the local user being re-imported.
    async fn check_duplicate_email(
        &self,
        username: &str,
        email: Option<&str>,
        own: Option<&str>,
    ) -> Result<(), UserError> {
        let Some(email) = email else {
            return Ok(());
        };
        if self.realm.column_bool("duplicate_emails_allowed") {
            return Ok(());
        }
        let email = crate::user_profile::java_lower(email);
        let rows = store::backend()
            .select(
                "user_entity",
                &[("realm_id", json!(self.realm.id)), ("email", json!(email))],
            )
            .await?;
        let Some(that) = rows.iter().find(|r| Some(r.str("id")) != own) else {
            return Ok(());
        };
        let Some(stored) = crate::users::stored_in(&self.realm.id, that.str("id")).await? else {
            return Ok(());
        };
        let Some(that) = crate::users::validate_user(stored).await? else {
            return Ok(());
        };
        Err(UserError::Duplicate(ModelDuplicate {
            field: Duplicate::Email,
            message: format!(
                "Can't import user '{username}' from LDAP because email '{email}' already exists in Keycloak. \
                 Existing user with this email is '{}'",
                that.username
            ),
        }))
    }

    /// `LDAPStorageProvider.getUserByEmail` once the entry is found: a local user (local storage only,
    /// no validation) holding the entry's username is answered when its `LDAP_ID` is the entry's, and otherwise
    /// conflicts with it (`ModelDuplicateException` without a field, [`ModelDuplicate`]); with none the entry is
    /// imported.
    async fn found_by_email(&self, entry: &Entry, email: &str) -> Result<Option<Found>, UserError> {
        let Some(ldap_username) = entry.first(&self.username_attribute()) else {
            return self.found(entry, true).await;
        };
        let rows = store::backend()
            .select(
                "user_entity",
                &[
                    ("realm_id", json!(self.realm.id)),
                    (
                        "username",
                        json!(crate::user_profile::java_lower(ldap_username)),
                    ),
                ],
            )
            .await?;
        let Some(local) = rows.first() else {
            return self.found(entry, true).await;
        };
        // `LDAPUtils.checkUuid`.
        let uuid = self.uuid(entry)?;
        let linked = store::backend()
            .select(
                "user_attribute",
                &[
                    ("user_id", json!(local.str("id"))),
                    ("name", json!(LDAP_ID)),
                    ("value", json!(uuid)),
                ],
            )
            .await?;
        if !linked.is_empty() {
            return self.found(entry, true).await;
        }
        Err(UserError::Duplicate(ModelDuplicate {
            field: Duplicate::Username,
            message: format!(
                "User with username '{ldap_username}' already exists in Keycloak. It conflicts with LDAP user with \
                 email '{email}'"
            ),
        }))
    }

    /// `getUsername` / `getEmail` of a user this provider serves, as its mappers' `proxy` answers them:
    /// under `WRITABLE` a `user-attribute-ldap-mapper` that is not read-only on the `username` or `email` property
    /// reads the entry's value (`TxAwareLDAPUserModelDelegate`, lower-cased only with import), and an
    /// `always.read.value.from.ldap` mapper on `email` reads it as well; the outermost delegate (the last mapper)
    /// wins. The stored or in-memory values (`username`, `email`) stay lower-cased, and so does what reads them as
    /// attributes (the admin representation through the user profile, `ldap_no_import_case`).
    fn entry_case(
        &self,
        entry: &Entry,
        mut username: String,
        mut email: Option<String>,
    ) -> (String, Option<String>) {
        let writable = self.writable();
        let import = self.import_enabled();
        for m in self.mappers() {
            let Mapping::Attribute {
                model,
                ldap,
                read_only,
                always_read,
                ..
            } = m
            else {
                continue;
            };
            let tx_aware = writable && !read_only;
            // `UserModel.USERNAME.equals(userModelAttrName)`: exact names for the write-through delegate.
            if tx_aware && model == "username" {
                if let Some(v) = entry.first(&ldap) {
                    username = if import {
                        crate::user_profile::java_lower(v)
                    } else {
                        v.to_owned()
                    };
                }
            } else if tx_aware && model == "email" {
                email = entry.first(&ldap).map(|v| {
                    if import {
                        crate::user_profile::java_lower(v)
                    } else {
                        v.to_owned()
                    }
                });
            } else if always_read && model.eq_ignore_ascii_case("email") {
                email = entry.first(&ldap).map(str::to_owned);
            }
        }
        (username, email)
    }

    /// [`model_username_email`] of a user of this provider: [`Provider::entry_case`] over the entry this request's
    /// session manages for the user, the user's own values without one (a user the user cache answered). Reached
    /// through [`provider`], so `crate::users` needs no further `crate::ldap` path for it.
    pub fn model_username_email(&self, user: &User) -> (String, Option<String>) {
        let (username, email) = (user.username.clone(), user.email.clone());
        match session::managed(&self.component.id, &user.id) {
            Some(entry) => self.entry_case(&entry, username, email),
            None => (username, email),
        }
    }

    /// `importUserFromLDAP` without import (`LDAPStorageProvider.java:698-736`): an `InMemoryUserAdapter` under
    /// `new StorageId(model.getId(), ldapUsername)` (the username attribute's value as the entry holds it, not the
    /// `LDAP_ID`) with `addDefaults()` (the realm's default role and default groups) and `doImportUser`'s profile
    /// and `LDAP_ID` / `LDAP_ENTRY_DN` attributes; nothing is written. `proxy` manages the entry under the
    /// user's id.
    async fn federated(&self, entry: &Entry) -> Result<User, UserError> {
        let imported = self.imported(entry)?;
        // `doImportUser` on the `InMemoryUserAdapter`: the email mapper's `checkDuplicateEmail`.
        self.check_duplicate_email(&imported.username, imported.email.as_deref(), None)
            .await?;
        let external = entry
            .first(&self.username_attribute())
            .map_or_else(|| imported.username.clone(), str::to_owned);
        let id = format!("f:{}:{external}", self.component.id);
        let (groups, group_attributes) = crate::users::default_groups(&self.realm.id).await?;
        let not_before = federated_not_before(&id).await?;
        let user = User {
            id: id.clone(),
            realm_id: self.realm.id.clone(),
            username: imported.username,
            email: imported.email,
            email_verified: imported.email_verified,
            enabled: imported.enabled.unwrap_or(true),
            first_name: imported.first_name,
            last_name: imported.last_name,
            created_timestamp: Some(crate::clock::current_time_millis()),
            federation_link: Some(self.component.id.clone()),
            not_before,
            attributes: imported.attributes,
            role_ids: self
                .realm
                .column_str("default_role")
                .map(str::to_owned)
                .into_iter()
                .collect(),
            groups,
            group_attributes,
            ..User::default()
        };
        session::set_managed(&self.component.id, &id, entry);
        // The mappers' `proxy` of the `InMemoryUserAdapter` (`LDAPStorageProvider.proxy`).
        let mut user = user;
        self.read_all_values(&mut user, entry);
        if mappers::proxies(self) {
            mappers::proxy(self, &mut user, entry).await;
        }
        Ok(user)
    }
}

/// `UserModel.getUsername()` and `getEmail()` of `user` as the model answers them in the server: for
/// a user of an `ldap` component whose entry this request's session manages, [`Provider::entry_case`]; otherwise
/// the user's own values.
pub fn model_username_email(realm: &Realm, user: &User) -> (String, Option<String>) {
    let Some(p) = user
        .federation_link
        .as_deref()
        .and_then(|link| provider(realm, link))
    else {
        return (user.username.clone(), user.email.clone());
    };
    p.model_username_email(user)
}

pub use crate::users::{Duplicate, ModelDuplicate, UserError};

/// `ServicesLogger.modelDuplicateException`: `KC-SERVICES0024` at ERROR (an empty text; the exception, `error`, is
/// its cause), as `crate::oidc::password::x509` writes it.
pub fn log_model_duplicate(error: &ModelDuplicate) {
    log_as(
        crate::logging::Level::Error,
        "org.keycloak.services",
        "KC-SERVICES0024: ",
    );
    debug(&error.to_string());
}

/// A lookup through every enabled provider in turn (`tryResolveFederatedUser`), the entry found imported
/// (`ImportType.FORCED`) or, without import, served as its federated user: the first user found; an unavailable
/// directory is skipped with a WARN.
async fn resolve(realm_id: &str, by: By<'_>) -> Result<Option<Found>, UserError> {
    let Some(realm) = crate::realm::realm_by_id(realm_id) else {
        return Ok(None);
    };
    // `UserCacheSession.getUserByUsername` / `getUserByEmail`: a cached `UserListQuery` whose federated user is still
    // cached and still matches answers without asking the directory.
    let (kind, value) = match by {
        By::Username(u) => (session::Query::Username, u),
        By::Email(e) => (session::Query::Email, e),
    };
    if let Some(user) = by_cached_query(realm_id, kind, value).await? {
        return Ok(Some(Found::Federated(Box::new(user))));
    }
    let found = resolve_uncached(&realm, by).await?;
    Ok(match found {
        Some(Found::Federated(user)) => {
            let user = cache_federated(&realm, *user).await?;
            session::put_query(realm_id, kind, value, &user.id);
            Some(Found::Federated(Box::new(user)))
        }
        other => other,
    })
}

/// [`resolve`] below the user cache: every enabled provider in turn.
async fn resolve_uncached(realm: &Realm, by: By<'_>) -> Result<Option<Found>, UserError> {
    for p in providers(realm) {
        let found = match by {
            By::Username(u) => p.by_username(u).await,
            By::Email(e) => p.by_email(e).await,
        };
        let resolved = match (found, by) {
            (Ok(Some(entry)), By::Email(e)) => p.found_by_email(&entry, e).await?,
            (Ok(Some(entry)), By::Username(_)) => p.found(&entry, true).await?,
            (Ok(None), _) => None,
            (Err(Lookup::Unavailable(m, cause)), _) => {
                degraded(&format!(
                    "User storage provider LDAPStorageProvider is unavailable. Continuing with other providers for \
                     graceful degradation.: {}",
                    p.unavailable_text(&m, &cause, None)
                ));
                None
            }
            (Err(Lookup::Error(m)), _) => return Err(UserError::Failed(m)),
        };
        if let Some(found) = resolved {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// `LDAPStorageProvider.getUserByUsername` through `UserStorageManager` after a local miss: the imported or
/// federated user ([`Found`]), or the [`ModelDuplicate`] the import refused it with.
pub async fn lookup_username(realm_id: &str, username: &str) -> Result<Option<Found>, UserError> {
    resolve(realm_id, By::Username(username)).await
}

/// `LDAPStorageProvider.getUserByEmail` after a local miss ([`lookup_username`]).
pub async fn lookup_email(realm_id: &str, email: &str) -> Result<Option<Found>, UserError> {
    resolve(realm_id, By::Email(email)).await
}

/// [`lookup_username`] for a caller that answers a duplicate as any other failure.
pub async fn found_by_username(realm_id: &str, username: &str) -> Result<Option<Found>, String> {
    Ok(lookup_username(realm_id, username).await?)
}

/// [`lookup_email`] for a caller that answers a duplicate as any other failure.
pub async fn found_by_email(realm_id: &str, email: &str) -> Result<Option<Found>, String> {
    Ok(lookup_email(realm_id, email).await?)
}

/// [`found_by_username`]'s user id (the new local user's, or a federated user's `f:` id).
pub async fn user_by_username(realm_id: &str, username: &str) -> Result<Option<String>, String> {
    Ok(found_by_username(realm_id, username)
        .await?
        .map(|f| f.id().to_owned()))
}

/// [`found_by_email`]'s user id.
pub async fn user_by_email(realm_id: &str, email: &str) -> Result<Option<String>, String> {
    Ok(found_by_email(realm_id, email)
        .await?
        .map(|f| f.id().to_owned()))
}

/// What an `f:` id names for `UserStorageManager.getUserById`.
pub enum ById {
    /// The component is not an `ldap` one.
    NotLdap,
    /// An `ldap` component's answer: `None` for a disabled or removed provider (`getStorageProviderInstance` answers
    /// null) or a username the directory does not hold.
    Ldap(Option<Found>),
}

/// `LDAPStorageProvider.getUserById(realm, id)` for an `f:<component>:<external>` id (`LDAPStorageProvider.java:375`):
/// `getUserByUsername(realm, externalId)`, which imports with `importEnabled` and serves the federated user without.
pub async fn by_storage_id(component: &str, external: &str) -> Result<ById, String> {
    // `UserCacheSession.getUserById`: a cached federated user is answered without asking its provider.
    if let Some(user) = cached_federated(&format!("f:{component}:{external}")).await? {
        return Ok(ById::Ldap(Some(Found::Federated(Box::new(user)))));
    }
    let rows = store::backend()
        .select("component", &[("id", json!(component))])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(ById::NotLdap);
    };
    if row.opt("provider_id") != Some(PROVIDER_ID) || row.opt("provider_type") != Some(USER_STORAGE)
    {
        return Ok(ById::NotLdap);
    }
    let Some(realm) = crate::realm::realm_by_id(row.str("realm_id")) else {
        return Ok(ById::Ldap(None));
    };
    let Some(p) = provider(&realm, component) else {
        return Ok(ById::Ldap(None));
    };
    let found = match p.by_username(external).await {
        Ok(Some(entry)) => p.found(&entry, true).await?,
        Ok(None) => None,
        Err(Lookup::Unavailable(m, cause)) => {
            return Err(format!(
                "org.keycloak.storage.StorageUnavailableException: {m}: {}",
                cause.message()
            ));
        }
        Err(Lookup::Error(m)) => return Err(m),
    };
    Ok(ById::Ldap(match found {
        Some(Found::Federated(user)) => Some(Found::Federated(Box::new(
            cache_federated(&realm, *user).await?,
        ))),
        other => other,
    }))
}

/// `UserCacheSession.getUserAdapter` of a federated user a component without import just served: the
/// cached user when the cache holds a valid one (`validateCache`), otherwise `user`, cached under its component's
/// policy (`cacheUser`).
async fn cache_federated(realm: &Realm, user: User) -> Result<User, String> {
    if let Some(hit) = cached_federated(&user.id).await? {
        return Ok(hit);
    }
    if let Some(p) = user
        .federation_link
        .as_deref()
        .and_then(|l| provider(realm, l))
    {
        session::put_federated(&p, &user);
    }
    Ok(user)
}

/// The federated user the user cache holds under `id`, still valid for its component's cache policy
/// ([`session::federated`]), with its not-before read again: `setNotBeforeForUser` invalidates the cached user, so a
/// hit always carries the stored one.
async fn cached_federated(id: &str) -> Result<Option<User>, String> {
    let Some(mut user) = session::federated(id) else {
        return Ok(None);
    };
    user.not_before = federated_not_before(id).await?;
    Ok(Some(user))
}

/// A cached `UserListQuery` of `realm_id`: the cached federated user it found when that user is still
/// cached and still has the username or email looked up; otherwise the query is dropped (`registerInvalidation(
/// cacheKey)`) and `None` sends the lookup to the providers.
async fn by_cached_query(
    realm_id: &str,
    kind: session::Query,
    value: &str,
) -> Result<Option<User>, String> {
    let Some(id) = session::query(realm_id, kind, value) else {
        return Ok(None);
    };
    let matches = |u: &User| match kind {
        session::Query::Username => u.username.eq_ignore_ascii_case(value),
        session::Query::Email => u
            .email
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case(value)),
    };
    match cached_federated(&id).await? {
        Some(user) if user.realm_id == realm_id && matches(&user) => Ok(Some(user)),
        _ => {
            session::drop_query(realm_id, kind, value);
            Ok(None)
        }
    }
}

/// `JpaUserFederatedStorageProvider`'s attribute that keeps a federated user's not-before.
const FED_NOT_BEFORE: &str = "fedNotBefore";

/// `JpaUserFederatedStorageProvider.setNotBeforeForUser` (`setSingleAttribute(realm, userId, "fedNotBefore", ..)`,
/// which `createIndex`es the user): the writes that make `not_before` the federated user's not-before.
pub async fn not_before_writes(
    realm_id: &str,
    user_id: &str,
    not_before: i64,
) -> Result<Vec<store::Write>, String> {
    let mut writes = vec![store::Write::Delete {
        table: "fed_user_attribute",
        key: vec![("user_id", json!(user_id)), ("name", json!(FED_NOT_BEFORE))],
    }];
    writes.extend(crate::providers::custom_storage::index_write(realm_id, user_id).await?);
    writes.push(crate::providers::custom_storage::attribute_row(
        realm_id,
        user_id,
        FED_NOT_BEFORE,
        &not_before.to_string(),
    ));
    Ok(writes)
}

/// `UserStorageManager.getNotBeforeOfUser` of a federated user: its `fedNotBefore` attribute, `0` without one.
async fn federated_not_before(user_id: &str) -> Result<i64, String> {
    let rows = store::backend()
        .select(
            "fed_user_attribute",
            &[("user_id", json!(user_id)), ("name", json!(FED_NOT_BEFORE))],
        )
        .await?;
    Ok(rows
        .first()
        .and_then(|r| r.opt("value").and_then(|v| v.parse().ok()))
        .unwrap_or(0))
}

/// Whether `user` is a federated user of an `ldap` component without import (`proxy` answers it through
/// `ReadOnlyUserModelDelegate`, behind `LDAPWritesOnlyUserModelDelegate` under `WRITABLE`): role, group and
/// required-action writes throw `ReadOnlyException` in every edit mode.
pub fn in_memory(realm: &Realm, user: &User) -> bool {
    user.id.starts_with("f:")
        && user
            .federation_link
            .as_deref()
            .is_some_and(|l| no_import_links(realm).contains(&l))
}

/// Whether a write of the model attribute `model` (`username`, `email`, `firstName`, `lastName`, `enabled`,
/// `emailVerified` or an attribute's name) on a user of `link` reaches the directory: under `WRITABLE`, a
/// `user-attribute-ldap-mapper` that is not read-only and maps it (`setLDAPAttribute`: the name compared ignoring
/// case; `markUpdatedAttributeInTransaction`), or a `full-name-ldap-mapper` that is not read-only for the first and
/// last name. Without import every other write that changes a value fails in `LDAPWritesOnlyUserModelDelegate`'s
/// `ReadOnlyUserModelDelegate`.
pub fn writes_through(realm: &Realm, link: &str, model: &str) -> bool {
    let Some(p) = provider(realm, link).filter(Provider::writable) else {
        return false;
    };
    realm.components.iter().any(|c| {
        c.parent_id.as_deref() == Some(p.component.id.as_str())
            && c.provider_type.as_deref() == Some(MAPPER_TYPE)
            && !flag(&c.config, "read.only", false)
            && match c.provider_id.as_deref() {
                Some("user-attribute-ldap-mapper" | "certificate-ldap-mapper") => {
                    first(&c.config, "user.model.attribute")
                        .is_some_and(|m| m.eq_ignore_ascii_case(model))
                }
                Some("full-name-ldap-mapper") => model == "firstName" || model == "lastName",
                _ => false,
            }
    })
}

/// `UserAttributeLDAPStorageMapper.proxy` of a binary mapper: its model attribute is written to the directory only
/// (`setLDAPAttribute` answers `false`, or the delegate logs "Skip writing model attribute ... to DB"), never to the
/// database, where it might be too big. True when a binary `user-attribute-ldap-mapper` of the `ldap`
/// provider `link` maps the user model attribute `name`.
pub fn is_binary_model_attribute(realm: &Realm, link: &str, name: &str) -> bool {
    provider(realm, link).is_some_and(|p| {
        p.mappers().into_iter().any(|m| {
            matches!(m, Mapping::Attribute { model, binary: true, .. } if model.eq_ignore_ascii_case(name))
        })
    })
}

/// `createSearchCondition`: `*` splits the value into a substring search, none of it is a presence test.
fn search_condition(attr: &str, equals: bool, value: &str) -> String {
    if equals {
        return format!("({attr}={})", directory::escape(value));
    }
    let parts: Vec<&str> = value.split('*').collect();
    if parts.iter().all(|p| p.is_empty()) {
        return format!("({attr}=*)");
    }
    let escaped: Vec<String> = parts.iter().map(|p| directory::escape(p)).collect();
    format!("({attr}={})", escaped.join("*"))
}

/// `searchLDAP`: each whitespace-separated term matches username, email, first or last name (prefix, or exact in
/// quotes).
fn search_filter(p: &Provider<'_>, search: &str) -> String {
    let mut out = String::new();
    for term in search.split_whitespace() {
        let (equals, s) = if term.len() >= 2 && term.starts_with('"') && term.ends_with('"') {
            (true, term[1..term.len() - 1].to_owned())
        } else if !term.ends_with('*') {
            (false, format!("{term}*"))
        } else {
            (false, term.to_owned())
        };
        out.push_str("(|");
        for model in ["username", "email", "firstName", "lastName"] {
            let attr = p.ldap_name(model).unwrap_or_else(|| model.to_owned());
            out.push_str(&search_condition(&attr, equals, &s));
        }
        out.push(')');
    }
    out
}

/// `searchLDAPByAttributes`: `None` when an attribute is not mapped (the search answers nothing).
fn attribute_filter(
    p: &Provider<'_>,
    params: &[(String, String)],
) -> Option<(String, Option<String>)> {
    let managed = p.user_attributes();
    let exact = params
        .iter()
        .rev()
        .find(|(k, _)| k == "exact")
        .is_some_and(|(_, v)| v.eq_ignore_ascii_case("true"));
    let mut out = String::new();
    let mut base = None;
    for (name, value) in params {
        match name.as_str() {
            LDAP_ID => out.push_str(&format!(
                "({}={})",
                p.uuid_attribute(),
                directory::escape(value)
            )),
            LDAP_ENTRY_DN => base = Some(value.clone()),
            n if managed.iter().any(|m| m == n) => {
                let attr = p.ldap_name(n).unwrap_or_else(|| n.to_owned());
                match n {
                    "username" | "email" | "firstName" | "lastName" if !exact => {
                        out.push_str(&format!("({attr}=*{}*)", directory::escape(value)))
                    }
                    _ => out.push_str(&format!("({attr}={})", directory::escape(value))),
                }
            }
            "exact" | "includeServiceAccount" => {}
            "enabled" if value.eq_ignore_ascii_case("true") => {}
            _ => return None,
        }
    }
    Some((out, base))
}

/// [`searched`]'s error when a paged search failed outside the graceful degradation.
pub const PAGED_SEARCH_FAILED: &str =
    "ldap: the paged user search threw while the answer was written";

/// `LDAPStorageProvider.searchForUserStream` through `UserStorageManager`: the entries matching the query that are
/// not local yet, imported (`NOT_FORCED_RETURN_NULL`), as the new users in directory order (without import every
/// entry, as its federated user: [`Found`]); an
/// unavailable directory or a failing query answers nothing (`queryWithGracefulDegradation`).
///
/// `queryProviders` reads the providers lazily, after the local users: once `before` users (those ahead of them) reach
/// `needed` (the page's end), no provider is asked. `cover` is the count `queryProviders` asks a provider to cover
/// (`first` + `max`; without a `max`, `first`): it sizes the pages of a paged search. A provider with `pagination` (`paginatedSearchLDAP`) answers a
/// lazy stream, so only a connection that cannot be opened answers nothing; a bind refused or a failing search (a
/// missing base DN too) is thrown while Jackson writes the answer, outside the degradation: [`PAGED_SEARCH_FAILED`].
pub async fn searched(
    realm: &Realm,
    params: &[(String, String)],
    before: usize,
    needed: Option<usize>,
    cover: Option<usize>,
) -> Result<Vec<Found>, String> {
    let mut ids = Vec::new();
    for p in providers(realm) {
        if needed.is_some_and(|n| before + ids.len() >= n) {
            break;
        }
        let search = params
            .iter()
            .rev()
            .find(|(k, _)| k == "keycloak.session.realm.users.query.search")
            .map(|(_, v)| v.clone());
        let (base, scope, conditions) = match &search {
            Some(s) => (p.users_dn(), p.search_scope(), search_filter(&p, s)),
            None => {
                let renamed: Vec<(String, String)> = params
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
                match attribute_filter(&p, &renamed) {
                    None => continue,
                    Some((conditions, Some(dn))) => (dn, 0, conditions),
                    Some((conditions, None)) => (p.users_dn(), p.search_scope(), conditions),
                }
            }
        };
        // `paginatedSearchLDAP`: the page's remainder (`currentMax`), `batchSizeForSync` at most and without one.
        let page_size = if p.paginated() {
            let batch = p
                .get("batchSizeForSync")
                .and_then(|v| v.parse::<i32>().ok())
                .unwrap_or(1000);
            cover
                .map(|c| c.saturating_sub(before + ids.len()))
                .filter(|&n| n > 0)
                .map_or(batch, |n| batch.min(i32::try_from(n).unwrap_or(i32::MAX)))
        } else {
            0
        };
        if page_size > 0 {
            let Some(mut pages) = p
                .paged_user_search(base, scope, &conditions, page_size)
                .await
                .map_err(|()| PAGED_SEARCH_FAILED.to_owned())?
            else {
                continue;
            };
            let outcome = loop {
                let entries = match pages.next_page().await {
                    Ok(e) => e,
                    Err(e) => {
                        p.log_query_failure(&pages.base, &pages.filter, &e);
                        break Err(PAGED_SEARCH_FAILED.to_owned());
                    }
                };
                if let Err(e) = import_found(&p, &entries, &mut ids, before, needed).await {
                    break Err(e);
                }
                if !pages.has_next_page() || needed.is_some_and(|n| before + ids.len() >= n) {
                    break Ok(());
                }
            };
            pages.close().await;
            outcome?;
            continue;
        }
        let entries = match p.query_at(&base, scope, &conditions).await {
            Ok(e) => e,
            Err(e) => {
                degraded(&format!(
                    "User storage provider LDAPStorageProvider failed during query operation. Continuing with \
                         other providers for graceful degradation. This may indicate an issue with external user \
                         store connectivity (e.g., LDAP server down).: {}",
                    match p.lookup_failure(e) {
                        Lookup::Unavailable(m, c) => p.unavailable_text(&m, &c, None),
                        Lookup::Error(m) => format!("org.keycloak.models.ModelException: {m}"),
                    }
                ));
                continue;
            }
        };
        import_found(&p, &entries, &mut ids, before, needed).await?;
    }
    Ok(ids)
}

/// The entries of a search as users, appended to `ids` up to the page's end.
async fn import_found(
    p: &Provider<'_>,
    entries: &[Entry],
    ids: &mut Vec<Found>,
    before: usize,
    needed: Option<usize>,
) -> Result<(), String> {
    for entry in entries {
        // The page's end: the entries past it are never imported. Keycloak asks the directory for the page's
        // remainder only (`UserStorageManager.queryProviders`' `currentMax` becomes the query's limit) and
        // imports the entries of its lazy stream as they are read.
        if needed.is_some_and(|n| before + ids.len() >= n) {
            break;
        }
        // `importUserFromLDAP` of an entry without the username attribute throws `ModelException` ("User returned
        // from LDAP has null username!") while Jackson writes the stream: an unparsable body, like a failed
        // paged search.
        match p.found(entry, false).await {
            // `UserCacheSession.returnFromCacheIfPresent`: a federated user the user cache holds is answered as
            // cached.
            Ok(Some(Found::Federated(u))) => match cached_federated(&u.id).await? {
                Some(hit) => ids.push(Found::Federated(Box::new(hit))),
                None => ids.push(Found::Federated(u)),
            },
            Ok(Some(found)) => ids.push(found),
            Ok(None) => {}
            Err(UserError::Failed(e))
                if e.starts_with("User returned from LDAP has null username!") =>
            {
                return Err(PAGED_SEARCH_FAILED.to_owned());
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// `UserCredentialManager.isValid` for a password of a user linked to an enabled `ldap` component
/// (`LDAPStorageProvider.validPassword`): the entry by the user's `LDAP_ID`, then a bind as its DN. `None` when the
/// user is not an LDAP user.
pub async fn valid_password(
    realm: &Realm,
    user: &User,
    password: Option<&str>,
) -> Result<Option<bool>, String> {
    let Some(link) = user.federation_link.as_deref() else {
        return Ok(None);
    };
    let Some(p) = provider(realm, link) else {
        return Ok(None);
    };
    // `UserCredentialManager.validate` traces the validator's `isValid`: ERROR when the password is not valid.
    crate::tracing_provider::trace_span_async(
        "LDAPStorageProvider",
        "isValid",
        || provider_valid_password(&p, user, password),
        |r| !matches!(r, Ok(Some(true))),
    )
    .await
}

/// `LDAPStorageProvider.validPassword`.
async fn provider_valid_password(
    p: &Provider<'_>,
    user: &User,
    password: Option<&str>,
) -> Result<Option<bool>, String> {
    let Some(uuid) = user
        .attributes
        .iter()
        .find(|(n, _)| n == LDAP_ID)
        .map(|(_, v)| v.clone())
    else {
        return Ok(Some(false));
    };
    let entry = match p.load_managed(&user.id, &uuid).await {
        Ok(Some(e)) => e,
        // The user was removed from the directory: the password cannot be valid.
        Ok(None) => return Ok(Some(false)),
        Err(Lookup::Unavailable(m, cause)) => {
            return Err(format!(
                "org.keycloak.storage.StorageUnavailableException: {m}: {}",
                cause.message()
            ));
        }
        Err(Lookup::Error(m)) => return Err(m),
    };
    if p.uuid(&entry).ok().as_deref() != Some(uuid.as_str()) {
        return Ok(Some(false));
    }
    let Some(password) = password else {
        return Ok(Some(false));
    };
    Ok(Some(
        directory::authenticate(&p.settings(), &entry.dn, password)
            .await
            .is_ok(),
    ))
}

/// `LDAPStorageProvider.decorateUserProfile`: the mappers' attributes the profile does not define yet (no group),
/// then `LDAP_ID` and `LDAP_ENTRY_DN` (the `user-metadata` group), and whether the provider is `READ_ONLY` (every
/// attribute but the internal ones read-only). `None` when `link` is not an `ldap` component.
pub fn profile_decoration(
    realm: &Realm,
    link: &str,
) -> Option<(Vec<String>, Vec<&'static str>, bool)> {
    let component = realm.components.iter().find(|c| {
        c.id == link
            && c.provider_type.as_deref() == Some(USER_STORAGE)
            && c.provider_id.as_deref() == Some(PROVIDER_ID)
    })?;
    let p = Provider { component, realm };
    let mut metadata = vec![LDAP_ENTRY_DN, LDAP_ID];
    if p.get("allowKerberosAuthentication")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        metadata.push("KERBEROS_PRINCIPAL");
    }
    Some((p.user_attributes(), metadata, p.read_only()))
}

/// How a user reaches `register_as`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Through `UserProfile` (admin, registration form): the setters always run.
    Profiled,
    /// `session.users().addUser` alone.
    Model,
    /// `register_whole`.
    Whole,
}

/// The profile a registration writes to the directory: the local user as `UserProfile` leaves it in the request
/// (`addUser`'s entry, then the mappers' transaction-aware setters, whose net result is one entry).
pub(crate) struct Registration<'u> {
    pub username: &'u str,
    pub email: Option<&'u str>,
    pub first_name: Option<&'u str>,
    pub last_name: Option<&'u str>,
    pub enabled: bool,
    pub email_verified: bool,
    pub attributes: &'u [(String, String)],
}

impl Registration<'_> {
    /// A `UserModel` bean property (`userModelProperties`, keyed lower-case) or `None` when `model` names none.
    fn property(&self, model: &str) -> Option<Option<String>> {
        Some(match model.to_lowercase().as_str() {
            "username" => Some(self.username.to_owned()),
            "email" => self.email.map(str::to_owned),
            "firstname" => self.first_name.map(str::to_owned),
            "lastname" => self.last_name.map(str::to_owned),
            "enabled" => Some(self.enabled.to_string()),
            "emailverified" => Some(self.email_verified.to_string()),
            "createdtimestamp" | "federationlink" | "serviceaccountclientlink" => None,
            _ => return None,
        })
    }
}

/// Why a write to the directory failed: the message of the `ModelException` Keycloak throws, and its cause (empty
/// for none).
#[derive(Debug)]
pub(crate) struct WriteError {
    pub message: String,
    pub cause: String,
    /// `LDAPTransaction.commitImpl`'s `ModelValidationException` (mandatory attributes left empty): thrown at the
    /// commit, past the resource's own `catch (ModelException)`, so `KeycloakErrorHandler` answers it.
    pub validation: bool,
}

impl WriteError {
    fn new(message: String) -> Self {
        WriteError {
            message,
            cause: String::new(),
            validation: false,
        }
    }

    fn caused(message: String, cause: &Failure) -> Self {
        WriteError {
            message,
            cause: cause.message().to_owned(),
            validation: false,
        }
    }

    /// `LDAPObject cannot be committed because some mandatory attributes are not set: [..]`.
    fn mandatory_unset(left: &[String]) -> Self {
        WriteError {
            message: format!(
                "LDAPObject cannot be committed because some mandatory attributes are not set: [{}]",
                left.join(", ")
            ),
            cause: String::new(),
            validation: true,
        }
    }
}

/// `javax.naming.ldap.Rdn.escapeValue`.
fn escape_rdn_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let chars: Vec<char> = value.chars().collect();
    let lead = chars.iter().take_while(|c| **c == ' ').count();
    let trail = if lead == chars.len() {
        0
    } else {
        chars.iter().rev().take_while(|c| **c == ' ').count()
    };
    for (i, c) in chars.iter().enumerate() {
        let edge_space = *c == ' ' && (i < lead || i >= chars.len() - trail);
        if edge_space || (i == 0 && *c == '#') || ",=+<>;\"\\".contains(*c) {
            out.push('\\');
        }
        out.push(*c);
    }
    out
}

impl Provider<'_> {
    /// `LDAPConfig.getEditMode() == WRITABLE`.
    pub fn writable(&self) -> bool {
        self.get("editMode") == Some("WRITABLE")
    }

    /// `LDAPStorageProvider.synchronizeRegistrations`.
    fn synchronize_registrations(&self) -> bool {
        flag(self.config(), "syncRegistrations", false) && self.writable()
    }

    /// `LDAPConfig.getRdnLdapAttribute`.
    fn rdn_attribute(&self) -> String {
        match self.get_set("rdnLDAPAttribute") {
            Some(r) => r.to_owned(),
            None => {
                let u = self.username_attribute();
                if u.eq_ignore_ascii_case("sAMAccountName") {
                    "cn".to_owned()
                } else {
                    u
                }
            }
        }
    }

    /// `LDAPConfig.getRelativeCreateDn`.
    fn relative_create_dn(&self) -> String {
        match self.get("relativeCreateDn").map(str::trim) {
            Some(r) if r.ends_with(',') => r.to_owned(),
            Some(r) => format!("{r},"),
            None => String::new(),
        }
    }

    /// `LDAPUtils.addUserToLDAP` + `LDAPIdentityStore.add`: the mappers' `onRegisterUserToLDAP` values (mandatory
    /// attributes without a value take the mapper's default), the DN from the RDN attribute, `relativeCreateDn` and
    /// `usersDn`, the entry added with the configured object classes, and its UUID read back. Answers the UUID and
    /// the DN (`LDAP_ID`, `LDAP_ENTRY_DN`).
    pub(crate) async fn register(
        &self,
        user: &Registration<'_>,
    ) -> Result<(String, String), WriteError> {
        self.register_as(user, Mode::Profiled, &[]).await
    }

    /// `session.users().addUser(realm, username)` called directly (a run-on-server lambda): no `UserProfile` update
    /// follows the add, so the mappers' setters run only for what the caller sets, and the entry is modified only
    /// when that changes a value (`LDAPTransaction.commitImpl` modifies when a setter marked an attribute).
    pub(crate) async fn register_model(
        &self,
        user: &Registration<'_>,
    ) -> Result<(String, String), WriteError> {
        self.register_as(user, Mode::Model, &[]).await
    }

    /// `LDAPUtils.addUserToLDAP` over a user that holds its whole profile already (`LDAPTestUtils.addLDAPUser`'s
    /// helper user): the entry is added once, every mapped attribute in it, with nothing left to modify.
    pub(crate) async fn register_whole(
        &self,
        user: &Registration<'_>,
    ) -> Result<(String, String), WriteError> {
        self.register_as(user, Mode::Whole, &[]).await
    }

    async fn register_as(
        &self,
        user: &Registration<'_>,
        mode: Mode,
        raw: &[(String, String)],
    ) -> Result<(String, String), WriteError> {
        let rdn = self.rdn_attribute();
        // `addUser`'s local user holds the username only when the mappers' `onRegisterUserToLDAP` run; the profile
        // reaches the entry later through the mappers' setters (`LDAPTransaction`: one modify at commit).
        let at_registration = Registration {
            username: user.username,
            email: None,
            first_name: None,
            last_name: None,
            enabled: false,
            email_verified: false,
            attributes: &[],
        };
        let (initial, mut mandatory) = self.registered_attributes(&at_registration, &rdn);
        let (updated, _) = self.registered_attributes(user, &rdn);
        mandatory.push(rdn.clone());
        let missing = |attrs: &[(String, Vec<String>, bool)]| -> Vec<String> {
            mandatory
                .iter()
                .filter(|m| {
                    !attrs
                        .iter()
                        .any(|(n, v, _)| n.eq_ignore_ascii_case(m) && !v.is_empty())
                })
                .map(|m| m.to_lowercase())
                .collect()
        };
        // `executeOnMandatoryAttributesComplete`: the entry is added once every mandatory attribute has a value,
        // at registration when the defaults fill them, else when the profile does (then nothing is left to modify).
        let whole = mode == Mode::Whole;
        let (attrs, modify) = if whole {
            let left = missing(&updated);
            if !left.is_empty() {
                return Err(WriteError::mandatory_unset(&left));
            }
            (updated, None)
        } else if missing(&initial).is_empty() {
            // Admin `POST users` and the registration flow run `UserProfile.create`, whose setters mark an attribute
            // in the transaction even when the value is what the entry holds already (a user with the username
            // only): the commit modifies and the entry carries `modifyTimestamp`. `addUser` alone
            // modifies only on a changed value.
            let changed = mode == Mode::Profiled
                || updated.iter().any(|(n, v, ro)| {
                    !ro && initial.iter().find(|(i, _, _)| i == n).map(|(_, iv, _)| iv) != Some(v)
                });
            (initial, changed.then_some(updated))
        } else {
            let left = missing(&updated);
            if !left.is_empty() {
                return Err(WriteError::mandatory_unset(&left));
            }
            (updated, None)
        };
        let Some(rdn_value) = attrs
            .iter()
            .find(|(n, _, _)| n.eq_ignore_ascii_case(&rdn))
            .and_then(|(_, v, _)| v.first().cloned())
        else {
            return Err(WriteError::new(format!(
                "RDN Attribute [{rdn}] is not filled."
            )));
        };
        let dn = format!(
            "{rdn}={},{}{}",
            escape_rdn_value(&rdn_value),
            self.relative_create_dn(),
            self.users_dn()
        );
        // `extractAttributesForSaving(isCreate)`: empty attributes are left out, the object classes added.
        // `createBasicAttribute`: a blank value is written as `EMPTY_ATTRIBUTE_VALUE` (a space).
        let mut saved: Vec<(String, Vec<String>)> = attrs
            .into_iter()
            .filter(|(_, v, _)| !v.is_empty())
            .map(|(n, v, _)| {
                let v = v
                    .into_iter()
                    .map(|v| {
                        if directory::java_trim(&v).is_empty() {
                            " ".to_owned()
                        } else {
                            v
                        }
                    })
                    .collect();
                (n, v)
            })
            .collect();
        // `LDAPTestUtils.addLDAPUser`'s `otherAttrs`: set on the `LDAPObject` itself, with no mapper (test code only).
        for (n, v) in raw {
            saved.push((n.clone(), vec![v.clone()]));
        }
        saved.push(("objectclass".to_owned(), self.object_classes()));
        let uuid_attr = self.uuid_attribute();
        let failed =
            |e: Failure| WriteError::caused(format!("Error creating subcontext [{dn}]"), &e);
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let added = c.add(&dn, saved, &uuid_attr).await;
        let uuid = match added {
            Ok(Some(uuid)) => uuid,
            Ok(None) => {
                c.close().await;
                return Err(WriteError::new(format!(
                    "Could not retrieve identifier for entry [{dn}]."
                )));
            }
            Err(e) => {
                c.close().await;
                return Err(failed(e));
            }
        };
        debug(&format!(
            "Type with identifier [{uuid}] and dn [{dn}] successfully added to LDAP store."
        ));
        // `LDAPTransaction.commitImpl` -> `LDAPIdentityStore.update`: `extractAttributesForSaving(update)` replaces
        // every attribute but the read-only ones (`pwdChangedTime` among them) and the RDN.
        if let Some(updated) = modify {
            let replaced: Vec<(String, Vec<Vec<u8>>)> = updated
                .into_iter()
                .filter(|(n, _, ro)| {
                    !ro && !n.eq_ignore_ascii_case(&rdn)
                        && !n.eq_ignore_ascii_case(self.password_time_attribute())
                })
                .map(|(n, v, _)| (n, v.into_iter().map(String::into_bytes).collect()))
                .collect();
            let done = c.replace(&dn, replaced).await;
            if let Err(e) = done {
                c.close().await;
                return Err(WriteError::caused(
                    format!("Could not modify attribute for DN [{dn}]"),
                    &e,
                ));
            }
        }
        c.close().await;
        Ok((uuid, dn))
    }

    /// `LDAPIdentityStore.getPasswordModificationTimeAttributeName`.
    fn password_time_attribute(&self) -> &'static str {
        if self.active_directory() {
            "pwdLastSet"
        } else {
            "pwdChangedTime"
        }
    }

    /// The mappers' `onRegisterUserToLDAP` over `user`, in mapper order: each LDAP attribute with its values (a
    /// mandatory one without a value takes the mapper's default) and whether the mapper is read-only; and the
    /// mandatory attribute names (`mandatoryAttributeNames`).
    fn registered_attributes(
        &self,
        user: &Registration<'_>,
        rdn: &str,
    ) -> (Vec<(String, Vec<String>, bool)>, Vec<String>) {
        let mut attrs: Vec<(String, Vec<String>, bool)> = Vec::new();
        let mut set = |name: &str, values: Vec<String>, read_only: bool| {
            attrs.retain(|(n, _, _)| !n.eq_ignore_ascii_case(name));
            attrs.push((name.to_owned(), values, read_only));
        };
        let mut mandatory: Vec<String> = Vec::new();
        for m in self.mappers() {
            match m {
                Mapping::Attribute {
                    model,
                    ldap,
                    mandatory: is_mandatory,
                    default,
                    read_only,
                    ..
                } => {
                    let values: Vec<String> = match user.property(&model) {
                        Some(v) => v.into_iter().collect(),
                        None => user
                            .attributes
                            .iter()
                            .filter(|(n, _)| n == &model)
                            .map(|(_, v)| v.clone())
                            .collect(),
                    };
                    let values = match (values.is_empty(), is_mandatory, default) {
                        (true, true, Some(d)) => vec![d],
                        (_, _, _) => values,
                    };
                    if is_mandatory {
                        mandatory.push(ldap.clone());
                    }
                    set(&ldap, values, read_only);
                }
                Mapping::FullName { ldap, .. } => {
                    // `getFullNameForWriteToLDAP`.
                    let blank = |v: Option<&str>| v.is_none_or(|v| v.trim().is_empty());
                    let full = match (user.first_name, user.last_name) {
                        (Some(f), Some(l)) if !blank(Some(f)) && !blank(Some(l)) => {
                            format!("{f} {l}")
                        }
                        (Some(f), _) if !blank(Some(f)) => f.to_owned(),
                        (_, Some(l)) if !blank(Some(l)) => l.to_owned(),
                        _ if ldap.eq_ignore_ascii_case(rdn) => user.username.to_owned(),
                        _ => " ".to_owned(),
                    };
                    set(&ldap, vec![full], false);
                }
                // `HardcodedLDAPAttributeMapper.onRegisterUserToLDAP`; `proxy` adds the name to the read-only ones.
                Mapping::Hardcoded { ldap, value } => {
                    set(&ldap, vec![hardcoded_value(&value)], true);
                }
                Mapping::HardcodedAttribute { .. } | Mapping::Other => {}
            }
        }
        (attrs, mandatory)
    }

    /// `loadAndValidateUser`: the entry by the user's `LDAP_ID`, when its UUID still matches.
    async fn entry_of(&self, user: &User) -> Result<Option<Entry>, WriteError> {
        let Some(uuid) = user
            .attributes
            .iter()
            .find(|(n, _)| n == LDAP_ID)
            .map(|(_, v)| v.clone())
        else {
            return Ok(None);
        };
        match self.by_uuid(&uuid).await {
            Ok(Some(e)) if self.uuid(&e).ok().as_deref() == Some(uuid.as_str()) => Ok(Some(e)),
            Ok(_) => Ok(None),
            Err(Lookup::Unavailable(m, cause)) => Err(WriteError::caused(m, &cause)),
            Err(Lookup::Error(m)) => Err(WriteError::new(m)),
        }
    }
}

/// `HardcodedLDAPAttributeMapper.computeAttributeValue`: every `${token}` becomes `token`, except `${RANDOM}`, which
/// becomes 30 characters drawn from upstream's `CHARS` (`getRandomValue`).
fn hardcoded_value(value: &str) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVW1234567890";
    static SUBSTITUTION: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{([^}]+)\}").expect("valid pattern"));
    SUBSTITUTION
        .replace_all(value, |c: &regex::Captures<'_>| {
            if &c[1] == "RANDOM" {
                use rand::Rng;
                let mut r = rand::rngs::OsRng;
                (0..30)
                    .map(|_| char::from(CHARS[r.gen_range(0..CHARS.len())]))
                    .collect()
            } else {
                c[1].to_owned()
            }
        })
        .into_owned()
}

/// The provider `UserStorageManager.addUser` hands a new user to.
pub enum Registrar<'a> {
    /// A custom storage component (`dummy`, `user-password-map-arq`): its `addUser` always answers a user.
    Custom(crate::providers::custom_storage::StorageComponent),
    /// An `ldap` component whose `synchronizeRegistrations` holds (`LDAPStorageProvider.addUser`).
    Ldap(Provider<'a>),
}

/// `UserStorageManager.addUser`: the realm's enabled registration providers in priority order
/// (`PrioritizedComponentModel.comparator`; a stable sort, custom components before `ldap` ones on a tie), the first
/// that answers a user. An `ldap` component without `synchronizeRegistrations` answers null and the next is asked;
/// none means local storage. Service accounts always go to local storage.
pub async fn registrar<'a>(
    realm: &'a Realm,
    username: &str,
) -> Result<Option<Registrar<'a>>, String> {
    if username.starts_with("service-account-") {
        return Ok(None);
    }
    let mut all: Vec<(i64, Registrar<'a>)> =
        crate::providers::custom_storage::enabled_user_storages(&realm.id)
            .await?
            .into_iter()
            .map(|c| (c.priority(), Registrar::Custom(c)))
            .collect();
    all.extend(
        providers(realm)
            .into_iter()
            .map(|p| (p.priority(), Registrar::Ldap(p))),
    );
    all.sort_by_key(|(priority, _)| *priority);
    Ok(all.into_iter().map(|(_, r)| r).find(|r| match r {
        Registrar::Custom(_) => true,
        Registrar::Ldap(p) => p.synchronize_registrations(),
    }))
}

/// What `LDAPStorageProvider.updateCredential` does with a password for a user linked to `link`.
pub(crate) enum PasswordUpdate {
    /// Not an enabled `ldap` component: the caller's own handling applies.
    NotLdap,
    /// `READ_ONLY`: `ReadOnlyException("Federated storage is not writable")`.
    ReadOnly,
    /// `WRITABLE`: the directory takes the password; `validatePasswordPolicy` asks the realm policy first.
    Directory { validate_policy: bool },
    /// `UNSYNCED`: `false`, the local password provider stores it.
    Local,
}

/// `READ_ONLY`'s `ReadOnlyException` message.
pub const READ_ONLY_MESSAGE: &str = "Federated storage is not writable";

pub(crate) fn password_update(realm: &Realm, link: Option<&str>) -> PasswordUpdate {
    let Some(p) = link.and_then(|l| provider(realm, l)) else {
        return PasswordUpdate::NotLdap;
    };
    if p.read_only() {
        PasswordUpdate::ReadOnly
    } else if p.writable() {
        PasswordUpdate::Directory {
            validate_policy: flag(p.config(), "validatePasswordPolicy", false),
        }
    } else {
        PasswordUpdate::Local
    }
}

/// `LDAPStorageProvider.updateCredential` under `WRITABLE` (`LDAPIdentityStore.updatePassword`): `Ok(false)` when
/// the user's entry is gone ("can't be updated in LDAP as it doesn't exist there"), a `userPassword` replace (or the
/// password modify extended operation with `usePasswordModifyExtendedOp`; AD's `unicodePwd`) otherwise.
pub(crate) async fn update_password(
    realm: &Realm,
    user: &User,
    password: &str,
) -> Result<bool, WriteError> {
    let Some(p) = user
        .federation_link
        .as_deref()
        .and_then(|l| provider(realm, l))
    else {
        return Ok(false);
    };
    session::forget(&user.id);
    // A write through the cache invalidates the user (`getDelegateForUpdate`).
    session::evict(&user.id);
    let Some(entry) = p.entry_of(user).await? else {
        warn(&format!(
            "User '{}' can't be updated in LDAP as it doesn't exist there",
            user.username
        ));
        return Ok(false);
    };
    debug(&format!(
        "Using DN [{}] for updating LDAP password of user",
        entry.dn
    ));
    p.write_password(&entry.dn, password).await?;
    Ok(true)
}

impl Provider<'_> {
    /// `LDAPIdentityStore.updatePassword` of the entry `dn`.
    pub(crate) async fn write_password(&self, dn: &str, password: &str) -> Result<(), WriteError> {
        let p = self;
        let failed = |e: Failure| WriteError::caused("Error updating password.".to_owned(), &e);
        let mut c = directory::connect(&p.settings()).await.map_err(failed)?;
        let done = p.password_ops(&mut c, dn, password).await;
        c.close().await;
        done.map_err(failed)
    }

    async fn password_ops(
        &self,
        c: &mut directory::Connection,
        dn: &str,
        password: &str,
    ) -> Result<(), Failure> {
        let p = self;
        if p.active_directory() {
            // `updateADPassword`: the quoted password in UTF-16LE.
            let quoted: Vec<u8> = format!("\"{password}\"")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            c.replace(dn, vec![("unicodePwd".to_owned(), vec![quoted])])
                .await
        } else if flag(p.config(), "usePasswordModifyExtendedOp", false) {
            c.password_modify(dn, password).await
        } else {
            c.replace(
                dn,
                vec![(
                    "userPassword".to_owned(),
                    vec![password.as_bytes().to_vec()],
                )],
            )
            .await
        }
    }
}

/// `LDAPTestUtils.getLdapProviderModel`: the realm's first `ldap` user storage component, enabled or not.
pub fn first_provider(realm: &Realm) -> Option<Provider<'_>> {
    realm
        .components
        .iter()
        .find(|c| {
            c.provider_type.as_deref() == Some(USER_STORAGE)
                && c.provider_id.as_deref() == Some(PROVIDER_ID)
                && c.parent_id.as_deref() == Some(realm.id.as_str())
        })
        .map(|component| Provider { component, realm })
}

/// Why [`Provider::remove_users_typed`] failed.
#[derive(Debug)]
pub enum RemovalFailure {
    Directory(Failure),
    Other(String),
}

impl RemovalFailure {
    /// The directory's host does not resolve (`CommunicationException` over an `UnknownHostException`).
    pub fn is_unknown_host(&self) -> bool {
        matches!(self, RemovalFailure::Directory(Failure::UnknownHost(_)))
    }
}

/// What `LDAPTestUtils.removeAllLDAPUsers` / `removeLDAPUserByUsername` remove.
pub enum Removal<'a> {
    All,
    /// A username that may be null: `username.equals(...)` throws once the directory holds a user.
    Named(Option<&'a str>),
}

impl Provider<'_> {
    /// `LDAPTestUtils.removeAllLDAPUsers` and `removeLDAPUserByUsername`: the user search under `usersDn` (the
    /// provider's own scope and filter), each matching entry removed from the directory.
    pub async fn remove_users(&self, which: Removal<'_>) -> Result<(), String> {
        self.remove_users_typed(which).await.map_err(|e| match e {
            RemovalFailure::Directory(f) => f.message().to_owned(),
            RemovalFailure::Other(m) => m,
        })
    }

    /// [`Self::remove_users`] keeping the directory's [`Failure`] apart from other errors.
    pub async fn remove_users_typed(&self, which: Removal<'_>) -> Result<(), RemovalFailure> {
        let failed = RemovalFailure::Directory;
        let entries = self.query("").await.map_err(failed)?;
        let attribute = self.username_attribute();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let mut result = Ok(());
        for entry in entries {
            let remove = match which {
                Removal::All => true,
                Removal::Named(None) => {
                    result = Err(RemovalFailure::Other(
                        "java.lang.NullPointerException: Cannot invoke \"String.equals(Object)\" because \"username\" is null"
                            .to_owned(),
                    ));
                    break;
                }
                Removal::Named(Some(name)) => entry.first(&attribute) == Some(name),
            };
            if remove && let Err(e) = c.delete(&entry.dn).await {
                result = Err(failed(e));
                break;
            }
        }
        c.close().await;
        result
    }

    /// The first `connectionUrl`'s host and port, as the JNDI provider names them.
    pub fn connection_address(&self) -> Option<(String, Option<u16>)> {
        let url = self.settings().urls.into_iter().next()?;
        let rest = url.split_once("://").map_or(url.as_str(), |(_, r)| r);
        let authority = rest.split('/').next()?;
        match authority.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => Some((h.to_owned(), p.parse().ok())),
            _ => Some((authority.to_owned(), None)),
        }
    }

    /// `LDAPTestUtils.addLDAPUser` and `updateLDAPPassword`: a user with its whole profile in the directory, then
    /// its password.
    pub async fn add_test_user(
        &self,
        username: &str,
        first_name: &str,
        last_name: &str,
        email: &str,
        postal_code: &str,
        password: &str,
    ) -> Result<String, String> {
        let attributes = [("postal_code".to_owned(), postal_code.to_owned())];
        let user = Registration {
            username,
            email: Some(email),
            first_name: Some(first_name),
            last_name: Some(last_name),
            enabled: true,
            email_verified: false,
            attributes: &attributes,
        };
        let (_, dn) = self.register_whole(&user).await.map_err(|e| e.message)?;
        self.write_password(&dn, password)
            .await
            .map_err(|e| e.message)?;
        if self.active_directory() {
            // `updateLDAPPassword` enables an MSAD user (`userAccountControl` 512).
            let failed = |e: Failure| e.message().to_owned();
            let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
            let done = c
                .replace(
                    &dn,
                    vec![("userAccountControl".to_owned(), vec![b"512".to_vec()])],
                )
                .await;
            c.close().await;
            done.map_err(failed)?;
        }
        Ok(dn)
    }

    /// `LDAPQuery.getResultList` of a role or group query: the entries under `base` with every one of `classes`,
    /// at the provider's search scope.
    pub async fn search_groups(
        &self,
        base: &str,
        classes: &[String],
        filter: Option<&str>,
    ) -> Result<Vec<Entry>, String> {
        self.search_groups_returning(base, classes, filter, &["cn".to_owned()])
            .await
    }

    /// [`Self::search_groups`] returning the named attributes (the group mapper's name, member and mapped
    /// attributes) instead of the user attributes.
    pub async fn search_groups_returning(
        &self,
        base: &str,
        classes: &[String],
        filter: Option<&str>,
        returning: &[String],
    ) -> Result<Vec<Entry>, String> {
        let mut f = String::from("(&");
        if let Some(custom) = filter.map(str::trim).filter(|c| !c.is_empty()) {
            if custom.starts_with('(') {
                f.push_str(custom);
            } else {
                f.push_str(&format!("({custom})"));
            }
        }
        for c in classes {
            f.push_str(&format!("(objectclass={c})"));
        }
        f.push(')');
        let scope = self.search_scope();
        let operation = format!(
            "LdapOperation: search\n baseDn: {base}\n filter: {f}\n searchScope: {scope}\n returningAttrs: [{}]\n \
             resultSize: 0",
            returning.join(", ")
        );
        let failed = |e: Failure| e.message().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let found = if returning.len() == 1 && returning[0] == "cn" {
            c.search(base, scope, &f, &self.returned_attributes(), operation)
                .await
        } else {
            c.search(base, scope, &f, returning, operation).await
        };
        c.close().await;
        found.map_err(failed)
    }

    /// `LDAPIdentityStore.remove` of each entry.
    pub async fn remove_entries(&self, dns: &[String]) -> Result<(), String> {
        let failed = |e: Failure| e.message().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let mut result = Ok(());
        for dn in dns {
            if let Err(e) = c.delete(dn).await {
                result = Err(failed(e));
                break;
            }
        }
        c.close().await;
        result
    }

    /// [`Self::add_group_with`] without more attributes.
    pub async fn add_group(
        &self,
        name_attribute: &str,
        name: &str,
        classes: &[String],
        parent_dn: &str,
        member_attribute: &str,
    ) -> Result<String, String> {
        self.add_group_with(
            name_attribute,
            name,
            classes,
            parent_dn,
            member_attribute,
            &[],
        )
        .await
    }

    /// `LDAPUtils.createLDAPGroup`: the entry `<name_attribute>=<name>,<parent_dn>` with the group's object classes
    /// and, for the `groupOf*` classes, the empty member value (`cn=empty-membership-placeholder`); then `LDAPUtils.addMember` of each DN in
    /// `members`.
    pub async fn add_group_with(
        &self,
        name_attribute: &str,
        name: &str,
        classes: &[String],
        parent_dn: &str,
        member_attribute: &str,
        extra: &[(String, String)],
    ) -> Result<String, String> {
        let dn = format!("{name_attribute}={},{parent_dn}", escape_rdn_value(name));
        let mut attrs: Vec<(String, Vec<String>)> = vec![
            ("objectclass".to_owned(), classes.to_vec()),
            (name_attribute.to_owned(), vec![name.to_owned()]),
        ];
        let of_names = classes.iter().any(|c| {
            ["groupOfNames", "groupOfEntries", "groupOfUniqueNames"]
                .iter()
                .any(|g| c.eq_ignore_ascii_case(g))
        });
        if of_names {
            attrs.push((
                member_attribute.to_owned(),
                vec!["cn=empty-membership-placeholder".to_owned()],
            ));
        }
        for (k, v) in extra {
            attrs.push((k.clone(), vec![v.clone()]));
        }
        let failed = |e: Failure| e.message().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let done = c.add(&dn, attrs, &self.uuid_attribute()).await;
        c.close().await;
        done.map_err(failed)?;
        Ok(dn)
    }

    /// `LDAPUtils.addMember`: `value` added to the entry's `attribute`.
    pub async fn add_member(
        &self,
        group_dn: &str,
        attribute: &str,
        value: &str,
    ) -> Result<(), String> {
        let failed = |e: Failure| e.message().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let done = c.add_value(group_dn, attribute, value).await;
        c.close().await;
        done.map_err(failed)
    }
}

/// What the old suite's LDAP run-on-server lambdas (`providers/testsuite/ldap_lambdas.rs`) reach of
/// `LDAPStorageProvider` and `LDAPTestUtils`, beside [`Provider::add_test_user`].
impl Provider<'_> {
    /// `LDAPTestUtils.addLDAPUser` (`LDAPUtils.addUserToLDAP` over a helper user with its whole profile): the
    /// entry's DN. `attributes` are the helper user's other attributes (`postal_code`, `street`, `otherAttrs`).
    pub(crate) async fn add_test_entry(
        &self,
        username: &str,
        first_name: Option<&str>,
        last_name: Option<&str>,
        email: Option<&str>,
        attributes: &[(String, String)],
    ) -> Result<String, String> {
        let user = Registration {
            username,
            email,
            first_name,
            last_name,
            enabled: true,
            email_verified: false,
            attributes,
        };
        let (_, dn) = self.register_whole(&user).await.map_err(|e| e.message)?;
        Ok(dn)
    }

    /// [`Self::add_test_entry`] with LDAP attributes put on the `LDAPObject` itself (`otherAttrs`), which no mapper
    /// carries.
    pub(crate) async fn add_test_entry_raw(
        &self,
        username: &str,
        first_name: Option<&str>,
        last_name: Option<&str>,
        email: Option<&str>,
        attributes: &[(String, String)],
        raw: &[(String, String)],
    ) -> Result<String, String> {
        let user = Registration {
            username,
            email,
            first_name,
            last_name,
            enabled: true,
            email_verified: false,
            attributes,
        };
        let (_, dn) = self
            .register_as(&user, Mode::Whole, raw)
            .await
            .map_err(|e| e.message)?;
        Ok(dn)
    }

    /// `LDAPTestUtils.updateLDAPPassword`: the password written, and an MSAD user enabled (`userAccountControl` 512).
    pub(crate) async fn update_test_password(
        &self,
        dn: &str,
        password: &str,
    ) -> Result<(), String> {
        self.write_password(dn, password)
            .await
            .map_err(|e| e.message)?;
        if self.active_directory() {
            let failed = |e: Failure| e.message().to_owned();
            let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
            let done = c
                .replace(
                    dn,
                    vec![("userAccountControl".to_owned(), vec![b"512".to_vec()])],
                )
                .await;
            c.close().await;
            done.map_err(failed)?;
        }
        Ok(())
    }

    /// `loadLDAPUserByUsername(realm, username)`: the entry, `None` when the directory holds no such user.
    pub(crate) async fn test_entry_by_username(
        &self,
        username: &str,
    ) -> Result<Option<Entry>, String> {
        match self.by_username(username).await {
            Ok(e) => Ok(e),
            Err(Lookup::Unavailable(m, cause)) => Err(format!(
                "org.keycloak.storage.StorageUnavailableException: {m}: {}",
                cause.message()
            )),
            Err(Lookup::Error(m)) => Err(m),
        }
    }

    /// `new LDAPQuery(provider).setSearchDn(dn).setSearchScope(OBJECT_SCOPE)` returning `attributes`,
    /// `getFirstResult()`: the entry at `dn` itself.
    pub(crate) async fn test_entry_at(
        &self,
        dn: &str,
        attributes: &[String],
    ) -> Result<Option<Entry>, String> {
        let failed = |e: Failure| e.message().to_owned();
        // The query names no object class: any entry at the DN.
        let filter = "(objectclass=*)";
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let found = c
            .search(
                dn,
                0,
                filter,
                attributes,
                format!("LdapOperation: search\n baseDn: {dn}"),
            )
            .await;
        c.close().await;
        Ok(found.map_err(failed)?.into_iter().next())
    }

    /// `LDAPObject.setSingleAttribute(name, value)` for each of `attributes`, then `LDAPIdentityStore.update`: a changed
    /// RDN value renames the entry first (`checkRename`), then one modify replaces the attributes. The entry's DN after
    /// it.
    pub(crate) async fn update_test_entry(
        &self,
        dn: &str,
        attributes: &[(String, String)],
    ) -> Result<String, String> {
        let failed = |e: Failure| e.message().to_owned();
        let rdn_attribute = dn.split_once('=').map_or("", |(a, _)| a).trim().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let mut dn = dn.to_owned();
        let mut replaced = Vec::new();
        for (name, value) in attributes {
            if name.eq_ignore_ascii_case(&rdn_attribute) {
                let new_rdn = format!("{rdn_attribute}={}", escape_rdn_value(value));
                match c.rename(&dn, &new_rdn).await {
                    Ok(_) => {
                        dn = match dn.split_once(',') {
                            Some((_, parent)) => format!("{new_rdn},{parent}"),
                            None => new_rdn,
                        };
                    }
                    Err(e) => {
                        c.close().await;
                        return Err(failed(e));
                    }
                }
            } else {
                replaced.push((name.clone(), vec![value.clone().into_bytes()]));
            }
        }
        let done = if replaced.is_empty() {
            Ok(())
        } else {
            c.replace(&dn, replaced).await
        };
        c.close().await;
        done.map_err(failed)?;
        Ok(dn)
    }

    /// `ldapProvider.searchForUserByUserAttributeStream(realm, attribute, value)`: each matching entry
    /// as the local user already linked to it (`proxy`), else imported (served federated without import).
    pub(crate) async fn test_search_by_attribute(
        &self,
        attribute: &str,
        value: &str,
    ) -> Result<Vec<Found>, String> {
        let params = [(attribute.to_owned(), value.to_owned())];
        let entries = match attribute_filter(self, &params) {
            None => return Ok(Vec::new()),
            Some((conditions, Some(dn))) => self.query_at(&dn, 0, &conditions).await,
            Some((conditions, None)) => self.query(&conditions).await,
        }
        .map_err(|e| e.message().to_owned())?;
        let mut found = Vec::new();
        for entry in &entries {
            if self.import_enabled()
                && let Some(id) = local_by_ldap_id(&self.realm.id, &self.uuid(entry)?).await?
            {
                session::set_managed(&self.component.id, &id, entry);
                found.push(Found::Local(id));
                continue;
            }
            found.extend(self.found(entry, true).await?);
        }
        Ok(found)
    }

    /// `proxy(realm, localUser, ldapObject, false)` of `LDAPStorageProvider.searchForUserByUserAttributeStream` for a
    /// user that is already stored: the mappers' `always.read.value.from.ldap` attributes read the entry
    /// the search returned (which the session manages for the user), nothing is written back.
    pub(crate) fn proxy_search_result(&self, user: &mut User) {
        let Some(entry) = session::managed(&self.component.id, &user.id) else {
            return;
        };
        for m in self.mappers() {
            if let Mapping::Attribute {
                model,
                ldap,
                always_read: true,
                ..
            } = m
            {
                always_read(user, &model, &ldap, &entry);
            }
        }
    }

    /// [`read_values`] of every `always.read.value.from.ldap` mapper.
    fn read_all_values(&self, user: &mut User, entry: &Entry) {
        for m in self.mappers() {
            if let Mapping::Attribute {
                model,
                ldap,
                always_read: true,
                ..
            } = m
            {
                read_values(user, &model, &ldap, entry);
            }
        }
    }

    /// `ldapObject.setAttribute(name, values)` and `getLdapIdentityStore().update(ldapObject)` of one non-RDN
    /// attribute: every value replaced at once.
    pub(crate) async fn replace_test_values(
        &self,
        dn: &str,
        name: &str,
        values: &[&str],
    ) -> Result<(), String> {
        let failed = |e: Failure| e.message().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let bytes = values.iter().map(|v| v.as_bytes().to_vec()).collect();
        let done = c.replace(dn, vec![(name.to_owned(), bytes)]).await;
        c.close().await;
        done.map_err(failed)
    }

    /// `ldapObject.setRdnAttributeName(…)` / `addRdnAttributeName(…)` then `update`: the entry renamed to `new_rdn`
    /// (the old RDN values stay as attributes); the new DN.
    pub(crate) async fn rename_test_entry(
        &self,
        dn: &str,
        new_rdn: &str,
    ) -> Result<String, String> {
        let failed = |e: Failure| e.message().to_owned();
        let mut c = directory::connect(&self.settings()).await.map_err(failed)?;
        let done = c.rename(dn, new_rdn).await;
        c.close().await;
        done.map_err(failed)?;
        Ok(match dn.split_once(',') {
            Some((_, parent)) => format!("{new_rdn},{parent}"),
            None => new_rdn.to_owned(),
        })
    }

    /// `searchForUserStream(realm, Map.of(), -1, -1)` on the provider: every user under `usersDn`, each imported
    /// (or served federated) as the stream yields it.
    pub(crate) async fn test_search_all(&self) -> Result<Vec<Found>, String> {
        let entries = self.query("").await.map_err(|e| e.message().to_owned())?;
        let mut found = Vec::new();
        for entry in &entries {
            if let Some(f) = self.found(entry, false).await? {
                found.push(f);
            }
        }
        Ok(found)
    }
}

/// The writes of a `WRITABLE` user's profile update (`UserAttributeLDAPStorageMapper.proxy` and
/// `FullNameLDAPStorageMapper.proxy`'s `TxAwareLDAPUserModelDelegate`, then `LDAPTransaction` →
/// `LDAPIdentityStore.update`): when a non-read-only mapper's LDAP value differs between `before` and `after` (an
/// emptied mandatory attribute takes the mapper's default, as `setLDAPAttribute(null)` does), the entry loaded by
/// the user's `LDAP_ID` gets one modify that replaces every mapper attribute it holds or that changed, except the
/// RDN and `pwdChangedTime` (`extractAttributesForSaving(update)`); a blank value is written as a space
/// (`createBasicAttribute`). `Ok(false)` when nothing reaches the directory: not a `WRITABLE` `ldap` user, no mapped
/// value changed, or the entry is gone. A rename (a changed RDN value, `checkRename`) is not done.
pub(crate) async fn update_profile(
    realm: &Realm,
    user: &User,
    before: &Registration<'_>,
    after: &Registration<'_>,
) -> Result<Option<String>, WriteError> {
    let Some(p) = user
        .federation_link
        .as_deref()
        .and_then(|l| provider(realm, l))
        .filter(Provider::writable)
    else {
        return Ok(None);
    };
    session::forget(&user.id);
    // A write through the cache invalidates the user (`getDelegateForUpdate`).
    session::evict(&user.id);
    let rdn = p.rdn_attribute();
    let (old, _) = p.registered_attributes(before, &rdn);
    let (new, _) = p.registered_attributes(after, &rdn);
    let changed: Vec<&(String, Vec<String>, bool)> = new
        .iter()
        .filter(|(n, v, ro)| {
            !ro && old
                .iter()
                .find(|(o, _, _)| o.eq_ignore_ascii_case(n))
                .map(|(_, ov, _)| ov)
                != Some(v)
        })
        .collect();
    if changed.is_empty() {
        return Ok(None);
    }
    let Some(entry) = p.entry_of(user).await? else {
        return Ok(None);
    };
    // A loaded entry's RDN attributes are its own DN's first RDN keys (`populateAttributedType`), not the
    // configured RDN attribute; `extractAttributesForSaving(update)` leaves them out.
    let (first_rdn, parent) = split_first_rdn(&entry.dn);
    let mut rdn_pairs = parse_rdn(first_rdn);
    let skipped = |n: &str| {
        rdn_pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case(n))
            || n.eq_ignore_ascii_case(p.password_time_attribute())
            || n.eq_ignore_ascii_case(&p.uuid_attribute())
    };
    let replaced: Vec<(String, Vec<Vec<u8>>)> = new
        .iter()
        .filter(|(n, _, ro)| !ro && !skipped(n))
        .filter_map(|(n, v, _)| {
            let values = if changed.iter().any(|(c, _, _)| c == n) {
                v.clone()
            } else {
                entry.values(n)?.to_vec()
            };
            let values = values
                .into_iter()
                .map(|v| {
                    if directory::java_trim(&v).is_empty() {
                        b" ".to_vec()
                    } else {
                        v.into_bytes()
                    }
                })
                .collect();
            Some((n.clone(), values))
        })
        .collect();
    // `checkRename`: an RDN key whose (non read-only) mapper value now differs, ignoring case, takes that value.
    let mut renamed = false;
    for (key, value) in rdn_pairs.iter_mut() {
        let Some((n, v, _)) = new
            .iter()
            .find(|(n, _, ro)| !ro && n.eq_ignore_ascii_case(key))
        else {
            continue;
        };
        let current = if changed.iter().any(|(c, _, _)| c == n) {
            v.first().cloned()
        } else {
            entry.first(n).map(str::to_owned)
        };
        if let Some(current) = current
            && current.to_lowercase() != value.to_lowercase()
        {
            *value = current;
            renamed = true;
        }
    }
    if !renamed && replaced.is_empty() {
        return Ok(None);
    }
    let mut c = directory::connect(&p.settings()).await.map_err(|e| {
        WriteError::caused(
            format!("Could not modify attribute for DN [{}]", entry.dn),
            &e,
        )
    })?;
    let mut dn = entry.dn.clone();
    if renamed {
        let new_rdn = rdn_string(&rdn_pairs);
        let new_dn = join_dn(&new_rdn, parent);
        log_as(
            crate::logging::Level::Debug,
            "org.keycloak.storage.ldap.idm.store.ldap.LDAPIdentityStore",
            &format!(
                "Renaming LDAP Object. Old DN: [{}], New DN: [{new_dn}]",
                entry.dn
            ),
        );
        match rename_entry(&mut c, &entry.dn, &rdn_pairs, &new_rdn, parent).await {
            Ok(d) => dn = d,
            Err(e) => {
                c.close().await;
                return Err(e);
            }
        }
    }
    if !replaced.is_empty() {
        let done = c.replace(&dn, replaced).await;
        if let Err(e) = done {
            c.close().await;
            return Err(WriteError::caused(
                format!("Could not modify attribute for DN [{dn}]"),
                &e,
            ));
        }
    }
    c.close().await;
    debug(&format!(
        "Type with identifier [{}] and DN [{dn}] successfully updated to LDAP store.",
        p.uuid(&entry).unwrap_or_default(),
    ));
    Ok(renamed.then_some(dn))
}

/// `LDAPOperationManager.renameEntry(oldDn, newDn, fallback = true)`: up to five attempts; when the name is taken,
/// the next one is the first RDN key with its value plus the attempt counter (`findNextDNForFallback`). Answers the
/// DN the entry got.
async fn rename_entry(
    c: &mut directory::Connection,
    old_dn: &str,
    rdn_pairs: &[(String, String)],
    new_rdn: &str,
    parent: &str,
) -> Result<String, WriteError> {
    let new_dn = join_dn(new_rdn, parent);
    let failed = |e: Failure| {
        WriteError::caused(
            format!("Could not rename entry from DN [{old_dn}] to new DN [{new_dn}]"),
            &e,
        )
    };
    let mut rdn = new_rdn.to_owned();
    for i in 0..5 {
        if c.rename(old_dn, &rdn).await.map_err(failed)? {
            return Ok(join_dn(&rdn, parent));
        }
        let failed_dn = join_dn(&rdn, parent);
        let (key, value) = &rdn_pairs[0];
        rdn = format!("{key}={}", escape_rdn_value(&format!("{value}{i}")));
        log_as(
            crate::logging::Level::Warn,
            "org.keycloak.storage.ldap.idm.store.ldap.LDAPOperationManager",
            &format!(
                "Failed to rename DN [{old_dn}] to [{failed_dn}]. Will try to fallback to DN [{}]",
                join_dn(&rdn, parent)
            ),
        );
    }
    Err(WriteError::new(format!(
        "Could not rename entry from DN [{old_dn}] to new DN [{new_dn}]. All fallbacks failed"
    )))
}

/// A DN split at its first unescaped comma: the first RDN and the parent DN (empty for a one-RDN name).
fn split_first_rdn(dn: &str) -> (&str, &str) {
    let mut escaped = false;
    for (i, c) in dn.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => return (&dn[..i], &dn[i + 1..]),
            _ => {}
        }
    }
    (dn, "")
}

/// `LDAPDn.RDN`: the RDN's `type=value` pairs (split at unescaped `+`), values unescaped (`\c`, `\HH`).
fn parse_rdn(rdn: &str) -> Vec<(String, String)> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in rdn.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '+' => {
                parts.push(&rdn[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&rdn[start..]);
    parts
        .into_iter()
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((k.trim().to_owned(), unescape_rdn_value(v.trim())))
        })
        .collect()
}

/// `javax.naming.ldap.Rdn.unescapeValue` for string values: `\c` is `c`, `\HH` a UTF-8 byte.
fn unescape_rdn_value(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let hex = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            match hex {
                Some(b) => {
                    out.push(b);
                    i += 3;
                }
                None => {
                    out.push(bytes[i + 1]);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `new Rdn(attributes).toString()`: `type=escapedValue` pairs, sorted by type ignoring case, joined by `+`.
fn rdn_string(pairs: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = pairs.iter().collect();
    sorted.sort_by_key(|(k, _)| k.to_lowercase());
    sorted
        .iter()
        .map(|(k, v)| format!("{k}={}", escape_rdn_value(v)))
        .collect::<Vec<_>>()
        .join("+")
}

fn join_dn(rdn: &str, parent: &str) -> String {
    if parent.is_empty() {
        rdn.to_owned()
    } else {
        format!("{rdn},{parent}")
    }
}

/// `userModelProperties`: whether the lower-cased model attribute is a `UserModel` property, whose value
/// `UserAttributeLDAPStorageMapper.onImportUserFromLDAP` reads with `getAttributeAsString`.
fn is_user_property(model: &str) -> bool {
    matches!(
        model,
        "username"
            | "email"
            | "firstname"
            | "lastname"
            | "enabled"
            | "emailverified"
            | "createdtimestamp"
            | "federationlink"
            | "serviceaccountclientlink"
    )
}

/// `LDAPObject.getAttributeAsString`: the first value of `name`, with a WARN when the entry has several.
pub(crate) fn attribute_as_string<'a>(entry: &'a Entry, name: &str) -> Option<&'a str> {
    let values = entry.values(name)?;
    if values.len() > 1 {
        log_as(
            crate::logging::Level::Warn,
            "org.keycloak.storage.ldap.idm.model.LDAPObject",
            &format!(
                "Expected String but attribute '{name}' has more values '[{}]' on object '{}' . Returning just \
                 first value",
                values.join(", "),
                entry.dn
            ),
        );
    }
    values.first().map(String::as_str)
}

fn log_as(level: crate::logging::Level, category: &'static str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// `LDAPStorageProvider.removeUser`: `READ_ONLY` and `UNSYNCED` only WARN (the local user goes, the entry stays);
/// `WRITABLE` removes the entry (`LDAPIdentityStore.remove`). `Ok(false)` when the entry is gone and
/// `removeInvalidUsersEnabled` holds (the removal fails). `Ok(true)` for a user no enabled `ldap` component links.
pub(crate) async fn remove_user(realm: &Realm, user: &User) -> Result<bool, WriteError> {
    let Some(p) = user
        .federation_link
        .as_deref()
        .and_then(|l| provider(realm, l))
    else {
        return Ok(true);
    };
    if !p.writable() {
        warn(&format!(
            "User '{}' can't be deleted in LDAP as editMode is '{}'. Deleting user just from Keycloak DB, but he \
             will be re-imported from LDAP again once searched in Keycloak",
            user.username,
            p.get("editMode").unwrap_or("READ_ONLY")
        ));
        return Ok(true);
    }
    session::forget(&user.id);
    // A write through the cache invalidates the user (`getDelegateForUpdate`).
    session::evict(&user.id);
    let Some(entry) = p.entry_of(user).await? else {
        if flag(p.config(), "removeInvalidUsersEnabled", true) {
            warn(&format!(
                "User '{}' can't be deleted from LDAP as it doesn't exist here",
                user.username
            ));
            return Ok(false);
        }
        return Ok(true);
    };
    let failed = |e: Failure| {
        WriteError::caused(format!("Could not remove entry from DN [{}]", entry.dn), &e)
    };
    let mut c = directory::connect(&p.settings()).await.map_err(failed)?;
    let removed = c.delete(&entry.dn).await;
    c.close().await;
    removed.map_err(failed)?;
    debug(&format!(
        "Type with identifier [{}] and DN [{}] successfully removed from LDAP store.",
        user.attributes
            .iter()
            .find(|(n, _)| n == LDAP_ID)
            .map_or("", |(_, v)| v.as_str()),
        entry.dn
    ));
    Ok(true)
}

/// The password entry `LDAPStorageProvider.getCredentials` reports for a user of the provider (a `CredentialModel`
/// with no id: type `password`, the component as `federationLink`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FederatedCredential {
    pub federation_link: String,
    /// `getPasswordChangedTime`: `pwdChangedTime` (`pwdLastSet` on Active Directory) in epoch milliseconds, `-1`
    /// when the entry has none.
    pub created_date: i64,
}

/// `UserCredentialManager.getFederatedCredentialsStream` for an `ldap` user: nothing unless the user is linked to an
/// enabled `ldap` component; otherwise `LDAPStorageProvider.getCredentials` loads the entry by the user's `LDAP_ID`
/// (`loadLDAPUserByUuid`). `Err` is the uncaught exception text (the entry is gone: `IllegalStateException`).
pub(crate) async fn federated_credentials(
    realm: &Realm,
    user: &User,
) -> Result<Vec<FederatedCredential>, String> {
    let Some(p) = user
        .federation_link
        .as_deref()
        .and_then(|l| provider(realm, l))
    else {
        return Ok(Vec::new());
    };
    let uuid = user
        .attributes
        .iter()
        .find(|(n, _)| n == LDAP_ID)
        .map(|(_, v)| v.clone());
    let entry = match &uuid {
        Some(u) => match p.by_uuid(u).await {
            Ok(e) => e,
            Err(Lookup::Unavailable(m, cause)) => {
                return Err(format!(
                    "org.keycloak.storage.StorageUnavailableException: {m}: {}",
                    cause.message()
                ));
            }
            Err(Lookup::Error(m)) => {
                return Err(format!("org.keycloak.models.ModelException: {m}"));
            }
        },
        None => None,
    };
    let Some(entry) = entry else {
        return Err(format!(
            "java.lang.IllegalStateException: LDAP object not found for user with attribute [{}] and value [{}]",
            p.uuid_attribute(),
            uuid.as_deref().unwrap_or("null")
        ));
    };
    let created_date = match entry
        .first(p.password_time_attribute())
        .filter(|v| !v.trim().is_empty())
    {
        None => -1,
        Some(v) if p.active_directory() => {
            let ticks: i64 = v.trim().parse().map_err(|_| {
                format!("java.lang.NumberFormatException: For input string: \"{v}\"")
            })?;
            ticks / 10_000 - 11_644_473_600_000
        }
        Some(v) => generalized_time_millis(v)
            .ok_or_else(|| format!("java.lang.NumberFormatException: For input string: \"{v}\""))?,
    };
    Ok(vec![FederatedCredential {
        federation_link: p.component.id.clone(),
        created_date,
    }])
}

/// `LDAPUtils.generalizedTimeToDate` (RFC 4517 Generalized Time) in epoch milliseconds: `yyyyMMddHH[mm[ss]]`, an
/// optional `.`/`,` fraction of the last unit, then `Z`, `+hhmm`/`-hhmm` or nothing (taken as UTC here; upstream
/// uses the JVM's zone, UTC in the image).
fn generalized_time_millis(value: &str) -> Option<i64> {
    let end = value.find(['Z', '+', '-']).unwrap_or(value.len());
    let (head, zone) = value.split_at(end);
    let (time, fraction) = match head.find(['.', ',']) {
        Some(i) => (&head[..i], Some(&head[i + 1..])),
        None => (head, None),
    };
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let s = time.get(r)?;
        if s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let year = num(0..4)?;
    let month = num(4..6)?;
    let day = num(6..8)?;
    let hour = num(8..10)?;
    let minute = if time.len() >= 12 { num(10..12)? } else { 0 };
    let second = if time.len() >= 14 { num(12..14)? } else { 0 };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut millis = 0;
    let (mut minute, mut second) = (minute, second);
    if let Some(f) = fraction {
        let f: f64 = format!("0.{f}").parse().ok()?;
        if time.len() >= 14 {
            millis = (f * 1000.0).round() as i64;
        } else if time.len() >= 12 {
            second = (f * 60.0).round() as i64;
        } else {
            minute = (f * 60.0).round() as i64;
        }
    }
    let offset_minutes = match zone.as_bytes().first() {
        Some(sign @ (b'+' | b'-')) => {
            let z = &zone[1..];
            let digits: String = z.chars().filter(|c| *c != ':').collect();
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let (h, m) = match digits.len() {
                1 | 2 => (digits.parse::<i64>().ok()?, 0),
                4 => (
                    digits[..2].parse::<i64>().ok()?,
                    digits[2..].parse::<i64>().ok()?,
                ),
                _ => return None,
            };
            let total = h * 60 + m;
            if *sign == b'-' { -total } else { total }
        }
        _ => 0,
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let local = ((days * 86_400) + hour * 3600 + minute * 60 + second) * 1000 + millis;
    Some(local - offset_minutes * 60_000)
}

fn warn(message: &str) {
    crate::logging::log(&crate::logging::Record {
        level: crate::logging::Level::Warn,
        category: "org.keycloak.storage.ldap.LDAPStorageProvider",
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

#[cfg(test)]
mod tests {
    use super::generalized_time_millis;

    #[test]
    fn generalized_time_reads_utc_seconds_and_fractions() {
        assert_eq!(generalized_time_millis("19700101000000Z"), Some(0));
        assert_eq!(
            generalized_time_millis("20261102033005Z"),
            Some(1_793_590_205_000)
        );
        assert_eq!(
            generalized_time_millis("20261102033005.123Z"),
            Some(1_793_590_205_123)
        );
        assert_eq!(
            generalized_time_millis("2026110203.5Z"),
            Some(1_793_590_200_000)
        );
    }

    #[test]
    fn generalized_time_applies_the_offset() {
        assert_eq!(generalized_time_millis("19700101053000+0530"), Some(0));
        assert_eq!(generalized_time_millis("19691231190000-05"), Some(0));
        assert_eq!(generalized_time_millis("not a time"), None);
    }
}

/// A paged user search in progress ([`Provider::query_paged`]).
struct PagedQuery {
    connection: directory::Connection,
    base: String,
    scope: i32,
    filter: String,
    attributes: Vec<String>,
    size: i32,
    cookie: Vec<u8>,
    more: bool,
    operation: String,
}

impl PagedQuery {
    /// `PaginationContext.hasNextPage` after the last page read (true before the first).
    fn has_next_page(&self) -> bool {
        self.more
    }

    /// The next page of at most `size` entries.
    async fn next_page(&mut self) -> Result<Vec<directory::Entry>, directory::Failure> {
        let (entries, next) = self
            .connection
            .search_page(
                &self.base,
                self.scope,
                &self.filter,
                &self.attributes,
                self.size,
                std::mem::take(&mut self.cookie),
                self.operation.clone(),
            )
            .await?;
        self.more = !next.is_empty();
        self.cookie = next;
        Ok(entries)
    }

    async fn close(self) {
        self.connection.close().await;
    }
}
