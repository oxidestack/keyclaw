//! Realms: the master realm's creation on first start (`seed`), and the read model the public endpoints serve from,
//! built from the stored rows with Keycloak's ordering rules (key providers by priority then id). Client scopes stay in
//! stored order: Keycloak's realm cache serves them from a `HashSet`, whose order is not contract.

pub mod client_policies;
pub mod features;
pub mod http;
pub mod idps;
pub mod import;
pub mod index;
pub mod keys;
pub mod model;
mod patch;
pub mod rep;
pub mod rows;
pub mod saml_metadata;
pub mod seed;
pub mod temp_admin;
pub mod template;

use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio_postgres::Client;

use crate::config::Config;
use crate::crypto::{self, Certificate, RsaKey};
use crate::logging;
use crate::providers::custom_storage;

/// Rows of one table, in the order a sequential scan returns them.
#[derive(Debug, Clone, PartialEq)]
pub struct Table {
    pub name: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

impl Table {
    pub fn column(&self, name: &str) -> usize {
        self.columns
            .iter()
            .position(|c| c == name)
            .unwrap_or_else(|| panic!("{} has no column {name}", self.name))
    }
}

/// One row with its column names.
pub struct Row<'a> {
    table: &'a Table,
    values: &'a [Value],
}

impl<'a> Row<'a> {
    pub fn new(table: &'a Table, values: &'a [Value]) -> Row<'a> {
        Row { table, values }
    }

    /// The column's value; `Null` when the table has no such column.
    pub fn value(&self, column: &str) -> &'a Value {
        static NULL: Value = Value::Null;
        self.table
            .columns
            .iter()
            .position(|c| c == column)
            .map_or(&NULL, |i| &self.values[i])
    }

    pub fn get(&self, column: &str) -> &'a Value {
        &self.values[self.table.column(column)]
    }

    pub fn str(&self, column: &str) -> &'a str {
        self.get(column).as_str().unwrap_or_default()
    }

    pub fn opt(&self, column: &str) -> Option<&'a str> {
        self.get(column).as_str()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Tables(pub Vec<Table>);

impl Tables {
    pub fn table(&self, name: &str) -> Option<&Table> {
        MODEL_READS.with(|reads| {
            if let Some(reads) = reads.borrow_mut().as_mut()
                && !reads.contains(name)
            {
                reads.insert(name.to_owned());
            }
        });
        self.0.iter().find(|t| t.name == name)
    }

    pub fn table_mut(&mut self, name: &str) -> Option<&mut Table> {
        self.0.iter_mut().find(|t| t.name == name)
    }

    /// The rows of `name` whose `column` equals `value` (compared as the store compares, `store::matches`), in stored
    /// order: through an index on the live tables ([`index`]), else by a scan.
    pub fn rows_where(&self, name: &str, column: &str, value: &str) -> Vec<Row<'_>> {
        let found = self.rows_where_untraced(name, column, value);
        #[cfg(debug_assertions)]
        TRACE.with(|t| {
            if let Some(t) = t.borrow_mut().as_mut() {
                let key = (name.to_owned(), column.to_owned(), value.to_owned());
                t.push((key, found.iter().map(|r| r.values.to_vec()).collect()));
            }
        });
        found
    }

    fn rows_where_untraced(&self, name: &str, column: &str, value: &str) -> Vec<Row<'_>> {
        let Some(t) = self.table(name) else {
            return Vec::new();
        };
        if let Some(found) = index::positions(self, t, column, value) {
            return found
                .into_iter()
                .map(|p| Row {
                    table: t,
                    values: &t.rows[p as usize],
                })
                .collect();
        }
        let Some(at) = t.columns.iter().position(|c| c == column) else {
            return Vec::new();
        };
        t.rows
            .iter()
            .filter(|r| index::key(&r[at]).as_deref() == Some(value))
            .map(|values| Row { table: t, values })
            .collect()
    }

    pub fn rows(&self, name: &str) -> Vec<Row<'_>> {
        self.table(name)
            .map(|t| {
                t.rows
                    .iter()
                    .map(|values| Row { table: t, values })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    Passive,
    Disabled,
}

impl KeyStatus {
    /// `KeyStatus.from(active, enabled)`.
    fn from(active: bool, enabled: bool) -> KeyStatus {
        match (enabled, active) {
            (true, true) => KeyStatus::Active,
            (true, false) => KeyStatus::Passive,
            _ => KeyStatus::Disabled,
        }
    }

    pub fn enabled(self) -> bool {
        self != KeyStatus::Disabled
    }
}

/// A key a realm's key providers hold (`KeyWrapper`).
#[derive(Clone)]
pub struct Key {
    /// The component id of the provider.
    pub provider_id: String,
    /// `getProviderPriority`.
    pub priority: i64,
    pub kid: String,
    /// `RSA`, `EC` or `OCT`.
    pub key_type: &'static str,
    /// `getAlgorithmOrDefault()`.
    pub algorithm: String,
    /// `SIG` or `ENC`.
    pub key_use: String,
    /// The status the component's `active` and `enabled` give.
    pub configured_status: KeyStatus,
    /// When the key's certificate expires, for the providers whose keys `KeyNoteUtils` turns passive then (epoch ms).
    pub expires: Option<i64>,
    pub material: Material,
}

impl Key {
    /// `getStatus()` now.
    pub fn status(&self) -> KeyStatus {
        self.status_at(crate::clock::current_time_millis())
    }

    /// `KeyNoteUtils.checkNotAfter`: an active key whose certificate expired before `now_millis` is passive.
    pub fn status_at(&self, now_millis: i64) -> KeyStatus {
        match (self.configured_status, self.expires) {
            (KeyStatus::Active, Some(not_after)) if now_millis > not_after => KeyStatus::Passive,
            (status, _) => status,
        }
    }

    /// The SubjectPublicKeyInfo of an asymmetric key.
    pub fn public_key_der(&self) -> Option<Vec<u8>> {
        match &self.material {
            Material::Rsa { key, .. } => Some(key.spki_der()),
            Material::Ec { key, .. } => Some(key.spki_der()),
            Material::Okp { key, .. } => Some(key.spki_der()),
            Material::Secret(_) => None,
        }
    }

    pub fn certificate(&self) -> Option<&Certificate> {
        match &self.material {
            Material::Rsa { certificate, .. }
            | Material::Ec { certificate, .. }
            | Material::Okp { certificate, .. } => certificate.as_ref(),
            Material::Secret(_) => None,
        }
    }
}

#[derive(Clone)]
pub enum Material {
    Rsa {
        key: Box<RsaKey>,
        certificate: Option<Certificate>,
    },
    Ec {
        key: Box<crypto::ec::EcKey>,
        certificate: Option<Certificate>,
    },
    /// An Edwards-curve key (`Ed25519`, `Ed448`) that signs `EdDSA`.
    Okp {
        key: Box<crypto::eddsa::EdKey>,
        certificate: Option<Certificate>,
    },
    Secret(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct ClientScope {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub protocol: Option<String>,
    pub attributes: HashMap<String, String>,
    pub mappers: Vec<model::ProtocolMapper>,
    /// Role ids of the scope's role scope mappings.
    pub scope_mappings: Vec<String>,
}

impl ClientScope {
    /// `isIncludeInTokenScope`: the attribute defaults to true.
    pub fn include_in_token_scope(&self) -> bool {
        self.attributes
            .get("include.in.token.scope")
            .is_none_or(|v| v.eq_ignore_ascii_case("true"))
    }
}

/// What the public realm endpoints need of a realm.
#[derive(Clone)]
pub struct Realm {
    /// Unique per build: caches derived from one realm's model key on it.
    pub serial: u64,
    pub id: String,
    pub name: String,
    pub not_before: i64,
    pub registration_allowed: bool,
    pub attributes: HashMap<String, String>,
    /// Ordered as `DefaultKeyManager.getKeysStream`.
    pub keys: Vec<Key>,
    /// Ordered as `RealmCacheSession.getClientScopesStream`.
    /// Shared with the realm's other builds until a write touches it.
    pub client_scopes: Arc<Vec<ClientScope>>,
    /// A persistent vector: a write to one client replaces that client in a model shared with the realm's previous build
    /// instead of rebuilding or copying all of them.
    pub clients: Clients,
    /// The realm's storage clients (`hardcoded-client` components), apart from `clients`: only the
    /// lookups that go through `ClientStorageManager` see them ([`Realm::any_client_by_client_id`]).
    pub storage_clients: Vec<model::Client>,
    /// Patched per role write, shared with the realm's other builds otherwise.
    pub roles: model::Roles,
    pub required_actions: Vec<model::RequiredActionProvider>,
    /// The direct grant flow's executions.
    pub direct_grant_flow: Vec<model::Execution>,
    /// The flow bound as `clientAuthenticationFlow`; `None` when the column names no stored flow.
    pub client_auth_flow: Option<model::ClientAuthFlow>,
    /// The `declarative-user-profile` component's stored configuration, if any.
    pub user_profile_config: Option<String>,
    /// Every component of the realm with its configuration, in the order the build read their rows (the store's
    /// physical order, as `getComponentsStream` sees them).
    pub components: Arc<Vec<model::Component>>,
    /// Columns of the `REALM` row the token endpoint reads, by column name.
    pub columns: HashMap<String, Value>,
    /// The side tables the admin representation reads.
    pub rows: model::RealmRows,
    /// Ordered by alias, as `IdentityProviderStorageProvider.getAllStream` returns them.
    pub identity_providers: Vec<idps::IdentityProvider>,
    /// Ordered by id, as `getMappersByAliasStream` returns them.
    pub idp_mappers: Vec<idps::IdpMapper>,
    /// `clients` positions by id and by `clientId` (the first client holding it), built with the model.
    client_slots: Arc<ClientSlots>,
}

/// A realm's clients in stored order, as a persistent vector ([`Realm::clients`]). The vector holds each client behind
/// an `Arc`: `imbl` builds its 64-slot chunks on the stack, and chunks of whole clients (~24 KiB each) overflowed a
/// worker's stack in debug builds on deep call chains (`testing/export-import/run-import`).
#[derive(Clone, Default)]
pub struct Clients(imbl::Vector<Arc<model::Client>>);

/// [`Clients::iter`]'s iterator.
pub type ClientsIter<'a> = std::iter::Map<
    imbl::vector::Iter<'a, Arc<model::Client>, imbl::shared_ptr::DefaultSharedPtr>,
    fn(&'a Arc<model::Client>) -> &'a model::Client,
>;

impl Clients {
    pub fn iter(&self) -> ClientsIter<'_> {
        self.0.iter().map(|c| &**c)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The first client in stored order.
    pub fn first(&self) -> Option<&model::Client> {
        self.0.front().map(|c| &**c)
    }

    pub fn get(&self, i: usize) -> Option<&model::Client> {
        self.0.get(i).map(|c| &**c)
    }

    fn set(&mut self, i: usize, client: model::Client) {
        self.0.set(i, Arc::new(client));
    }

    fn remove(&mut self, i: usize) {
        self.0.remove(i);
    }

    fn insert(&mut self, i: usize, client: model::Client) {
        self.0.insert(i, Arc::new(client));
    }
}

impl std::ops::Index<usize> for Clients {
    type Output = model::Client;

    fn index(&self, i: usize) -> &model::Client {
        &self.0[i]
    }
}

impl<'a> IntoIterator for &'a Clients {
    type Item = &'a model::Client;
    type IntoIter = ClientsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl FromIterator<model::Client> for Clients {
    fn from_iter<I: IntoIterator<Item = model::Client>>(iter: I) -> Self {
        Clients(iter.into_iter().map(Arc::new).collect())
    }
}

/// Where [`Realm::client_by_id`] and [`Realm::client_by_client_id`] find a client in `clients` without a scan: master
/// holds a `<name>-realm` client per realm, so a scan grew with the realm count.
#[derive(Clone, Default)]
struct ClientSlots {
    by_id: imbl::HashMap<String, usize>,
    by_client_id: imbl::HashMap<String, usize>,
}

impl ClientSlots {
    fn of<'a>(clients: impl IntoIterator<Item = &'a model::Client>) -> ClientSlots {
        let mut slots = ClientSlots::default();
        for (i, c) in clients.into_iter().enumerate() {
            slots.by_id.entry(c.id.clone()).or_insert(i);
            slots.by_client_id.entry(c.client_id.clone()).or_insert(i);
        }
        slots
    }
}

impl Realm {
    /// `getActiveKey(realm, use, algorithm)`: the first active key of the first provider holding one.
    pub fn active_key(&self, key_use: &str, algorithm: &str) -> Option<&Key> {
        self.keys.iter().find(|k| {
            k.status() == KeyStatus::Active && k.key_use == key_use && k.algorithm == algorithm
        })
    }

    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes.get(name).map(String::as_str)
    }

    pub fn column_i64(&self, name: &str) -> i64 {
        self.columns.get(name).and_then(Value::as_i64).unwrap_or(0)
    }

    pub fn column_bool(&self, name: &str) -> bool {
        self.columns
            .get(name)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn column_str(&self, name: &str) -> Option<&str> {
        self.columns.get(name).and_then(Value::as_str)
    }

    pub fn client_by_client_id(&self, client_id: &str) -> Option<&model::Client> {
        self.client_in(self.client_slots.by_client_id.get(client_id), |c| {
            c.client_id == client_id
        })
    }

    pub fn client_by_id(&self, id: &str) -> Option<&model::Client> {
        self.client_in(self.client_slots.by_id.get(id), |c| c.id == id)
    }

    /// The first client `is` holds for, from its slot. `clients` is public: when a caller changed it after the build
    /// (the slots no longer match its length or the slot's client), the answer comes from a scan as before.
    fn client_in(
        &self,
        slot: Option<&usize>,
        is: impl Fn(&model::Client) -> bool,
    ) -> Option<&model::Client> {
        if self.clients.len() == self.client_slots.by_id.len() {
            match slot {
                Some(&i) => {
                    if let Some(c) = self.clients.get(i).filter(|c| is(c)) {
                        debug_assert!(self.clients.iter().take(i).all(|c| !is(c)));
                        return Some(c);
                    }
                }
                None => {
                    if cfg!(debug_assertions) && self.clients.iter().any(&is) {
                        panic!("client slots miss a client of realm {}", self.name);
                    }
                    return None;
                }
            }
        }
        self.clients.iter().find(|c| is(c))
    }

    /// `ClientStorageManager.getClientByClientId`: the local client, else the first storage client with that
    /// `clientId`.
    pub fn any_client_by_client_id(&self, client_id: &str) -> Option<&model::Client> {
        self.client_by_client_id(client_id).or_else(|| {
            self.storage_clients
                .iter()
                .find(|c| c.client_id == client_id)
        })
    }

    /// `ClientStorageManager.getClientById`: the local client, else the storage client of an `f:` id.
    pub fn any_client_by_id(&self, id: &str) -> Option<&model::Client> {
        self.client_by_id(id)
            .or_else(|| self.storage_clients.iter().find(|c| c.id == id))
    }

    pub fn client_scope(&self, id: &str) -> Option<&ClientScope> {
        self.client_scopes.iter().find(|s| s.id == id)
    }

    pub fn client_scope_by_name(&self, name: &str) -> Option<&ClientScope> {
        self.client_scopes.iter().find(|s| s.name == name)
    }

    /// `IdentityProviderStorageProvider.getByAlias`.
    pub fn identity_provider(&self, alias: &str) -> Option<&idps::IdentityProvider> {
        self.identity_providers
            .iter()
            .find(|i| i.alias.as_deref() == Some(alias))
    }

    /// `getByIdOrAlias`: by internal id first, then by alias.
    pub fn identity_provider_by_id_or_alias(&self, key: &str) -> Option<&idps::IdentityProvider> {
        self.identity_providers
            .iter()
            .find(|i| i.internal_id == key)
            .or_else(|| self.identity_provider(key))
    }

    /// Builds the realm named `name` from its stored rows.
    pub fn from_tables(tables: &Tables, name: &str) -> Option<Realm> {
        Realm::from_tables_keeping(tables, name, None)
    }

    /// [`Realm::from_tables`] with the parts of the realm's previous build a write left as they were (`kept`) instead
    /// of building them again.
    fn from_tables_keeping(
        tables: &Tables,
        name: &str,
        kept: Option<patch::Kept>,
    ) -> Option<Realm> {
        let outer = MODEL_READS.with(|reads| reads.borrow_mut().replace(Default::default()));
        let built = Realm::build(tables, name, kept);
        let read = MODEL_READS.with(|reads| std::mem::replace(&mut *reads.borrow_mut(), outer));
        if let Some(read) = read {
            MODEL_READS.with(|reads| {
                if let Some(outer) = reads.borrow_mut().as_mut() {
                    outer.extend(read.iter().cloned());
                }
            });
            BUILT_FROM
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_or_insert_with(Default::default)
                .extend(read);
        }
        built
    }

    fn build(tables: &Tables, name: &str, kept: Option<patch::Kept>) -> Option<Realm> {
        // Every read below goes through `rows_where`: only this realm's rows, through the live tables' indexes, so a rebuild costs O(this realm) however many realms the tables hold. The parts a write left alone come
        // from the realm's previous build (`kept`); debug builds check each against a build from the rows.
        let kept = kept.unwrap_or_default();
        #[cfg(debug_assertions)]
        let kept_parts = (kept.clients.is_some(), kept.client_scopes.is_some());
        let realm = tables
            .rows_where("realm", "name", name)
            .into_iter()
            .next()?;
        let id = realm.str("id").to_owned();
        let attributes: HashMap<String, String> = tables
            .rows_where("realm_attribute", "realm_id", &id)
            .iter()
            // `getAttribute` of a null-valued row is null.
            .filter_map(|a| Some((a.str("name").to_owned(), a.opt("value")?.to_owned())))
            .collect();

        let components = tables.rows_where("component", "realm_id", &id);
        let scopes = if kept.client_scopes.is_some() {
            Vec::new()
        } else {
            tables.rows_where("client_scope", "realm_id", &id)
        };
        let client_rows = if kept.clients.is_some() {
            Vec::new()
        } else {
            tables.rows_where("client", "realm_id", &id)
        };
        let mut owners: std::collections::HashSet<&str> =
            client_rows.iter().map(|c| c.str("id")).collect();
        owners.extend(scopes.iter().map(|s| s.str("id")));
        let mut config: HashMap<String, keys::Config> = HashMap::new();
        let mut nulls: HashMap<String, Vec<(String, usize)>> = HashMap::new();
        for component in &components {
            let cid = component.str("id");
            for c in tables.rows_where("component_config", "component_id", cid) {
                let entry = config.entry(cid.to_owned()).or_default();
                let name = c.str("name");
                let null = c.opt("value").is_none();
                let value = c.str("value").to_owned();
                let at = match entry.iter_mut().find(|(k, _)| k == name) {
                    Some((_, values)) => {
                        values.push(value);
                        values.len() - 1
                    }
                    None => {
                        entry.push((name.to_owned(), vec![value]));
                        0
                    }
                };
                if null {
                    nulls
                        .entry(cid.to_owned())
                        .or_default()
                        .push((name.to_owned(), at));
                }
            }
        }
        let empty = keys::Config::new();
        let realm_name = realm.str("name");
        let built_keys = || -> Vec<Key> {
            let mut providers: Vec<(i64, String, String)> = components
                .iter()
                .filter(|c| {
                    c.opt("parent_id") == Some(id.as_str())
                        && c.str("provider_type") == keys::KEY_PROVIDER
                })
                .map(|c| {
                    let cfg = config.get(c.str("id")).unwrap_or(&empty);
                    let priority = keys::get(cfg, "priority")
                        .and_then(|p| p.trim().parse().ok())
                        .unwrap_or(0);
                    (
                        priority,
                        c.str("id").to_owned(),
                        c.str("provider_id").to_owned(),
                    )
                })
                .collect();
            // `ProviderComparator`: priority descending, then id.
            providers.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            providers
                .iter()
                .filter_map(|(_, cid, provider)| {
                    keys::load(cid, provider, config.get(cid).unwrap_or(&empty), realm_name)
                })
                .collect()
        };
        let keys = match kept.keys {
            Some(kept) => {
                #[cfg(debug_assertions)]
                patch::assert_same_keys(name, &kept, &built_keys());
                kept
            }
            None => built_keys(),
        };

        let mut mappers = model::protocol_mappers(tables, &owners);
        let user_profile_config = components
            .iter()
            .find(|c| {
                c.str("provider_type") == "org.keycloak.userprofile.UserProfileProvider"
                    && c.str("provider_id") == crate::user_profile::active_provider_id()
            })
            .and_then(|c| keys::get(config.get(c.str("id"))?, "kc.user.profile.config"))
            .map(str::to_owned);
        let client_scopes = match kept.client_scopes {
            Some(kept) => kept,
            None => Arc::new(
                scopes
                    .iter()
                    .map(|s| {
                        let sid = s.str("id");
                        ClientScope {
                            id: sid.to_owned(),
                            name: s.str("name").to_owned(),
                            description: s.opt("description").map(str::to_owned),
                            protocol: s.opt("protocol").map(str::to_owned),
                            attributes: tables
                                .rows_where("client_scope_attributes", "scope_id", sid)
                                .iter()
                                .map(|a| (a.str("name").to_owned(), a.str("value").to_owned()))
                                .collect(),
                            mappers: mappers.remove(sid).unwrap_or_default(),
                            scope_mappings: tables
                                .rows_where("client_scope_role_mapping", "scope_id", sid)
                                .iter()
                                .map(|m| m.str("role_id").to_owned())
                                .collect(),
                        }
                    })
                    .collect(),
            ),
        };

        let (clients, client_slots) = match kept.clients {
            Some(kept) => kept,
            None => {
                let clients: Clients = model::clients(tables, &client_rows, &mut mappers)
                    .into_iter()
                    .collect();
                let slots = Arc::new(ClientSlots::of(&clients));
                (clients, slots)
            }
        };
        let client_ids = || -> Vec<String> { clients.iter().map(|c| c.id.clone()).collect() };
        let roles = match kept.roles {
            Some(kept) => {
                #[cfg(debug_assertions)]
                assert!(
                    kept == model::roles(tables, &id, &client_ids()),
                    "realm {name}: kept roles differ from a build"
                );
                kept
            }
            None => model::roles(tables, &id, &client_ids()),
        };
        #[cfg(debug_assertions)]
        if kept_parts != (false, false) {
            patch::assert_same_parts(name, tables, &id, &clients, &client_scopes);
        }
        let columns: HashMap<String, Value> = tables
            .table("realm")
            .map(|t| {
                t.columns
                    .iter()
                    .cloned()
                    .zip(realm.values.iter().cloned())
                    .collect()
            })
            .unwrap_or_default();
        let direct_grant_flow = realm
            .opt("direct_grant_flow")
            .map(|f| model::flow(tables, f))
            .unwrap_or_default();
        let client_auth_flow = realm
            .opt("client_auth_flow")
            .and_then(|f| model::ClientAuthFlow::load(tables, f));
        let (identity_providers, idp_mappers) = idps::from_tables(tables, &id);
        let storage_components: Vec<custom_storage::StorageComponent> = components
            .iter()
            .filter(|c| {
                c.opt("provider_type") == Some(custom_storage::CLIENT_STORAGE)
                    && c.opt("provider_id") == Some(custom_storage::HARDCODED_CLIENT)
            })
            .map(|c| custom_storage::StorageComponent {
                id: c.str("id").to_owned(),
                realm_id: id.clone(),
                provider_type: custom_storage::CLIENT_STORAGE.to_owned(),
                provider_id: custom_storage::HARDCODED_CLIENT.to_owned(),
                config: config.get(c.str("id")).cloned().unwrap_or_default(),
            })
            .collect();
        let text = |c: &Row, column: &str| c.opt(column).map(str::to_owned);
        let components = Arc::new(
            components
                .iter()
                .map(|c| model::Component {
                    id: c.str("id").to_owned(),
                    name: text(c, "name"),
                    provider_id: text(c, "provider_id"),
                    provider_type: text(c, "provider_type"),
                    parent_id: text(c, "parent_id"),
                    sub_type: text(c, "sub_type"),
                    nulls: nulls.remove(c.str("id")).unwrap_or_default(),
                    config: config.remove(c.str("id")).unwrap_or_default(),
                })
                .collect(),
        );
        let mut built = Realm {
            serial: next_serial(),
            components,
            client_slots,
            identity_providers,
            idp_mappers,
            rows: model::realm_rows(tables, &id, realm.opt("default_role")),
            required_actions: model::required_actions(tables, &id),
            clients,
            roles,
            direct_grant_flow,
            client_auth_flow,
            user_profile_config,
            columns,
            name: realm.str("name").to_owned(),
            not_before: realm.get("not_before").as_i64().unwrap_or(0),
            registration_allowed: realm.get("registration_allowed").as_bool().unwrap_or(false),
            id,
            attributes,
            keys,
            client_scopes,
            storage_clients: Vec::new(),
        };
        built.storage_clients = custom_storage::storage_clients(storage_components, &built);
        Some(built)
    }
}

/// A new [`Realm::serial`].
fn next_serial() -> u64 {
    static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

thread_local! {
    /// The tables a [`Realm::from_tables`] running on this thread has read so far (`None`: not building).
    static MODEL_READS: std::cell::RefCell<Option<std::collections::HashSet<String>>> =
        const { std::cell::RefCell::new(None) };
}

/// Every table a realm's model was ever built from (`None` before the first build). A write to none of them leaves
/// every built realm as it is, so it needs no rebuild ([`model_reads`]). A table read only under a condition gets
/// here once a build meets the condition, and the write that makes it true touches a table already here.
static BUILT_FROM: std::sync::Mutex<Option<std::collections::HashSet<String>>> =
    std::sync::Mutex::new(None);

/// Whether any of `writes` touches a table the realm models are built from, so the touched realms need a rebuild.
/// Group and user writes do not, unless a realm's model came to read their tables (default groups).
pub fn model_reads(writes: &[crate::store::Write]) -> bool {
    let tables = BUILT_FROM.lock().unwrap_or_else(|e| e.into_inner());
    let Some(tables) = tables.as_ref() else {
        return true;
    };
    writes.iter().any(|w| tables.contains(w.table()))
}

/// The realms the server serves: Keycloak's realm cache, rebuilt from the stored rows after every admin change.
static STORE: std::sync::LazyLock<RwLock<Served>> =
    std::sync::LazyLock::new(|| RwLock::new(Served::default()));

/// The served realms in [`realms`] order, with the name and id maps [`realm`] and [`realm_by_id`] answer from (a scan of the list grew with the realm count). Every change goes through [`Served::set`], [`Served::put`] or
/// [`Served::take`], which keep the maps in step with the list, touching only the realms that change.
#[derive(Default)]
struct Served {
    list: Vec<Arc<Realm>>,
    by_name: HashMap<String, Arc<Realm>>,
    by_id: HashMap<String, Arc<Realm>>,
}

impl Served {
    /// A whole new list (a full [`reload`], or a list a realm was created in or removed from).
    fn set(&mut self, list: Vec<Arc<Realm>>) {
        self.by_name = list.iter().map(|r| (r.name.clone(), r.clone())).collect();
        self.by_id = list.iter().map(|r| (r.id.clone(), r.clone())).collect();
        self.list = list;
        self.check();
    }

    /// The maps' side of placing `realm` in the list (new, or replacing the realm with its id).
    fn put(&mut self, realm: &Arc<Realm>) {
        if let Some(old) = self.by_id.insert(realm.id.clone(), realm.clone()) {
            if old.name != realm.name && self.by_name.get(&old.name).is_some_and(|r| r.id == old.id)
            {
                self.by_name.remove(&old.name);
            }
        }
        self.by_name.insert(realm.name.clone(), realm.clone());
    }

    /// The maps' side of removing the realm with this id from the list.
    fn take(&mut self, id: &str) {
        if let Some(old) = self.by_id.remove(id) {
            if self.by_name.get(&old.name).is_some_and(|r| r.id == old.id) {
                self.by_name.remove(&old.name);
            }
        }
    }

    /// Debug builds: the maps answer what a scan of the list answers, so every suite checks their upkeep.
    fn check(&self) {
        #[cfg(debug_assertions)]
        {
            assert_eq!(
                self.by_id.len(),
                self.list.len(),
                "realm id map out of step"
            );
            assert_eq!(
                self.by_name.len(),
                self.list.len(),
                "realm name map out of step"
            );
            for r in &self.list {
                assert!(
                    self.by_id.get(&r.id).is_some_and(|m| Arc::ptr_eq(m, r)),
                    "realm id map: {}",
                    r.id
                );
                assert!(
                    self.by_name.get(&r.name).is_some_and(|m| Arc::ptr_eq(m, r)),
                    "realm name map: {}",
                    r.name
                );
            }
        }
    }
}

pub fn realm(name: &str) -> Option<Arc<Realm>> {
    STORE.read().unwrap().by_name.get(name).cloned()
}

pub fn realm_by_id(id: &str) -> Option<Arc<Realm>> {
    STORE.read().unwrap().by_id.get(id).cloned()
}

/// Every realm, in the order `select realm.id from RealmEntity realm` returns them (`JpaRealmProvider.getRealmsStream`,
/// no ORDER BY): H2 answers it from the primary key index, so by id; PostgreSQL scans the table, so in physical order.
pub fn realms() -> Vec<Arc<Realm>> {
    STORE.read().unwrap().list.clone()
}

/// Which order [`realms`] keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RealmOrder {
    /// H2 (the dev stores): ids compared as Java strings.
    ById,
    Physical,
}

fn install(tables: &Tables, order: RealmOrder) {
    let mut realms: Vec<Arc<Realm>> = tables
        .rows("realm")
        .iter()
        .filter_map(|r| Realm::from_tables(tables, r.str("name")))
        .map(Arc::new)
        .collect();
    if order == RealmOrder::ById {
        realms.sort_by(|a, b| a.id.encode_utf16().cmp(b.id.encode_utf16()));
        // H2 reads `REALM_SMTP_CONFIG` through its primary key (realm, name).
        for r in &mut realms {
            if let Some(r) = Arc::get_mut(r) {
                r.rows
                    .smtp
                    .sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            }
        }
    }
    STORE.write().unwrap().set(realms);
}

/// Rebuilds the read model from the store, after a change to realm configuration.
pub async fn reload() -> Result<(), String> {
    let done = reload_all().await;
    crate::store::model_installed();
    done
}

async fn reload_all() -> Result<(), String> {
    match crate::store::backend() {
        crate::store::Backend::Memory(tables) => {
            let _model = MODEL_LOCK.lock().await;
            let tables = tables.lock().unwrap_or_else(|e| e.into_inner()).clone();
            install(&tables, RealmOrder::ById);
        }
        crate::store::Backend::Database(crate::store::Database::Postgres(
            crate::store::Postgres {
                client,
                qualifier,
                schema,
                ..
            },
        )) => {
            let tables = {
                let client = client.lock().await;
                load(client.client()?, qualifier, schema)
                    .await
                    .map_err(|e| e.to_string())?
            };
            install(&tables, RealmOrder::Physical);
        }
        crate::store::Backend::Database(crate::store::Database::MySql(store)) => {
            let tables = store.load(&MODEL_TABLES).await?;
            install(&tables, RealmOrder::Physical);
        }
        crate::store::Backend::Database(crate::store::Database::MsSql(store)) => {
            let tables = store.load(&MODEL_TABLES).await?;
            install(&tables, RealmOrder::Physical);
        }
        crate::store::Backend::Database(crate::store::Database::Oracle(store)) => {
            let tables = store.load(&MODEL_TABLES).await?;
            install(&tables, RealmOrder::Physical);
        }
    }
    Ok(())
}

/// Rebuilds the read model of the realms with these ids only, after a change confined to them; every other realm keeps
/// its built model. A full [`reload`] rebuilds every realm from whole-table scans, so its cost grows with realms x rows:
/// an admin write slowed down with each realm a run created (a group create took 2 s at 120 realms against
/// the oracle's 18 ms). A realm row that is gone drops out; a new one is built and placed where [`reload`] puts it.
pub async fn reload_realms(ids: &[&str]) -> Result<(), String> {
    reload_some(ids, false, patch::Keep::NOTHING).await
}

/// [`reload_realms`] plus master, for a change that also reaches master's `<name>-realm` client and its roles (a realm
/// created, renamed or removed).
pub async fn reload_realms_and_master(ids: &[&str]) -> Result<(), String> {
    reload_some(ids, true, patch::Keep::NOTHING).await
}

/// Brings the model of the realm `realm_id` up to date after `writes`, committed, changed only it:
/// a change to roles only patches them into the realm's model, and so does, on the dev stores, a change to clients the
/// writes name (a client created, updated or removed); any other change rebuilds the realm, keeping the parts (roles,
/// clients, client scopes, keys) whose tables it did not write ([`patch::plan`]).
pub async fn apply_writes(realm_id: &str, writes: &[crate::store::Write]) -> Result<(), String> {
    let dev = matches!(crate::store::backend(), crate::store::Backend::Memory(_));
    let plan = {
        let built_from = BUILT_FROM.lock().unwrap_or_else(|e| e.into_inner());
        match built_from.as_ref() {
            Some(tables) => patch::plan(writes, |t| tables.contains(t), dev),
            None => patch::Plan::Rebuild(patch::Keep::NOTHING),
        }
    };
    match plan {
        patch::Plan::Nothing => {
            crate::store::model_installed();
            Ok(())
        }
        patch::Plan::Rebuild(keep) => reload_some(&[realm_id], false, keep).await,
        patch::Plan::Patch(touched) if dev => {
            let done = patch_dev(realm_id, &touched).await;
            crate::store::model_installed();
            done
        }
        patch::Plan::Patch(touched) => patch_roles(realm_id, &touched.roles).await,
    }
}

/// Serialises the model's refreshes (each reads its rows, then installs): one that read later installs later, so the
/// model never goes back to older rows. The dev stores take it too, then read their tables: a patch reads
/// its few rows through short selects and builds outside the tables' lock; a rebuild builds under it.
static MODEL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// [`apply_writes`] on the dev stores for a change to roles and to the clients its writes name: those
/// clients and roles are read again through the store's selects and replaced in the realm's model, outside the tables'
/// lock; the rest of the model is shared with its previous build. A change the model cannot place rebuilds the realm.
async fn patch_dev(realm_id: &str, touched: &patch::Touched) -> Result<(), String> {
    let model = MODEL_LOCK.lock().await;
    let Some(old) = realm_by_id(realm_id) else {
        drop(model);
        return reload_some_rows(&[realm_id], false, patch::Keep::NOTHING).await;
    };
    let mut role_ids = std::collections::BTreeSet::new();
    let realm = if touched.clients.is_empty() {
        (*old).clone()
    } else {
        let patched = match touched.clients.resolve(&old) {
            Some(resolved) => {
                let rows = patch::client_rows(&resolved.ids).await?;
                // Where the store holds the clients' rows, read under its lock for a moment (an indexed lookup each).
                let placed = match crate::store::backend() {
                    crate::store::Backend::Memory(live) => {
                        let live = live.lock().unwrap_or_else(|e| e.into_inner());
                        let table = live.table("client");
                        let row_of = |id: &str| -> Option<usize> {
                            let t = table?;
                            match index::positions(&live, t, "id", id) {
                                Some(found) => found.first().map(|p| *p as usize),
                                None => {
                                    let at = t.column("id");
                                    t.rows.iter().position(|r| r[at].as_str() == Some(id))
                                }
                            }
                        };
                        patch::clients(&old, &rows, &resolved, row_of)
                    }
                    _ => None,
                };
                placed.map(|realm| {
                    // The roles of the clients read again: theirs now (`KEYCLOAK_ROLE` by client) and theirs before.
                    role_ids.extend(
                        rows.rows("keycloak_role")
                            .iter()
                            .map(|r| r.str("id").to_owned()),
                    );
                    role_ids.extend(
                        old.roles
                            .values()
                            .filter(|r| r.client.as_ref().is_some_and(|c| resolved.ids.contains(c)))
                            .map(|r| r.id.clone()),
                    );
                    realm
                })
            }
            None => None,
        };
        let Some(realm) = patched else {
            drop(model);
            return reload_some_rows(&[realm_id], false, touched.keep).await;
        };
        realm
    };
    role_ids.extend(touched.roles.resolve(&realm));
    let realm = if role_ids.is_empty() {
        realm
    } else {
        let rows = patch::role_rows(&role_ids).await?;
        patch::roles(&realm, &rows, &role_ids)
    };
    #[cfg(debug_assertions)]
    if let crate::store::Backend::Memory(tables) = crate::store::backend() {
        patch::check(&realm, &tables.lock().unwrap_or_else(|e| e.into_inner()));
    }
    replace(Arc::new(realm));
    drop(model);
    Ok(())
}

/// [`apply_writes`] on the databases for a change to roles only: the touched roles are read again and replaced in the
/// realm's model.
async fn patch_roles(realm_id: &str, touched: &patch::Roles) -> Result<(), String> {
    let done = patch_role_rows(realm_id, touched).await;
    crate::store::model_installed();
    done
}

async fn patch_role_rows(realm_id: &str, touched: &patch::Roles) -> Result<(), String> {
    match crate::store::backend() {
        // The dev stores patch through `patch_dev`.
        crate::store::Backend::Memory(_) => {
            return reload_some_rows(&[realm_id], false, patch::Keep::NOTHING).await;
        }
        crate::store::Backend::Database(crate::store::Database::Postgres(
            crate::store::Postgres {
                #[cfg(debug_assertions)]
                client,
                #[cfg(debug_assertions)]
                qualifier,
                #[cfg(debug_assertions)]
                schema,
                ..
            },
        )) => {
            let model = MODEL_LOCK.lock().await;
            let Some(old) = realm_by_id(realm_id) else {
                drop(model);
                return reload_some(&[realm_id], false, patch::Keep::NOTHING).await;
            };
            let ids = touched.resolve(&old);
            let rows = patch::role_rows(&ids).await?;
            let realm = patch::roles(&old, &rows, &ids);
            #[cfg(debug_assertions)]
            {
                let client = client.lock().await;
                let full = load(client.client()?, qualifier, schema)
                    .await
                    .map_err(|e| e.to_string())?;
                patch::check(&realm, &full);
            }
            replace(Arc::new(realm));
        }
        crate::store::Backend::Database(crate::store::Database::MySql(_store)) => {
            let model = MODEL_LOCK.lock().await;
            let Some(old) = realm_by_id(realm_id) else {
                drop(model);
                return reload_some(&[realm_id], false, patch::Keep::NOTHING).await;
            };
            let ids = touched.resolve(&old);
            let rows = patch::role_rows(&ids).await?;
            let realm = patch::roles(&old, &rows, &ids);
            #[cfg(debug_assertions)]
            patch::check(&realm, &_store.load(&MODEL_TABLES).await?);
            replace(Arc::new(realm));
        }
        crate::store::Backend::Database(crate::store::Database::MsSql(_store)) => {
            let model = MODEL_LOCK.lock().await;
            let Some(old) = realm_by_id(realm_id) else {
                drop(model);
                return reload_some(&[realm_id], false, patch::Keep::NOTHING).await;
            };
            let ids = touched.resolve(&old);
            let rows = patch::role_rows(&ids).await?;
            let realm = patch::roles(&old, &rows, &ids);
            #[cfg(debug_assertions)]
            patch::check(&realm, &_store.load(&MODEL_TABLES).await?);
            replace(Arc::new(realm));
        }
        crate::store::Backend::Database(crate::store::Database::Oracle(_store)) => {
            let model = MODEL_LOCK.lock().await;
            let Some(old) = realm_by_id(realm_id) else {
                drop(model);
                return reload_some(&[realm_id], false, patch::Keep::NOTHING).await;
            };
            let ids = touched.resolve(&old);
            let rows = patch::role_rows(&ids).await?;
            let realm = patch::roles(&old, &rows, &ids);
            #[cfg(debug_assertions)]
            patch::check(&realm, &_store.load(&MODEL_TABLES).await?);
            replace(Arc::new(realm));
        }
    }
    Ok(())
}

/// Puts `realm` in place of the served realm with its id (found by binary search in the dev stores' id order, else by a
/// scan of the list).
fn replace(realm: Arc<Realm>) {
    let mut store = STORE.write().unwrap();
    let at = match store
        .list
        .binary_search_by(|r| r.id.encode_utf16().cmp(realm.id.encode_utf16()))
    {
        Ok(i) if store.list[i].id == realm.id => Some(i),
        _ => store.list.iter().position(|r| r.id == realm.id),
    };
    let Some(at) = at else {
        return;
    };
    store.put(&realm);
    store.list[at] = realm;
    store.check();
}

/// `keep`: the parts of their previous build the realms `ids` keep ([`apply_writes`]).
async fn reload_some(ids: &[&str], master: bool, keep: patch::Keep) -> Result<(), String> {
    let done = reload_some_rows(ids, master, keep).await;
    crate::store::model_installed();
    done
}

async fn reload_some_rows(ids: &[&str], master: bool, keep: patch::Keep) -> Result<(), String> {
    match crate::store::backend() {
        crate::store::Backend::Memory(tables) => {
            // Under the model's lock, as every refresh ([`MODEL_LOCK`]); the tables stay locked while the realm is built
            // from them (their indexes), so no write lands between the read and the install either.
            let _model = MODEL_LOCK.lock().await;
            let tables = tables.lock().unwrap_or_else(|e| e.into_inner());
            install_some(&tables, ids, master, keep, RealmOrder::ById);
        }
        crate::store::Backend::Database(crate::store::Database::Postgres(
            crate::store::Postgres {
                client,
                qualifier,
                schema,
                ..
            },
        )) => {
            // Only the touched realms' rows. The connection stays locked until the model is installed,
            // so a concurrent write cannot install an older one.
            let _model = MODEL_LOCK.lock().await;
            let guard = client.lock().await;
            let client = guard.client()?;
            #[cfg(not(debug_assertions))]
            let (order, tables) = crate::storage::postgres::model::load_realms(
                client, qualifier, schema, ids, master,
            )
            .await
            .map_err(|e| e.to_string())?;
            // Debug builds read the whole tables in the same statement, for `check_scoped_build`.
            #[cfg(debug_assertions)]
            let (order, tables, full) = crate::storage::postgres::model::load_realms_and_all(
                client, qualifier, schema, ids, master,
            )
            .await
            .map_err(|e| e.to_string())?;
            if !install_physical(&tables, &order, ids, keep) {
                // A realm in the table that the model does not serve yet (created without a reload): build them all.
                let tables = load(client, qualifier, schema)
                    .await
                    .map_err(|e| e.to_string())?;
                install_some(
                    &tables,
                    ids,
                    master,
                    patch::Keep::NOTHING,
                    RealmOrder::Physical,
                );
            }
            #[cfg(debug_assertions)]
            check_scoped_build(&tables, &full);
        }
        crate::store::Backend::Database(crate::store::Database::MySql(store)) => {
            // Only the touched realms' rows, as PostgreSQL's; the realm list keeps the order of
            // `select realm.id from RealmEntity realm`, which the database answers (`Store::load_realms`).
            let _model = MODEL_LOCK.lock().await;
            let (order, tables) = store.load_realms(ids, master).await?;
            // Debug builds check the scoped rows against the whole tables when `KEYCLOAK_RS_CHECK_SCOPED` is set (the
            // whole read makes statements of its own, so it is opt-in, unlike PostgreSQL's single statement).
            #[cfg(debug_assertions)]
            let full = match std::env::var_os("KEYCLOAK_RS_CHECK_SCOPED") {
                Some(_) => Some(store.load(&MODEL_TABLES).await?),
                None => None,
            };
            if !install_physical(&tables, &order, ids, keep) {
                // A realm in the table that the model does not serve yet (created without a reload): build them all.
                let tables = store.load(&MODEL_TABLES).await?;
                install_some(
                    &tables,
                    ids,
                    master,
                    patch::Keep::NOTHING,
                    RealmOrder::Physical,
                );
            }
            #[cfg(debug_assertions)]
            if let Some(full) = full {
                check_scoped_build(&tables, &full);
            }
        }
        crate::store::Backend::Database(crate::store::Database::MsSql(store)) => {
            // Only the touched realms' rows, as PostgreSQL's; the realm list keeps the order of
            // `select realm.id from RealmEntity realm`, which the database answers (`Store::load_realms`).
            let _model = MODEL_LOCK.lock().await;
            let (order, tables) = store.load_realms(ids, master).await?;
            // Debug builds check the scoped rows against the whole tables when `KEYCLOAK_RS_CHECK_SCOPED` is set (the
            // whole read makes statements of its own, so it is opt-in, unlike PostgreSQL's single statement).
            #[cfg(debug_assertions)]
            let full = match std::env::var_os("KEYCLOAK_RS_CHECK_SCOPED") {
                Some(_) => Some(store.load(&MODEL_TABLES).await?),
                None => None,
            };
            if !install_physical(&tables, &order, ids, keep) {
                // A realm in the table that the model does not serve yet (created without a reload): build them all.
                let tables = store.load(&MODEL_TABLES).await?;
                install_some(
                    &tables,
                    ids,
                    master,
                    patch::Keep::NOTHING,
                    RealmOrder::Physical,
                );
            }
            #[cfg(debug_assertions)]
            if let Some(full) = full {
                check_scoped_build(&tables, &full);
            }
        }
        crate::store::Backend::Database(crate::store::Database::Oracle(store)) => {
            // Only the touched realms' rows, as SQL Server's; the realm list keeps the order of
            // `select realm.id from RealmEntity realm`, which the database answers (`Store::load_realms`).
            let _model = MODEL_LOCK.lock().await;
            let (order, tables) = store.load_realms(ids, master).await?;
            #[cfg(debug_assertions)]
            let full = match std::env::var_os("KEYCLOAK_RS_CHECK_SCOPED") {
                Some(_) => Some(store.load(&MODEL_TABLES).await?),
                None => None,
            };
            if !install_physical(&tables, &order, ids, keep) {
                // A realm in the table that the model does not serve yet (created without a reload): build them all.
                let tables = store.load(&MODEL_TABLES).await?;
                install_some(
                    &tables,
                    ids,
                    master,
                    patch::Keep::NOTHING,
                    RealmOrder::Physical,
                );
            }
            #[cfg(debug_assertions)]
            if let Some(full) = full {
                check_scoped_build(&tables, &full);
            }
        }
    }
    Ok(())
}

/// [`install_some`] on PostgreSQL from the rows of the realms to rebuild only (`tables`) and every realm's id in
/// physical order (`order`): the rebuilt realms replace their models, the others keep theirs, all placed in `order`.
/// `false` (nothing installed) when a realm in `order` has no model yet.
fn install_physical(tables: &Tables, order: &[String], ids: &[&str], keep: patch::Keep) -> bool {
    // Built before the write lock is taken: building may read the model (`realm`, `realms`).
    let mut built: HashMap<String, Arc<Realm>> = tables
        .rows("realm")
        .iter()
        .filter_map(|r| {
            Realm::from_tables_keeping(tables, r.str("name"), kept_parts(r.str("id"), ids, keep))
        })
        .map(|r| (r.id.clone(), Arc::new(r)))
        .collect();
    let mut store = STORE.write().unwrap();
    let mut old: HashMap<&str, &Arc<Realm>> =
        store.list.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut realms = Vec::with_capacity(order.len());
    let mut rebuilt = Vec::with_capacity(built.len());
    for id in order {
        match built.remove(id) {
            Some(r) => {
                old.remove(id.as_str());
                rebuilt.push(r.clone());
                realms.push(r);
            }
            None => match old.remove(id.as_str()) {
                Some(r) => realms.push(r.clone()),
                None => return false,
            },
        }
    }
    let gone: Vec<String> = old.into_keys().map(str::to_owned).collect();
    // Only the realms that changed touch the maps.
    for id in &gone {
        store.take(id);
    }
    for r in &rebuilt {
        store.put(r);
    }
    store.list = realms;
    store.check();
    true
}

/// Debug builds: every row a realm's build reads from the scoped rows ([`crate::storage::postgres::model::load_realms`])
/// equals what it reads from the whole tables, so the PostgreSQL suites check the scoped load's predicates.
#[cfg(debug_assertions)]
fn check_scoped_build(scoped: &Tables, full: &Tables) {
    for r in scoped.rows("realm") {
        let name = r.str("name");
        let from_full = trace_build(full, name);
        let from_scoped = trace_build(scoped, name);
        assert!(
            from_full == from_scoped,
            "realm {name}: the scoped load misses rows the build reads: {:?}",
            from_full
                .iter()
                .zip(&from_scoped)
                .find(|(a, b)| a != b)
                .map(|(a, _)| &a.0)
        );
    }
}

#[cfg(debug_assertions)]
type Trace = Vec<((String, String, String), Vec<Vec<Value>>)>;

#[cfg(debug_assertions)]
thread_local! {
    /// The `rows_where` answers a [`trace_build`] on this thread has seen so far.
    static TRACE: std::cell::RefCell<Option<Trace>> = const { std::cell::RefCell::new(None) };
}

#[cfg(debug_assertions)]
fn trace_build(tables: &Tables, name: &str) -> Trace {
    TRACE.with(|t| *t.borrow_mut() = Some(Vec::new()));
    let _ = Realm::from_tables(tables, name);
    let mut trace = TRACE.with(|t| t.borrow_mut().take()).unwrap_or_default();
    // Builds walk some owners from a `HashSet`, whose order differs between two builds: compare the answers as a set.
    trace.sort_by(|a, b| a.0.cmp(&b.0));
    trace.dedup();
    trace
}

/// The parts `keep` names of the realm `id`'s current model, when it is one of `ids`.
fn kept_parts(id: &str, ids: &[&str], keep: patch::Keep) -> Option<patch::Kept> {
    if keep == patch::Keep::NOTHING || !ids.contains(&id) {
        return None;
    }
    realm_by_id(id).map(|r| patch::Kept::of(&r, keep))
}

/// [`install`] for the realms `ids` (and master with `master`) only; the others keep their model unless missing from it.
fn install_some(tables: &Tables, ids: &[&str], master: bool, keep: patch::Keep, order: RealmOrder) {
    if order == RealmOrder::ById && install_in_place(tables, ids, master, keep) {
        return;
    }
    // Built before the write lock is taken: building may read the model (`realm`, `realms`).
    let mut old: HashMap<String, Arc<Realm>> =
        realms().into_iter().map(|r| (r.id.clone(), r)).collect();
    let mut realms: Vec<Arc<Realm>> = tables
        .rows("realm")
        .iter()
        .filter_map(|row| {
            let (id, name) = (row.str("id"), row.str("name"));
            let rebuild = (master && name == "master") || ids.contains(&id);
            match old.remove(id) {
                Some(kept) if !rebuild && kept.name == name => Some(kept),
                _ => Realm::from_tables(tables, name).map(|mut built| {
                    if order == RealmOrder::ById {
                        built
                            .rows
                            .smtp
                            .sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
                    }
                    Arc::new(built)
                }),
            }
        })
        .collect();
    if order == RealmOrder::ById {
        realms.sort_by(|a, b| a.id.encode_utf16().cmp(b.id.encode_utf16()));
    }
    STORE.write().unwrap().set(realms);
}

/// [`install_some`]'s common case, in O(the rebuilt realms): each realm to rebuild takes its old
/// model's place in the id-ordered list, a new one is inserted where its id sorts and a removed one drops out, each found
/// by binary search; the name and id maps change for those realms only. `false` (nothing installed) when the list would
/// then not hold one realm per realm row (a realm created or removed without a reload); the caller then rebuilds it.
fn install_in_place(tables: &Tables, ids: &[&str], master: bool, keep: patch::Keep) -> bool {
    let mut targets: Vec<&str> = Vec::new();
    let master_row = tables.rows_where("realm", "name", "master");
    let master_id = master_row.first().map(|r| r.str("id"));
    for id in ids.iter().copied().chain(master_id.filter(|_| master)) {
        if !targets.contains(&id) {
            targets.push(id);
        }
    }
    // Built before the write lock is taken: building may read the model (`realm`, `realms`). `None`: the row is gone.
    let mut built: Vec<(&str, Option<Arc<Realm>>)> = Vec::with_capacity(targets.len());
    for id in targets {
        let Some(row) = tables.rows_where("realm", "id", id).into_iter().next() else {
            built.push((id, None));
            continue;
        };
        let kept = kept_parts(id, ids, keep);
        let Some(mut realm) = Realm::from_tables_keeping(tables, row.str("name"), kept) else {
            return false;
        };
        realm
            .rows
            .smtp
            .sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
        built.push((id, Some(Arc::new(realm))));
    }
    let realm_rows = tables.table("realm").map_or(0, |t| t.rows.len());
    let mut store = STORE.write().unwrap();
    let find = |list: &[Arc<Realm>], id: &str| {
        list.binary_search_by(|r| r.id.encode_utf16().cmp(id.encode_utf16()))
    };
    let mut len = store.list.len();
    for (id, realm) in &built {
        match (find(&store.list, id), realm) {
            (Err(_), Some(_)) => len += 1,
            (Ok(_), None) => len -= 1,
            _ => {}
        }
    }
    if len != realm_rows {
        return false;
    }
    for (id, realm) in built {
        match (find(&store.list, id), realm) {
            (Ok(i), Some(realm)) => {
                store.put(&realm);
                store.list[i] = realm;
            }
            (Err(i), Some(realm)) => {
                store.put(&realm);
                store.list.insert(i, realm);
            }
            (Ok(i), None) => {
                store.take(id);
                store.list.remove(i);
            }
            (Err(_), None) => {}
        }
    }
    store.check();
    true
}

fn services_info(message: &str) {
    logging::info("org.keycloak.services", "main", message);
}

/// `ApplianceBootstrap.createMasterRealm` sets the session's realm to master: the main thread's MDC keeps
/// `kc.realmName=master` from then on, so the started lines carry it.
fn master_realm_mdc() {
    logging::mdc_put("main", "realmName", "master");
}

fn rsa_sizes(config: &Config) -> HashMap<String, usize> {
    ["rsa-generated", "rsa-enc-generated"]
        .iter()
        .map(|p| (p.to_string(), seed::rsa_key_size(config, p)))
        .collect()
}

/// A new install with a startup import: the temporary admin is created once the import ran
/// (`KeycloakApplication.bootstrap`: `runImport()`, then `createTemporaryAdmin`); see [`admin_after_import`].
static ADMIN_AFTER_IMPORT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// A new install with a startup import (whether or not it brings master): the temporary admin left for after the
/// import.
fn admin_after_the_import() {
    ADMIN_AFTER_IMPORT.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Whether the bootstrap left the temporary admin for after the startup import, so it is still to be created in the
/// (created or imported) master realm (once).
pub fn admin_after_import() -> bool {
    ADMIN_AFTER_IMPORT.swap(false, std::sync::atomic::Ordering::SeqCst)
}

/// A new install's boot transaction on PostgreSQL holds the `KEYCLOAK_BOOT` lock until [`end_new_install`] ends it, as
/// upstream's bootstrap runs inside `dbLock.waitForLock(KEYCLOAK_BOOT)` (KeycloakApplication.java:83-91): another node
/// waits instead of finding no admin realm and creating its own.
static BOOT_LOCK: std::sync::Mutex<Option<crate::storage::postgres::DbLock>> =
    std::sync::Mutex::new(None);

/// The same on MariaDB/MySQL: the `KEYCLOAK_BOOT` row lock on a connection of its own.
static BOOT_LOCK_MYSQL: std::sync::Mutex<Option<crate::storage::mysql::init::Lock>> =
    std::sync::Mutex::new(None);

/// The same on SQL Server.
static BOOT_LOCK_MSSQL: std::sync::Mutex<Option<crate::storage::mssql::init::Lock>> =
    std::sync::Mutex::new(None);

/// The same on Oracle.
static BOOT_LOCK_ORACLE: std::sync::Mutex<Option<crate::storage::oracle::init::Lock>> =
    std::sync::Mutex::new(None);

/// `KeycloakApplication.bootstrap` on a new install runs `createMasterRealm`, the startup import and
/// `createTemporaryAdmin` in one transaction (KeycloakApplication.java:139-152), so an exception in any of them (an
/// import failure, the temporary admin's abort) leaves the database as it was: the next start is a new install again.
/// This ends that transaction once the startup import and the temporary admin ran (`ok`) or failed.
///
/// The boot transaction `bootstrap_h2` / `bootstrap_postgres` opened is committed, or rolled back and the read model
/// reloaded from the store. Nothing on dev-mem or when no boot transaction is open (an install that already had its
/// admin realm, or a new install without a startup import, whose master realm insert was the whole transaction).
pub async fn end_new_install(ok: bool) -> Result<(), String> {
    if let Some(mirror) = crate::storage::mirror::installed() {
        if ok {
            return mirror.commit_boot().await;
        }
        let _order = mirror.order().lock().await;
        mirror.roll_back_boot().await?;
        let tables = mirror.load_all().await?;
        if let crate::store::Backend::Memory(memory) = crate::store::backend() {
            let mut memory = memory.lock().unwrap_or_else(|e| e.into_inner());
            *memory = tables.clone();
            index::clear();
        }
        install(&tables, RealmOrder::ById);
        return Ok(());
    }
    let backend = crate::store::backend();
    let lock = BOOT_LOCK.lock().unwrap_or_else(|e| e.into_inner()).take();
    let lock_mysql = BOOT_LOCK_MYSQL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let lock_mssql = BOOT_LOCK_MSSQL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let lock_oracle = BOOT_LOCK_ORACLE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let ended = if ok {
        backend.commit_boot().await
    } else {
        match backend.roll_back_boot().await {
            Ok(()) => reload().await,
            Err(e) => Err(e),
        }
    };
    if let Some(lock) = lock {
        lock.release().await.map_err(|f| f.0.join("\n"))?;
    }
    if let Some(lock) = lock_mysql {
        lock.release().await.map_err(|f| f.0.join("\n"))?;
    }
    if let Some(lock) = lock_mssql {
        lock.release().await.map_err(|f| f.0.join("\n"))?;
    }
    if let Some(lock) = lock_oracle {
        lock.release_async().await.map_err(|f| f.0.join("\n"))?;
    }
    ended
}

/// What `createMasterRealm` writes beside the master realm: the temporary admin from the configuration, unless a
/// startup import is to run, in which case `createTemporaryAdmin` follows `runImport()` (KeycloakApplication.java:
/// 144-150) and the rows and their KC-SERVICES0077/0078 lines come after the import's ([`admin_after_import`]).
fn bootstrap_with_master(config: &Config) -> seed::Bootstrap {
    if crate::exportimport::startup_import_pending() {
        admin_after_the_import();
        seed::Bootstrap::default()
    } else {
        seed::Bootstrap::from_config(config)
    }
}

/// The provider factories' `init` / `postInit` steps every store runs before its master realm.
fn init_services(config: &Config) {
    // The schema job's session started the container first and reported a failure.
    let _ = start_cache_container(config);
    template::set_rsa_sizes(rsa_sizes(config));
    keys::init_vault(config);
    features::init(config);
    crate::theme::init(config);
    // `PostMigrationEvent` for workflows: options read, timers started once a runtime is there.
    crate::workflows::init(config);
    crate::admin::serverinfo::init(config);
    crate::user_profile::init(config);
    crate::admin::groups::init(config);
    crate::admin::clients::init(config);
    crate::oidc::init_cors(config);
    // `OIDCLoginProtocolFactory.init`: the authorization request parser's provider config.
    crate::oidc::authorize::init(config);
}

/// The embedded cache container's start (`DefaultInfinispanConnectionProviderFactory.lazyInit`), once per process, on
/// the first session that needs it: the schema job's (`storage::cluster_health_init` is called there), or
/// `init_services` for a store that never runs one. `CacheConfigurator` writes the session caches' reaper WARNs, then the Node name record follows, and the cluster health check after it (oracle order, the goldens of
/// `scheduled_periods`, `dist_logging_levels`, `dist_logging_requests`).
///
/// A clustered start whose JGroups stack cannot make a channel fails here, after its deprecated-stack WARN and before
/// any other record of the container: every caller gets the same causes for `ExecutionExceptionHandler`.
pub(crate) fn start_cache_container(config: &Config) -> Result<(), Vec<String>> {
    static STARTED: std::sync::OnceLock<Result<(), Vec<String>>> = std::sync::OnceLock::new();
    STARTED
        .get_or_init(|| {
            // The cache config file, `CacheConfigurator.configureLocalCaches` and `JGroupsConfigurator.configureJGroups`
            // run while the configuration is parsed, before the session caches.
            crate::config::caches::configure_container(config)?;
            crate::config::caches::session_expiration_reaper(config);
            // Infinispan validates the cache configurations when the container is built.
            crate::config::caches::validate_memory(config)?;
            log_infinispan_node_name(config);
            Ok(())
        })
        .clone()
}

/// `NodeInfo.of` as `DefaultInfinispanConnectionProviderFactory.lazyInit` prints it, once per process when the first
/// session starts the embedded cache container (`LoggingDistTest.java:202`, `:221`). Without a transport
/// (`cache=local`) the node name is `node_` and a random number below 1000000; clustered (`cache=ispn`) it is
/// JGroups' own, `<host name>-<random number>`. The site name is null: keyclaw reads no site option yet, and a
/// configured node name (`jboss.node.name`) is not read either (M7).
fn log_infinispan_node_name(config: &Config) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let clustered = crate::config::caches::clustered(config);
        logging::info(
            "org.keycloak.connections.infinispan.DefaultInfinispanConnectionProviderFactory",
            "main",
            &infinispan_node_info(clustered, &local_host_name()),
        );
    });
}

/// The record's text: `NodeInfo.printInfo`.
fn infinispan_node_info(clustered: bool, host: &str) -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let name = if clustered {
        format!("{host}-{}", rng.gen_range(1..=65535))
    } else {
        format!("node_{}", rng.gen_range(0..1_000_000))
    };
    format!("Node name: {name}, Site name: null")
}

/// `InetAddress.getLocalHost().getHostName()` as far as the container's environment tells it.
fn local_host_name() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

/// `KeycloakApplication.bootstrap` for the store without persistence (dev-mem): a fresh master realm in memory on
/// every start.
pub fn bootstrap_in_memory(config: &Config) -> Result<(), String> {
    init_services(config);
    // `KeycloakApplication.bootstrap`: the startup import's `ExportImportManager` is constructed before the master
    // realm is looked for and created; when that throws, the boot transaction ends with no master realm.
    crate::exportimport::construct_startup_import();
    if crate::exportimport::startup_import_failed() {
        return Ok(());
    }
    // Always a new install: `isImportMasterIncluded` decides whether `createMasterRealm` runs.
    let import_master = crate::exportimport::startup_import_includes_master();
    if crate::exportimport::startup_import_failed() {
        return Ok(());
    }
    let tables = if import_master {
        admin_after_the_import();
        seed::empty_tables()
    } else {
        services_info("KC-SERVICES0050: Initializing master realm");
        features::log_global_client_types_loaded();
        master_realm_mdc();
        let bootstrap = bootstrap_with_master(config);
        let tables = seed::master_realm_with(&bootstrap, &rsa_sizes(config))?;
        seed::log_realm_defaults_created(&tables);
        bootstrap.log_created();
        tables
    };
    install(&tables, RealmOrder::ById);
    crate::store::install(crate::store::Backend::Memory(std::sync::Mutex::new(tables)));
    // `PostMigrationEvent` follows the startup job's commit (`storage::application_bootstrap`).
    Ok(())
}

/// `KeycloakApplication.startup` on the dev-file store: the master realm and the temporary admin created in
/// one transaction when no realm named `master` exists; then the whole database loaded into the in-memory read model,
/// which serves from then on while every write is committed to the file first (`store.rs`).
pub async fn bootstrap_h2(
    config: &Config,
    store: crate::storage::h2::Store,
) -> Result<(), crate::storage::postgres::Failure> {
    use crate::storage::postgres::Failure;
    init_services(config);
    // `KeycloakApplication.bootstrap`: the startup import's `ExportImportManager` is constructed before the master
    // realm is looked for and created; when that throws, the boot transaction ends with no master realm.
    crate::exportimport::construct_startup_import();
    if crate::exportimport::startup_import_failed() {
        return Ok(());
    }
    let sql = |e: String| Failure(vec!["Failed to update database.".into(), e]);
    let exists = store
        .call_blocking(|s| s.realm_exists(seed::ADMIN_REALM))
        .and_then(|r| r)
        .map_err(sql)?;
    // `ApplianceBootstrap.isNewInstall` on an existing database, `createMasterRealm` on a fresh one: the first
    // client model built, so the `client-types` feature's line.
    if exists {
        features::log_global_client_types_loaded();
    }
    // A new install whose startup import brings the admin realm skips `createMasterRealm` (`isImportMasterIncluded`).
    let import_master = !exists && crate::exportimport::startup_import_includes_master();
    if crate::exportimport::startup_import_failed() {
        return Ok(());
    }
    if import_master {
        admin_after_the_import();
    }
    // A new install with a startup import: `createMasterRealm`, the import and `createTemporaryAdmin` share one
    // transaction, which `end_new_install` ends once the import ran. Without an import the master realm's insert (the
    // temporary admin among its rows) is the whole boot transaction. A process that ends before either commit leaves
    // the database as it was.
    if !exists && crate::exportimport::startup_import_pending() {
        store.begin_boot().map_err(sql)?;
    }
    if !exists && !import_master {
        services_info("KC-SERVICES0050: Initializing master realm");
        features::log_global_client_types_loaded();
        master_realm_mdc();
        let bootstrap = bootstrap_with_master(config);
        let tables = seed::master_realm_with(&bootstrap, &rsa_sizes(config))
            .map_err(|m| Failure(vec![m]))?;
        seed::log_realm_defaults_created(&tables);
        store
            .call_blocking(move |s| s.transaction(|s| s.insert_rows(&tables)))
            .and_then(|r| r)
            .map_err(sql)?;
        bootstrap.log_created();
    }
    let (tables, defaults) = store
        .call_blocking(|s| Ok((s.load_all()?, s.column_defaults()?)))
        .and_then(|r| r)
        .map_err(sql)?;
    // A column an insert leaves out holds the schema's `DEFAULT` in the file; the in-memory copy takes the same value.
    crate::store::install_defaults(defaults);
    install(&tables, RealmOrder::ById);
    crate::store::install(crate::store::Backend::Memory(std::sync::Mutex::new(tables)));
    crate::storage::h2::install(store);
    // `PostMigrationEvent` follows the startup job's commit (`storage::application_bootstrap`).
    Ok(())
}

/// `KeycloakApplication.startup` on MariaDB/MySQL: the database becomes the store; the master realm
/// and the temporary admin are created in one transaction when no realm named `master` exists; then the realm models are
/// built from the model tables, as on PostgreSQL.
pub(crate) async fn bootstrap_mysql(
    config: &Config,
    store: crate::storage::mysql::store::Store,
) -> Result<(), crate::storage::postgres::Failure> {
    use crate::storage::postgres::Failure;
    init_services(config);
    // `KeycloakApplication.startup` runs the bootstrap under `dbLock.waitForLock(KEYCLOAK_BOOT)`: a node that starts
    // while another one creates the master realm waits, then finds it. A `?` below drops the lock, which closes its
    // connection and so releases the row.
    let lock = store.boot_lock().await?;
    crate::exportimport::construct_startup_import();
    if crate::exportimport::startup_import_failed() {
        lock.release().await?;
        return Ok(());
    }
    let sql = |e: String| Failure(vec!["Failed to update database.".into(), e]);
    let exists = store.realm_exists(seed::ADMIN_REALM).await.map_err(sql)?;
    if exists {
        features::log_global_client_types_loaded();
    }
    let import_master = !exists && crate::exportimport::startup_import_includes_master();
    if crate::exportimport::startup_import_failed() {
        lock.release().await?;
        return Ok(());
    }
    if import_master {
        admin_after_the_import();
    }
    crate::store::install(crate::store::Backend::Database(
        crate::store::Database::MySql(store),
    ));
    let backend = crate::store::backend();
    // As on PostgreSQL: with a startup import, `end_new_install` ends the boot transaction once the import ran.
    let boot = !exists && crate::exportimport::startup_import_pending();
    if boot {
        backend.begin_boot().await.map_err(sql)?;
    }
    if !exists && !import_master {
        services_info("KC-SERVICES0050: Initializing master realm");
        features::log_global_client_types_loaded();
        master_realm_mdc();
        let bootstrap = bootstrap_with_master(config);
        let tables = seed::master_realm_with(&bootstrap, &rsa_sizes(config))
            .map_err(|m| Failure(vec![m]))?;
        seed::log_realm_defaults_created(&tables);
        backend.insert_tables(&tables, &[]).await.map_err(sql)?;
        bootstrap.log_created();
    }
    if boot {
        *BOOT_LOCK_MYSQL.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock);
    } else {
        lock.release().await?;
    }
    let crate::store::Backend::Database(crate::store::Database::MySql(store)) = backend else {
        unreachable!("the MariaDB/MySQL store was installed above");
    };
    let tables = store.load(&MODEL_TABLES).await.map_err(sql)?;
    install(&tables, RealmOrder::Physical);
    crate::store::model_installed();
    Ok(())
}

/// `KeycloakApplication.startup` on SQL Server, as [`bootstrap_mysql`]: the database becomes the store; the
/// master realm and the temporary admin are created in one transaction when no realm named `master` exists; then the
/// realm models are built from the model tables. Under the `KEYCLOAK_BOOT` lock.
pub(crate) async fn bootstrap_mssql(
    config: &Config,
    store: crate::storage::mssql::store::Store,
) -> Result<(), crate::storage::postgres::Failure> {
    use crate::storage::postgres::Failure;
    init_services(config);
    // As on MariaDB/MySQL: a node that starts while another one creates the master realm waits, then finds it.
    let lock = store.boot_lock().await?;
    crate::exportimport::construct_startup_import();
    if crate::exportimport::startup_import_failed() {
        lock.release().await?;
        return Ok(());
    }
    let sql = |e: String| Failure(vec!["Failed to update database.".into(), e]);
    let exists = store.realm_exists(seed::ADMIN_REALM).await.map_err(sql)?;
    if exists {
        features::log_global_client_types_loaded();
    }
    let import_master = !exists && crate::exportimport::startup_import_includes_master();
    if crate::exportimport::startup_import_failed() {
        lock.release().await?;
        return Ok(());
    }
    if import_master {
        admin_after_the_import();
    }
    crate::store::install(crate::store::Backend::Database(
        crate::store::Database::MsSql(store),
    ));
    let backend = crate::store::backend();
    let boot = !exists && crate::exportimport::startup_import_pending();
    if boot {
        backend.begin_boot().await.map_err(sql)?;
    }
    if !exists && !import_master {
        services_info("KC-SERVICES0050: Initializing master realm");
        features::log_global_client_types_loaded();
        master_realm_mdc();
        let bootstrap = bootstrap_with_master(config);
        let tables = seed::master_realm_with(&bootstrap, &rsa_sizes(config))
            .map_err(|m| Failure(vec![m]))?;
        seed::log_realm_defaults_created(&tables);
        backend.insert_tables(&tables, &[]).await.map_err(sql)?;
        bootstrap.log_created();
    }
    if boot {
        *BOOT_LOCK_MSSQL.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock);
    } else {
        lock.release().await?;
    }
    let crate::store::Backend::Database(crate::store::Database::MsSql(store)) = backend else {
        unreachable!("the SQL Server store was installed above");
    };
    let tables = store.load(&MODEL_TABLES).await.map_err(sql)?;
    install(&tables, RealmOrder::Physical);
    crate::store::model_installed();
    Ok(())
}

/// `KeycloakApplication.startup` on Oracle, as [`bootstrap_mysql`]: the database becomes the store; the
/// master realm and the temporary admin are created in one transaction when no realm named `master` exists; then the
/// realm models are built from the model tables. Under the `KEYCLOAK_BOOT` lock.
pub(crate) async fn bootstrap_oracle(
    config: &Config,
    store: crate::storage::oracle::store::Store,
) -> Result<(), crate::storage::postgres::Failure> {
    use crate::storage::postgres::Failure;
    init_services(config);
    // As on the other vendors: a node that starts while another one creates the master realm waits, then finds it.
    let lock = store.boot_lock().await?;
    crate::exportimport::construct_startup_import();
    if crate::exportimport::startup_import_failed() {
        lock.release_async().await?;
        return Ok(());
    }
    let sql = |e: String| Failure(vec!["Failed to update database.".into(), e]);
    let exists = store.realm_exists(seed::ADMIN_REALM).await.map_err(sql)?;
    if exists {
        features::log_global_client_types_loaded();
    }
    let import_master = !exists && crate::exportimport::startup_import_includes_master();
    if crate::exportimport::startup_import_failed() {
        lock.release_async().await?;
        return Ok(());
    }
    if import_master {
        admin_after_the_import();
    }
    crate::store::install(crate::store::Backend::Database(
        crate::store::Database::Oracle(store),
    ));
    let backend = crate::store::backend();
    let boot = !exists && crate::exportimport::startup_import_pending();
    if boot {
        backend.begin_boot().await.map_err(sql)?;
    }
    if !exists && !import_master {
        services_info("KC-SERVICES0050: Initializing master realm");
        features::log_global_client_types_loaded();
        master_realm_mdc();
        let bootstrap = bootstrap_with_master(config);
        let tables = seed::master_realm_with(&bootstrap, &rsa_sizes(config))
            .map_err(|m| Failure(vec![m]))?;
        seed::log_realm_defaults_created(&tables);
        backend.insert_tables(&tables, &[]).await.map_err(sql)?;
        bootstrap.log_created();
    }
    if boot {
        *BOOT_LOCK_ORACLE.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock);
    } else {
        lock.release_async().await?;
    }
    let crate::store::Backend::Database(crate::store::Database::Oracle(store)) = backend else {
        unreachable!("the SQL Server store was installed above");
    };
    let tables = store.load(&MODEL_TABLES).await.map_err(sql)?;
    install(&tables, RealmOrder::Physical);
    crate::store::model_installed();
    Ok(())
}

/// The tables the read model loads.
pub(crate) const MODEL_TABLES: [&str; 32] = [
    "realm",
    "realm_attribute",
    "component",
    "component_config",
    "client_scope",
    "client_scope_attributes",
    "client",
    "client_attributes",
    "client_auth_flow_bindings",
    "web_origins",
    "redirect_uris",
    "client_scope_client",
    "protocol_mapper",
    "protocol_mapper_config",
    "keycloak_role",
    "composite_role",
    "scope_mapping",
    "client_scope_role_mapping",
    "required_action_provider",
    "authentication_flow",
    "authentication_execution",
    "realm_events_listeners",
    "realm_enabled_event_types",
    "realm_required_credential",
    "realm_smtp_config",
    "realm_supported_locales",
    "realm_default_groups",
    "keycloak_group",
    "identity_provider",
    "identity_provider_config",
    "identity_provider_mapper",
    "idp_mapper_config",
];

async fn load(client: &Client, q: &str, schema: &str) -> Result<Tables, tokio_postgres::Error> {
    crate::storage::postgres::model::load(client, q, schema).await
}

/// `KeycloakApplication.startup` on PostgreSQL: under the `KEYCLOAK_BOOT` lock, create the master realm and the
/// temporary admin in one transaction when no realm named `master` exists (with a startup import pending, the boot
/// transaction [`end_new_install`] ends, holding the lock until then); then load the read model.
pub async fn bootstrap_postgres(
    config: &Config,
    ds: &crate::storage::postgres::url::Datasource,
) -> Result<(), crate::storage::postgres::Failure> {
    init_services(config);
    use crate::storage::postgres::{DbLock, Failure, KEYCLOAK_BOOT_LOCK};
    let sql = |e: tokio_postgres::Error| Failure::sql(&e);
    let q = &ds.qualifier();
    // On a database that needed no `migrateModel` the startup job's session is the first to start the cache container.
    crate::storage::postgres::pool::cache_container_start(crate::storage::postgres::clustered(
        config,
    ))
    .await
    .map_err(|e| crate::storage::postgres::acquisition_failure(&e))?;
    let lock = DbLock::acquire(ds, KEYCLOAK_BOOT_LOCK).await?;
    // The session's connection, from the pool as every other: the master realm's lookup, then the store's.
    let client = crate::storage::postgres::connect(ds).await?;
    // `KeycloakApplication.bootstrap`: the startup import's `ExportImportManager` is constructed before the master
    // realm is looked for and created; when that throws, the boot transaction ends with no master realm.
    crate::exportimport::construct_startup_import();
    if crate::exportimport::startup_import_failed() {
        lock.release().await?;
        return Ok(());
    }
    let exists = !client
        .query(
            &format!("SELECT ID FROM {q}REALM WHERE NAME = $1"),
            &[&seed::ADMIN_REALM],
        )
        .await
        .map_err(sql)?
        .is_empty();
    // `ApplianceBootstrap.isNewInstall` on an existing database, `createMasterRealm` on a fresh one: the first
    // client model built, so the `client-types` feature's line.
    if exists {
        features::log_global_client_types_loaded();
    }
    // A new install whose startup import brings the admin realm skips `createMasterRealm` (`isImportMasterIncluded`).
    let import_master = !exists && crate::exportimport::startup_import_includes_master();
    if crate::exportimport::startup_import_failed() {
        lock.release().await?;
        return Ok(());
    }
    if import_master {
        admin_after_the_import();
    }
    // The store serves the bootstrap's writes from here on, on the session's connection given back to the pool (a boot
    // transaction, below, holds one until it ends).
    drop(client);
    crate::store::install(crate::store::Backend::Database(
        crate::store::Database::Postgres(crate::store::Postgres::new(
            q.clone(),
            ds.schema.clone().unwrap_or_default(),
        )),
    ));
    let store = crate::store::backend();
    let failure = |e: String| Failure(vec!["Failed to update database.".into(), e]);
    // A new install with a startup import: `createMasterRealm`, the import and `createTemporaryAdmin` share one
    // transaction, which `end_new_install` ends once the import ran, still under the `KEYCLOAK_BOOT` lock. Without an
    // import the master realm's insert (the temporary admin among its rows) is the whole boot transaction. A process
    // that ends before either commit leaves the database as it was.
    let boot = !exists && crate::exportimport::startup_import_pending();
    if boot {
        store.begin_boot().await.map_err(failure)?;
    }
    if !exists && !import_master {
        services_info("KC-SERVICES0050: Initializing master realm");
        features::log_global_client_types_loaded();
        master_realm_mdc();
        let bootstrap = bootstrap_with_master(config);
        let tables = seed::master_realm_with(&bootstrap, &rsa_sizes(config))
            .map_err(|m| Failure(vec![m]))?;
        store.insert_tables_postgres(&tables).await?;
        seed::log_realm_defaults_created(&tables);
        bootstrap.log_created();
    }
    if boot {
        *BOOT_LOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(lock);
    } else {
        lock.release().await?;
    }
    let tables = {
        let Some(pg) = store.postgres() else {
            unreachable!("the PostgreSQL store was installed above");
        };
        let client = pg.client.lock().await;
        let client = client.client().map_err(|e| Failure(vec![e]))?;
        load(client, q, ds.schema.as_deref().unwrap_or_default())
            .await
            .map_err(sql)?
    };
    install(&tables, RealmOrder::Physical);
    // `PostMigrationEvent` follows the startup job's commit (`storage::application_bootstrap`).
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn infinispan_node_info_names_a_local_or_a_jgroups_node() {
        let local = super::infinispan_node_info(false, "h1");
        assert!(
            regex::Regex::new(r"^Node name: node_\d{1,6}, Site name: null$")
                .unwrap()
                .is_match(&local),
            "{local}"
        );
        let clustered = super::infinispan_node_info(true, "h1");
        assert!(
            regex::Regex::new(r"^Node name: h1-\d{1,5}, Site name: null$")
                .unwrap()
                .is_match(&clustered),
            "{clustered}"
        );
    }

    use super::*;

    #[test]
    fn the_seeded_master_realm_serves_its_keys_in_keycloaks_order() {
        let tables = seed::master_realm(None, &HashMap::new()).unwrap();
        let realm = Realm::from_tables(&tables, "master").unwrap();
        assert_eq!(realm.keys.len(), 4);
        let rsa = realm.active_key("SIG", "RS256").unwrap();
        assert_eq!(rsa.kid.len(), 43);
        assert!(realm.active_key("SIG", "HS512").is_some());
        assert!(realm.active_key("ENC", "RSA-OAEP").is_some());
        assert!(realm.active_key("ENC", "AES").is_some());
        assert_eq!(realm.client_scopes.len(), 14);
    }
}
