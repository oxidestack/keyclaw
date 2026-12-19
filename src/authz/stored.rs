//! Reading a client's resource server rows from the store for an admin request, and the writes that remove them.

use crate::authz::RowExt;
use serde_json::{Value, json};

use crate::realm::{Table, Tables};
use crate::store::{self, Write};

async fn select(table: &'static str, key: Vec<(&'static str, Value)>) -> Result<Table, String> {
    let rows = store::backend().select(table, &key).await?;
    let mut t = rows.0;
    t.name = table.to_owned();
    Ok(Table {
        name: t.name,
        columns: t.columns,
        rows: t.rows,
    })
}

/// The rows of `table` whose `column` is one of `values`, as one table (empty with no values).
async fn select_in(
    table: &'static str,
    column: &'static str,
    values: &[String],
) -> Result<Table, String> {
    let mut out = Table {
        name: table.to_owned(),
        columns: Vec::new(),
        rows: Vec::new(),
    };
    for v in values {
        let t = select(table, vec![(column, json!(v))]).await?;
        if out.columns.is_empty() {
            out.columns = t.columns;
        }
        out.rows.extend(t.rows);
    }
    Ok(out)
}

fn column_values(t: &Table, column: &str) -> Vec<String> {
    let Some(i) = t.columns.iter().position(|c| c == column) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for r in &t.rows {
        if let Some(s) = r[i].as_str()
            && !out.iter().any(|o| o == s)
        {
            out.push(s.to_owned());
        }
    }
    out
}

/// The resource server rows of `client` (none when it has no resource server).
pub async fn resource_server_rows(client: &str) -> Result<Tables, String> {
    let server = select("resource_server", vec![("id", json!(client))]).await?;
    let by_server = || vec![("resource_server_id", json!(client))];
    let scopes = select("resource_server_scope", by_server()).await?;
    let resources = select("resource_server_resource", by_server()).await?;
    let policies = select("resource_server_policy", by_server()).await?;
    let tickets = select("resource_server_perm_ticket", by_server()).await?;
    let resource_ids = column_values(&resources, "id");
    let policy_ids = column_values(&policies, "id");
    let mut tables = vec![server, scopes, resources, policies, tickets];
    for (table, column, ids) in [
        ("resource_scope", "resource_id", &resource_ids),
        ("resource_uris", "resource_id", &resource_ids),
        ("resource_attribute", "resource_id", &resource_ids),
        ("policy_config", "policy_id", &policy_ids),
        ("resource_policy", "policy_id", &policy_ids),
        ("scope_policy", "policy_id", &policy_ids),
        ("associated_policy", "policy_id", &policy_ids),
    ] {
        tables.push(select_in(table, column, ids).await?);
    }
    Ok(Tables(tables))
}

/// The realm rows the resource server model resolves names with: roles, groups and users of the realm.
pub async fn lookup_rows(realm_id: &str) -> Result<Tables, String> {
    let by_realm = || vec![("realm_id", json!(realm_id))];
    Ok(Tables(vec![
        select("keycloak_role", by_realm()).await?,
        select("keycloak_group", by_realm()).await?,
        select("user_entity", by_realm()).await?,
    ]))
}

/// The rows an import of `client`'s authorization settings reads and writes outside a client's own staging: its
/// resource server rows, the realm's roles, groups and users ([`lookup_rows`]) and the realm's clients (what client
/// policies resolve `clientId`s with).
pub async fn import_rows(realm_id: &str, client: &str) -> Result<Tables, String> {
    let mut tables = lookup_rows(realm_id).await?;
    tables
        .0
        .push(select("client", vec![("realm_id", json!(realm_id))]).await?);
    merge(&mut tables, resource_server_rows(client).await?);
    Ok(tables)
}

/// Adds `extra`'s tables to `tables`, each replacing a table of the same name (the extra ones are supersets).
pub fn merge(tables: &mut Tables, extra: Tables) {
    for t in extra.0 {
        tables.0.retain(|x| x.name != t.name);
        tables.0.push(t);
    }
}

/// Whether `client` has a resource server (`ResourceServerStore.findByClient`).
pub async fn has_resource_server(client: &str) -> Result<bool, String> {
    Ok(!store::backend()
        .select("resource_server", &[("id", json!(client))])
        .await?
        .0
        .rows
        .is_empty())
}

/// The ids of every stored resource server (their clients' ids).
pub async fn resource_servers() -> Result<Vec<String>, String> {
    let rows = store::backend().select("resource_server", &[]).await?;
    Ok(rows.iter().map(|r| r.s("id").to_owned()).collect())
}

/// `ResourceServerStore.delete(client)` as writes, children first (the client-removed listener's part of a client's
/// removal).
pub async fn removal_writes(client: &str) -> Result<Vec<Write>, String> {
    let tables = resource_server_rows(client).await?;
    let ids = |table: &str| {
        tables
            .table(table)
            .map(|t| column_values(t, "id"))
            .unwrap_or_default()
    };
    let policies = ids("resource_server_policy");
    let resources = ids("resource_server_resource");
    let servers = ids("resource_server");
    let delete_in =
        |table: &'static str, column: &'static str, values: &[String]| Write::DeleteIn {
            table,
            column,
            values: values.to_vec(),
        };
    let mut writes = vec![
        delete_in("associated_policy", "policy_id", &policies),
        delete_in("associated_policy", "associated_policy_id", &policies),
        delete_in("policy_config", "policy_id", &policies),
        delete_in("resource_policy", "policy_id", &policies),
        delete_in("scope_policy", "policy_id", &policies),
        delete_in(
            "resource_server_perm_ticket",
            "resource_server_id",
            &servers,
        ),
        delete_in("resource_server_policy", "resource_server_id", &servers),
        delete_in("resource_attribute", "resource_id", &resources),
        delete_in("resource_uris", "resource_id", &resources),
        delete_in("resource_scope", "resource_id", &resources),
        delete_in("resource_server_resource", "resource_server_id", &servers),
        delete_in("resource_server_scope", "resource_server_id", &servers),
        delete_in("resource_server", "id", &servers),
    ];
    writes.retain(|w| !matches!(w, Write::DeleteIn { values, .. } if values.is_empty()));
    Ok(writes)
}

/// An object whose removal the authorization synchronizers follow (`AuthorizationStoreFactory`'s listeners).
#[derive(Debug, Clone, Copy)]
pub enum Removed<'a> {
    /// `UserRemovedEvent` (`UserManager.removeUser`; a client's service account removed with its client goes through
    /// `RealmCacheSession.removeClient` without one).
    User(&'a str),
    /// `GroupRemovedEvent`, once per group of a removed subtree.
    Group(&'a str),
    /// `RoleRemovedEvent`, also for each role of a removed client.
    Role(&'a str),
    /// `ClientRemovedEvent`; the client's own resource server goes with [`removal_writes`].
    Client(&'a str),
    /// `ClientScopeRemovedEvent` (`JpaRealmProvider.removeClientScope`): every `client-scope` policy of any resource
    /// server loses the scope, and one left with none is deleted (`ClientScopePolicyProviderFactory.postInit`).
    ClientScope(&'a str),
}

impl Removed<'_> {
    fn id(&self) -> &str {
        match self {
            Removed::User(id)
            | Removed::Group(id)
            | Removed::Role(id)
            | Removed::Client(id)
            | Removed::ClientScope(id) => id,
        }
    }
}

/// The synchronizers' writes for objects of `realm` removed in one transaction, in event order, over one staging per
/// resource server they touch (an [`ObjectRemovals`] given every object at once).
pub async fn object_removal_writes(
    realm: &crate::realm::Realm,
    objects: &[Removed<'_>],
) -> Result<Vec<Write>, String> {
    let mut removals = ObjectRemovals::new(realm);
    removals.remove(objects).await?;
    Ok(removals.finish())
}

/// The synchronizers of one transaction (`AuthorizationStoreFactory`'s listeners), fed the objects it removes in event
/// order, possibly over several calls (an admin partial import removes clients, roles, groups and users in turn). Each
/// resource server they touch is read once and staged once, so every later removal sees what the earlier ones did:
///
/// - every removed object: `AdminPermissionsSchema.removeResourceObject` on the admin permissions resource server
///   (when the realm has fine-grained admin permissions): its resource's permissions are deleted when it was their
///   only resource as they are now, unlinked otherwise;
/// - a user (`UserSynchronizer`): the permission tickets it owns or requested, and the resources it owns with
///   `removeUserResources` followed by the resource store's wrapper (`AuthorizationProvider`), whose policy lookup runs
///   on the rows as stored (`FlushModeType.COMMIT`): a permission on two resources loses the user's one in the
///   synchronizer and is deleted as the lone-resource permission it has become in the wrapper;
/// - a client (`ClientApplicationSynchronizer.removeFromClientPolicies`): every `client` policy of any other resource
///   server whose `clients` holds it is updated without it (`ClientPolicyProviderFactory.onUpdate`); a policy whose
///   only client it was stays, with `[]`.
///
/// User, group and role policies keep their stored config: their representations leave out missing objects.
pub struct ObjectRemovals {
    /// The realm's admin permissions resource server, when fine-grained admin permissions are on.
    admin_rs: Option<String>,
    /// The realm's permissions client resource server when fine-grained admin permissions v1 are on
    /// (`AdminPermissions.registerListener`: a removed role, client or group has its permissions disabled).
    v1_rs: Option<String>,
    /// Clients removed so far: their own resource servers go with [`removal_writes`], not here.
    removed_clients: Vec<String>,
    /// One staging per resource server touched, in the order first met.
    servers: Vec<(String, crate::realm::rows::Staging)>,
}

impl ObjectRemovals {
    pub fn new(realm: &crate::realm::Realm) -> ObjectRemovals {
        use super::admin_permissions::{CLIENT_ATTRIBUTE, ENABLED_ATTRIBUTE};
        let admin_rs = match realm.attribute(CLIENT_ATTRIBUTE) {
            Some(rs) if realm.attribute(ENABLED_ATTRIBUTE) == Some("true") => Some(rs.to_owned()),
            _ => None,
        };
        let v1_rs = if super::admin_permissions_v1::enabled() {
            super::admin_permissions_v1::permissions_client(realm)
        } else {
            None
        };
        ObjectRemovals {
            admin_rs,
            v1_rs,
            removed_clients: Vec::new(),
            servers: Vec::new(),
        }
    }

    /// Applies the synchronizers for `objects`, removed in this order after everything given before.
    pub async fn remove(&mut self, objects: &[Removed<'_>]) -> Result<(), String> {
        for o in objects {
            if let Removed::Client(id) = o
                && !self.removed_clients.iter().any(|c| c == id)
            {
                self.removed_clients.push((*id).to_owned());
            }
        }
        // The resource servers the objects touch, in the order first met.
        let mut wanted: Vec<String> = Vec::new();
        let removed_clients = &self.removed_clients;
        let add = |rs: &str, wanted: &mut Vec<String>| {
            if !rs.is_empty()
                && !removed_clients.iter().any(|c| c == rs)
                && !wanted.iter().any(|s| s == rs)
            {
                wanted.push(rs.to_owned());
            }
        };
        if let Some(rs) = &self.admin_rs {
            add(rs, &mut wanted);
        }
        if let Some(rs) = &self.v1_rs
            && objects.iter().any(|o| !matches!(o, Removed::User(_)))
        {
            add(rs, &mut wanted);
        }
        let backend = store::backend();
        for o in objects {
            match o {
                Removed::User(id) => {
                    for (table, column) in [
                        ("resource_server_resource", "owner"),
                        ("resource_server_perm_ticket", "owner"),
                        ("resource_server_perm_ticket", "requester"),
                    ] {
                        for r in backend.select(table, &[(column, json!(id))]).await?.iter() {
                            add(r.s("resource_server_id"), &mut wanted);
                        }
                    }
                }
                Removed::Client(id) => {
                    for p in policies_with("clients", id).await? {
                        add(&p, &mut wanted);
                    }
                }
                Removed::ClientScope(id) => {
                    for p in policies_with("clientScopes", id).await? {
                        add(&p, &mut wanted);
                    }
                }
                Removed::Group(_) | Removed::Role(_) => {}
            }
        }
        for rs in wanted {
            if !self.servers.iter().any(|(s, _)| *s == rs) {
                let st = crate::realm::rows::Staging::stored(resource_server_rows(&rs).await?);
                self.servers.push((rs.clone(), st));
            }
            let is_admin = self.admin_rs.as_deref() == Some(rs.as_str());
            let is_v1 = self.v1_rs.as_deref() == Some(rs.as_str());
            let Some((_, st)) = self.servers.iter_mut().find(|(s, _)| *s == rs) else {
                continue;
            };
            for o in objects {
                if is_admin && !matches!(o, Removed::ClientScope(_)) {
                    remove_resource_object(st, &rs, o.id());
                }
                if is_v1 {
                    use super::admin_permissions_v1::{Object, remove_object};
                    match o {
                        Removed::Role(id) => remove_object(st, &rs, Object::Role(id)),
                        Removed::Client(id) => remove_object(st, &rs, Object::Client(id)),
                        Removed::Group(id) => remove_object(st, &rs, Object::Group(id)),
                        Removed::User(_) | Removed::ClientScope(_) => {}
                    }
                }
                match o {
                    Removed::User(id) => remove_user(st, &rs, id, is_admin),
                    Removed::Client(id) => remove_from_client_policies(st, id),
                    Removed::ClientScope(id) => remove_from_client_scope_policies(st, &rs, id),
                    Removed::Group(_) | Removed::Role(_) => {}
                }
            }
        }
        Ok(())
    }

    /// The writes of every removal so far, per resource server in the order first met.
    pub fn finish(self) -> Vec<Write> {
        self.servers
            .into_iter()
            .filter(|(rs, _)| !self.removed_clients.contains(rs))
            .flat_map(|(_, st)| st.finish().1)
            .collect()
    }
}

/// The resource servers holding a policy whose `key` config (`clients`, `clientScopes`) mentions `id`
/// (`PolicyStore.find(null, …)` with the `CONFIG` filter, a `like '%id%'`).
async fn policies_with(key: &str, id: &str) -> Result<Vec<String>, String> {
    let backend = store::backend();
    let mut out = Vec::new();
    for c in backend
        .select("policy_config", &[("name", json!(key))])
        .await?
        .iter()
    {
        if !c.o("value").unwrap_or_default().contains(id) {
            continue;
        }
        for p in backend
            .select("resource_server_policy", &[("id", json!(c.s("policy_id")))])
            .await?
            .iter()
        {
            out.push(p.s("resource_server_id").to_owned());
        }
    }
    Ok(out)
}

/// `AdminPermissionsSchema.removeResourceObject`: the resource named after the object loses its permissions (deleted
/// when it was their only resource, unlinked otherwise) and goes (the wrapper keeps the admin permissions' policies).
fn remove_resource_object(st: &mut crate::realm::rows::Staging, rs: &str, object: &str) {
    let Some(resource) = st
        .find(
            "resource_server_resource",
            &[("resource_server_id", rs), ("name", object), ("owner", rs)],
        )
        .map(|r| r.s("id").to_owned())
    else {
        return;
    };
    let policies = policies_of(st, &resource);
    unlink_or_delete(st, rs, &resource, &policies);
    super::resource_server::delete_resource(st, rs, &resource, false);
}

/// `UserSynchronizer.removeFromUserPermissionTickets` and `removeUserResources` on one resource server.
fn remove_user(st: &mut crate::realm::rows::Staging, rs: &str, user: &str, is_admin: bool) {
    use super::resource_server::{delete_policy, delete_resource, remove_where};
    remove_where(st, "resource_server_perm_ticket", |r| {
        r.s("resource_server_id") == rs && (r.s("owner") == user || r.s("requester") == user)
    });
    let owned: Vec<String> = st
        .rows("resource_server_resource")
        .iter()
        .filter(|r| r.s("resource_server_id") == rs && r.s("owner") == user)
        .map(|r| r.s("id").to_owned())
        .collect();
    for resource in owned {
        // The policies on the resource as stored: both lookups see them, whatever the first one changed.
        let policies = policies_of(st, &resource);
        unlink_or_delete(st, rs, &resource, &policies);
        for p in &policies {
            if !st
                .rows("resource_server_policy")
                .iter()
                .any(|r| r.s("id") == p)
            {
                continue;
            }
            let count = st
                .rows("resource_policy")
                .iter()
                .filter(|r| r.s("policy_id") == p)
                .count();
            if count == 1 && !is_admin {
                delete_policy(st, rs, p);
            } else {
                remove_where(st, "resource_policy", |r| {
                    r.s("policy_id") == p && r.s("resource_id") == resource
                });
            }
        }
        delete_resource(st, rs, &resource, false);
    }
}

/// `ClientApplicationSynchronizer.removeFromClientPolicies` on one resource server: `client` policies (the `TYPE`
/// filter is a `like '%client%'`, the `clients` key keeps it to them) mentioning the client get the rest of their
/// clients.
fn remove_from_client_policies(st: &mut crate::realm::rows::Staging, client: &str) {
    let policies: Vec<String> = st
        .rows("resource_server_policy")
        .iter()
        .filter(|r| r.s("type").to_lowercase().contains("client"))
        .map(|r| r.s("id").to_owned())
        .collect();
    for p in policies {
        let config = super::resource_server::policy_config(st, &p);
        let Some((_, value)) = config
            .iter()
            .find(|(k, v)| k == "clients" && v.contains(client))
        else {
            continue;
        };
        let Ok(clients) = serde_json::from_str::<Vec<String>>(value) else {
            continue;
        };
        let rest: Vec<String> = clients.into_iter().filter(|c| c != client).collect();
        let value = serde_json::to_string(&rest).unwrap_or_else(|_| "[]".into());
        super::resource_server::put_config(st, &p, "clients", Some(&value));
    }
}

/// The ids of the policies linked to `resource`.
fn policies_of(st: &crate::realm::rows::Staging, resource: &str) -> Vec<String> {
    st.rows("resource_policy")
        .iter()
        .filter(|r| r.s("resource_id") == resource)
        .map(|r| r.s("policy_id").to_owned())
        .collect()
}

/// `findByResource(…).forEach(policy -> size == 1 ? delete : removeResource)`.
fn unlink_or_delete(
    st: &mut crate::realm::rows::Staging,
    rs: &str,
    resource: &str,
    policies: &[String],
) {
    for p in policies {
        let count = st
            .rows("resource_policy")
            .iter()
            .filter(|r| r.s("policy_id") == p)
            .count();
        if count == 1 {
            super::resource_server::delete_policy(st, rs, p);
        } else {
            super::resource_server::remove_where(st, "resource_policy", |r| {
                r.s("policy_id") == p && r.s("resource_id") == resource
            });
        }
    }
}

/// `ClientScopePolicyProviderFactory`'s removal listener on one resource server: every `client-scope` policy drops the
/// scope from its `clientScopes` (each remaining entry rewritten as `id` and, when it had one, `required`), and a policy
/// left with none is deleted.
fn remove_from_client_scope_policies(st: &mut crate::realm::rows::Staging, rs: &str, scope: &str) {
    let policies: Vec<String> = st
        .rows("resource_server_policy")
        .iter()
        .filter(|r| {
            r.s("resource_server_id") == rs && r.s("type").to_lowercase().contains("client-scope")
        })
        .map(|r| r.s("id").to_owned())
        .collect();
    for p in policies {
        let config = super::resource_server::policy_config(st, &p);
        let value = config
            .iter()
            .find(|(k, _)| k == "clientScopes")
            .map(|(_, v)| v.as_str());
        let entries: Vec<serde_json::Value> = value
            .and_then(|v| serde_json::from_str(v).ok())
            .unwrap_or_default();
        let rest: Vec<serde_json::Value> = entries
            .iter()
            .filter(|e| e.get("id").and_then(|i| i.as_str()) != Some(scope))
            .map(|e| {
                let mut kept = serde_json::Map::new();
                kept.insert(
                    "id".into(),
                    e.get("id").cloned().unwrap_or(serde_json::Value::Null),
                );
                if let Some(required) = e.get("required").filter(|r| !r.is_null()) {
                    kept.insert("required".into(), required.clone());
                }
                serde_json::Value::Object(kept)
            })
            .collect();
        if rest.is_empty() {
            super::resource_server::delete_policy(st, rs, &p);
        } else {
            let value = serde_json::to_string(&rest).unwrap_or_else(|_| "[]".into());
            super::resource_server::put_config(st, &p, "clientScopes", Some(&value));
        }
    }
}
