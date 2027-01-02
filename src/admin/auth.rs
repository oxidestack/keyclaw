//! Who is calling the admin API: `AdminRoot.authenticateRealmAdminRequest` with
//! `AuthenticationManager.verifyIdentityToken` (bearer tokens of any realm), and the permission checks of
//! `MgmtPermissions` / `RealmPermissions` over the caller's identity (`KeycloakIdentity`: the token's role claims, or
//! for a lightweight token the roles its client session resolves to).

use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::authz::evaluation::{self as fgap, Evaluator, Snapshot, Subject, Target};
use crate::authz::evaluation_v1::V1;
use crate::http1::Request;
use crate::oidc::jose;
use crate::oidc::tokens::Context;
use crate::realm::http::percent_decode;
use crate::realm::model::Client;
use crate::realm::{self, KeyStatus, Realm};
use crate::store;
use crate::users::{self, User};

mod caller;

/// `AdminRoles.ALL_REALM_ROLES`.
pub const ALL_REALM_ROLES: [&str; 17] = [
    "create-client",
    "view-realm",
    "view-users",
    "view-clients",
    "view-events",
    "view-identity-providers",
    "view-authorization",
    "manage-realm",
    "manage-users",
    "manage-clients",
    "manage-events",
    "manage-identity-providers",
    "manage-authorization",
    "query-users",
    "query-clients",
    "query-realms",
    "query-groups",
];

/// Why a request is not authenticated: 401, or an unhandled exception (500) where Keycloak trips over the token.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// 401, with the `Set-Cookie` values the refusal wrote ahead of the answer's own headers: the identity cookie
    /// expiry of `invalidUserSessionCallback`'s nested `backchannelLogout` (`expireUserSessionCookie`).
    Unauthorized(Vec<String>),
    ServerError,
}

impl Failure {
    /// A 401 that sets no cookie.
    pub const UNAUTHORIZED: Failure = Failure::Unauthorized(Vec::new());
}

/// `KeycloakIdentity`'s role view: realm roles and client roles by client id.
#[derive(Debug, Default, Clone)]
pub struct Identity {
    pub realm_roles: HashSet<String>,
    pub client_roles: ClientRoles,
}

/// An identity's client roles by client id, shared between clones and copied only when changed. A master-realm admin
/// holds every realm's `<name>-realm` roles, so copying them for each request cost time growing with the realm count
#[derive(Debug, Default, Clone)]
pub struct ClientRoles(Arc<HashMap<String, HashSet<String>>>);

impl std::ops::Deref for ClientRoles {
    type Target = HashMap<String, HashSet<String>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl ClientRoles {
    pub fn insert(&mut self, client_id: String, roles: HashSet<String>) -> Option<HashSet<String>> {
        Arc::make_mut(&mut self.0).insert(client_id, roles)
    }

    pub fn entry(
        &mut self,
        client_id: String,
    ) -> std::collections::hash_map::Entry<'_, String, HashSet<String>> {
        Arc::make_mut(&mut self.0).entry(client_id)
    }
}

impl FromIterator<(String, HashSet<String>)> for ClientRoles {
    fn from_iter<I: IntoIterator<Item = (String, HashSet<String>)>>(iter: I) -> Self {
        ClientRoles(Arc::new(iter.into_iter().collect()))
    }
}

impl Identity {
    pub fn has_realm_role(&self, role: &str) -> bool {
        self.realm_roles.contains(role)
    }

    pub fn has_one_client_role(&self, client_id: &str, roles: &[&str]) -> bool {
        self.client_roles
            .get(client_id)
            .is_some_and(|r| roles.iter().any(|x| r.contains(*x)))
    }

    fn from_claims(token: &Value) -> Identity {
        let names = |v: &Value| -> HashSet<String> {
            v["roles"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|r| r.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        Identity {
            realm_roles: names(&token["realm_access"]),
            client_roles: token["resource_access"]
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), names(v))).collect())
                .unwrap_or_default(),
        }
    }
}

/// `AdminAuth`: the caller's realm, user, client and identity.
pub struct AdminAuth {
    pub realm: Arc<Realm>,
    pub user: User,
    pub client: Client,
    pub token: Value,
    pub identity: Identity,
    /// Role ids the user holds that the client may see (`user.hasRole(role) && client.hasScope(role)`); shared with
    /// [`session_roles`]' cache.
    pub scoped_role_ids: Arc<HashSet<String>>,
    /// The fine-grained admin permissions of the admin's own realm: v2 when they are enabled there
    /// (`MgmtPermissionsV2`), v1 when the realm's permissions client has a resource server (`MgmtPermissions`); both
    /// only ever evaluate for an admin of the same realm (`isAdminSameRealm`).
    pub fgap: Option<Arc<Fgap>>,
}

/// What `FineGrainedAdminPermissionEvaluator` reads: the realm's admin permissions and the admin as an identity.
#[derive(Debug)]
pub struct Fgap {
    pub snapshot: Snapshot,
    pub subject: Subject,
    /// The v1 resource server (`realm-management` / `master-realm`) rather than v2's admin-permissions client.
    pub v1: bool,
    /// The realm whose resource server `snapshot` is: the admin's own, or for a master-realm admin under v1 the realm
    /// the request is about (`MgmtPermissions.realmResourceServer()` of the target realm).
    pub realm_id: String,
    /// v1, when the `user-impersonated` permission has associated policies: the realm's group role mappings (group
    /// id -> role ids), for the target user's `UserModelIdentity` in `isImpersonatable`.
    pub group_roles: HashMap<String, Vec<String>>,
}

/// `RoleUtils.getDeepUserRoleMappings` plus group roles: the ids of every role `user.hasRole` answers true for.
fn effective_role_ids(realm: &Realm, mapped_role_ids: &[String]) -> HashSet<String> {
    let mut queue: Vec<String> = mapped_role_ids.to_vec();
    let mut out = HashSet::new();
    while let Some(id) = queue.pop() {
        if !out.insert(id.clone()) {
            continue;
        }
        if let Some(r) = realm.roles.get(&id) {
            queue.extend(r.composites.iter().cloned());
        }
    }
    out
}

/// The admin permissions snapshot of `realm` for `user` (`AdminPermissionsSchema.isAdminPermissionsEnabled`), read
/// when the realm has them enabled; with v1, of `target` (the realm the request is about, for a master-realm admin).
async fn load_fgap(
    realm: &Realm,
    target: &Realm,
    user: &User,
    mapped_role_ids: &[String],
    client: &Client,
    identity: &Identity,
) -> Result<Option<Arc<Fgap>>, String> {
    use crate::authz::admin_permissions as ap;
    use crate::authz::admin_permissions_v1 as v1;
    let (server, is_v1) = if v1::enabled() {
        // `MgmtPermissions.realmResourceServer()`: the permissions client's resource server, when there is one.
        let Some(server) = v1::permissions_client(target) else {
            return Ok(None);
        };
        (server, true)
    } else {
        if !ap::v2_enabled() || realm.attribute(ap::ENABLED_ATTRIBUTE) != Some("true") {
            return Ok(None);
        }
        let Some(server) = realm.attribute(ap::CLIENT_ATTRIBUTE) else {
            return Ok(None);
        };
        (server.to_owned(), false)
    };
    let server = server.as_str();
    let mut tables = crate::authz::stored::resource_server_rows(server).await?;
    if is_v1 && tables.rows("resource_server").is_empty() {
        return Ok(None);
    }
    let snapshot_realm = if is_v1 { target } else { realm };
    let groups = store::backend()
        .select("keycloak_group", &[("realm_id", json!(snapshot_realm.id))])
        .await?;
    let mut t = groups.0;
    t.name = "keycloak_group".to_owned();
    tables.0.push(t);
    let snapshot = Snapshot::from_tables(server, &tables);
    let mut group_roles: HashMap<String, Vec<String>> = HashMap::new();
    let impersonated = snapshot.policies.iter().any(|p| {
        p.name == crate::authz::evaluation_v1::USER_IMPERSONATED_PERMISSION
            && !p.associated.is_empty()
    });
    if is_v1 && impersonated {
        // By group of the realm, not the whole table.
        for group in snapshot.groups.keys() {
            let rows = store::backend()
                .select("group_role_mapping", &[("group_id", json!(group))])
                .await?;
            if !rows.is_empty() {
                group_roles.insert(
                    group.clone(),
                    rows.iter().map(|r| r.str("role_id").to_owned()).collect(),
                );
            }
        }
    }
    // `KeycloakIdentity.getId()`: the client's id for its own service account.
    let id = if user.service_account_client_link.as_deref() == Some(client.id.as_str()) {
        client.id.clone()
    } else {
        user.id.clone()
    };
    let subject = Subject {
        id,
        realm_roles: identity.realm_roles.clone(),
        client_roles: (*identity.client_roles).clone(),
        groups: user.groups.iter().map(|g| g.id.clone()).collect(),
        effective_roles: effective_role_ids(realm, mapped_role_ids),
        client_id: Some(client.client_id.clone()),
    };
    Ok(Some(Arc::new(Fgap {
        snapshot,
        subject,
        v1: is_v1,
        realm_id: snapshot_realm.id.clone(),
        group_roles,
    })))
}

/// `Time.currentTime()`.
fn now() -> i64 {
    crate::clock::current_time()
}

/// `AppAuthManager.extractAuthorizationHeaderToken`: `Bearer` (any case) or `DPoP`, exactly two words.
/// The scheme is `DPoP` (case-sensitive: the spec's) or `Bearer`; the first is returned as `true`.
fn bearer(request: &Request) -> Result<(bool, &str), Failure> {
    let header = request
        .header("Authorization")
        .ok_or(Failure::UNAUTHORIZED)?;
    let parts: Vec<&str> = header.split_whitespace().collect();
    match parts.as_slice() {
        [scheme, token] if scheme.eq_ignore_ascii_case("Bearer") => Ok((false, token)),
        [scheme, token] if *scheme == "DPoP" => Ok((true, token)),
        _ => Err(Failure::UNAUTHORIZED),
    }
}

/// `JWSInput` + `readJsonContent(AccessToken.class)`.
fn parse(token: &str) -> Option<(Value, Value)> {
    let mut parts = token.split('.');
    let header = crate::crypto::b64url_decode(parts.next()?)?;
    let payload = crate::crypto::b64url_decode(parts.next()?)?;
    let header: Value = serde_json::from_slice(&header).ok()?;
    let payload: Value = serde_json::from_slice(&payload).ok()?;
    payload.is_object().then_some((header, payload))
}

/// The admin API's caller, or why there is none.
pub async fn authenticate(request: &Request) -> Result<AdminAuth, Failure> {
    let (dpop_scheme, token_string) = bearer(request)?;
    let (header, token) = parse(token_string).ok_or(Failure::UNAUTHORIZED)?;
    // `token.getIssuer().substring(...)`: a token without `iss` is a NullPointerException.
    let issuer = token["iss"].as_str().ok_or(Failure::ServerError)?;
    let name = percent_decode(issuer.rsplit('/').next().unwrap_or(""));
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::RealmCache);
    let realm = realm::realm(&name).ok_or(Failure::UNAUTHORIZED)?;
    // `session.getContext().setRealm(realm)`: the token's realm (`AdminRoot.java:200`).
    crate::logging::mdc_request_put("realmName", Some(&realm.name));
    crate::tracing_provider::trace_attribute_at(
        "AdminRoot",
        crate::tracing_provider::attributes::REALM_NAME,
        &realm.name,
    );
    verify(request, &realm, dpop_scheme, token_string, &header, &token)?;
    let mut expired = Vec::new();
    let found = caller(&realm, &token, Some((request, &mut expired)))
        .await
        .map_err(|_| Failure::ServerError)?;
    let Some(Caller {
        user,
        client,
        mapped_role_ids,
    }) = found
    else {
        return Err(Failure::Unauthorized(expired));
    };
    // `verifyIdentityToken`: the token's client becomes the context's (`AuthenticationManager.java:1591`); a token
    // without session had a transient user session made for this request (`createTransientSessionForClient`).
    crate::logging::mdc_request_put("clientId", Some(&client.client_id));
    // The same through `DefaultKeycloakContext.trace`, on `AdminRoot`'s locator span: the user session
    // (`UserSessionUtil.findValidSession`), then the client.
    // A token without `sid` gets a transient session (`createTransientSessionForClient`) with an authentication
    // session of its own attached (`attachAuthenticationSession`); keyclaw keeps neither, only their ids for the trace
    // and the MDC.
    let transient = token.get("sid").is_none_or(Value::is_null).then(|| {
        (
            crate::crypto::uuid_v4(),
            crate::crypto::secure_id_b64(18),
            crate::oidc::auth_session::new_tab_id(),
        )
    });
    if let Some(sid) = token["sid"].as_str() {
        crate::tracing_provider::trace_attribute_at(
            "AdminRoot",
            crate::tracing_provider::attributes::SESSION_ID,
            sid,
        );
    }
    if let Some((session_id, root_id, tab_id)) = &transient {
        crate::tracing_provider::trace_transient_session_at(
            "AdminRoot",
            root_id,
            tab_id,
            session_id,
        );
    }
    crate::tracing_provider::trace_attribute_at(
        "AdminRoot",
        crate::tracing_provider::attributes::CLIENT_ID,
        &client.client_id,
    );
    if let Some((session_id, root_id, tab_id)) = &transient {
        crate::logging::mdc_request_put("authenticationSessionId", Some(root_id));
        crate::logging::mdc_request_put("authenticationTabId", Some(tab_id));
        crate::logging::mdc_request_put("userId", Some(&user.id));
        crate::logging::mdc_request_put("sessionId", Some(session_id));
        crate::logging::mdc_request_put("ipAddress", request.remote_host().as_deref());
    }
    // `MgmtPermissions.initIdentity`: the admin API and server info build it; the console's `whoAmI` authenticates the
    // bearer token only.
    let path = request.path();
    let builds_permissions =
        path.starts_with("/admin/realms") || path.starts_with("/admin/serverinfo");
    if builds_permissions && let Some(m) = lightweight_parser_failure(&realm, &client, &token) {
        super::log_uncaught(&format!("java.util.regex.PatternSyntaxException: {m}"));
        return Err(Failure::ServerError);
    }
    let (session_identity, scoped_role_ids) =
        session_roles(&realm, &user, &mapped_role_ids, &client, &token);
    let jti = token["jti"].as_str().unwrap_or_default();
    let lightweight = jti.get(2..4) == Some("lt");
    let identity = if lightweight || token.get("sub").is_none_or(Value::is_null) {
        session_identity
    } else {
        Identity::from_claims(&token)
    };
    // A master-realm admin's v1 permissions are evaluated against the resource server of the realm the request is
    // about (`AdminPermissions.evaluator(session, realm, auth)` builds `MgmtPermissions` for that realm).
    let target = if realm.name == realm::seed::ADMIN_REALM
        && crate::authz::admin_permissions_v1::enabled()
    {
        request
            .path()
            .strip_prefix("/admin/realms/")
            .and_then(|rest| rest.split('/').next())
            .map(percent_decode)
            .filter(|name| !name.is_empty() && *name != realm.name)
            .and_then(|name| realm::realm(&name))
    } else {
        None
    };
    let fgap = load_fgap(
        &realm,
        target.as_deref().unwrap_or(&realm),
        &user,
        &mapped_role_ids,
        &client,
        &identity,
    )
    .await
    .map_err(|_| Failure::ServerError)?;
    Ok(AdminAuth {
        realm,
        user,
        client,
        token,
        identity,
        scoped_role_ids,
        fgap,
    })
}

/// `resolveLightweightAccessTokenRoles`' view of the user's roles in the token's client session (`RoleResolveUtil` over
/// the client session's roles), and the ids of those roles.
fn session_roles(
    realm: &Realm,
    user: &User,
    role_ids: &[String],
    client: &Client,
    token: &Value,
) -> (Identity, Arc<HashSet<String>>) {
    // The expansion depends on the built realm, the client, the mapped roles and the scope only. Master's admin role
    // reaches every realm's `<name>-realm` client roles, so expanding it per request cost time growing with the realm
    // count; the answer is kept until this realm's model is rebuilt.
    let mut sorted = role_ids.to_vec();
    sorted.sort();
    let key = (
        realm.serial,
        client.id.clone(),
        sorted,
        token["scope"].as_str().map(str::to_owned),
    );
    {
        let cache = SESSION_ROLES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = cache.get(&key) {
            return hit.clone();
        }
    }
    let answer = expand_session_roles(realm, user, client, role_ids, token);
    let mut cache = SESSION_ROLES.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= 4096 {
        cache.clear();
    }
    cache.insert(key, answer.clone());
    answer
}

/// [`session_roles`]' cache: the answers by realm build ([`Realm::serial`]), client, sorted role ids and scope. Entries
/// of older builds are dropped when the cache fills.
#[allow(clippy::type_complexity)]
static SESSION_ROLES: std::sync::LazyLock<
    std::sync::Mutex<HashMap<SessionRolesKey, (Identity, Arc<HashSet<String>>)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

type SessionRolesKey = (u64, String, Vec<String>, Option<String>);

fn expand_session_roles(
    realm: &Realm,
    user: &User,
    client: &Client,
    role_ids: &[String],
    token: &Value,
) -> (Identity, Arc<HashSet<String>>) {
    let ctx = Context::new(realm, client, user, role_ids, token["scope"].as_str(), "ro");
    let scoped: HashSet<String> = ctx.roles.iter().map(|r| r.id.clone()).collect();
    let mut identity = Identity::default();
    for role in &ctx.roles {
        match &role.client {
            None => {
                identity.realm_roles.insert(role.name.clone());
            }
            Some(owner) => {
                if let Some(c) = realm.client_by_id(owner) {
                    identity
                        .client_roles
                        .entry(c.client_id.clone())
                        .or_default()
                        .insert(role.name.clone());
                }
            }
        }
    }
    (identity, Arc::new(scoped))
}

/// The roles of an already verified access token of `realm`, as `AuthenticationManager.resolveLightweightAccessTokenRoles`
/// leaves them on the token: resolved from the token's valid user session for a lightweight token, a token without
/// subject, or one without session and role claims; the token's own claims otherwise (or when no session is found).
pub(crate) async fn token_identity(realm: &Realm, token: &Value) -> Result<Identity, String> {
    if realm
        .client_by_client_id(token["azp"].as_str().unwrap_or_default())
        .is_none()
    {
        return Ok(Identity::from_claims(token));
    }
    let lightweight = token["jti"].as_str().unwrap_or_default().get(2..4) == Some("lt");
    let without_claims = token.get("sid").is_none_or(Value::is_null)
        && token["resource_access"]
            .as_object()
            .is_none_or(|m| m.is_empty())
        && token["realm_access"].is_null();
    if (lightweight || token.get("sub").is_none_or(Value::is_null) || without_claims)
        && let Some(c) = caller(realm, token, None).await?
    {
        if let Some(m) = lightweight_parser_failure(realm, &c.client, token) {
            return Err(format!("java.util.regex.PatternSyntaxException: {m}"));
        }
        return Ok(session_roles(realm, &c.user, &c.mapped_role_ids, &c.client, token).0);
    }
    Ok(Identity::from_claims(token))
}

/// `resolveLightweightAccessTokenRoles` resolves the roles of a lightweight token, a token without subject, or one
/// without session and role claims, whose (possibly transient) session it finds, through
/// `fromClientSessionAndScopeParameter` over the token's own client and its `scope` claim: with dynamic scopes on, the
/// dynamic-scope parser, which throws for an optional dynamic scope of that client whose regexp Java does not compile
/// ([`crate::oidc::tokens::scope_regexp_failure`]). The `PatternSyntaxException` message, or `None`. `client` is the
/// token's (`azp`) client of a verified token whose session was found.
fn lightweight_parser_failure(realm: &Realm, client: &Client, token: &Value) -> Option<String> {
    let lightweight = token["jti"].as_str().unwrap_or_default().get(2..4) == Some("lt");
    let without_claims = token.get("sid").is_none_or(Value::is_null)
        && token["resource_access"]
            .as_object()
            .is_none_or(|m| m.is_empty())
        && token["realm_access"].is_null();
    if !(lightweight || token.get("sub").is_none_or(Value::is_null) || without_claims) {
        return None;
    }
    crate::oidc::tokens::scope_regexp_failure(realm, client, token["scope"].as_str())
}

/// `TokenVerifier` default checks, the realm URL, the signature with the key named by `kid`, and the not-before.
fn verify(
    request: &Request,
    realm: &Realm,
    dpop_scheme: bool,
    raw: &str,
    header: &Value,
    token: &Value,
) -> Result<(), Failure> {
    verify_token(request, realm, raw, header, token).ok_or(Failure::UNAUTHORIZED)?;
    // `DPoPUtil.withDPoPVerifier`: the scheme, the token's client, the proof and the binding; a proof whose JWK has an
    // unknown key type is an uncaught exception.
    match crate::oidc::dpop::check_scheme(request, realm, dpop_scheme, raw, token) {
        Ok(()) => Ok(()),
        Err(crate::oidc::dpop::Refusal::Invalid(_)) => Err(Failure::UNAUTHORIZED),
        Err(crate::oidc::dpop::Refusal::Uncaught(e)) => {
            super::log_uncaught(&e);
            Err(Failure::ServerError)
        }
    }
}

/// The signature, issuer, type and activity checks before the DPoP ones.
fn verify_token(
    request: &Request,
    realm: &Realm,
    raw: &str,
    header: &Value,
    token: &Value,
) -> Option<()> {
    let now = now();
    // `Urls.realmIssuer(getBaseUri())`: the realm `frontendUrl` query and fragment included (oracle: an `iss` of
    // `.../realms/fs?r=/fs` names realm `fs` and passes).
    let expected = crate::oidc::verify::realm_url(request, realm);
    if token["iss"].as_str() != Some(expected.as_str()) {
        return None;
    }
    if !token["typ"]
        .as_str()
        .is_some_and(|t| t.eq_ignore_ascii_case("Bearer") || t.eq_ignore_ascii_case("DPoP"))
    {
        return None;
    }
    // `JsonWebToken.isActive`: not expired (`exp` 0 or absent never expires) and not before `nbf`.
    let exp = token["exp"].as_i64().unwrap_or(0);
    if exp != 0 && now > exp {
        return None;
    }
    if token["nbf"].as_i64().is_some_and(|nbf| now < nbf) {
        return None;
    }
    let kid = header["kid"].as_str()?;
    let alg = header["alg"].as_str()?;
    let key = realm
        .keys
        .iter()
        .find(|k| k.kid == kid && k.status() != KeyStatus::Disabled && k.key_use == "SIG")?;
    if key.algorithm != alg && !(alg.starts_with("HS") && key.algorithm.starts_with("HS")) {
        return None;
    }
    jose::verify(raw, key)?;
    if token["iat"].as_i64().unwrap_or(0) < realm.not_before {
        return None;
    }
    // `TokenManager.TokenRevocationCheck`: a revoked access token is no bearer.
    if crate::oidc::verify::is_revoked(token["jti"].as_str(), now) {
        return None;
    }
    Some(())
}

/// `UserSessionUtil.findValidSessionForAccessToken`, `isClientValid` and `TokenManager.isUserValid`.
pub(crate) async fn session_and_user(
    realm: &Realm,
    token: &Value,
) -> Result<Option<(User, Client)>, String> {
    Ok(caller(realm, token, None)
        .await?
        .map(|c| (c.user, c.client)))
}

/// A verified token's user and client, with the role ids `user.hasRole` starts from (the user's mappings, then its
/// groups' and their ancestors').
struct Caller {
    user: User,
    client: Client,
    mapped_role_ids: Vec<String>,
}

/// Whether `getUserSession` returns the session through the cache ([`crate::oidc::session_cache::get`]): its entry is
/// alive at the caches' clock, or its row loads by `Time`.
async fn cache_serves(realm: &Realm, sid: &str, offline: bool) -> Result<bool, String> {
    let row = crate::oidc::session::load(sid, offline, "").await?;
    Ok(crate::oidc::session_cache::get(realm, sid, offline, row).is_some())
}

/// [`session_and_user`] with the mapped role ids: on PostgreSQL one statement for the session, the client session and
/// the user ([`caller::session`]), read fresh on every request.
/// `callback` is the request of `verifyIdentityToken`, whose `invalidUserSessionCallback` logs out and removes a
/// session `findValidSession` refuses, and where the `Set-Cookie` values of that logout go; `None` for the callers
/// whose callback is a no-op.
async fn caller(
    realm: &Realm,
    token: &Value,
    callback: Option<(&Request, &mut Vec<String>)>,
) -> Result<Option<Caller>, String> {
    let Some(client) = token["azp"]
        .as_str()
        .and_then(|azp| realm.client_by_client_id(azp))
        .cloned()
    else {
        return Ok(None);
    };
    let jti = token["jti"].as_str().unwrap_or_default();
    // `getTokenContextFromTokenId`: the session type is the id's first two characters; an id without a context is `un`.
    let session_type = match jti.split_once(':') {
        Some((context, _)) => context.get(..2).unwrap_or_default(),
        None => "un",
    };
    let Some(sid) = token["sid"].as_str() else {
        // `createTransientSessionForClient`: no session id, and the session type allows a transient user session
        // (`tr`, `un`): the token's user (`lookupUserFromStatelessToken`), then `isClientValid` without a session.
        if !matches!(session_type, "tr" | "un") {
            return Ok(None);
        }
        return transient_user(realm, &client, token).await;
    };
    // A transient client session (`ntrt`, `ftrt`: a token exchange for a client without one in the user session) is
    // built for the request, so none has to be stored.
    let transient_client = matches!(session_type, "nt" | "ft");
    let offline = matches!(session_type, "of" | "ft");
    let flag = if offline { "1" } else { "0" };
    let Some(found) = caller::session(sid, flag, &realm.id, &client.id).await? else {
        return Ok(None);
    };
    let session = &found.row;
    // `AuthenticationManager.isSessionValid`'s timeouts, shared with the other bearer paths: no cluster window with
    // persistent user sessions, the remember-me timeouts for a remember-me session.
    let now = now();
    let created = session.created_on;
    let timed_out = !crate::oidc::verify::times_alive(
        realm,
        offline,
        session.remember_me,
        created,
        session.last_session_refresh.unwrap_or(created),
        crate::clock::current_time_millis(),
    );
    // A session past its timeouts by `Time` is still what `getUserSession` returns while its cache entry lives by the
    // caches' clock (a `time-offset` moved past it: X509DirectGrantTest's 50 years, scenario
    // `testsuite_time_offset_int_wrap`); `isSessionValid` then refuses it and the callback removes it.
    if timed_out && !(callback.is_some() && cache_serves(realm, sid, offline).await?) {
        return Ok(None);
    }
    let client_session = found.client_session.as_ref().filter(|_| !transient_client);
    if client_session.is_none() && !transient_client {
        return Ok(None);
    }
    // `findValidSession`'s refusals of a session the provider returned, which hand it to the callback: a token issued
    // before the client session started (`INVALID_TOKEN`); `isSessionValid` false past its timeouts (remember me
    // turned off, the session's identity provider removed: `SESSION_EXPIRED`); a token issued before the session
    // started (`INVALID_TOKEN`).
    let iat = token["iat"].as_i64().unwrap_or(0);
    if timed_out
        || client_session.is_some_and(|c| c.issued_before(iat))
        || !session_valid_beyond_timeouts(realm, session)
        || iat + 1 < created
    {
        if let Some((request, expired)) = callback
            && !offline
            && let Some(stored) = crate::oidc::session::load(sid, false, "").await?
        {
            // The nested session's `backchannelLogout` first expires the identity cookies when the request's identity
            // cookie names this session (`expireUserSessionCookie`; scenario `bearer_invalid_session_identity_cookie`).
            if crate::oidc::identity::cookie_names_session(request, realm, &stored) {
                let mut nested = crate::oidc::cookies::Cookies::new(request, realm);
                nested.expire(crate::oidc::identity::IDENTITY);
                nested.expire(crate::oidc::identity::SESSION);
                expired.extend(nested.into_headers());
            }
            crate::oidc::identity::invalid_user_session_callback(request, realm, &stored, now)
                .await?;
        }
        return Ok(None);
    }
    // `UserSessionValidationResult.validSession`: the context's user session (the MDC's `userId`, `sessionId` and
    // `ipAddress`), before the client and the user are checked.
    if ["userId", "sessionId", "ipAddress"]
        .into_iter()
        .any(crate::logging::mdc_wants)
    {
        let ip = session
            .data
            .as_deref()
            .and_then(|d| serde_json::from_str::<Value>(d).ok())
            .and_then(|d| d["ipAddress"].as_str().map(str::to_owned));
        crate::logging::mdc_request_put("userId", Some(&session.user_id));
        crate::logging::mdc_request_put("sessionId", Some(sid));
        crate::logging::mdc_request_put("ipAddress", ip.as_deref().filter(|ip| !ip.is_empty()));
    }
    if !client.enabled || iat < client.not_before {
        return Ok(None);
    }
    let Some(caller::Loaded {
        user,
        mapped_role_ids,
    }) = found.user.resolve().await?
    else {
        return Ok(None);
    };
    if user.realm_id != realm.id
        || iat < user.not_before
        || !crate::oidc::verify::user_enabled(realm, &user).await?
    {
        return Ok(None);
    }
    Ok(Some(Caller {
        user,
        client,
        mapped_role_ids,
    }))
}

/// `AuthenticationManager.isSessionValid` past the timeouts [`caller`] checks: a remember-me session is invalid once the
/// realm turns remember me off, and a session whose `identity_provider` note names a broker the realm no longer has
/// ([`crate::oidc::verify::is_session_valid`]). The data is parsed only when it names a broker.
fn session_valid_beyond_timeouts(realm: &Realm, session: &caller::SessionRow) -> bool {
    if session.remember_me && !realm.column_bool("remember_me") {
        return false;
    }
    let note = crate::oidc::broker::IDENTITY_PROVIDER_NOTE;
    let Some(data) = session.data.as_deref().filter(|d| d.contains(note)) else {
        return true;
    };
    let alias = serde_json::from_str::<Value>(data)
        .ok()
        .and_then(|d| d["notes"][note].as_str().map(str::to_owned));
    alias.is_none_or(|alias| {
        realm
            .identity_providers
            .iter()
            .any(|i| i.alias.as_deref() == Some(alias.as_str()))
    })
}

/// `TokenManager.lookupUserFromStatelessToken` (by `sub`, else by `preferred_username`), `isClientValid` and
/// `isUserValid` for a token of a transient session.
async fn transient_user(
    realm: &Realm,
    client: &Client,
    token: &Value,
) -> Result<Option<Caller>, String> {
    let mut user = match token["sub"].as_str() {
        Some(sub) => caller::user(sub)
            .await?
            .resolve()
            .await?
            .filter(|l| l.user.realm_id == realm.id),
        None => None,
    };
    if user.is_none()
        && let Some(username) = token["preferred_username"].as_str()
        && let Some(found) = users::by_username(&realm.id, username).await?
    {
        user = Some(caller::with_mapped_roles(found).await?);
    }
    let Some(caller::Loaded {
        user,
        mapped_role_ids,
    }) = user
    else {
        return Ok(None);
    };
    let iat = token["iat"].as_i64().unwrap_or(0);
    if !client.enabled
        || iat < client.not_before
        || iat < user.not_before
        || !crate::oidc::verify::user_enabled(realm, &user).await?
    {
        return Ok(None);
    }
    Ok(Some(Caller {
        user,
        client: client.clone(),
        mapped_role_ids,
    }))
}

impl AdminAuth {
    pub fn is_master(&self) -> bool {
        self.realm.name == realm::seed::ADMIN_REALM
    }

    /// `AdminAuth.hasRealmRole`: the user holds the realm role and the client may see it.
    pub fn has_realm_role(&self, name: &str) -> bool {
        self.realm
            .roles
            .values()
            .any(|r| r.client.is_none() && r.name == name && self.scoped_role_ids.contains(&r.id))
    }

    /// `MgmtPermissions.hasOneAdminRole(realm, roles)`.
    pub fn has_one_admin_role(&self, target: &Realm, roles: &[&str]) -> bool {
        let client_id = if self.is_master() {
            target
                .column_str("master_admin_client")
                .and_then(|id| self.realm.client_by_id(id))
                .map(|c| c.client_id.clone())
        } else if self.realm.id == target.id {
            Some("realm-management".to_owned())
        } else {
            None
        };
        client_id.is_some_and(|c| self.identity.has_one_client_role(&c, roles))
    }

    pub fn can_view_realm(&self, target: &Realm) -> bool {
        self.has_one_admin_role(target, &["view-realm", "manage-realm"])
    }

    pub fn can_manage_realm(&self, target: &Realm) -> bool {
        self.has_one_admin_role(target, &["manage-realm"])
    }

    pub fn is_admin_of(&self, target: &Realm) -> bool {
        self.has_one_admin_role(target, &ALL_REALM_ROLES)
    }

    /// `auth.users().canView()` of `RealmAdminResource.getRealm`'s name-list answer: builds `UserPermissions`
    /// ([`Permissions::store`]).
    pub fn can_view_users(&self, target: &Realm) -> bool {
        authz_store();
        self.has_one_admin_role(target, &["manage-users", "view-users"])
    }

    /// `MgmtPermissions.isAdmin()`.
    pub fn is_admin(&self) -> bool {
        if self.is_master() {
            self.identity.has_realm_role("admin")
                || self.identity.has_realm_role("create-realm")
                || realm::realms().iter().any(|r| self.is_admin_of(r))
        } else {
            self.is_admin_of(&self.realm)
        }
    }

    /// `MgmtPermissions.canCreateRealm`.
    pub fn can_create_realm(&self) -> bool {
        self.is_master() && self.identity.has_realm_role("create-realm")
    }
}

/// [`Permissions::store`]'s report: the authorization store cache, when admin fine-grained authz v1 or v2 is on.
fn authz_store() {
    if crate::authz::admin_permissions::v2_enabled()
        || crate::authz::admin_permissions_v1::enabled()
    {
        crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::AuthzStoreCache);
    }
}

/// `AdminPermissionEvaluator` for one realm: the default (non fine-grained) checks of `RealmPermissions`,
/// `UserPermissions`, `ClientPermissions`, `GroupPermissions` and `RolePermissions`, each an
/// [`AdminAuth::has_one_admin_role`] over the target realm, and with fine-grained admin permissions v2 enabled for the
/// admin's realm the `*PermissionsV2` checks over [`crate::authz::evaluation`]. The `require_*` form answers 403 as
/// `ForbiddenException` does.
pub struct Permissions<'a> {
    auth: &'a AdminAuth,
    realm: &'a Realm,
}

impl AdminAuth {
    /// The permission evaluator over `realm` (`AdminPermissions.evaluator(session, realm, auth)`).
    pub fn on<'a>(&'a self, realm: &'a Realm) -> Permissions<'a> {
        Permissions { auth: self, realm }
    }
}

impl Permissions<'_> {
    /// The realm the permissions are evaluated over.
    pub fn target(&self) -> &Realm {
        self.realm
    }

    /// `MgmtPermissions.users()`, `clients()`, `groups()`, `roles()`: the first builds its `*Permissions`, whose
    /// constructor asks `authz.getStoreFactory()` when the evaluator has an `AuthorizationProvider` (admin fine-grained
    /// authz v1 or v2 on, `MgmtPermissions.java:76-80`, whatever the realm's own setting): the session's authorization
    /// store cache ([`crate::tracing_provider::Enlisting::AuthzStoreCache`]; oracle, 2026-11-04,
    /// `tracing_authz_store_cache`).
    fn store(&self) {
        authz_store();
    }

    /// `MgmtPermissions.roles()`: `RolePermissions`' checks (`src/admin/roles.rs`) build it first
    /// ([`Permissions::store`]).
    pub fn roles(&self) {
        self.store();
    }

    fn has(&self, roles: &[&str]) -> bool {
        self.auth.has_one_admin_role(self.realm, roles)
    }

    /// `root.hasOneAdminRole(roles)` over the target realm.
    pub fn has_admin_role(&self, roles: &[&str]) -> bool {
        self.has(roles)
    }

    /// `eval.hasPermission(new RoleModelRecord(role), null, scope)`.
    pub fn can_on_role(&self, role: &str, scope: &str) -> bool {
        self.store();
        self.eval(Target::one(fgap::ROLES, role), scope)
    }

    /// The v2 evaluator over the target realm: only for an admin of that same realm whose realm has admin
    /// permissions enabled (`isAdminSameRealm`, `isAdminPermissionsEnabled`).
    pub fn fgap(&self) -> Option<Evaluator<'_>> {
        if self.auth.realm.id != self.realm.id {
            return None;
        }
        let f = self.auth.fgap.as_ref().filter(|f| !f.v1)?;
        Some(Evaluator {
            snapshot: &f.snapshot,
            realm: self.realm,
            subject: &f.subject,
        })
    }

    /// The v1 evaluator over the target realm (`MgmtPermissions` with `authz` set and a realm resource server),
    /// for an admin of that same realm: every v1 policy evaluation sits behind `isAdminSameRealm`.
    pub fn v1(&self) -> Option<V1<'_>> {
        if self.auth.realm.id != self.realm.id {
            return None;
        }
        self.v1_any_realm()
    }

    /// The v1 evaluator over the target realm's resource server for any admin, the checks without `isAdminSameRealm`
    /// (`ClientPermissions.canMapRoles` and its siblings).
    fn v1_any_realm(&self) -> Option<V1<'_>> {
        let f = self.v1_fgap()?;
        Some(V1 {
            eval: Evaluator {
                snapshot: &f.snapshot,
                realm: self.realm,
                subject: &f.subject,
            },
            model: false,
        })
    }

    /// The v1 snapshot of the target realm's resource server (`realmResourceServer()` not null).
    fn v1_fgap(&self) -> Option<&Fgap> {
        self.auth
            .fgap
            .as_deref()
            .filter(|f| f.v1 && f.realm_id == self.realm.id)
    }

    /// v1 `ClientPermissions`: the client permission `<prefix><client>` granting `scope`, for an admin of the realm.
    fn v1_client(&self, client: &str, prefix: &str, scope: &str) -> bool {
        self.v1()
            .is_some_and(|v| v.client_permission(client, prefix, scope))
    }

    /// v1 `RolePermissions`: the role permission `<prefix><role>` granting `scope` (`isAdminSameRealm` is the
    /// caller's).
    pub fn v1_role(&self, role: &str, prefix: &str, scope: &str) -> bool {
        self.store();
        self.v1_any_realm()
            .is_some_and(|v| v.role_permission(role, prefix, scope))
    }

    /// Whether the v1 evaluation applies (`ADMIN_FINE_GRAINED_AUTHZ` v1 on and the realm resource server present).
    pub fn v1_enabled(&self) -> bool {
        self.v1_fgap().is_some()
    }

    /// `MgmtPermissions.isAdminSameRealm()`.
    pub fn admin_same_realm(&self) -> bool {
        self.auth.realm.id == self.realm.id
    }

    /// v1 `UserPermissions.isImpersonatable(user)`: the `user-impersonated` permission evaluated with the user's
    /// `UserModelIdentity` against the target realm's resource server (true without one, without a `Users`
    /// resource, or without associated policies).
    pub fn is_impersonatable(&self, user: &User) -> bool {
        self.store();
        let Some(f) = self.v1_fgap() else {
            return true;
        };
        // `UserModel.hasRole`: direct mappings, the groups' and their parents', and composites.
        let mut queue: Vec<String> = user.role_ids.clone();
        let mut seen_groups: HashSet<String> = HashSet::new();
        for g in &user.groups {
            let mut next = Some(g.id.clone());
            while let Some(id) = next.take() {
                if !seen_groups.insert(id.clone()) {
                    break;
                }
                if let Some(roles) = f.group_roles.get(&id) {
                    queue.extend(roles.iter().cloned());
                }
                next = f.snapshot.groups.get(&id).and_then(|x| x.parent.clone());
            }
        }
        let mut effective = HashSet::new();
        while let Some(id) = queue.pop() {
            if !effective.insert(id.clone()) {
                continue;
            }
            if let Some(r) = self.realm.roles.get(&id) {
                queue.extend(r.composites.iter().cloned());
            }
        }
        let subject = Subject {
            id: user.id.clone(),
            groups: Self::user_groups(user),
            effective_roles: effective,
            ..Default::default()
        };
        V1 {
            eval: Evaluator {
                snapshot: &f.snapshot,
                realm: self.realm,
                subject: &subject,
            },
            model: true,
        }
        .impersonatable()
    }

    /// v1 `ClientPermissions.getClientIdsByScope(scope)`: empty for an admin of another realm or without a resource
    /// server.
    pub fn client_ids_by_scope(&self, scope: &str) -> HashSet<String> {
        self.store();
        self.v1()
            .map(|v| v.client_ids_with(scope))
            .unwrap_or_default()
    }

    /// v1 `RolePermissions.getRoleIdsByScope(scope)`: empty for an admin of another realm or without a resource
    /// server.
    pub fn role_ids_by_scope(&self, scope: &str) -> HashSet<String> {
        self.store();
        self.v1()
            .map(|v| v.role_ids_with(scope))
            .unwrap_or_default()
    }

    /// v1 `UserPermissions.hasPermission(scopes)` on the `Users` resource.
    fn v1_users(&self, scopes: &[&str], grant_if_no_permission: bool) -> bool {
        self.v1()
            .is_some_and(|v| v.users_permission(scopes, grant_if_no_permission))
    }

    /// v1 `GroupPermissions.hasPermission(group, scopes)`.
    fn v1_group(&self, group: &str, scopes: &[&str]) -> bool {
        self.v1().is_some_and(|v| v.group_permission(group, scopes))
    }

    /// v1 `UserPermissions.canViewByGroup` / `canManageByGroup`: `GroupPermissions.canViewMembers` /
    /// `canManageMembers` over the user's groups and their parents (the type-level part is checked by the caller).
    fn v1_by_group(&self, user: &User, scopes: &[&str]) -> bool {
        let Some(v) = self.v1() else {
            return false;
        };
        let groups = Self::user_groups(user);
        v.any_in_hierarchy(&groups, |g| v.group_permission(g, scopes))
    }

    /// `GroupPermissions.getGroupIdsWithViewPermission()` (v1): empty for an admin who may view all users, from
    /// another realm, or without a realm resource server.
    pub fn group_ids_with_view_permission(&self) -> HashSet<String> {
        self.store();
        if self.can_view_users() {
            return HashSet::new();
        }
        self.v1()
            .map(|v| v.group_ids_with(&["view-members", "manage-members"]))
            .unwrap_or_default()
    }

    /// `eval.hasPermission(record, null, scope)`.
    fn eval(&self, target: Target, scope: &str) -> bool {
        self.fgap()
            .is_some_and(|e| e.has_permission(&target, scope, None))
    }

    fn user_target<'u>(user: &'u User, groups: &'u [String]) -> Target<'u> {
        Target::user(&user.id, groups)
    }

    fn user_groups(user: &User) -> Vec<String> {
        user.groups.iter().map(|g| g.id.clone()).collect()
    }

    /// `UserPermissionsV2.canView(user)`; v1 `UserPermissions.canView(user)` (`canView() || canViewByGroup(user)`).
    pub fn can_view_user(&self, user: &User) -> bool {
        self.can_view_user_listing(user, false)
    }

    /// `canView(user)` as `UsersResource.toRepresentation` asks it, `grantIfNoPermission` set as there (v1: a request
    /// for `view` and `manage` is granted when the `Users` resource does not exist).
    pub fn can_view_user_listing(&self, user: &User, grant_if_no_permission: bool) -> bool {
        self.store();
        if self.v1().is_some() {
            return self.has(&["manage-users", "view-users"])
                || self.v1_users(&["view", "manage"], grant_if_no_permission)
                || self.v1_by_group(user, &["view-members", "manage-members"]);
        }
        let groups = Self::user_groups(user);
        self.has(&["manage-users", "view-users"])
            || self.eval(Self::user_target(user, &groups), "view")
    }

    /// `UserPermissionsV2.canManage(user)`; v1 `canManage() || canManageByGroup(user)`.
    pub fn can_manage_user(&self, user: &User) -> bool {
        self.store();
        if self.v1().is_some() {
            return self.can_manage_users() || self.v1_by_group(user, &["manage-members"]);
        }
        let groups = Self::user_groups(user);
        self.has(&["manage-users"]) || self.eval(Self::user_target(user, &groups), "manage")
    }

    /// `UserPermissionsV2.canMapRoles(user)`; v1 `canManage(user)` or `map-roles` on the `Users` resource.
    pub fn can_map_user_roles(&self, user: &User) -> bool {
        self.store();
        if self.v1().is_some() {
            return self.can_manage_user(user) || self.v1_users(&["map-roles"], false);
        }
        let groups = Self::user_groups(user);
        self.has(&["manage-users"]) || self.eval(Self::user_target(user, &groups), "map-roles")
    }

    /// `UserPermissionsV2.canManageGroupMembership(user)`; v1 `canManage(user)` or `manage-group-membership` on the
    /// `Users` resource.
    pub fn can_manage_group_membership(&self, user: &User) -> bool {
        self.store();
        if self.v1().is_some() {
            return self.can_manage_user(user)
                || self.v1_users(&["manage-group-membership"], false);
        }
        let groups = Self::user_groups(user);
        self.has(&["manage-users"])
            || self.eval(Self::user_target(user, &groups), "manage-group-membership")
    }

    /// `UserPermissionsV2.canResetPassword(user)`: `reset-password`, or `manage` when no permission covers it; v1
    /// the interface default `canManage(user)`.
    pub fn can_reset_password(&self, user: &User) -> bool {
        self.store();
        if self.has(&["manage-users"]) {
            return true;
        }
        if self.v1().is_some() {
            return self.can_manage_user(user);
        }
        let Some(e) = self.fgap() else {
            return false;
        };
        let groups = Self::user_groups(user);
        let t = Self::user_target(user, &groups);
        let manage = || e.has_permission(&t, "manage", None);
        e.has_permission(&t, "reset-password", Some(&manage))
    }

    /// `UserPermissionsV2.canImpersonate(user, requester)` without a requester; v1 `canImpersonate() &&
    /// isImpersonatable(user)`.
    pub fn can_impersonate_user(&self, user: &User) -> bool {
        self.store();
        if crate::authz::admin_permissions_v1::enabled() {
            return self.can_impersonate() && self.is_impersonatable(user);
        }
        let groups = Self::user_groups(user);
        self.has(&["impersonation"]) || self.eval(Self::user_target(user, &groups), "impersonate")
    }

    /// `UserPermissions.getAccess(user)`.
    pub fn user_access(&self, user: &User) -> [(&'static str, bool); 6] {
        [
            ("view", self.can_view_user(user)),
            ("manage", self.can_manage_user(user)),
            ("mapRoles", self.can_map_user_roles(user)),
            (
                "manageGroupMembership",
                self.can_manage_group_membership(user),
            ),
            ("impersonate", self.can_impersonate_user(user)),
            ("resetPassword", self.can_reset_password(user)),
        ]
    }

    /// `GroupPermissionsV2.canView(group)`; v1 `view` or `manage` on the group's resource.
    pub fn can_view_group(&self, group: &str) -> bool {
        self.store();
        self.has(&["manage-users", "view-users"])
            || self.eval(Target::one(fgap::GROUPS, group), "view")
            || self.v1_group(group, &["view", "manage"])
    }

    /// `GroupPermissionsV2.canManage(group)`; v1 `manage` on the group's resource.
    pub fn can_manage_group(&self, group: &str) -> bool {
        self.store();
        self.has(&["manage-users"])
            || self.eval(Target::one(fgap::GROUPS, group), "manage")
            || self.v1_group(group, &["manage"])
    }

    /// `GroupPermissionsV2.canViewMembers(group)`; v1 `users().canView()` or `view-members` / `manage-members` on the
    /// group's resource.
    pub fn can_view_members(&self, group: &str) -> bool {
        self.store();
        if self.v1().is_some() {
            return self.can_view_users()
                || self.v1_group(group, &["view-members", "manage-members"]);
        }
        self.has(&["view-users", "manage-users"])
            || self.eval(Target::one(fgap::GROUPS, group), "view-members")
    }

    /// `GroupPermissionsV2.canManageMembers(group)`; v1 `users().canManage()` or `manage-members` on the group's
    /// resource.
    pub fn can_manage_members(&self, group: &str) -> bool {
        self.store();
        if self.v1().is_some() {
            return self.can_manage_users() || self.v1_group(group, &["manage-members"]);
        }
        self.has(&["manage-users"]) || self.eval(Target::one(fgap::GROUPS, group), "manage-members")
    }

    /// `GroupPermissionsV2.canManageMembership(group)`; v1 `canManage(group)` or `manage-membership` on the group's
    /// resource.
    pub fn can_manage_membership(&self, group: &str) -> bool {
        self.store();
        if self.v1().is_some() {
            return self.can_manage_group(group) || self.v1_group(group, &["manage-membership"]);
        }
        self.has(&["manage-users"])
            || self.eval(Target::one(fgap::GROUPS, group), "manage-membership")
    }

    /// The users listing filter of partial evaluation (`PartialEvaluator.getPredicates` for `USERS`): `None` when no
    /// filter applies (no v2 evaluation, or `shouldSkipPartialEvaluation`).
    pub fn users_filter(&self) -> Option<fgap::UserFilter> {
        self.store();
        let e = self.fgap()?;
        if self.skip_partial(&["view-users", "manage-users"]) {
            return None;
        }
        Some(e.user_filter())
    }

    /// The groups (`GROUPS`) or clients (`CLIENTS`) listing filter.
    pub fn id_filter(&self, resource_type: &str) -> Option<fgap::IdFilter> {
        self.store();
        let e = self.fgap()?;
        let roles: &[&str] = if resource_type == fgap::CLIENTS {
            &["view-clients", "manage-clients"]
        } else {
            &["view-users", "manage-users"]
        };
        if (resource_type == fgap::CLIENTS || resource_type == fgap::GROUPS)
            && self.skip_partial(roles)
        {
            return None;
        }
        Some(e.id_filter(resource_type))
    }

    /// `PartialEvaluator.shouldSkipPartialEvaluation`: the admin user holds one of `roles`, or no query role, of the
    /// realm's admin client (`user.hasRole`).
    fn skip_partial(&self, roles: &[&str]) -> bool {
        let Some(f) = self.auth.fgap.as_ref() else {
            return true;
        };
        let client = if self.realm.name == realm::seed::ADMIN_REALM {
            self.realm
                .column_str("master_admin_client")
                .and_then(|id| self.realm.client_by_id(id))
        } else {
            self.realm.client_by_client_id("realm-management")
        };
        let Some(client) = client else {
            return true;
        };
        let holds = |name: &str| {
            self.realm.roles.values().any(|r| {
                r.client.as_deref() == Some(client.id.as_str())
                    && r.name == name
                    && f.subject.effective_roles.contains(&r.id)
            })
        };
        roles.iter().any(|r| holds(r))
            || !["query-clients", "query-groups", "query-users"]
                .iter()
                .any(|r| holds(r))
    }

    /// `Ok` when `allowed`, otherwise the 403 answer (`ForbiddenException`).
    pub fn require(&self, allowed: bool) -> Result<(), crate::http1::Response> {
        if allowed {
            Ok(())
        } else {
            Err(super::error(Some(self.realm), 403, super::FORBIDDEN))
        }
    }

    pub fn can_view_realm(&self) -> bool {
        self.has(&["manage-realm", "view-realm"])
    }

    pub fn can_manage_realm(&self) -> bool {
        self.has(&["manage-realm"])
    }

    pub fn can_view_events(&self) -> bool {
        self.has(&["manage-events", "view-events"])
    }

    pub fn can_manage_events(&self) -> bool {
        self.has(&["manage-events"])
    }

    pub fn can_view_identity_providers(&self) -> bool {
        self.has(&["manage-identity-providers", "view-identity-providers"])
    }

    pub fn can_manage_identity_providers(&self) -> bool {
        self.has(&["manage-identity-providers"])
    }

    pub fn can_view_authorization(&self) -> bool {
        self.has(&["manage-authorization", "view-authorization"])
    }

    pub fn can_manage_authorization(&self) -> bool {
        self.has(&["manage-authorization", "manage-clients"])
    }

    /// `UserPermissionsV2.canView()`; v1 `view` or `manage` on the `Users` resource.
    pub fn can_view_users(&self) -> bool {
        self.store();
        self.has(&["manage-users", "view-users"])
            || self.eval(Target::all(fgap::USERS), "view")
            || self.v1_users(&["view", "manage"], false)
    }

    /// `UserPermissionsV2.canManage()`; v1 `manage` on the `Users` resource.
    pub fn can_manage_users(&self) -> bool {
        self.store();
        self.has(&["manage-users"])
            || self.eval(Target::all(fgap::USERS), "manage")
            || self.v1_users(&["manage"], false)
    }

    pub fn can_query_users(&self) -> bool {
        self.store();
        self.has(&["query-users"]) || self.can_view_users()
    }

    /// `UserPermissions.canImpersonate()`; v1 `impersonate` on the `Users` resource.
    pub fn can_impersonate(&self) -> bool {
        self.store();
        self.has(&["impersonation"]) || self.v1_users(&["impersonate"], false)
    }

    /// `ClientPermissionsV2.canView()`.
    pub fn can_view_clients(&self) -> bool {
        self.store();
        self.has(&["manage-clients", "view-clients"])
            || self.eval(Target::all(fgap::CLIENTS), "view")
    }

    /// `ClientPermissionsV2.canManage()`.
    pub fn can_manage_clients(&self) -> bool {
        self.store();
        self.has(&["manage-clients"]) || self.eval(Target::all(fgap::CLIENTS), "manage")
    }

    /// `ClientPermissionsV2.canView(client)`; v1 `hasView(client) || canConfigure(client)` (the client's view,
    /// configure or manage permission).
    pub fn can_view_client(&self, client: &str) -> bool {
        self.store();
        self.has(&["manage-clients", "view-clients"])
            || self.eval(Target::one(fgap::CLIENTS, client), "view")
            || self.v1_client(client, "view.permission.client.", "view")
            || (self.v1().is_some() && self.can_configure_client(client))
    }

    /// `ClientPermissionsV2.canManage(client)`; v1 the client's manage permission.
    pub fn can_manage_client(&self, client: &str) -> bool {
        self.store();
        self.has(&["manage-clients"])
            || self.eval(Target::one(fgap::CLIENTS, client), "manage")
            || self.v1_client(client, "manage.permission.client.", "manage")
    }

    /// `ClientPermissions.canConfigure(client)`: v1 `canManage(client)` or the client's configure permission;
    /// `ClientPermissionsV2` redirects it to `canManage(client)`.
    pub fn can_configure_client(&self, client: &str) -> bool {
        self.store();
        self.can_manage_client(client)
            || self.v1_client(client, "configure.permission.client.", "configure")
    }

    /// `ClientPermissionsV2.canMapRoles(client)`; v1 the client's map-roles permission.
    pub fn can_map_client_roles(&self, client: &str) -> bool {
        self.store();
        self.eval(Target::one(fgap::CLIENTS, client), "map-roles")
            || self.v1_any_realm().is_some_and(|v| {
                v.client_permission(client, "map-roles.permission.client.", "map-roles")
            })
    }

    /// `ClientPermissionsV2.canMapCompositeRoles(client)`; v1 the client's map-roles-composite permission.
    pub fn can_map_client_composite_roles(&self, client: &str) -> bool {
        self.store();
        self.eval(Target::one(fgap::CLIENTS, client), "map-roles-composite")
            || self.v1_any_realm().is_some_and(|v| {
                v.client_permission(
                    client,
                    "map-roles-composite.permission.client.",
                    "map-roles-composite",
                )
            })
    }

    /// `ClientPermissionsV2.canMapClientScopeRoles(client)`; v1 the client's map-roles-client-scope permission.
    pub fn can_map_client_scope_roles(&self, client: &str) -> bool {
        self.store();
        self.eval(Target::one(fgap::CLIENTS, client), "map-roles-client-scope")
            || self.v1_any_realm().is_some_and(|v| {
                v.client_permission(
                    client,
                    "map-roles-client-scope.permission.client.",
                    "map-roles-client-scope",
                )
            })
    }

    /// `ClientPermissions.canList()`; `ClientPermissionsV2.canList()` (`query-clients` or `canView()`) when v2 is on.
    pub fn can_list_clients(&self) -> bool {
        self.store();
        if crate::authz::admin_permissions::v2_enabled() {
            return self.has(&["query-clients"]) || self.can_view_clients();
        }
        self.can_view_clients() || self.has(&["query-clients", "query-users"])
    }

    /// `ClientPermissions.canListClientScopes()`.
    pub fn can_list_client_scopes(&self) -> bool {
        self.store();
        self.can_view_clients() || self.has(&["query-clients"])
    }

    /// `GroupPermissionsV2.canView()`.
    pub fn can_view_groups(&self) -> bool {
        self.store();
        self.has(&["manage-users", "view-users"]) || self.eval(Target::all(fgap::GROUPS), "view")
    }

    /// `GroupPermissionsV2.canManage()`.
    pub fn can_manage_groups(&self) -> bool {
        self.store();
        self.has(&["manage-users"]) || self.eval(Target::all(fgap::GROUPS), "manage")
    }

    /// `GroupPermissions.canList()`.
    pub fn can_list_groups(&self) -> bool {
        self.store();
        self.has(&["query-groups"]) || self.can_view_groups()
    }

    /// `RolePermissions.canList(realm)`: realm roles.
    pub fn can_list_realm_roles(&self) -> bool {
        self.store();
        self.can_view_realm()
            || self.has(&[
                "query-users",
                "query-clients",
                "query-realms",
                "query-groups",
            ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(client_roles: &[(&str, &[&str])], realm_roles: &[&str]) -> Identity {
        Identity {
            realm_roles: realm_roles.iter().map(|s| s.to_string()).collect(),
            client_roles: client_roles
                .iter()
                .map(|(c, r)| (c.to_string(), r.iter().map(|s| s.to_string()).collect()))
                .collect(),
        }
    }

    #[test]
    fn identity_reads_token_claims_and_checks_client_roles() {
        let token = json!({
            "realm_access": {"roles": ["create-realm"]},
            "resource_access": {"master-realm": {"roles": ["view-realm"]}}
        });
        let id = Identity::from_claims(&token);
        assert!(id.has_realm_role("create-realm"));
        assert!(id.has_one_client_role("master-realm", &["manage-realm", "view-realm"]));
        assert!(!id.has_one_client_role("master-realm", &["manage-realm"]));
        assert!(!id.has_one_client_role("realm-management", &["view-realm"]));
        let empty = identity(&[], &[]);
        assert!(!empty.has_realm_role("admin"));
    }

    #[test]
    fn permissions_check_the_target_realms_admin_client() {
        let tables = realm::seed::master_realm(None, &HashMap::new()).unwrap();
        let master = Arc::new(Realm::from_tables(&tables, "master").unwrap());
        let client = master.client_by_client_id("admin-cli").unwrap().clone();
        let user = User {
            id: "u".into(),
            realm_id: master.id.clone(),
            ..Default::default()
        };
        let auth = AdminAuth {
            realm: master.clone(),
            user,
            client,
            token: Value::Null,
            identity: identity(&[("master-realm", &["view-users", "query-clients"])], &[]),
            scoped_role_ids: Default::default(),
            fgap: None,
        };
        let p = auth.on(&master);
        assert!(p.can_view_users() && p.can_query_users() && p.can_list_groups());
        assert!(!p.can_manage_users() && !p.can_view_realm());
        assert!(p.can_list_clients() && !p.can_view_clients());
        assert!(p.can_list_realm_roles());
        assert_eq!(p.require(false).unwrap_err().status, 403);
        assert!(p.require(true).is_ok());
    }

    #[test]
    fn bearer_accepts_bearer_in_any_case_and_exactly_two_words() {
        let req = |v: &str| Request {
            method: "GET".into(),
            target: "/admin/realms".into(),
            headers: vec![("Authorization".into(), v.into())],
            body: Vec::new(),
            peer: None,
            forwarded_for: None,
        };
        assert_eq!(bearer(&req("bearer abc")), Ok((false, "abc")));
        assert_eq!(bearer(&req("  Bearer   abc ")), Ok((false, "abc")));
        assert_eq!(bearer(&req("DPoP abc")), Ok((true, "abc")));
        assert_eq!(bearer(&req("dpop abc")), Err(Failure::UNAUTHORIZED));
        assert_eq!(bearer(&req("Basic abc")), Err(Failure::UNAUTHORIZED));
        assert_eq!(bearer(&req("Bearer a b")), Err(Failure::UNAUTHORIZED));
    }

    #[test]
    fn parse_needs_json_header_and_object_payload() {
        assert!(parse("eyJhbGciOiJSUzI1NiJ9.eyJ4IjoxfQ.abc").is_some());
        assert!(parse("garbage").is_none());
        assert!(parse("abc.def.ghi").is_none());
    }
}
