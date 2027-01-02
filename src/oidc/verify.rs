//! What the token-consuming endpoints (revocation, introspection, userinfo, logout) share: decoding a token with the
//! realm key its header names (`DefaultTokenManager.decode` / `TokenVerifier` with a `SignatureVerifierContext`), the
//! single-use store of revoked access token ids (`SingleUseObjectProvider.REVOKED_KEY`), and the user session lookup
//! for an access token (`UserSessionUtil.findValidSessionForAccessToken`) over the persisted session rows.

use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::session::{self, StoredSession};
use crate::crypto;
use crate::http1::Request;
use crate::realm::model::Client;
use crate::realm::{Key, Realm};

/// `Errors.USER_SESSION_NOT_FOUND`.
pub const USER_SESSION_NOT_FOUND: &str = "user_session_not_found";
/// `Errors.USER_NOT_FOUND`.
pub const USER_NOT_FOUND: &str = "user_not_found";
/// `Errors.USER_DISABLED`.
pub const USER_DISABLED: &str = "user_disabled";
/// `Errors.INVALID_TOKEN`.
pub const INVALID_TOKEN: &str = "invalid_token";
/// `Errors.SESSION_EXPIRED`.
pub const SESSION_EXPIRED: &str = "session_expired";

/// A decoded token: its JOSE header and its claims.
#[derive(Debug, Clone)]
pub struct Token {
    pub header: Value,
    pub claims: Value,
}

impl Token {
    pub fn text(&self, name: &str) -> Option<&str> {
        self.claims.get(name).and_then(Value::as_str)
    }

    pub fn num(&self, name: &str) -> Option<i64> {
        self.claims.get(name).and_then(Value::as_i64)
    }

    pub fn typ(&self) -> Option<&str> {
        self.text("typ")
    }

    pub fn jti(&self) -> Option<&str> {
        self.text("jti")
    }

    pub fn iat(&self) -> i64 {
        self.num("iat").unwrap_or(0)
    }

    /// `JsonWebToken.isActive`: not expired (`exp` 0 or absent never expires) and past `nbf`.
    pub fn is_active(&self, now: i64) -> bool {
        let expired = self.num("exp").is_some_and(|e| e != 0 && now > e);
        let not_before = self.num("nbf").is_none_or(|n| now >= n);
        !expired && not_before
    }

    /// `JsonWebToken.isIssuedBeforeSessionStart`.
    pub fn issued_before(&self, started: i64) -> bool {
        self.iat() + 1 < started
    }
}

/// `DefaultTokenManager.decode` (`session.tokens().decode`): the signature algorithm from the header, the key by `kid`
/// (the realm's active key of that algorithm when the header has none), `None` for anything that does not verify or
/// parse. Callers whose upstream builds `SignatureProvider.verifier(kid)` themselves (`verifyIdentityToken`,
/// `TokenVerifier` in userinfo, introspection, client registration) use [`decode_by_kid`].
pub fn decode(realm: &Realm, encoded: &str) -> Option<Token> {
    decode_with(realm, encoded, true)
}

/// `verifyIdentityToken`'s and `expireUserSessionCookie`'s `SignatureProvider.verifier(kid)`: the key named by the
/// header's `kid` alone. `DefaultKeyManager.getKey` finds no key for a `null` kid ("kid is null, can't find public
/// key"), so a token without `kid` is refused even when the realm's active key signed it (scenarios
/// `bearer_token_without_kid` for account and admin REST, `oidc_token_without_kid` for userinfo and introspection,
/// where revocation, on [`decode`], still accepts it).
pub fn decode_by_kid(realm: &Realm, encoded: &str) -> Option<Token> {
    decode_with(realm, encoded, false)
}

fn decode_with(realm: &Realm, encoded: &str, active_fallback: bool) -> Option<Token> {
    let header: Value =
        serde_json::from_slice(&crypto::b64url_decode(encoded.split('.').next()?)?).ok()?;
    let alg = header.get("alg")?.as_str()?;
    let key: &Key = match header.get("kid").and_then(Value::as_str) {
        Some(kid) => realm.keys.iter().find(|k| {
            k.kid == kid && k.key_use == "SIG" && k.status().enabled() && k.algorithm == alg
        })?,
        None if active_fallback => realm.active_key("SIG", alg)?,
        None => return None,
    };
    let (header, claims) = super::jose::verify(encoded, key)?;
    claims.is_object().then_some(Token { header, claims })
}

/// `Urls.realmIssuer` for the request's frontend base URI: the realm base with the realm `frontendUrl`'s query and
/// fragment after it ([`realm_base`]).
pub fn realm_url(request: &Request, realm: &Realm) -> String {
    realm_base(request, realm).to_string()
}

/// `RealmsResource.realmBaseUrl(uriInfo)` for the realm: what realm URLs are joined to (`Base::join`). The endpoints
/// that reach here have already answered 500 where `getBaseUri` throws ([`super::uri_failure`]); should one not have,
/// the realm `frontendUrl` is ignored instead (`hostname::realm_issuer`).
pub fn realm_base(request: &Request, realm: &Realm) -> crate::hostname::Base {
    crate::hostname::try_realm_issuer(request, realm).unwrap_or_else(|_| crate::hostname::Base {
        prefix: crate::hostname::realm_issuer(request, realm),
        suffix: String::new(),
    })
}

/// `TokenManager.NotBeforeCheck.forModel(client)`: the smaller of the client's and the realm's non-zero `notBefore`.
pub fn client_not_before(realm: &Realm, client: &Client) -> i64 {
    match (client.not_before, realm.not_before) {
        (0, r) => r,
        (c, 0) => c,
        (c, r) => c.min(r),
    }
}

/// `ClusterProvider.getClusterStartupTime` (what `PersistentUserSessionProvider.getStartupTime` answers): the
/// server's start, epoch seconds; first called when the server starts.
pub fn startup_time() -> i64 {
    static STARTUP: OnceLock<i64> = OnceLock::new();
    *STARTUP.get_or_init(|| crate::clock::seconds(super::password::now_millis()))
}

fn revoked() -> &'static Mutex<HashMap<String, i64>> {
    static REVOKED: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    REVOKED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `singleUseStore.put(jti + REVOKED_KEY, lifespan)`: an access token id kept as revoked for `lifespan` seconds.
/// The node-local half only; `revoke_and_persist` also writes the `REVOKED_TOKEN` row.
pub fn revoke_access_token(jti: &str, now: i64, lifespan: i64) {
    let mut map = revoked().lock().expect("revoked tokens");
    map.retain(|_, until| *until >= now);
    map.insert(jti.to_owned(), now + lifespan);
}

/// `InfinispanSingleUseObjectProvider.put(jti + REVOKED_KEY, lifespan)` with `persistRevokedTokens` (on by default):
/// the node-local entry and `JpaRevokedTokensPersisterProvider.revokeToken`'s `REVOKED_TOKEN` row (`expire` = now +
/// lifespan; an existing row only ever gets a later `expire`).
pub async fn revoke_and_persist(jti: &str, now: i64, lifespan: i64) -> Result<(), String> {
    revoke_access_token(jti, now, lifespan);
    let expire = now + lifespan;
    let rows = crate::store::backend()
        .select("revoked_token", &[("id", Value::from(jti))])
        .await?;
    let write = match rows.iter().next() {
        Some(r) if r.value("expire").as_i64().unwrap_or(0) < expire => {
            crate::store::Write::Update {
                table: "revoked_token",
                key: vec![("id", Value::from(jti))],
                set: vec![("expire", Value::from(expire))],
            }
        }
        Some(_) => return Ok(()),
        None => crate::store::Write::Insert {
            table: "revoked_token",
            values: vec![("id", Value::from(jti)), ("expire", Value::from(expire))],
        },
    };
    crate::store::backend().execute(&[write]).await
}

/// `RevokedTokenProvider.put(key, lifespan)` of Keycloak 26.8.4: whether `key` is put for the first time. The node-local
/// entry decides between the requests of this node, the `REVOKED_TOKEN` row's primary key between the nodes of a
/// database.
pub async fn use_once(key: &str, now: i64, lifespan: i64) -> Result<bool, String> {
    let expire = now.saturating_add(lifespan);
    {
        let mut map = revoked().lock().expect("revoked tokens");
        map.retain(|_, until| *until >= now);
        if map.contains_key(key) {
            return Ok(false);
        }
        map.insert(key.to_owned(), expire);
    }
    let stored = persist_first(key, now, expire).await;
    if stored.is_err() {
        revoked().lock().expect("revoked tokens").remove(key);
    }
    stored
}

/// The `REVOKED_TOKEN` row of [`use_once`]: `false` when another node holds one that is still valid. An expired one is
/// replaced in the same transaction, and only as it was read.
async fn persist_first(key: &str, now: i64, expire: i64) -> Result<bool, String> {
    let rows = crate::store::backend()
        .select("revoked_token", &[("id", Value::from(key))])
        .await?;
    let mut writes = Vec::new();
    if let Some(row) = rows.iter().next() {
        let until = row.value("expire").as_i64().unwrap_or(0);
        if until >= now {
            return Ok(false);
        }
        writes.push(crate::store::Write::Delete {
            table: "revoked_token",
            key: vec![("id", Value::from(key)), ("expire", Value::from(until))],
        });
    }
    writes.push(crate::store::Write::Insert {
        table: "revoked_token",
        values: vec![("id", Value::from(key)), ("expire", Value::from(expire))],
    });
    match crate::store::backend().execute(&writes).await {
        Ok(()) => Ok(true),
        Err(e) if crate::store::unique_violation(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// `InfinispanSingleUseObjectProviderFactory.initialize`: the persisted revoked tokens still valid
/// (`getAllRevokedTokens`, `expire > now`) are loaded into the node-local store when the server starts.
pub async fn load_persisted_revoked_tokens() -> Result<(), String> {
    let now = crate::clock::current_time();
    let rows = crate::store::backend().select("revoked_token", &[]).await?;
    let mut map = revoked().lock().expect("revoked tokens");
    for r in rows.iter() {
        let expire = r.value("expire").as_i64().unwrap_or(0);
        if expire > now {
            map.insert(r.str("id").to_owned(), expire);
        }
    }
    Ok(())
}

/// `JpaRevokedTokensPersisterProvider.expireTokens` (the `ClearExpiredRevokedTokens` task): deletes the
/// `REVOKED_TOKEN` rows with `expire < now`. The node-local entries lapse on their own, as Infinispan's do.
pub async fn expire_persisted_revoked_tokens() -> Result<(), String> {
    let now = crate::clock::current_time();
    let rows = crate::store::backend().select("revoked_token", &[]).await?;
    let ids: Vec<String> = rows
        .iter()
        .filter(|r| r.value("expire").as_i64().unwrap_or(0) < now)
        .map(|r| r.str("id").to_owned())
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    crate::store::backend()
        .execute(&[crate::store::Write::DeleteIn {
            table: "revoked_token",
            column: "id",
            values: ids,
        }])
        .await
}

/// `TokenManager.TokenRevocationCheck`: the token id is not in the revoked store.
pub fn is_revoked(jti: Option<&str>, now: i64) -> bool {
    let Some(jti) = jti else {
        return false;
    };
    revoked()
        .lock()
        .expect("revoked tokens")
        .get(jti)
        .is_some_and(|until| *until >= now)
}

/// Which sessions a token may be checked against (`AccessTokenContext.SessionType` or the refresh token's type).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lookup {
    pub online: bool,
    pub offline: bool,
    /// `isAllowTransientUserSession`: a token without a session gets a transient one.
    pub transient: bool,
    /// `isAllowTransientClientSession` (an exchanged access token of a client without a client session): the user
    /// session needs none, and gets one for this request.
    pub transient_client: bool,
}

/// `AccessTokenContext.SessionType` from the token id's prefix (`DefaultTokenContextEncoderProvider`): whether the
/// online and the offline session may be looked up (`findValidSessionForAccessToken`), and whether a token without a
/// session gets a transient one. Ids without a context (ID and refresh tokens, tokens of Keycloak before 26.2) allow
/// all three.
pub fn access_lookup(token: &Token) -> Lookup {
    session_lookup(token.jti().unwrap_or(""))
}

/// `findValidSessionForRefreshToken`: by the token type.
pub fn refresh_lookup(token: &Token) -> Lookup {
    let (online, offline) = match token.typ() {
        Some("Offline") => (false, true),
        Some("Refresh") => (true, false),
        _ => (false, false),
    };
    Lookup {
        online,
        offline,
        transient: false,
        transient_client: false,
    }
}

fn session_lookup(jti: &str) -> Lookup {
    let kind = jti
        .split_once(':')
        .map(|(context, _)| context.get(..2).unwrap_or_default());
    let (online, offline, transient) = match kind {
        // `UNKNOWN`: an id without a context (ID tokens, tokens of Keycloak before 26.2).
        None | Some("un") => (true, true, true),
        Some("on" | "nt") => (true, false, false),
        Some("of" | "ft") => (false, true, false),
        Some("tr") => (false, false, true),
        _ => (true, true, false),
    };
    Lookup {
        online,
        offline,
        transient,
        transient_client: matches!(kind, Some("nt" | "ft")),
    }
}

/// `AuthenticationManager.isSessionValid(realm, userSession)` with persistent user sessions (no idle window): a session
/// whose `identity_provider` note names a broker the realm no longer has is invalid ("associated idp was removed"), a
/// remember-me one once the realm turns remember me off, then [`session_alive`]. The callers of `isSessionValid` (token
/// refresh, the code exchange, `UserSessionUtil.findValidSession` for userinfo and the SSO cookie) use this. The
/// session listings and lookups that go through the session provider alone (admin, account and ui-ext listings, `DELETE
/// sessions/{id}`, `logoutOtherSessions`, the testing `remove-user-session` and the session cache's load) use
/// [`session_alive`]: the oracle still lists such a session (scenario `broker_removed_idp_session`), and a remember-me
/// one after the realm turns remember me off (scenarios `session_listings_remember_me_off`,
/// `testsuite_remove_user_session_remember_me_off`, `testsuite_session_load_remember_me_off`).
pub fn is_session_valid(realm: &Realm, s: &StoredSession, now_ms: i64) -> bool {
    if let Some(alias) = s
        .notes
        .get(super::broker::IDENTITY_PROVIDER_NOTE)
        .and_then(Value::as_str)
        && !realm
            .identity_providers
            .iter()
            .any(|i| i.alias.as_deref() == Some(alias))
    {
        return false;
    }
    // A remember-me session is invalid once the realm turns remember me off.
    if s.remember_me && !realm.column_bool("remember_me") {
        return false;
    }
    session_alive(realm, s, now_ms)
}

/// The idle and max lifespan timeouts alone: a session past them is one the oracle's session provider no longer
/// returns, so no invalid-session callback runs for it, and no listing shows it.
pub fn session_alive(realm: &Realm, s: &StoredSession, now_ms: i64) -> bool {
    times_alive(
        realm,
        s.offline,
        s.remember_me,
        s.started,
        s.last_session_refresh,
        now_ms,
    )
}

/// [`session_alive`] over a session's columns (`started` and `last_refresh` in seconds): `isSessionValid`'s timeouts
/// with persistent user sessions, so no `IDLE_TIMEOUT_WINDOW_SECONDS` (scenario `admin_bearer_session_idle_window`:
/// the admin and account bearer paths refuse a session idle 2 s past its timeout), a remember-me session living by the
/// larger of the regular and remember-me timeouts (`RealmExpiration`).
pub fn times_alive(
    realm: &Realm,
    offline: bool,
    remember_me: bool,
    started: i64,
    last_refresh: i64,
    now_ms: i64,
) -> bool {
    let lifespan =
        super::password::user_session_max_lifespan(realm, started * 1000, offline, remember_me);
    let idle = super::password::user_session_idle(realm, last_refresh * 1000, offline, remember_me);
    idle > now_ms && (lifespan == -1 || lifespan > now_ms)
}

/// `UserSessionUtil.findValidSession` for a client: the online session holding a client session of `client`, else the
/// offline one (as `lookup` allows), checked for validity and for the token being issued after both started. `Err`
/// carries the `Errors` code. For callers whose `invalidSessionCallback` is a no-op (userinfo, introspection,
/// revocation); `verifyIdentityToken`'s bearer paths use [`find_valid_session_or_invalid`].
pub async fn find_valid_session(
    realm: &Realm,
    token: &Token,
    client: &Client,
    lookup: Lookup,
    now_ms: i64,
) -> Result<Result<StoredSession, &'static str>, String> {
    Ok(
        find_valid_session_or_invalid(realm, token, client, lookup, now_ms)
            .await?
            .map_err(|i| i.code),
    )
}

/// A refusal of `findValidSession`: the `Errors` code and, when upstream hands one to the `invalidSessionCallback`
/// (`UserSessionValidationResult.error(code, session, callback)`), the online session it runs for. An offline session
/// is left out: `verifyIdentityToken`'s callback ignores it ("Ignored for offline session for now?").
#[derive(Debug)]
pub struct Invalid {
    pub code: &'static str,
    pub session: Option<StoredSession>,
}

/// [`find_valid_session`] keeping the session the callback runs for: one the session provider returns (this realm's,
/// within its timeouts, [`session_alive`]) whose token was issued before its client session or the session started
/// (`Errors.INVALID_TOKEN`), or which `isSessionValid` refuses (`Errors.SESSION_EXPIRED`).
pub async fn find_valid_session_or_invalid(
    realm: &Realm,
    token: &Token,
    client: &Client,
    lookup: Lookup,
    now_ms: i64,
) -> Result<Result<StoredSession, Invalid>, String> {
    let refused = |code: &'static str| Invalid {
        code,
        session: None,
    };
    let Lookup {
        online,
        offline,
        transient_client,
        ..
    } = lookup;
    let Some(sid) = token.text("sid") else {
        if lookup.transient {
            let transient = transient_session(realm, token, client, now_ms).await?;
            if let Ok(stored) = &transient {
                stored.set_context();
            }
            return Ok(transient.map_err(refused));
        }
        return Ok(Err(refused(USER_SESSION_NOT_FOUND)));
    };
    let mut found = false;
    let mut expired = None;
    for (allowed, flag) in [(online, false), (offline, true)] {
        if !allowed {
            continue;
        }
        let Some(mut stored) = session::load(sid, flag, &client.id).await? else {
            continue;
        };
        if transient_client {
            // `createTransientSessionForClient(userSession, client)`: the stored client session, if any, is not read.
            stored.client = Some(session::StoredClientSession {
                client_id: client.id.clone(),
                timestamp: stored.started,
                version: 0,
                notes: serde_json::Map::new(),
                action: None,
            });
        }
        let Some(client_session) = &stored.client else {
            continue;
        };
        found = true;
        // What the provider returns, and the callback is handed: an online session of this realm within its timeouts.
        let returned =
            !flag && stored.realm_id == realm.id && session_alive(realm, &stored, now_ms);
        let invalid = |code, stored: StoredSession| Invalid {
            code,
            session: returned.then_some(stored),
        };
        if token.issued_before(client_session.started()) {
            return Ok(Err(invalid(INVALID_TOKEN, stored)));
        }
        if is_session_valid(realm, &stored, now_ms) {
            if token.issued_before(stored.started) {
                return Ok(Err(invalid(INVALID_TOKEN, stored)));
            }
            // `UserSessionValidationResult.validSession`: the context's user session.
            stored.set_context();
            return Ok(Ok(stored));
        }
        if returned {
            expired = Some(stored);
        }
    }
    Ok(Err(if found {
        Invalid {
            code: SESSION_EXPIRED,
            session: expired,
        }
    } else {
        refused(USER_SESSION_NOT_FOUND)
    }))
}

/// `UserSessionUtil.createTransientSessionForClient` for a token without a session: the user by `sub` (else by
/// `preferred_username`), enabled; a session that exists for this request only, with no notes, and a client session
/// of `client`.
async fn transient_session(
    realm: &Realm,
    token: &Token,
    client: &Client,
    now_ms: i64,
) -> Result<Result<StoredSession, &'static str>, String> {
    let mut user = match token.text("sub") {
        Some(sub) => crate::users::by_id_in(&realm.id, sub).await?,
        None => None,
    };
    if user.is_none()
        && let Some(username) = token.text("preferred_username")
    {
        user = crate::users::by_username(&realm.id, username).await?;
    }
    let Some(user) = user else {
        return Ok(Err(USER_NOT_FOUND));
    };
    if !user_enabled(realm, &user).await? {
        return Ok(Err(USER_DISABLED));
    }
    // `attachAuthenticationSession`: the single-request session's `createAuthenticationSession` puts itself into the
    // context (`RootAuthenticationSessionAdapter.java:157`). keyclaw keeps none here, so the ids are made up for
    // the MDC, their only reader.
    for (key, len) in [("authenticationSessionId", 18), ("authenticationTabId", 8)] {
        if crate::logging::mdc_wants(key) {
            crate::logging::mdc_request_put(key, Some(&crypto::secure_id_b64(len)));
        }
    }
    let now = crate::clock::seconds(now_ms);
    Ok(Ok(StoredSession {
        id: crypto::uuid_v4(),
        user_id: user.id.clone(),
        realm_id: realm.id.clone(),
        offline: false,
        started: now,
        last_session_refresh: now,
        version: 0,
        remember_me: false,
        notes: serde_json::Map::new(),
        // `clientConnection.getRemoteHost()` of the request (kept while MDC logging is on, the key's only reader).
        ip_address: crate::logging::request_remote_host().unwrap_or_default(),
        client: Some(session::StoredClientSession {
            client_id: client.id.clone(),
            timestamp: now,
            version: 0,
            notes: serde_json::Map::new(),
            action: None,
        }),
        broker_session_id: None,
        broker_user_id: None,
        logging_out: false,
        transient_user: Some(Box::new(user)),
    }))
}

/// `UserModel.isEnabled` as `UserStorageManager.validateFederatedUser` answers it: a user of a disabled user storage
/// provider is a `ReadOnlyUserModelDelegate(user, false)`, never enabled, whatever is stored.
pub async fn user_enabled(realm: &Realm, user: &crate::users::User) -> Result<bool, String> {
    Ok(user.enabled && !crate::admin::users::read_only(realm, user).await?)
}

/// Whether a grant without a login of its own may act for a user ([`user_access`]).
pub enum UserAccess {
    Allowed,
    /// Not [`user_enabled`].
    Disabled,
    /// Locked out by brute force detection: the event error.
    LockedOut(&'static str),
}

/// The user as the CIBA and device grants check it: enabled, then `getDisabledByBruteForceEventError`.
pub async fn user_access(realm: &Realm, user: &crate::users::User) -> Result<UserAccess, String> {
    if !user_enabled(realm, user).await? {
        return Ok(UserAccess::Disabled);
    }
    Ok(crate::admin::attack_detection::disabled_error(realm, user)
        .map_or(UserAccess::Allowed, UserAccess::LockedOut))
}

/// The user's role mappings with those of their groups and the groups' parents.
pub async fn user_role_ids(user: &crate::users::User) -> Result<Vec<String>, String> {
    let mut role_ids = user.role_ids.clone();
    for g in &user.groups {
        role_ids.extend(crate::users::group_role_ids_with_parents(g).await?);
    }
    Ok(role_ids)
}

/// `UserSessionUtil.isOfflineAccessGranted`: the client session context of scope `offline_access` still allows the
/// `offline_access` client scope.
pub fn offline_access_granted(
    realm: &Realm,
    client: &Client,
    user: &crate::users::User,
    role_ids: &[String],
) -> bool {
    let ctx =
        super::tokens::Context::new(realm, client, user, role_ids, Some("offline_access"), "rt");
    realm
        .client_scope_by_name("offline_access")
        .is_some_and(|o| ctx.allowed.iter().any(|s| s.id() == o.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_ids_name_the_sessions_to_look_up() {
        let l = |online, offline, transient| Lookup {
            online,
            offline,
            transient,
            transient_client: false,
        };
        let exchanged = |online, offline| Lookup {
            transient_client: true,
            ..l(online, offline, false)
        };
        assert_eq!(session_lookup("ntrtte:1"), exchanged(true, false));
        assert_eq!(session_lookup("ftrtte:1"), exchanged(false, true));
        assert_eq!(session_lookup("onrtro:1"), l(true, false, false));
        assert_eq!(session_lookup("ofltrt:1"), l(false, true, false));
        assert_eq!(session_lookup("trrtcc:1"), l(false, false, true));
        assert_eq!(session_lookup("8f2c"), l(true, true, true));
    }

    #[test]
    fn revoked_ids_expire() {
        revoke_access_token("x-test", 100, 10);
        assert!(is_revoked(Some("x-test"), 105));
        assert!(is_revoked(Some("x-test"), 110));
        assert!(!is_revoked(Some("x-test"), 111));
        assert!(!is_revoked(Some("y-test"), 105));
        assert!(!is_revoked(None, 105));
    }
}
