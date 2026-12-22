//! Authentication sessions (`RootAuthenticationSessionModel` with its tabs, `AuthenticationSessionModel`) as the
//! browser login keeps them between the authorization endpoint and the login actions, and the cookies that carry them:
//!
//! - `AUTH_SESSION_ID`: `AuthenticationSessionManager.setAuthSessionCookie`, the root session id signed with the
//!   realm's active `HS512` key (`signAndEncodeToBase64AuthSessionId`), and its check
//!   (`decodeBase64AndValidateSignature`, against the active key only).
//! - `KC_AUTH_SESSION_HASH`: `setAuthSessionIdHashCookie`, the id's SHA-256 (base64, no padding).
//! - `KC_RESTART`: `RestartLoginCookie`, an internal `HS512` JWS encrypted with `TokenUtil.jweDirectEncode` (`dir`,
//!   `A128CBC-HS256` for the realm's 16-byte AES key).
//! - `client_data`: `ClientData.encode`, the redirect URI, response type and mode and state as base64url JSON.
//!
//! Keycloak keeps the sessions in the `authenticationSessions` Infinispan cache (local in `start-dev`); keyclaw
//! keeps them in process memory. Each write gives the entry the lifespan `SessionTimeouts.getAuthSessionLifespanMS`
//! computes, `timestamp - Time.currentTime() + SessionExpiration.getAuthSessionLifespan(realm)` seconds, and the entry
//! expires that long after the write on the caches' clock ([`crate::clock::cache_time_millis`]): Infinispan's own time
//! service, which `Time.setOffset` (`testing-timeoffset`) does not move unless the old suite's testing time service is
//! set. A negative lifespan is Infinispan's "never expires". A read of the entry (`get`, `containsKey`) drops it once
//! expired; `size` and the key set skip it without dropping it, and the expiration reaper drops every expired one (the
//! old suite's `testing/cache/authenticationSessions`, scenario `testsuite_providers_present_cache_auth_sessions`).
//!
//! The root session's timestamp is `RootAuthenticationSessionModel.setTimestamp`: set when the root session or a tab
//! is created or a tab removed, and by the flow wherever upstream calls it (code generation, `checkClientSession`,
//! `resetFlow`, `ClientSessionCode.setAction`). keyclaw saves a root session at those points with [`store`], which
//! sets it; a save where upstream leaves it alone (a used-up code, the page-expired page) is [`store_untouched`].
//! `ClientSessionCode.isActionActive` measures the action lifespans against it ([`is_action_active`]).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::jose;

use crate::crypto;
use crate::json::ObjectWriter;
use crate::realm::{Material, Realm};

/// One tab of a root authentication session (`AuthenticationSessionModel`).
#[derive(Clone, Debug)]
pub struct AuthSession {
    pub tab_id: String,
    /// The client's internal id and `clientId`.
    pub client_uuid: String,
    pub client_id: String,
    /// `getRedirectUri`: the verified redirect URI.
    pub redirect_uri: String,
    /// `getAction`: `AUTHENTICATE` until the flow finishes.
    pub action: String,
    /// `getClientNotes`, in the order they were set (a `ConcurrentHashMap` upstream; order is not contract).
    pub client_notes: Vec<(String, String)>,
    /// `ClientSessionCode`'s active code (`session_code` of the action URL), regenerated with every form.
    pub active_code: Option<String>,
    /// The execution the form posts to (`AuthenticationProcessor.CURRENT_AUTHENTICATION_EXECUTION`).
    pub execution: Option<String>,
    /// The `ATTEMPTED_USERNAME` auth note.
    pub attempted_username: Option<String>,
    /// The client data of the authorization request (`client_data`).
    pub client_data: String,
}

impl AuthSession {
    pub fn note(&self, name: &str) -> Option<&str> {
        self.client_notes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// `getProtocol`: `saml` for a tab the SAML endpoint created (its client notes hold `saml_binding`, which
    /// `SamlService` sets on every SAML tab and the restart cookie carries back), else `openid-connect`.
    pub fn protocol(&self) -> &'static str {
        if self.note("saml_binding").is_some() {
            "saml"
        } else {
            "openid-connect"
        }
    }

    /// `setClientNote(name, null)`.
    pub fn remove_note(&mut self, name: &str) {
        self.client_notes.retain(|(k, _)| k != name);
    }

    pub fn set_note(&mut self, name: &str, value: &str) {
        match self.client_notes.iter_mut().find(|(k, _)| k == name) {
            Some((_, v)) => *v = value.to_owned(),
            None => self.client_notes.push((name.to_owned(), value.to_owned())),
        }
    }
}

/// A root authentication session: its id (the user session's id once the login finishes), realm, timestamp (epoch
/// seconds) and tabs.
#[derive(Clone, Debug)]
pub struct RootSession {
    pub id: String,
    pub realm_id: String,
    pub timestamp: i64,
    pub tabs: Vec<AuthSession>,
}

/// A cached root session and when its entry expires (caches' clock, epoch milliseconds; `None`: never).
struct Entry {
    root: RootSession,
    expires: Option<i64>,
}

impl Entry {
    /// Whether the entry's lifespan ran out at the caches' clock `now`.
    fn expired(&self, now: i64) -> bool {
        self.expires.is_some_and(|at| at <= now)
    }
}

fn sessions() -> &'static Mutex<HashMap<String, Entry>> {
    static SESSIONS: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `SessionExpiration.getAuthSessionLifespan`: the longest of `accessCodeLifespanLogin`, `accessCodeLifespanUserAction`
/// and `accessCodeLifespan`.
pub fn auth_session_lifespan(realm: &Realm) -> i64 {
    realm
        .column_i64("login_lifespan")
        .max(realm.column_i64("user_action_lifespan"))
        .max(realm.column_i64("access_code_lifespan"))
}

/// The entry's expiry for a write now: `getAuthSessionLifespanMS` from the caches' clock, `None` when negative.
fn expires(root: &RootSession) -> Option<i64> {
    let lifespan =
        crate::realm::realm_by_id(&root.realm_id).map_or(0, |r| auth_session_lifespan(&r));
    let ms = (root.timestamp - crate::clock::current_time() + lifespan) * 1000;
    (ms >= 0).then(|| crate::clock::cache_time_millis() + ms)
}

/// `ClientSessionCode.ActionType`: which realm lifespan an action has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionType {
    /// `accessCodeLifespan`.
    Client,
    /// `accessCodeLifespanLogin`, else `accessCodeLifespanUserAction`.
    Login,
    /// `accessCodeLifespanUserAction`.
    User,
}

/// `ClientSessionCode.isActionActive`: the action's lifespan is longer than the time since the root session's
/// timestamp.
pub fn is_action_active(realm: &Realm, root: &RootSession, action: ActionType) -> bool {
    let lifespan = match action {
        ActionType::Client => realm.column_i64("access_code_lifespan"),
        ActionType::Login => match realm.column_i64("login_lifespan") {
            n if n > 0 => n,
            _ => realm.column_i64("user_action_lifespan"),
        },
        ActionType::User => realm.column_i64("user_action_lifespan"),
    };
    lifespan > crate::clock::current_time() - root.timestamp
}

/// Whether a root session of `id` is cached and unexpired, in whatever realm.
pub fn exists_in_any_realm(id: &str) -> bool {
    // `getRootAuthenticationSession(realm, id)` of the Infinispan provider wraps the entity of that id whatever the
    // realm it was asked for.
    let mut all = sessions().lock().expect("auth sessions");
    let expired = all
        .get(id)
        .is_some_and(|e| e.expired(crate::clock::cache_time_millis()));
    if expired {
        all.remove(id);
        return false;
    }
    all.contains_key(id)
}

/// The number of tabs of the root session of `id` (0 when none or expired), in whatever realm.
pub fn tab_count_in_any_realm(id: &str) -> usize {
    let mut all = sessions().lock().expect("auth sessions");
    let expired = all
        .get(id)
        .is_some_and(|e| e.expired(crate::clock::cache_time_millis()));
    if expired {
        all.remove(id);
        return 0;
    }
    all.get(id).map_or(0, |e| e.root.tabs.len())
}

/// The root session of `id` in `realm`, unless its cache entry expired.
pub fn root(realm: &Realm, id: &str) -> Option<RootSession> {
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::AuthSessions);
    let mut all = sessions().lock().expect("auth sessions");
    let expired = all
        .get(id)
        .is_some_and(|e| e.expired(crate::clock::cache_time_millis()));
    if expired {
        all.remove(id);
        return None;
    }
    all.get(id)
        .map(|e| &e.root)
        .filter(|r| r.realm_id == realm.id)
        .cloned()
}

/// The cache's `keySet()` (every realm's root session ids) without the expired entries, which stay in place.
pub fn cache_ids() -> Vec<String> {
    let now = crate::clock::cache_time_millis();
    let all = sessions().lock().expect("auth sessions");
    all.iter()
        .filter(|(_, e)| !e.expired(now))
        .map(|(id, _)| id.clone())
        .collect()
}

/// The cache's `containsKey(id)`: a read, so an expired entry is dropped and not found.
pub fn cache_contains(id: &str) -> bool {
    let now = crate::clock::cache_time_millis();
    let mut all = sessions().lock().expect("auth sessions");
    match all.get(id) {
        Some(e) if e.expired(now) => {
            all.remove(id);
            false
        }
        found => found.is_some(),
    }
}

/// The cache's `remove(id)`.
pub fn cache_remove(id: &str) {
    sessions().lock().expect("auth sessions").remove(id);
}

/// The cache's `clear()`.
pub fn cache_clear() {
    sessions().lock().expect("auth sessions").clear();
}

/// The cache's expiration reaper (`ExpirationManager.processExpiration`): drops the entries expired at the caches'
/// clock.
pub fn cache_purge_expired() {
    let now = crate::clock::cache_time_millis();
    sessions()
        .lock()
        .expect("auth sessions")
        .retain(|_, e| !e.expired(now));
}

/// `createRootAuthenticationSession`: a new root session with a fresh id (`SecretGenerator.generateBase64SecureId`
/// of 18 bytes, as the user session id that takes it over).
pub fn create_root(realm: &Realm) -> RootSession {
    crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::AuthSessions);
    let root = RootSession {
        id: crypto::secure_id_b64(18),
        realm_id: realm.id.clone(),
        timestamp: crate::clock::current_time(),
        tabs: Vec::new(),
    };
    store(root.clone());
    root
}

/// Saves a root session (replacing the one of its id) with its timestamp set to now: a save where upstream calls
/// `setTimestamp(Time.currentTime())` (see the module documentation).
pub fn store(mut root: RootSession) {
    root.timestamp = crate::clock::current_time();
    store_untouched(root);
}

/// Saves a root session as it is, its timestamp included.
pub fn store_untouched(root: RootSession) {
    let expires = expires(&root);
    let mut all = sessions().lock().expect("auth sessions");
    all.insert(root.id.clone(), Entry { root, expires });
}

/// `updateAuthenticationSessionAfterSuccessfulAuthentication` expires the restart cookie only when it removes the
/// whole root session (`removeAuthenticationSession(.., true)`): the finished tab was its last, or the realm's SSO idle
/// timeout and max lifespan are both below the authentication session lifespan (`SessionExpiration
/// .getAuthSessionLifespan`).
pub fn success_removes_root(realm: &Realm, root_id: &str, tab_id: &str) -> bool {
    let last = sessions()
        .lock()
        .expect("auth sessions")
        .get(root_id)
        .is_none_or(|e| e.root.tabs.iter().all(|t| t.tab_id == tab_id));
    let auth_lifespan = auth_session_lifespan(realm);
    last || (realm.column_i64("sso_idle_timeout") < auth_lifespan
        && realm.column_i64("sso_max_lifespan") < auth_lifespan)
}

/// `removeAuthenticationSession` (`removeAuthenticationSessionByTabId`): the tab, and the root session when it has no
/// tab left; else the root session's timestamp is set to now.
pub fn remove_tab(root_id: &str, tab_id: &str) {
    let mut all = sessions().lock().expect("auth sessions");
    let Some(entry) = all.get_mut(root_id) else {
        return;
    };
    let before = entry.root.tabs.len();
    entry.root.tabs.retain(|t| t.tab_id != tab_id);
    if entry.root.tabs.is_empty() {
        all.remove(root_id);
    } else if entry.root.tabs.len() != before {
        entry.root.timestamp = crate::clock::current_time();
        entry.expires = expires(&entry.root);
    }
}

/// `removeRootAuthenticationSession`: the root session with every tab it still holds. `AuthenticationManager
/// .backchannelLogout` does this to the root of the user session's id (`createOrJoinLogoutSession` joins it, the
/// `finally` removes it), so a browser whose `AUTH_SESSION_ID` still names that root gets a new one, and a new user
/// session id, at its next login form.
pub fn remove_root(root_id: &str) {
    sessions().lock().expect("auth sessions").remove(root_id);
}

/// `AuthenticationSessionManager.updateAuthenticationSessionAfterSuccessfulAuthentication`: the finished tab goes
/// (`removeTabIdInAuthenticationSession`, and the root session with its last tab); with tabs left the whole root
/// session goes when the SSO idle timeout and max lifespan are both below the authentication session lifespan
/// ([`success_removes_root`]), else its timestamp is moved back so that it expires `accessCodeLifespan` later
/// (`now - getAuthSessionLifespan + accessCodeLifespan`).
pub fn after_success(realm: &Realm, root_id: &str, tab_id: &str) {
    remove_tab(root_id, tab_id);
    let mut all = sessions().lock().expect("auth sessions");
    let Some(entry) = all.get_mut(root_id) else {
        return;
    };
    let lifespan = auth_session_lifespan(realm);
    if realm.column_i64("sso_idle_timeout") < lifespan
        && realm.column_i64("sso_max_lifespan") < lifespan
    {
        all.remove(root_id);
        return;
    }
    entry.root.timestamp =
        crate::clock::current_time() - lifespan + realm.column_i64("access_code_lifespan");
    entry.expires = expires(&entry.root);
}

/// `RootAuthenticationSessionAdapter.createAuthenticationSession(client)`: a new tab of `root` for `client`
/// (no action, redirect URI or notes yet), saved with the root session, and made the context's
/// authentication session (`setAuthenticationSession`: the MDC's `authenticationSessionId` and
/// `authenticationTabId`).
pub fn create_tab(root: &mut RootSession, client_uuid: &str, client_id: &str) -> AuthSession {
    let tab = AuthSession {
        tab_id: new_tab_id(),
        client_uuid: client_uuid.to_owned(),
        client_id: client_id.to_owned(),
        redirect_uri: String::new(),
        action: String::new(),
        client_notes: Vec::new(),
        active_code: None,
        execution: None,
        attempted_username: None,
        client_data: String::new(),
    };
    root.tabs.push(tab.clone());
    store(root.clone());
    set_context(root, &tab);
    tab
}

/// `DefaultKeycloakContext.setAuthenticationSession`: `DefaultMappedDiagnosticContextProvider.update` puts the root
/// session id and the tab id into the request's MDC, and the request's success event lines carry them.
pub fn set_context(root: &RootSession, tab: &AuthSession) {
    crate::logging::mdc_request_put("authenticationSessionId", Some(&root.id));
    crate::logging::mdc_request_put("authenticationTabId", Some(&tab.tab_id));
    super::event::set_context_auth_session(&root.id, &tab.tab_id);
}

/// `RootAuthenticationSessionAdapter.generateTabId`: 8 random bytes, base64url.
pub fn new_tab_id() -> String {
    crypto::secure_id_b64(8)
}

/// `ClientSessionCode.generateCode`: 32 random bytes, base64url.
pub fn new_code() -> String {
    crypto::secure_id_b64(32)
}

/// `ClientData.encode`: `ru`, `rt`, `rm`, `st`, null members left out.
pub fn client_data(
    redirect_uri: Option<&str>,
    response_type: Option<&str>,
    response_mode: Option<&str>,
    state: Option<&str>,
) -> String {
    let json = ObjectWriter::new()
        .str("ru", redirect_uri)
        .str("rt", response_type)
        .str("rm", response_mode)
        .str("st", state)
        .finish();
    // `writeValueAsBytes`: Jackson's byte output.
    crypto::b64url(crate::oidc::jose::jackson_text(&json).as_bytes())
}

/// The realm's active `HS512` key (`Constants.INTERNAL_SIGNATURE_ALGORITHM`), a fallback one created when there is
/// none.
async fn internal_key(realm: &Realm) -> Result<crate::realm::Key, String> {
    crate::realm::keys::active_or_fallback(realm, "SIG", "HS512").await
}

fn secret(key: &crate::realm::Key) -> Option<&[u8]> {
    match &key.material {
        Material::Secret(s) => Some(s),
        _ => None,
    }
}

/// `signAndEncodeToBase64AuthSessionId`: `base64url(id + "." + base64url(HS512(id)))`, the `AUTH_SESSION_ID` value
/// (no route: a single node).
pub async fn signed_cookie_value(realm: &Realm, id: &str) -> Result<String, String> {
    let key = internal_key(realm).await?;
    let secret = secret(&key).ok_or("the HS512 key has no secret")?;
    let signature = jose::hmac_sha512(secret, id.as_bytes());
    Ok(crypto::b64url(
        format!("{id}.{}", crypto::b64url(&signature)).as_bytes(),
    ))
}

/// `decodeBase64AndValidateSignature`: the root session id of an `AUTH_SESSION_ID` value whose signature the realm's
/// active `HS512` key verifies; `None` otherwise.
pub fn verify_cookie_value(realm: &Realm, value: &str) -> Option<String> {
    let decoded = String::from_utf8(crypto::b64url_decode(value)?).ok()?;
    // A route (`.node`) after the signed value is not written by a single node; ignore it.
    let (id, signature) = decoded.rsplit_once('.')?;
    let key = realm.active_key("SIG", "HS512")?;
    let expected = jose::hmac_sha512(secret(key)?, id.as_bytes());
    (crypto::b64url_decode(signature)? == expected).then(|| id.to_owned())
}

/// `setAuthSessionIdHashCookie`'s value: SHA-256 of the id, base64 without padding.
pub fn id_hash(id: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(crypto::sha256(id.as_bytes()))
}

/// The `KC_RESTART` value of a tab: the `RestartLoginCookie` JSON (`cid`, `pty`, `ruri`, `act`, `notes`) signed as an
/// internal token and encrypted with `TokenUtil.jweDirectEncode`.
pub async fn restart_cookie(realm: &Realm, tab: &AuthSession) -> Result<String, String> {
    let mut notes = String::from("{");
    for (i, (k, v)) in tab.client_notes.iter().enumerate() {
        if i > 0 {
            notes.push(',');
        }
        notes.push_str(&crate::json::json_string(k));
        notes.push(':');
        notes.push_str(&crate::json::json_string(v));
    }
    notes.push('}');
    let payload = ObjectWriter::new()
        .str("cid", Some(&tab.client_id))
        .str("pty", Some(tab.protocol()))
        .str("ruri", Some(&tab.redirect_uri))
        .str("act", Some(&tab.action))
        .raw("notes", &notes)
        .finish();
    let sign_key = internal_key(realm).await?;
    let jws = jose::sign(&sign_key, "HS512", "JWT", &payload).ok_or("cannot sign KC_RESTART")?;
    let enc_key = crate::realm::keys::active_or_fallback(realm, "ENC", "AES").await?;
    let aes = secret(&enc_key).ok_or("the AES key has no secret")?;
    let hmac = secret(&sign_key).ok_or("the HS512 key has no secret")?;
    jwe_direct_encode(aes, hmac, jws.as_bytes(), &crypto::random_bytes(16))
}

/// `TokenUtil.jweDirectEncode` with `AesCbcHmacShaEncryptionProvider`: the content encrypted with AES-CBC (PKCS#7)
/// under `aes`, tagged with the leading half of HMAC-SHA2 under `hmac` over the protected header, IV, cipher text and
/// the header's bit length.
pub fn jwe_direct_encode(
    aes: &[u8],
    hmac: &[u8],
    content: &[u8],
    iv: &[u8],
) -> Result<String, String> {
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    let enc = match aes.len() {
        16 => "A128CBC-HS256",
        24 => "A192CBC-HS384",
        32 => "A256CBC-HS512",
        n => {
            return Err(format!(
                "Bad size for Encryption key: {n}. Valid sizes are 16, 24, 32."
            ));
        }
    };
    let header = crypto::b64url(format!(r#"{{"alg":"dir","enc":"{enc}"}}"#).as_bytes());
    let cipher = match aes.len() {
        16 => cbc::Encryptor::<aes::Aes128>::new_from_slices(aes, iv)
            .map_err(|e| e.to_string())?
            .encrypt_padded_vec_mut::<Pkcs7>(content),
        24 => cbc::Encryptor::<aes::Aes192>::new_from_slices(aes, iv)
            .map_err(|e| e.to_string())?
            .encrypt_padded_vec_mut::<Pkcs7>(content),
        _ => cbc::Encryptor::<aes::Aes256>::new_from_slices(aes, iv)
            .map_err(|e| e.to_string())?
            .encrypt_padded_vec_mut::<Pkcs7>(content),
    };
    let tag = auth_tag(enc, header.as_bytes(), iv, &cipher, hmac);
    Ok(format!(
        "{header}..{}.{}.{}",
        crypto::b64url(iv),
        crypto::b64url(&cipher),
        crypto::b64url(&tag)
    ))
}

/// `TokenUtil.jweDirectVerifyAndDecode`: the content of a direct JWE whose tag verifies.
pub fn jwe_direct_decode(aes: &[u8], hmac: &[u8], jwe: &str) -> Option<Vec<u8>> {
    use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
    let parts: Vec<&str> = jwe.split('.').collect();
    let [header, "", iv, cipher, tag] = parts.as_slice() else {
        return None;
    };
    let h: serde_json::Value = serde_json::from_slice(&crypto::b64url_decode(header)?).ok()?;
    let enc = h.get("enc")?.as_str()?;
    let (iv, cipher, tag) = (
        crypto::b64url_decode(iv)?,
        crypto::b64url_decode(cipher)?,
        crypto::b64url_decode(tag)?,
    );
    if auth_tag(enc, header.as_bytes(), &iv, &cipher, hmac) != tag {
        return None;
    }
    match aes.len() {
        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(aes, &iv)
            .ok()?
            .decrypt_padded_vec_mut::<Pkcs7>(&cipher)
            .ok(),
        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(aes, &iv)
            .ok()?
            .decrypt_padded_vec_mut::<Pkcs7>(&cipher)
            .ok(),
        32 => cbc::Decryptor::<aes::Aes256>::new_from_slices(aes, &iv)
            .ok()?
            .decrypt_padded_vec_mut::<Pkcs7>(&cipher)
            .ok(),
        _ => None,
    }
}

fn auth_tag(enc: &str, aad: &[u8], iv: &[u8], cipher: &[u8], hmac: &[u8]) -> Vec<u8> {
    let al = ((aad.len() as u64) * 8).to_be_bytes();
    let mut input = Vec::with_capacity(aad.len() + iv.len() + cipher.len() + 8);
    input.extend_from_slice(aad);
    input.extend_from_slice(iv);
    input.extend_from_slice(cipher);
    input.extend_from_slice(&al);
    let (mac, len) = match enc {
        "A192CBC-HS384" => (jose::hmac_sha384(hmac, &input), 24),
        "A256CBC-HS512" => (jose::hmac_sha512(hmac, &input), 32),
        _ => (jose::hmac_sha256(hmac, &input), 16),
    };
    mac[..len].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_jwe_round_trips_and_rejects_a_wrong_tag() {
        let aes = [7u8; 16];
        let hmac = [9u8; 64];
        let jwe = jwe_direct_encode(&aes, &hmac, b"hello restart", &[1u8; 16]).unwrap();
        assert!(jwe.starts_with("eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.."));
        assert_eq!(
            jwe_direct_decode(&aes, &hmac, &jwe).as_deref(),
            Some(&b"hello restart"[..])
        );
        assert!(jwe_direct_decode(&aes, &[8u8; 64], &jwe).is_none());
    }

    #[test]
    fn client_data_leaves_out_missing_members() {
        // The oracle's `client_data` for a code request with a state and no response mode.
        assert_eq!(
            client_data(
                Some("http://127.0.0.1:8500/callback/oauth"),
                Some("code"),
                None,
                Some("st1")
            ),
            "eyJydSI6Imh0dHA6Ly8xMjcuMC4wLjE6ODUwMC9jYWxsYmFjay9vYXV0aCIsInJ0IjoiY29kZSIsInN0Ijoic3QxIn0"
        );
    }

    #[test]
    fn id_hash_is_unpadded_standard_base64() {
        assert_eq!(
            id_hash("WXYinmmh5xXgrlCcmpOP-t6R"),
            "UVIQUZmFHDF6BTF5Pmr2gcAV12NIjCKWfx+uSAV9Wo8"
        );
    }
}
