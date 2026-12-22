//! Brute-force detection: the login-failure store (`UserLoginFailureProvider`, an in-memory map as
//! Infinispan's `loginFailures` cache is, with its expiry), `DefaultBruteForceProtector` (failures counted, temporary
//! and permanent lockouts, success clearing), and `AttackDetectionResource`
//! (`/admin/realms/{realm}/attack-detection/brute-force/users[/{userId}]`).
//!
//! Keycloak runs a login's failure or success in a single-threaded executor after the request; here it runs before
//! the answer, under one lock, which serializes it per user as the executor does.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, OnceLock};

use serde_json::{Value, json};

use super::auth::AdminAuth;
use super::clients::commit;
use super::events::{AdminEventBuilder, Operation};
use super::users::server_error;
use super::{NOT_FOUND, entity, error};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::http::percent_decode;
use crate::store::Write;
use crate::users::User;

/// `UserLoginFailureModel` (`LoginFailureEntity`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoginFailure {
    /// Epoch seconds.
    pub failed_login_not_before: i32,
    pub num_failures: i32,
    pub num_temporary_lockouts: i32,
    /// Epoch milliseconds.
    pub last_failure: i64,
    pub last_ip_failure: Option<String>,
    /// When the cache entry expires (system milliseconds); `None`: immortal.
    expires: Option<i64>,
}

impl LoginFailure {
    /// A failure record with `num_failures` failures, the last at `last_failure` (epoch milliseconds).
    pub fn new(num_failures: i32, last_failure: i64) -> LoginFailure {
        LoginFailure {
            num_failures,
            last_failure,
            ..LoginFailure::default()
        }
    }

    /// `LoginFailureEntity.clearFailures`.
    fn clear(&mut self) {
        self.failed_login_not_before = 0;
        self.num_failures = 0;
        self.num_temporary_lockouts = 0;
        self.last_failure = 0;
        self.last_ip_failure = None;
    }
}

/// The realm settings whose change makes `UserLoginFailureProvider.updateWithLatestRealmSettings` run
/// (`RealmAdapter.setBruteForceProtected`, `setPermanentLockout`, `setMaxTemporaryLockouts`, `setMaxDeltaTimeSeconds`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Settings {
    protected: bool,
    permanent: bool,
    max_temporary: i64,
    max_delta: i64,
}

impl Settings {
    fn of(realm: &Realm) -> Settings {
        Settings {
            protected: brute_force_protected(realm),
            permanent: permanent_lockout(realm),
            max_temporary: int_attr(realm, "maxTemporaryLockouts"),
            max_delta: int_attr(realm, "maxDeltaTimeSeconds"),
        }
    }
}

#[derive(Default)]
struct Store {
    failures: HashMap<(String, String), LoginFailure>,
}

/// The store, expired entries gone.
fn store() -> MutexGuard<'static, Store> {
    static S: OnceLock<Mutex<Store>> = OnceLock::new();
    let mut guard = S
        .get_or_init(|| Mutex::new(Store::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = crate::clock::cache_time_millis();
    guard
        .failures
        .retain(|_, f| f.expires.is_none_or(|t| now < t));
    guard
}

/// `RealmAdapter.updateBruteForceSettings`, after a realm update from `before` to `after` committed: when one of the
/// brute-force settings changed, `updateWithLatestRealmSettings` runs.
pub fn realm_updated(before: &Realm, after: &Realm) {
    if Settings::of(before) != Settings::of(after) {
        settings_changed(&mut store(), after);
    }
}

/// `updateWithLatestRealmSettings`: without protection the realm's failures go, otherwise their lifespans follow the
/// new settings.
fn settings_changed(store: &mut Store, realm: &Realm) {
    if !brute_force_protected(realm) {
        store.failures.retain(|(r, _), _| *r != realm.id);
        return;
    }
    for ((r, _), f) in store.failures.iter_mut() {
        if *r == realm.id {
            f.expires = expiry(realm, f);
        }
    }
    let now = crate::clock::cache_time_millis();
    store
        .failures
        .retain(|_, f| f.expires.is_none_or(|t| now < t));
}

fn int_attr(realm: &Realm, name: &str) -> i64 {
    realm
        .attribute(name)
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

fn permanent_lockout(realm: &Realm) -> bool {
    realm.attribute("permanentLockout") == Some("true")
}

pub(crate) fn brute_force_protected(realm: &Realm) -> bool {
    realm.attribute("bruteForceProtected") == Some("true")
}

/// `SessionTimeouts.getLoginFailuresLifespanMs`, as an expiry: a reset entry goes at once, a permanent-only realm keeps
/// it, others keep it for the failure reset time after the last failure.
fn expiry(realm: &Realm, f: &LoginFailure) -> Option<i64> {
    let system = crate::clock::cache_time_millis();
    if f.last_failure == 0 {
        return Some(system);
    }
    if permanent_lockout(realm) && int_attr(realm, "maxTemporaryLockouts") == 0 {
        return None;
    }
    let max_delta = int_attr(realm, "maxDeltaTimeSeconds") * 1000;
    let lifespan = (max_delta - (crate::clock::current_time_millis() - f.last_failure)).max(0);
    Some(system + lifespan)
}

/// `getUserLoginFailure(realm, userId)`.
pub fn get(realm: &Realm, user_id: &str) -> Option<LoginFailure> {
    store()
        .failures
        .get(&(realm.id.clone(), user_id.to_owned()))
        .cloned()
}

/// A `UserLoginFailureModel` created (`addUserLoginFailure`) or changed in a session, stored at commit with the
/// lifespan its final state gives it (`SessionTimeouts.getLoginFailuresLifespanMs`).
pub fn put(realm: &Realm, user_id: &str, mut failure: LoginFailure) {
    failure.expires = expiry(realm, &failure);
    store()
        .failures
        .insert((realm.id.clone(), user_id.to_owned()), failure);
}

/// `removeUserLoginFailure`; whether there was one.
pub fn remove(realm: &Realm, user_id: &str) -> bool {
    store()
        .failures
        .remove(&(realm.id.clone(), user_id.to_owned()))
        .is_some()
}

/// `removeAllUserLoginFailures(realm)`.
pub fn remove_all(realm: &Realm) {
    store().failures.retain(|(r, _), _| *r != realm.id);
}

/// `InfinispanUserLoginFailureProviderFactory.onEvent(UserRemovedEvent)`: a removed user's failures go with it.
pub fn user_removed(realm: &Realm, user_id: &str) {
    remove(realm, user_id);
}

/// The users whose `user_entity` row `writes` delete (`users::removal_writes`): the ids to pass to [`user_removed`]
/// once the writes commit, on a path that removes users through `UserManager.removeUser`.
pub fn removed_users(writes: &[Write]) -> Vec<String> {
    writes
        .iter()
        .filter_map(|w| match w {
            Write::Delete {
                table: "user_entity",
                key,
            } => match key.as_slice() {
                [("id", Value::String(id))] => Some(id.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// `UserSessionProvider.onRealmRemoved` -> `RealmRemovedSessionEvent`
/// (`InfinispanUserLoginFailureProviderFactory.registerClusterListeners`,
/// `removeAllLocalUserLoginFailuresEvent`): a removed realm's failures go with it, so a realm re-created under the
/// same id starts clean.
pub fn realm_removed(realm: &Realm) {
    remove_all(realm);
}

/// `isTemporarilyDisabled`.
pub fn temporarily_disabled(realm: &Realm, user_id: &str) -> bool {
    get(realm, user_id).is_some_and(|f| {
        crate::clock::current_time_millis() / 1000 < i64::from(f.failed_login_not_before)
    })
}

/// `isPermanentlyLockedOut`.
pub fn permanently_locked_out(realm: &Realm, user: &User) -> bool {
    if !user.enabled
        && user.first_attribute("disabledReason").as_deref() == Some("permanentLockout")
    {
        return true;
    }
    if !permanent_lockout(realm) {
        return false;
    }
    get(realm, &user.id).is_some_and(|f| {
        i64::from(f.num_temporary_lockouts) > int_attr(realm, "maxTemporaryLockouts")
    })
}

/// `AuthenticatorUtils.getDisabledByBruteForceEventError`: the event error of a locked-out user.
pub fn disabled_error(realm: &Realm, user: &User) -> Option<&'static str> {
    if !brute_force_protected(realm) {
        return None;
    }
    if permanently_locked_out(realm, user) {
        Some("user_disabled")
    } else if {
        // `session.loginFailures()` and the blocking protector's login-in-progress mark.
        crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::LoginFailures);
        crate::tracing_provider::enlist(crate::tracing_provider::Enlisting::LoginInProgress);
        temporarily_disabled(realm, &user.id)
    } {
        Some("user_temporarily_disabled")
    } else {
        None
    }
}

/// `BruteForceProtector.successfulLogin`: the user's failures cleared.
pub fn successful_login(realm: &Realm, user_id: &str) {
    if !brute_force_protected(realm) {
        return;
    }
    crate::tracing_provider::trace_brute_force_job(&realm.name, false, false, false);
    let mut s = store();
    if let Some(f) = s.failures.get_mut(&(realm.id.clone(), user_id.to_owned())) {
        f.clear();
        f.expires = expiry(realm, f);
    }
}

/// `BruteForceProtector.failedLogin` (`DefaultBruteForceProtector.failure`) at the current time for a login of
/// `request`: the failure counted, `USER_DISABLED_BY_TEMPORARY_LOCKOUT` sent for a lockout, and a permanent lockout
/// disabling the user (`enabled=false`, `disabledReason=permanentLockout`) and sending
/// `USER_DISABLED_BY_PERMANENT_LOCKOUT`.
pub async fn failed_login(realm: &Realm, request: &Request, user_id: &str) -> Result<(), String> {
    if !brute_force_protected(realm) {
        return Ok(());
    }
    // `clientConnection.getRemoteHost()`.
    let remote_addr = request.remote_host().unwrap_or_default();
    let (outcome, f) = {
        let mut s = store();
        let key = (realm.id.clone(), user_id.to_owned());
        let mut f = s.failures.get(&key).cloned().unwrap_or_default();
        match failure(
            realm,
            &mut f,
            &remote_addr,
            crate::clock::current_time_millis(),
        ) {
            // `failureFactor` 0: the division throws in the executor and the transaction rolls back.
            None => {
                crate::tracing_provider::trace_brute_force_job(&realm.name, false, false, true);
                return Ok(());
            }
            Some(outcome) => {
                f.expires = expiry(realm, &f);
                s.failures.insert(key, f.clone());
                (outcome, f)
            }
        }
    };
    crate::tracing_provider::trace_brute_force_job(
        &realm.name,
        outcome.temporary || outcome.permanent,
        outcome.permanent,
        false,
    );
    let mut events = crate::oidc::event::EventBuilder::new(realm, request);
    if outcome.temporary {
        lockout_event(
            &mut events,
            &f,
            user_id,
            "USER_DISABLED_BY_TEMPORARY_LOCKOUT",
        );
    }
    let result = if outcome.permanent {
        lock(realm, user_id).await
    } else {
        Ok(false)
    };
    if result == Ok(true) {
        lockout_event(
            &mut events,
            &f,
            user_id,
            "USER_DISABLED_BY_PERMANENT_LOCKOUT",
        );
    }
    events.flush().await;
    result.map(|_| ())
}

/// [`failed_login`] for a login whose own events are in `event`: Keycloak's executor runs after the request's
/// transaction committed, so the login's events are stored before the lockout events; they are flushed first here.
pub async fn failed_login_after(
    realm: &Realm,
    request: &Request,
    user_id: &str,
    event: &mut crate::oidc::event::EventBuilder,
) -> Result<(), String> {
    if !brute_force_protected(realm) {
        return Ok(());
    }
    event.flush().await;
    failed_login(realm, request, user_id).await
}

/// `sendEvent`: a new builder's event (no client) with the address of the last failure, which is the request's; a
/// failure that reset the counters (`clearFailures` after `setLastIPFailure`) leaves none.
fn lockout_event(
    events: &mut crate::oidc::event::EventBuilder,
    f: &LoginFailure,
    user_id: &str,
    kind: &str,
) {
    events
        .client(None)
        .ip_address(f.last_ip_failure.as_deref())
        .event(kind)
        .detail("reason", Some("brute_force_attack detected"))
        .detail("num_failures", Some(&f.num_failures.to_string()));
    if kind == "USER_DISABLED_BY_TEMPORARY_LOCKOUT" {
        events.detail(
            "not_before",
            Some(&local_date_time(i64::from(f.failed_login_not_before))),
        );
    }
    events.user(Some(user_id)).success();
}

/// `LocalDateTime.ofInstant(Instant.ofEpochSecond(s), ZoneId.systemDefault()).toString()` in UTC: seconds left out
/// when zero.
fn local_date_time(secs: i64) -> String {
    let c = crate::crypto::civil(secs);
    let base = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        c.year, c.month, c.day, c.hour, c.minute
    );
    if c.second == 0 {
        base
    } else {
        format!("{base}:{:02}", c.second)
    }
}

/// The permanent lockout of a user still there; whether there was one.
async fn lock(realm: &Realm, user_id: &str) -> Result<bool, String> {
    let Some(user) = in_realm(&realm.id, user_id).await? else {
        return Ok(false);
    };
    let mut writes = vec![
        Write::Update {
            table: "user_entity",
            key: vec![("id", json!(user.id))],
            set: vec![("enabled", json!(false))],
        },
        Write::Delete {
            table: "user_attribute",
            key: vec![
                ("user_id", json!(user.id)),
                ("name", json!("disabledReason")),
            ],
        },
    ];
    writes.push(Write::Insert {
        table: "user_attribute",
        values: vec![
            ("name", json!("disabledReason")),
            ("value", json!("permanentLockout")),
            ("user_id", json!(user.id)),
            ("id", json!(crate::crypto::uuid_v4())),
            ("long_value_hash", Value::Null),
            ("long_value_hash_lower_case", Value::Null),
            ("long_value", Value::Null),
        ],
    });
    crate::store::backend()
        .execute(&writes)
        .await
        .map(|()| true)
}

/// What one failure leads to.
struct Outcome {
    /// `failedLoginNotBefore` was set (`USER_DISABLED_BY_TEMPORARY_LOCKOUT`).
    temporary: bool,
    /// The user is to be locked permanently.
    permanent: bool,
}

/// The counting of `DefaultBruteForceProtector.failure` on `f`; `None` when the realm's `failureFactor` is 0 (an
/// `ArithmeticException`).
fn failure(
    realm: &Realm,
    f: &mut LoginFailure,
    remote_addr: &str,
    failure_time: i64,
) -> Option<Outcome> {
    let permanent = permanent_lockout(realm);
    let max_temporary = int_attr(realm, "maxTemporaryLockouts") as i32;
    let permanent_only = permanent && max_temporary == 0;
    let factor = int_attr(realm, "failureFactor") as i32;
    f.last_ip_failure = Some(remote_addr.to_owned());
    let last = f.last_failure;
    let delta = if last > 0 { failure_time - last } else { 0 };
    f.last_failure = failure_time;
    if !permanent_only && delta > 0 && delta > int_attr(realm, "maxDeltaTimeSeconds") * 1000 {
        // The address and time just set are cleared too (and the reset entry expires at once).
        f.clear();
    }
    f.num_failures = f.num_failures.wrapping_add(1);
    let mut wait: i64 = 0;
    if !permanent_only {
        let increment = int_attr(realm, "waitIncrementSeconds") as i32;
        if factor == 0 {
            return None;
        }
        wait = if realm.attribute("bruteForceStrategy").unwrap_or("MULTIPLE") == "MULTIPLE" {
            i64::from(increment) * (i64::from(f.num_failures) / i64::from(factor))
        } else {
            i64::from(increment) * (1 + i64::from(f.num_failures) - i64::from(factor))
        };
    }
    let mut quick = false;
    let mut temporary = false;
    if wait <= 0 && last > 0 && delta < int_attr(realm, "quickLoginCheckMilliSeconds") {
        wait = int_attr(realm, "minimumQuickLoginWaitSeconds") as i32 as i64;
        quick = true;
    }
    if wait > 0 {
        if !permanent || max_temporary > 0 {
            wait = wait.min(int_attr(realm, "maxFailureWaitSeconds") as i32 as i64);
        }
        if !quick {
            f.num_temporary_lockouts = f.num_temporary_lockouts.wrapping_add(1);
        }
        if quick || !permanent || f.num_temporary_lockouts <= max_temporary {
            let not_before = failure_time / 1000 + wait;
            f.failed_login_not_before = not_before.min(i64::from(i32::MAX)) as i32;
            temporary = true;
        }
    }
    let permanent = permanent
        && (f.num_temporary_lockouts > max_temporary
            || (max_temporary == 0 && f.num_failures >= factor));
    Some(Outcome {
        temporary,
        permanent,
    })
}

/// The user of a status or clear request (`session.users().getUserById`). A user's failures go with the user
/// (`user_removed`) only on the paths that remove it through `UserManager.removeUser`; a user removed through
/// `session.users().removeUser` (a service account removed with its client, a managed organization member) keeps
/// them, and they are read and cleared by id while no user holds it, as on the oracle (scenario
/// `admin_organization_remove_managed_member_login_failures`).
async fn user_of(realm: &Realm, user_id: &str) -> Result<Option<User>, String> {
    in_realm(&realm.id, user_id).await
}

/// `session.users().getUserById(realm, id)`.
async fn in_realm(realm_id: &str, user_id: &str) -> Result<Option<User>, String> {
    Ok(crate::users::by_id_in(realm_id, user_id).await?)
}

// ---------------------------------------------------------------------------------------------------------------
// AttackDetectionResource.

/// `/admin/realms/{realm}/attack-detection/...`.
pub async fn handle(request: &Request, auth: &AdminAuth, target: &Realm, rest: &str) -> Response {
    let segments: Vec<String> = rest
        .trim_end_matches('/')
        .split('/')
        .map(percent_decode)
        .collect();
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();
    let method = match request.method.as_str() {
        "HEAD" => "GET",
        m => m,
    };
    let p = auth.on(target);
    match (segs.as_slice(), method) {
        (["brute-force", "users", user_id], "GET") => {
            if let Err(r) = p.require(p.can_view_users()) {
                return r;
            }
            let user = match user_of(target, user_id).await {
                Ok(u) => u,
                Err(e) => return server_error(&e),
            };
            match status(target, user_id, user.as_ref()) {
                Some(body) => entity(Some(target), body),
                None => super::users::server_error(
                    "isTemporarilyDisabled: NullPointerException (no such user)",
                ),
            }
        }
        (["brute-force", "users", user_id], "DELETE") => {
            if let Err(r) = p.require(p.can_manage_users()) {
                return r;
            }
            if let Err(e) = user_of(target, user_id).await {
                return server_error(&e);
            }
            // The record goes in the transaction the event's `getUri()` can fail (500, rolled back): nothing is
            // removed before that is known. Without a record there is no event.
            let ev = event(request, auth, target);
            if get(target, user_id).is_some()
                && let Some(r) = ev.uri_failure()
            {
                return r;
            }
            if !remove(target, user_id) {
                return super::no_content(request, Some(target));
            }
            match commit(target, Vec::new(), Some(&ev)).await {
                Err(r) => r,
                Ok(()) => super::no_content(request, Some(target)),
            }
        }
        (["brute-force", "users"], "DELETE") => {
            if let Err(r) = p.require(p.can_manage_users()) {
                return r;
            }
            let ev = event(request, auth, target);
            if let Some(r) = ev.uri_failure() {
                return r;
            }
            remove_all(target);
            match commit(target, Vec::new(), Some(&ev)).await {
                Err(r) => r,
                Ok(()) => super::no_content(request, Some(target)),
            }
        }
        // A GET of the collection matches no resource method at all; other methods match the path only.
        (["brute-force", "users"], "GET") => error(Some(target), 404, NOT_FOUND),
        (["brute-force", "users"] | ["brute-force", "users", _], _) => {
            error(Some(target), 405, super::METHOD_NOT_ALLOWED)
        }
        _ => error(Some(target), 404, NOT_FOUND),
    }
}

fn event(request: &Request, auth: &AdminAuth, target: &Realm) -> AdminEventBuilder {
    let path = percent_decode(&super::clients::relative_path(request, target));
    AdminEventBuilder::new(target, auth, request)
        .resource("USER_LOGIN_FAILURE")
        .operation(Operation::Delete)
        .resource_path(&[&path])
}

/// `bruteForceUserStatus`, as the `HashMap` it builds is written; `None` where it throws.
fn status(target: &Realm, user_id: &str, user: Option<&User>) -> Option<String> {
    let write = |not_before: i64,
                 failures: i32,
                 lockouts: i32,
                 disabled: bool,
                 ip: Option<&str>,
                 last: i64| {
        format!(
            r#"{{"failedLoginNotBefore":{not_before},"numFailures":{failures},"numTemporaryLockouts":{lockouts},"disabled":{disabled},"lastIPFailure":{},"lastFailure":{last}}}"#,
            ip.map_or_else(|| "null".into(), crate::json::json_string)
        )
    };
    let none = || write(0, 0, 0, false, Some("n/a"), 0);
    if !brute_force_protected(target) {
        return Some(none());
    }
    let Some(f) = get(target, user_id) else {
        return Some(none());
    };
    let disabled = match user {
        None => crate::clock::current_time() < i64::from(f.failed_login_not_before),
        Some(u) => permanently_locked_out(target, u) || temporarily_disabled(target, &u.id),
    };
    let not_before = match (disabled, user) {
        (false, _) => 0,
        (true, Some(u)) if temporarily_disabled(target, &u.id) => {
            i64::from(f.failed_login_not_before)
        }
        // `isTemporarilyDisabled(session, realm, null)` throws.
        (true, None) => return None,
        (true, Some(_)) => i64::MAX,
    };
    Some(write(
        not_before,
        f.num_failures,
        f.num_temporary_lockouts,
        disabled,
        f.last_ip_failure.as_deref(),
        f.last_failure,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn realm() -> Realm {
        let tables = crate::realm::seed::master_realm(None, &Default::default()).unwrap();
        let mut realm = Realm::from_tables(&tables, "master").unwrap();
        for (k, v) in [
            ("bruteForceProtected", "true"),
            ("failureFactor", "1"),
            ("waitIncrementSeconds", "60"),
            ("maxFailureWaitSeconds", "900"),
            ("maxDeltaTimeSeconds", "1"),
            ("quickLoginCheckMilliSeconds", "0"),
        ] {
            realm.attributes.insert(k.into(), v.into());
        }
        realm
    }

    fn lockout(f: &LoginFailure) -> Option<String> {
        let request = Request {
            method: "POST".into(),
            target: "/".into(),
            headers: Vec::new(),
            body: Vec::new(),
            peer: Some("127.0.0.1".parse().unwrap()),
            forwarded_for: None,
        };
        let mut events = crate::oidc::event::EventBuilder::new(&realm(), &request);
        lockout_event(&mut events, f, "u", "USER_DISABLED_BY_TEMPORARY_LOCKOUT");
        events.sent()[0].ip_address.clone()
    }

    /// `DefaultBruteForceProtector.sendEvent` sets `ipAddress(getLastIPFailure())`: the request's address, or none
    /// after a failure that reset the counters (`maxDeltaTimeSeconds` passed since the last failure).
    #[test]
    fn lockout_events_carry_the_last_failure_address() {
        let now = 1_700_000_000_000;
        let mut fresh = LoginFailure::default();
        let outcome = failure(&realm(), &mut fresh, "127.0.0.1", now).unwrap();
        assert!(outcome.temporary);
        assert_eq!(lockout(&fresh).as_deref(), Some("127.0.0.1"));

        let mut stale = LoginFailure {
            num_failures: 3,
            last_failure: now - 10_000,
            last_ip_failure: Some("10.0.0.1".into()),
            ..LoginFailure::default()
        };
        let outcome = failure(&realm(), &mut stale, "127.0.0.1", now).unwrap();
        assert!(outcome.temporary);
        assert_eq!((stale.num_failures, stale.last_failure), (1, 0));
        assert_eq!(lockout(&stale), None);
    }
}
