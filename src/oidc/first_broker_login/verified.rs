//! `IdpVerifyAccountLinkActionTokenHandler`'s single-use "user verified" object: another browser's
//! confirmed account link puts `kc.brokering.user.verified.<userId>.<idpAlias>` for the realm's
//! `actionTokenGeneratedByUserLifespan`; `runIfUserVerified` in `idp-create-user-if-unique`'s duplicate path removes
//! it, and a present key makes the first broker login succeed with the existing user. Process memory, as keyclaw's
//! other `SingleUseObjectProvider` entries.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use crate::realm::Realm;

/// Key to expiry (seconds, `Time.currentTime()`).
fn objects() -> &'static Mutex<HashMap<String, i64>> {
    static OBJECTS: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    OBJECTS.get_or_init(Mutex::default)
}

/// `getUserVerifiedSingleObjectKey`.
fn key(user_id: &str, idp_alias: &str) -> String {
    format!("kc.brokering.user.verified.{user_id}.{idp_alias}")
}

/// `RealmModel.getActionTokenGeneratedByUserLifespan()`: the realm attribute, else `accessCodeLifespanUserAction`.
fn lifespan(realm: &Realm) -> i64 {
    realm
        .attribute("actionTokenGeneratedByUserLifespan")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or_else(|| match realm.column_i64("user_action_lifespan") {
            n if n > 0 => n,
            _ => 300,
        })
}

/// `setUserVerifiedSingleObject`: `singleUseObjects().put(key, lifespan, Map.of())`.
pub(crate) fn put(realm: &Realm, user_id: &str, idp_alias: &str) {
    let until = crate::clock::current_time() + lifespan(realm);
    objects()
        .lock()
        .expect("verified users")
        .insert(key(user_id, idp_alias), until);
}

/// `runIfUserVerified`'s `singleUseObjects().remove(key) != null`: true once per put, while it lives.
pub(super) fn take(user_id: &str, idp_alias: &str) -> bool {
    let now = crate::clock::current_time();
    let mut objects = objects().lock().expect("verified users");
    objects.retain(|_, until| *until >= now);
    objects.remove(&key(user_id, idp_alias)).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verified_user_is_taken_once() {
        let until = crate::clock::current_time() + 300;
        objects().lock().unwrap().insert(key("u-0832", "kc"), until);
        assert!(!take("u-0832", "other"));
        assert!(take("u-0832", "kc"));
        assert!(!take("u-0832", "kc"));
    }

    #[test]
    fn an_expired_object_is_gone() {
        let past = crate::clock::current_time() - 1;
        objects()
            .lock()
            .unwrap()
            .insert(key("u-0832-old", "kc"), past);
        assert!(!take("u-0832-old", "kc"));
    }
}
