//! The `OneTimeUse` condition of an assertion (SAML 2.0 core 2.5.1.5), as `SAMLEndpoint.registerOneTimeUse` of Keycloak
//! 26.8.4: the assertion is accepted once, until the earlier of its maximum age and its `NotOnOrAfter`. A mark is kept
//! for that long in the revoked-token store, so it holds across the nodes of a database and a restart.
//!
//! As upstream, the mark is written without signature validation too, and a condition after it that is not valid leaves
//! it in place.

use super::broker_endpoint::{Assertion, instant_millis};
use crate::realm::Realm;
use crate::realm::idps::IdentityProvider;

/// `SAMLIdentityProviderConfig.DEFAULT_ONE_TIME_USE_MAX_AGE_SECONDS`.
const DEFAULT_MAX_AGE_SECONDS: i64 = 60 * 60;

/// `getOneTimeUseMaxAgeSeconds`: the provider's `oneTimeUseMaxAgeSeconds` when it is a positive number.
fn max_age_seconds(configured: Option<&str>) -> i64 {
    configured
        .and_then(|v| v.parse().ok())
        .filter(|age| *age > 0)
        .unwrap_or(DEFAULT_MAX_AGE_SECONDS)
}

/// How many seconds from `now` (milliseconds) the assertion stays acceptable, or why it is not.
fn remaining_seconds(
    assertion: &Assertion,
    now: i64,
    skew: i64,
    max_age: i64,
) -> Result<i64, &'static str> {
    if assertion.id.is_none() {
        return Err("OneTimeUse assertion has no ID");
    }
    let seconds = |v: Option<&String>| {
        v.and_then(|v| instant_millis(v))
            .map(|ms| ms.div_euclid(1000))
    };
    let Some(issued) = seconds(assertion.issue_instant.as_ref()) else {
        return Err("OneTimeUse assertion has no IssueInstant");
    };
    let now = now.div_euclid(1000);
    if issued > now + skew {
        return Err("OneTimeUse assertion has an IssueInstant in the future");
    }
    let mut expiry = issued.saturating_add(max_age);
    if let Some(end) = seconds(
        assertion
            .conditions
            .as_ref()
            .and_then(|c| c.not_on_or_after.as_ref()),
    ) {
        expiry = expiry.min(end);
    }
    let remaining = expiry.saturating_add(skew).saturating_sub(now);
    if remaining <= 0 {
        return Err("OneTimeUse assertion exceeds the maximum age");
    }
    Ok(remaining)
}

/// The mark of an assertion: each part with its length, so no issuer and identifier read as another pair.
fn mark(realm_id: &str, issuer: &str, id: &str) -> String {
    let part = |v: &str| format!("{}:{v}", v.encode_utf16().count());
    let key = format!("{}{}{}", part(realm_id), part(issuer), part(id));
    format!(
        "saml.oneTimeUse.{}",
        crate::crypto::b64url(&crate::crypto::sha256(key.as_bytes()))
    )
}

/// The event's `reason`; the identifier is the provider's, so it is cut.
fn reason(why: &str, id: Option<&str>) -> String {
    let id = match id {
        None => "null".to_owned(),
        Some(id) => match id.char_indices().nth(128) {
            Some((end, _)) => format!("{}...", &id[..end]),
            None => id.to_owned(),
        },
    };
    format!("{why} (assertion ID: {id})")
}

/// Marks the assertion as used at `now` (milliseconds). `Ok(Err)` is the reason it may not be used: it was before, it is
/// too old, or its age cannot be told. `Err` is the store's failure.
pub async fn register(
    realm: &Realm,
    idp: &IdentityProvider,
    assertion: &Assertion,
    now: i64,
) -> Result<Result<(), String>, String> {
    let id = assertion.id.as_deref();
    let max_age = max_age_seconds(idp.config("oneTimeUseMaxAgeSeconds"));
    let remaining = match remaining_seconds(assertion, now, idp.allowed_clock_skew(), max_age) {
        Ok(remaining) => remaining,
        Err(why) => return Ok(Err(reason(why, id))),
    };
    let mark = mark(
        &realm.id,
        assertion.issuer.as_deref().unwrap_or_default(),
        id.unwrap_or_default(),
    );
    // One second for the instants cut to seconds, ten for the clocks of the nodes.
    let first =
        crate::oidc::verify::use_once(&mark, now.div_euclid(1000), remaining.saturating_add(11))
            .await?;
    Ok(if first {
        Ok(())
    } else {
        Err(reason("OneTimeUse assertion has already been used", id))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml::broker_endpoint::Conditions;

    const NOW: i64 = 1_767_225_600_500; // 2026-01-01T00:00:00.5Z

    fn assertion(issued: Option<&str>, until: Option<&str>) -> Assertion {
        Assertion {
            id: Some("a".into()),
            issue_instant: issued.map(str::to_owned),
            conditions: Some(Conditions {
                not_on_or_after: until.map(str::to_owned),
                ..Conditions::default()
            }),
            ..Assertion::default()
        }
    }

    #[test]
    fn an_assertion_lives_until_its_maximum_age_or_its_end() {
        let now = Some("2026-01-01T00:00:00Z");
        let minute = Some("2026-01-01T00:01:00Z");
        let earlier = Some("2025-12-31T23:00:00Z");
        let left =
            |issued, until, skew| remaining_seconds(&assertion(issued, until), NOW, skew, 3600);
        assert_eq!(left(now, None, 0), Ok(3600));
        assert_eq!(left(now, minute, 0), Ok(60));
        assert_eq!(left(now, minute, 5), Ok(65));
        assert_eq!(left(now, Some("2027-01-01T00:00:00Z"), 0), Ok(3600));
        let too_old = Err("OneTimeUse assertion exceeds the maximum age");
        assert_eq!(left(earlier, None, 0), too_old);
        assert_eq!(left(earlier, None, 5), Ok(5));
        let later = Err("OneTimeUse assertion has an IssueInstant in the future");
        assert_eq!(left(minute, None, 0), later);
        assert_eq!(left(minute, None, 60), Ok(3720));
        for none in [None, Some("yesterday")] {
            let unknown = Err("OneTimeUse assertion has no IssueInstant");
            assert_eq!(left(none, None, 0), unknown);
        }
        let mut nameless = assertion(now, None);
        nameless.id = None;
        assert_eq!(
            remaining_seconds(&nameless, NOW, 0, 3600),
            Err("OneTimeUse assertion has no ID")
        );
        // an age past every number
        assert!(remaining_seconds(&assertion(now, None), NOW, 0, i64::MAX).is_ok());
    }

    #[test]
    fn the_maximum_age_is_an_hour_unless_a_positive_number_says_otherwise() {
        assert_eq!(max_age_seconds(Some("30")), 30);
        for other in [None, Some(""), Some("0"), Some("-5"), Some("an hour")] {
            assert_eq!(max_age_seconds(other), 3600);
        }
    }

    #[test]
    fn a_mark_names_one_realm_issuer_and_identifier() {
        let marks = [
            mark("r", "i", "a"),
            mark("r", "ia", ""),
            mark("r", "", "ia"),
            mark("s", "i", "a"),
            mark("r", "1:a", ""),
        ];
        for (i, m) in marks.iter().enumerate() {
            assert!(!marks[..i].contains(m));
            assert!(
                m.starts_with("saml.oneTimeUse.") && m.len() == 16 + 43,
                "{m}"
            );
        }
    }

    #[test]
    fn a_reason_keeps_128_characters_of_the_identifier() {
        assert_eq!(reason("x", Some("a")), "x (assertion ID: a)");
        assert_eq!(
            reason("x", Some(&"\u{e9}".repeat(200))),
            format!("x (assertion ID: {}...)", "\u{e9}".repeat(128))
        );
    }
}
