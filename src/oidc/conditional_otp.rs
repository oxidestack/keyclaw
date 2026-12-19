//! `ConditionalOtpFormAuthenticator` (`auth-conditional-otp-form`): the votes over an execution's configuration that
//! decide whether the OTP form is shown (`authenticate`), and `isOTPRequired` over the realm's conditional
//! configurations (`setRequiredActions`: `CONFIGURE_TOTP` for a user without OTP). Shared by the browser flow's walk
//! and the reset-credentials flow.

use std::collections::HashMap;

use crate::users::User;

/// `ConditionalOtpFormAuthenticatorFactory.PROVIDER_ID`.
pub const PROVIDER_ID: &str = "auth-conditional-otp-form";

/// `containsConditionalOtpConfig`'s keys.
const KEYS: [&str; 6] = [
    "otpControlAttribute",
    "skipOtpRole",
    "forceOtpRole",
    "noOtpRequiredForHeaderPattern",
    "forceOtpForHeaderPattern",
    "defaultOtpOutcome",
];

/// Whether `config` holds a header pattern (the header vote reads the request).
pub fn reads_headers(config: &HashMap<String, String>) -> bool {
    config.contains_key("noOtpRequiredForHeaderPattern")
        || config.contains_key("forceOtpForHeaderPattern")
}

/// The votes of the user attribute, the roles and the request headers (`voteForUserOtpControlAttribute`,
/// `voteForUserRole`, `voteForHttpHeaderMatchesPattern`): `Some(true)` shows the OTP form (`SHOW_OTP`), `Some(false)`
/// skips it (`SKIP_OTP`), `None` abstains. `has_role` is `userHasRole` over a configured role string
/// (`KeycloakModelUtils.getRoleFromString`, then `UserModel.hasRole`).
pub fn votes(
    user: &User,
    has_role: impl Fn(&str) -> bool,
    headers: &[(String, String)],
    config: &HashMap<String, String>,
) -> [Option<bool>; 3] {
    // The user attribute: its first value, trimmed.
    let mut attribute = None;
    if let Some(name) = config.get("otpControlAttribute")
        && let Some(Some(value)) = user.attribute_values(name).into_iter().next()
    {
        match value.trim() {
            "skip" => attribute = Some(false),
            "force" => attribute = Some(true),
            _ => {}
        }
    }
    // The roles: the skip role first.
    let mut role = None;
    if config.contains_key("skipOtpRole") || config.contains_key("forceOtpRole") {
        let has = |key: &str| config.get(key).is_some_and(|r| has_role(r));
        if has("skipOtpRole") {
            role = Some(false);
        } else if has("forceOtpRole") {
            role = Some(true);
        }
    }
    // The request headers, `name: value` matched whole, case-insensitively, dot matching newlines; the skip pattern
    // first.
    let mut header = None;
    if reads_headers(config) {
        let matches = |key: &str| {
            config.get(key).is_some_and(|p| {
                regex::Regex::new(&format!("(?is)^(?:{p})$")).is_ok_and(|re| {
                    headers
                        .iter()
                        .any(|(k, v)| re.is_match(&format!("{}: {}", k.trim(), v.trim())))
                })
            })
        };
        if matches("noOtpRequiredForHeaderPattern") {
            header = Some(false);
        } else if matches("forceOtpForHeaderPattern") {
            header = Some(true);
        }
    }
    [attribute, role, header]
}

/// `authenticate`: the first vote that concludes, then `voteForDefaultFallback` (`skip` skips, `force` shows), else
/// the form is shown (`showOtpForm`). True: the OTP form.
pub fn show(votes: [Option<bool>; 3], config: &HashMap<String, String>) -> bool {
    match votes {
        [Some(v), _, _] | [None, Some(v), _] | [None, None, Some(v)] => v,
        [None, None, None] => config.get("defaultOtpOutcome").map(String::as_str) != Some("skip"),
    }
}

/// `isOTPRequired`: over the realm's configurations that hold a conditional OTP key (none: true), any whose votes
/// show the form (`tryConcludeBasedOn`: only `SHOW_OTP` concludes), or whose default is `force` alone, or whose votes
/// all abstain with a default that is not `skip`. `votes_of` gives a configuration's [`votes`].
pub fn required<'c>(
    configs: impl IntoIterator<Item = &'c HashMap<String, String>>,
    votes_of: impl Fn(&HashMap<String, String>) -> [Option<bool>; 3],
) -> bool {
    let relevant: Vec<_> = configs
        .into_iter()
        .filter(|c| KEYS.iter().any(|k| c.contains_key(*k)))
        .collect();
    if relevant.is_empty() {
        return true;
    }
    relevant.iter().any(|config| {
        let votes = votes_of(config);
        if votes.contains(&Some(true)) {
            return true;
        }
        let default = config.get("defaultOtpOutcome").map(String::as_str);
        if default == Some("force") && config.len() <= 1 {
            return true;
        }
        votes == [None, None, None] && default != Some("skip")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn show_takes_the_first_concluding_vote_then_the_default() {
        let skip = config(&[("defaultOtpOutcome", "skip")]);
        assert!(!show([None, None, None], &skip));
        assert!(show([None, None, Some(true)], &skip));
        assert!(!show([Some(false), Some(true), Some(true)], &config(&[])));
        assert!(show(
            [None, None, None],
            &config(&[("defaultOtpOutcome", "other")])
        ));
    }

    #[test]
    fn required_without_conditional_configurations() {
        let unrelated = config(&[("expected_value", "x")]);
        assert!(required([&unrelated], |_| [None, None, None]));
        let skip = config(&[("defaultOtpOutcome", "skip")]);
        assert!(!required([&skip, &unrelated], |_| [None, None, None]));
        // A skip vote does not conclude for `isOTPRequired`, nor does it abstain.
        let force = config(&[("defaultOtpOutcome", "force"), ("skipOtpRole", "r")]);
        assert!(!required([&force], |_| [None, Some(false), None]));
        assert!(required([&force], |_| [None, None, None]));
    }
}
