//! `NotifyUserStepProvider` (`services/.../models/workflow/NotifyUserStepProvider.java`): the `notify-user` step mails
//! the user `workflow-notification.ftl` of the realm's email theme ([`crate::email::templates::workflow_notification`])
//! through the realm's SMTP server ([`crate::email::send`]). The subject and message keys come from the step's config
//! or from the next step's provider (`getNotificationSubject`, `getNotificationMessage`); a custom `message` is
//! expanded with `StringPropertyReplacer` over `user.*`, `realm.*` and `workflow.daysUntilNextStep`.

use super::engine::Failure;
use super::{Step, duration};
use crate::email::templates::Attribute;
use crate::realm::Realm;
use crate::users::User;

const CATEGORY: &str = "org.keycloak.models.workflow.NotifyUserStepProvider";

fn log(level: crate::logging::Level, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category: CATEGORY,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

/// `WorkflowStepProvider.getNotificationSubject` of a step's provider (`null` by default).
fn notification_subject(step: &Step) -> Option<&'static str> {
    match step.provider_id.as_str() {
        "disable-user" => Some("accountDisableNotificationSubject"),
        "delete-user" => Some("accountDeleteNotificationSubject"),
        _ => None,
    }
}

/// `WorkflowStepProvider.getNotificationMessage` of a step's provider (`null` by default).
fn notification_message(step: &Step) -> Option<&'static str> {
    match step.provider_id.as_str() {
        "disable-user" => Some("accountDisableNotificationBody"),
        "delete-user" => Some("accountDeleteNotificationBody"),
        _ => None,
    }
}

/// `getSubjectKey`: the step's non-blank `subject`, else the next step's notification subject, else
/// `accountNotificationSubject`.
fn subject_key(step: &Step, next: Option<&Step>) -> String {
    if let Some(s) = step
        .config
        .first("subject")
        .filter(|s| !s.trim().is_empty())
    {
        return s.to_owned();
    }
    next.and_then(notification_subject)
        .unwrap_or("accountNotificationSubject")
        .to_owned()
}

/// `calculateDaysUntilNextStep`: the next step's `after` in whole days (`Duration.toDays`, `Math.toIntExact`), 0
/// without a next step or delay.
fn days_until_next_step(next: Option<&Step>) -> Result<i32, Failure> {
    let Some(after) = next.and_then(Step::after) else {
        return Ok(0);
    };
    let ms = match duration::parse(Some(after)) {
        Ok(Some(ms)) => ms,
        // `DurationConverter.parseDuration` of a blank value answers `null`: `toDays()` throws.
        Ok(None) => {
            return Err(Failure::Other("java.lang.NullPointerException".to_owned()));
        }
        Err(()) => {
            return Err(Failure::Other(format!(
                "java.lang.IllegalArgumentException: Invalid duration: {after}"
            )));
        }
    };
    i32::try_from(ms / 86_400_000)
        .map_err(|_| Failure::Other("java.lang.ArithmeticException: integer overflow".to_owned()))
}

/// `NotificationPropertyResolver.resolve`.
fn resolve(property: &str, realm: &Realm, user: Option<&User>, days: i32) -> Option<String> {
    if let Some(key) = property.strip_prefix("user.") {
        user?.first_attribute(key)
    } else if let Some(key) = property.strip_prefix("realm.") {
        match key {
            "name" => Some(realm.name.clone()),
            "displayName" => realm.attributes.get("displayName").cloned(),
            _ => None,
        }
    } else if property == "workflow.daysUntilNextStep" {
        Some(days.to_string())
    } else {
        None
    }
}

/// `getBodyAttributes`.
fn body_attributes(
    realm: &Realm,
    user: Option<&User>,
    step: &Step,
    next: Option<&Step>,
) -> Result<Vec<(String, Attribute)>, Failure> {
    let mut attributes = Vec::new();
    let custom = step
        .config
        .first("message")
        .filter(|m| !m.trim().is_empty());
    let days = days_until_next_step(next)?;
    match custom {
        Some(message) => {
            attributes.push((
                "messageKey".to_owned(),
                Attribute::Str("customMessage".to_owned()),
            ));
            let expanded = replace_properties(message, &|p| resolve(p, realm, user, days));
            attributes.push(("customMessage".to_owned(), Attribute::Str(expanded)));
        }
        None => {
            let key = next
                .and_then(notification_message)
                .unwrap_or("accountNotificationBody");
            attributes.push(("messageKey".to_owned(), Attribute::Str(key.to_owned())));
        }
    }
    attributes.push(("daysRemaining".to_owned(), Attribute::Int(days)));
    attributes.push((
        "reason".to_owned(),
        Attribute::Str(
            step.config
                .first("reason")
                .unwrap_or("inactivity")
                .to_owned(),
        ),
    ));
    let realm_name = realm
        .attributes
        .get("displayName")
        .cloned()
        .unwrap_or_else(|| realm.name.clone());
    attributes.push(("realmName".to_owned(), Attribute::Str(realm_name)));
    if let Some(n) = next {
        attributes.push((
            "nextStepType".to_owned(),
            Attribute::Str(n.provider_id.clone()),
        ));
    }
    attributes.push((
        "subjectKey".to_owned(),
        Attribute::Str(subject_key(step, next)),
    ));
    Ok(attributes)
}

/// `NotifyUserStepProvider.run(context)` for the step's user (`None` when it no longer exists).
pub(super) async fn run(
    realm: &Realm,
    user: Option<&User>,
    step: &Step,
    next: Option<&Step>,
) -> Result<(), Failure> {
    let subject = subject_key(step, next);
    let attributes = body_attributes(realm, user, step, next)?;
    let Some(user) = user else {
        return Ok(());
    };
    let Some(address) = user.email.as_deref() else {
        log(
            crate::logging::Level::Warn,
            &format!(
                "User {} has no email address, skipping notification",
                user.username
            ),
        );
        return Ok(());
    };
    match send(realm, user, address, &subject, &attributes).await {
        Ok(()) => log(
            crate::logging::Level::Debug,
            &format!(
                "Notification email sent to user {} ({address})",
                user.username
            ),
        ),
        Err(cause) => log(
            crate::logging::Level::Error,
            &format!(
                "Failed to send notification email to user {} ({address}): {cause}",
                user.username
            ),
        ),
    }
    Ok(())
}

/// `emailProvider.setUser(user).send(subjectKey, bodyTemplate, bodyAttributes)`: the `EmailException` message on
/// failure.
async fn send(
    realm: &Realm,
    user: &User,
    address: &str,
    subject: &str,
    attributes: &[(String, Attribute)],
) -> Result<(), String> {
    let view = crate::email::templates::realm_view(realm).await?;
    // `session.getContext().resolveLocale(user)` in the task's own session: no request.
    let request = crate::http1::Request {
        method: String::new(),
        target: String::new(),
        headers: Vec::new(),
        body: Vec::new(),
        peer: None,
        forwarded_for: None,
    };
    let locale = crate::email::templates::Locale::for_language_tag(
        &crate::admin::console::resolve_locale(realm, user, &request),
    );
    let mail = crate::email::templates::workflow_notification(
        view,
        crate::email::templates::EmailUser::of(user),
        locale,
        subject,
        attributes,
    )
    .map_err(|f| format!("org.keycloak.email.EmailException: {}", f.message))?;
    let config = crate::email::SmtpConfig::from_pairs(realm.rows.smtp.iter().map(|(k, v)| (k, v)));
    let context = crate::email::RealmContext {
        id: &realm.id,
        name: &realm.name,
    };
    crate::outgoing::blocking(|| {
        crate::email::send_traced(
            &config,
            &context,
            address,
            &mail.subject,
            Some(&mail.text),
            Some(&mail.html),
        )
    })
    .map_err(|f| match f.error {
        crate::email::Error::Email(_) => crate::email::failure_text(&f),
        crate::email::Error::Unexpected(m) => m,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// StringPropertyReplacer with a resolver
// ---------------------------------------------------------------------------------------------------------------

/// `StringPropertyReplacer.replaceProperties(string, resolver)`: `${key}` resolved (and the result replaced again),
/// `${key:default}`, composite `${key1,key2}`, the `${/}` and `${:}` aliases; an unresolved key stays as written and
/// an unclosed `${` is copied through.
pub fn replace_properties(s: &str, resolver: &dyn Fn(&str) -> Option<String>) -> String {
    let Some(index) = s.find("${") else {
        return s.to_owned();
    };
    let chars: Vec<char> = s[index..].chars().collect();
    let mut pos = 0;
    let (rest, _) = replace_stream(&chars, &mut pos, false, resolver);
    format!("{}{rest}", &s[..index])
}

/// `replaceProperties(InputStream, readUntilCurlyBrace, resolver)`: the text to the end (or, reading a key, to its
/// `}`), and whether a `}` ended it.
fn replace_stream(
    chars: &[char],
    pos: &mut usize,
    until_brace: bool,
    resolver: &dyn Fn(&str) -> Option<String>,
) -> (String, bool) {
    let mut out = String::new();
    while *pos < chars.len() {
        let c = chars[*pos];
        *pos += 1;
        if c == '}' && until_brace {
            return (out, true);
        }
        if c != '$' {
            out.push(c);
            continue;
        }
        let Some(&next) = chars.get(*pos) else {
            // `(byte) -1` after the `$`: not valid UTF-8.
            out.push('$');
            out.push('\u{FFFD}');
            continue;
        };
        *pos += 1;
        if next != '{' {
            out.push(c);
            out.push(next);
            continue;
        }
        let (key, closed) = replace_stream(chars, pos, true, resolver);
        if !closed {
            out.push_str("${");
            out.push_str(&key);
            continue;
        }
        match replace_property(&key, resolver) {
            Some(value) => out.push_str(&replace_properties(&value, resolver)),
            None => {
                out.push_str("${");
                out.push_str(&key);
                out.push('}');
            }
        }
    }
    (out, false)
}

/// `replaceProperty(resolver, key)`.
fn replace_property(key: &str, resolver: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    match key {
        "/" => return Some("/".to_owned()),
        ":" => return Some(":".to_owned()),
        _ => {}
    }
    if let Some(v) = resolver(key) {
        return Some(v);
    }
    match key.find(':') {
        Some(colon) if colon > 0 => {
            let real = &key[..colon];
            resolver(real)
                .or_else(|| composite(real, resolver))
                .or_else(|| Some(key[colon + 1..].to_owned()))
        }
        _ => composite(key, resolver),
    }
}

/// `resolveCompositeKey`: `key1,key2`, the first part tried first.
fn composite(key: &str, resolver: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let comma = key.find(',')?;
    let mut value = None;
    if comma > 0 {
        value = resolver(&key[..comma]);
    }
    if value.is_none() && comma < key.len() - 1 {
        value = resolver(&key[comma + 1..]);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflows::Config;

    fn resolver(p: &str) -> Option<String> {
        match p {
            "a" => Some("A".into()),
            "b" => Some("B".into()),
            "nested" => Some("<${a}>".into()),
            _ => None,
        }
    }

    #[test]
    fn replaces_properties_as_string_property_replacer() {
        let r = |s: &str| replace_properties(s, &resolver);
        assert_eq!(r("plain"), "plain");
        assert_eq!(r("x ${a} y ${b}"), "x A y B");
        assert_eq!(r("${nope}"), "${nope}");
        assert_eq!(r("${nope:dflt}"), "dflt");
        assert_eq!(r("${a:dflt}"), "A");
        assert_eq!(r("${nope,b}"), "B");
        assert_eq!(r("${a,b}"), "A");
        assert_eq!(r("${nope,also:d}"), "d");
        assert_eq!(r("${nested}"), "<A>");
        assert_eq!(r("${${a}}"), "${A}");
        assert_eq!(r("open ${a"), "open ${a");
        assert_eq!(r("$a $"), "$a $");
        assert_eq!(r("${a} $"), "A $\u{FFFD}");
        assert_eq!(r("x${/}y${:}z"), "x/y:z");
    }

    fn step(provider: &str, config: &[(&str, &str)]) -> Step {
        let mut c = Config::default();
        for (k, v) in config {
            c.put_single(k, v);
        }
        Step {
            id: provider.to_owned(),
            provider_id: provider.to_owned(),
            config: c,
        }
    }

    #[test]
    fn subject_and_days_follow_the_next_step() {
        let notify = step("notify-user", &[]);
        let disable = step("disable-user", &[("after", "259200000ms")]);
        let delete = step("delete-user", &[("after", "15d")]);
        assert_eq!(
            subject_key(&notify, Some(&disable)),
            "accountDisableNotificationSubject"
        );
        assert_eq!(
            subject_key(&notify, Some(&delete)),
            "accountDeleteNotificationSubject"
        );
        assert_eq!(subject_key(&notify, None), "accountNotificationSubject");
        assert_eq!(
            subject_key(
                &step("notify-user", &[("subject", "custom")]),
                Some(&disable)
            ),
            "custom"
        );
        assert_eq!(
            subject_key(&step("notify-user", &[("subject", "  ")]), Some(&disable)),
            "accountDisableNotificationSubject"
        );
        assert_eq!(days_until_next_step(Some(&disable)).unwrap(), 3);
        assert_eq!(days_until_next_step(Some(&delete)).unwrap(), 15);
        assert_eq!(
            days_until_next_step(Some(&step("disable-user", &[]))).unwrap(),
            0
        );
        assert_eq!(
            days_until_next_step(Some(&step("disable-user", &[("after", "36h")]))).unwrap(),
            1
        );
        assert_eq!(days_until_next_step(None).unwrap(), 0);
    }
}
