//! The `email` event listener: `EmailEventListenerProvider`
//! (`services/src/main/java/org/keycloak/events/email/EmailEventListenerProvider.java`) mails a user with an email
//! address that is verified about the included user events of their account, through
//! `FreeMarkerEmailTemplateProvider.sendEvent` (`services/.../email/freemarker/FreeMarkerEmailTemplateProvider.java:113`):
//! subject `event<Type>Subject`, the text part `text/event-<type>.ftl` and the HTML part `html/event-<type>.ftl` in
//! `html/template.ftl`'s layout, rendered by the provider ([`crate::theme::email`]).
//!
//! [`render_for`] takes the realm (email theme, localization texts), the user and the resolved locale; [`render`] is
//! the realm-less form: the default email theme in English.

use super::templates::{
    EmailEvent, EmailRealm, EmailTemplates, EmailUser, Locale, TemplateFailure,
};

/// `EmailEventListenerProviderFactory.SUPPORTED_EVENTS`, the included events without `include-events` /
/// `exclude-events` configuration.
pub const INCLUDED: &[&str] = &[
    "LOGIN_ERROR",
    "UPDATE_PASSWORD",
    "REMOVE_TOTP",
    "UPDATE_TOTP",
    "UPDATE_CREDENTIAL",
    "REMOVE_CREDENTIAL",
];

/// A rendered mail: subject, text part, HTML part.
pub type Mail = super::templates::EmailTemplate;

/// `EmailEventListenerProviderFactory.init(config)`: `include-events` (`Config.Scope.getArray`), each name upper-cased
/// and `EventType.valueOf`'d, replaces [`INCLUDED`]; `exclude-events` is removed from the result. An unknown name is
/// the `IllegalArgumentException` that fails the server's start (`No enum constant
/// org.keycloak.events.EventType.<NAME>`).
pub fn included_events(
    include: Option<&str>,
    exclude: Option<&str>,
) -> Result<Vec<String>, String> {
    let value_of = |name: &str| {
        let upper = name.to_uppercase();
        if crate::oidc::event::EVENT_TYPES.contains(&upper.as_str()) {
            Ok(upper)
        } else {
            Err(format!(
                "No enum constant org.keycloak.events.EventType.{upper}"
            ))
        }
    };
    let mut included: Vec<String> = match include.and_then(get_array) {
        Some(names) => {
            let mut v = Vec::new();
            for n in names {
                let t = value_of(&n)?;
                if !v.contains(&t) {
                    v.push(t);
                }
            }
            v
        }
        None => INCLUDED.iter().map(|t| (*t).to_owned()).collect(),
    };
    if let Some(names) = exclude.and_then(get_array) {
        for n in names {
            let t = value_of(&n)?;
            included.retain(|i| *i != t);
        }
    }
    Ok(included)
}

/// `Config.Scope.getArray` (`MicroProfileConfigProvider`): split on unescaped commas (`\,` is a literal comma), items
/// kept untrimmed, empty ones dropped; no item at all reads as an unset option.
fn get_array(value: &str) -> Option<Vec<String>> {
    let mut items = Vec::new();
    let mut item = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&',') => item.push(chars.next().unwrap_or(',')),
            ',' => items.push(std::mem::take(&mut item)),
            _ => item.push(c),
        }
    }
    items.push(item);
    items.retain(|i| !i.is_empty());
    (!items.is_empty()).then_some(items)
}

/// The listener's included events for this server, resolved by [`init`] at start and changed by the testing
/// endpoints ([`add`], [`remove`]): `EmailEventListenerProviderFactory.includedEvents`.
static CONFIGURED: std::sync::RwLock<Option<Vec<String>>> = std::sync::RwLock::new(None);

/// [`included_events`] of the server options `spi-events-listener--email--include-events` / `--exclude-events`
/// (legacy single-dash forms too).
fn from_server_options() -> Result<Vec<String>, String> {
    let config = crate::providers::server_options::get();
    let option = |p: &str| {
        crate::providers::server_options::scope_get(config, "events-listener", "email", p)
    };
    included_events(
        option("include-events").as_deref(),
        option("exclude-events").as_deref(),
    )
}

/// `EmailEventListenerProviderFactory.init` at server start, once the server options are installed: resolves and
/// keeps the included events. An unknown name is the start's failure (`No enum constant
/// org.keycloak.events.EventType.<NAME>`, reported as "Failed to start quarkus").
pub fn init() -> Result<(), String> {
    let set = from_server_options()?;
    *CONFIGURED
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(set);
    Ok(())
}

/// Runs `f` on the included events, resolved first when nothing called [`init`] (as in unit tests; a name the start
/// would have refused is that failure).
fn with_set<R>(f: impl FnOnce(&mut Vec<String>) -> R) -> R {
    let mut guard = CONFIGURED
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let set = guard.get_or_insert_with(|| {
        from_server_options().unwrap_or_else(|e| panic!("the start refuses this option: {e}"))
    });
    f(set)
}

/// Whether the listener includes `event_type`: what [`init`] resolved at start, changed by [`add`] / [`remove`].
pub fn includes(event_type: &str) -> bool {
    with_set(|set| set.iter().any(|t| t == event_type))
}

/// `addIncludedEvents` (testing `email-event-listener-provide/add-events`): `includedEvents.addAll`.
pub fn add(types: &[String]) {
    with_set(|set| {
        for t in types {
            if !set.contains(t) {
                set.push(t.clone());
            }
        }
    });
}

/// `removeIncludedEvents` (testing `email-event-listener-provide/remove-events`): `includedEvents.removeAll`.
pub fn remove(types: &[String]) {
    with_set(|set| set.retain(|t| !types.contains(t)));
}

/// `sendEvent(event)` for the user in `locale` (`session.getContext().resolveLocale(user)`, the caller's): the
/// provider's mail or its failure (a type without an `event-<type>.ftl` template fails, as on Keycloak). The caller
/// has checked the type against [`includes`].
pub fn render_for(
    realm: EmailRealm,
    user: EmailUser,
    locale: Locale,
    event: &EmailEvent,
) -> Result<Mail, TemplateFailure> {
    EmailTemplates::new(realm, user, locale).event(event)
}

/// The default email theme's English mail for an included event type, or `None` for any other type (or a template
/// failure). `credential_type` is the event's `credential_type` detail.
pub fn render(
    event_type: &str,
    time_millis: i64,
    ip_address: Option<&str>,
    credential_type: Option<&str>,
) -> Option<Mail> {
    let event = EmailEvent {
        event_type: event_type.to_owned(),
        time: time_millis,
        client_id: None,
        ip_address: ip_address.map(str::to_owned),
        details: credential_type.map(|c| vec![("credential_type".to_owned(), c.to_owned())]),
    };
    if !INCLUDED.contains(&event_type) {
        return None;
    }
    render_for(
        EmailRealm::default(),
        EmailUser::default(),
        Locale::english(),
        &event,
    )
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_error_mail_matches_the_recorded_parts() {
        // 2026-10-06T11:32:05Z, as the oracle printed it (scenario `email_event_listener`).
        let m = render("LOGIN_ERROR", 1_791_286_325_000, Some("203.0.113.7"), None).unwrap();
        assert_eq!(m.subject, "Login error");
        assert_eq!(
            m.text,
            "A failed login attempt was detected to your account on 10/6/26, 11:32\u{202f}AM from 203.0.113.7. If this was not you, please contact an administrator."
        );
        assert_eq!(
            m.html,
            "<html lang=\"en\" dir=\"ltr\">\n<body>\n<p>A failed login attempt was detected to your account on 10/6/26, 11:32\u{202f}AM from 203.0.113.7. If this was not you, please contact an administrator.</p>\n</body>\n</html>\n"
        );
    }

    #[test]
    fn include_and_exclude_events_as_the_factory_reads_them() {
        let default: Vec<String> = INCLUDED.iter().map(|t| (*t).to_owned()).collect();
        assert_eq!(included_events(None, None).unwrap(), default);
        assert_eq!(included_events(Some(","), None).unwrap(), default);
        assert_eq!(
            included_events(
                Some("login,Login_Error,update_password"),
                Some("update_password,remove_totp")
            )
            .unwrap(),
            ["LOGIN", "LOGIN_ERROR"]
        );
        assert_eq!(
            included_events(None, Some("login_error")).unwrap(),
            [
                "UPDATE_PASSWORD",
                "REMOVE_TOTP",
                "UPDATE_TOTP",
                "UPDATE_CREDENTIAL",
                "REMOVE_CREDENTIAL"
            ]
        );
        assert_eq!(
            included_events(Some("bogus"), None).unwrap_err(),
            "No enum constant org.keycloak.events.EventType.BOGUS"
        );
        // Items are not trimmed: ` login` is no constant.
        assert!(included_events(Some("login_error, login"), None).is_err());
    }

    #[test]
    fn only_the_supported_types_render() {
        assert!(render("LOGIN", 0, None, None).is_none());
        assert!(render("CLIENT_LOGIN_ERROR", 0, None, None).is_none());
        let c = render("REMOVE_CREDENTIAL", 0, Some("::1"), None).unwrap();
        assert!(
            c.text.starts_with("Credential unknown was removed"),
            "{}",
            c.text
        );
        assert!(c.text.ends_with(".\n"));
        assert!(
            c.text.contains("on 1/1/70, 12:00\u{202f}AM from ::1."),
            "{}",
            c.text
        );
    }
}
