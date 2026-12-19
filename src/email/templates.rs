//! The mails the server builds through `FreeMarkerEmailTemplateProvider`: the provider itself is
//! [`crate::theme::email`]; this module loads what it reads of a cached realm (its localization texts) and offers
//! the entry points the senders call.

use std::collections::{BTreeMap, HashMap};

use serde_json::{Value, json};

pub use crate::theme::email::{
    Attribute, EmailEvent, EmailRealm, EmailTemplate, EmailTemplates, EmailUser, TemplateFailure,
};
pub use crate::theme::messages::Locale;

/// `realm.getRealmLocalizationTexts()` by language tag (`REALM_LOCALIZATIONS`, the `texts` column as
/// `MapStringConverter` stores it; null values and unreadable rows are left out).
pub async fn localization_texts(
    realm_id: &str,
) -> Result<HashMap<String, BTreeMap<String, String>>, String> {
    let rows = crate::store::backend()
        .select("realm_localizations", &[("realm_id", json!(realm_id))])
        .await?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let Ok(Value::Object(m)) = serde_json::from_str::<Value>(r.str("texts")) else {
                return None;
            };
            let texts = m
                .into_iter()
                .filter_map(|(k, v)| match v {
                    Value::Null => None,
                    Value::String(s) => Some((k, s)),
                    other => Some((k, other.to_string())),
                })
                .collect();
            Some((r.str("locale").to_owned(), texts))
        })
        .collect())
}

/// The provider's view of a cached realm, with its localization texts loaded.
pub async fn realm_view(realm: &crate::realm::Realm) -> Result<EmailRealm, String> {
    let mut view = EmailRealm::of(realm);
    view.localization_texts = localization_texts(&realm.id).await?;
    Ok(view)
}

/// `sendSmtpTestEmail(config, user)`: `emailTestSubject` and `email-test.ftl` of the realm's email theme, in the
/// user's resolved locale (`session.getContext().resolveLocale(user)`, the caller's).
pub fn smtp_test(
    realm: EmailRealm,
    user: EmailUser,
    locale: Locale,
) -> Result<EmailTemplate, TemplateFailure> {
    EmailTemplates::new(realm, user, locale).smtp_test()
}

/// `NotifyUserStepProvider.run`'s mail: `send(subjectKey, "workflow-notification.ftl", bodyAttributes)` of the realm's
/// email theme for the step's user, in the user's resolved locale.
pub fn workflow_notification(
    realm: EmailRealm,
    user: EmailUser,
    locale: Locale,
    subject_key: &str,
    attributes: &[(String, Attribute)],
) -> Result<EmailTemplate, TemplateFailure> {
    EmailTemplates::new(realm, user, locale).send(
        subject_key,
        "workflow-notification.ftl",
        attributes,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    /// The mails the oracle sent through the SMTP sink (`golden/captures.json`), decoded, against the provider.
    #[test]
    fn captured_oracle_mails_render_identically() {
        let captures: Value = serde_json::from_str(include_str!("golden/captures.json")).unwrap();
        let mut failures = Vec::new();
        for c in captures["cases"].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let expected = &c["expected"];
            match crate::theme::email::tests::render_case(c) {
                Ok(m) => {
                    for (field, value) in [
                        ("subject", &m.subject),
                        ("text", &m.text),
                        ("html", &m.html),
                    ] {
                        if expected[field].as_str() != Some(value.as_str()) {
                            failures.push(format!(
                                "{name} {field}:\n  oracle: {:?}\n  rs:     {value:?}",
                                expected[field].as_str().unwrap_or_default()
                            ));
                        }
                    }
                }
                Err(e) => failures.push(format!("{name}: {e:?}")),
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n\n"));
    }
}
