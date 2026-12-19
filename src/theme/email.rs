//! `FreeMarkerEmailTemplateProvider` (`services/.../email/freemarker/FreeMarkerEmailTemplateProvider.java`): for a
//! template name it renders `text/<name>` and `html/<name>` of the realm's email theme with freemarker-rs and
//! formats the subject from the theme's messages (with the realm's localization texts) in the user's locale
//! (`processTemplate`, `:223-262`). The sending methods put the attributes their templates read, as upstream's do;
//! handing the rendered mail to the SMTP sender is the caller's (`crate::email`).
//!
//! The data model: `locale` (`java.util.Locale`), `ltr`, `msg` (`MessageFormatterMethod` over
//! `getEnhancedMessages`), `properties`, `realmName`, `user` (`email.freemarker.beans.ProfileBean`), `kcSanitize`
//! (`DefaultFreeMarkerProvider`), and per method `link`, `linkExpiration`, `linkExpirationFormatter`
//! (`LinkExpirationFormatterMethod` over `getMessages`), `event` (`EventBean`), `organization`, `firstName`/`lastName`,
//! `identityProviderContext`/`identityProviderAlias`/`identityProviderDisplayName`, `newEmail`, and the provider's
//! own attributes (`requiredActions`, the workflow step's keys). Not modelled: `url` (`UrlBean`, which no email
//! template reads), `user.organizations` (an empty sequence).
//!
//! The vectors in `src/email/golden/` were rendered by the oracle image's own provider classes
//! (`src/email/golden/Harness.java`); the tests below render every case and compare.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use freemarker::model::{
    Args, BooleanValue, DateModel, DateType, Model, ModelError, ModelResult, SimpleHash,
    SimpleNumber, SimpleScalar, SimpleSequence, TemplateModel,
};
use freemarker::number::Number;

use super::login_forms::{Bean, kc_sanitize_method, string_arg};
use super::message_format::{Arg, MessageFormat};
use super::messages::{self, Locale, Messages, RealmLocales};
use super::{Theme, ThemeType};

/// What the provider reads of the realm.
#[derive(Clone, Debug, Default)]
pub struct EmailRealm {
    pub name: String,
    pub display_name: Option<String>,
    /// `realm.getEmailTheme()`.
    pub email_theme: Option<String>,
    pub internationalization_enabled: bool,
    pub default_locale: Option<String>,
    /// The realm's localization texts by language tag (`getRealmLocalizationTextsByLocale`).
    pub localization_texts: HashMap<String, BTreeMap<String, String>>,
}

impl EmailRealm {
    /// The view of a cached realm; the localization texts are the caller's to load.
    pub fn of(realm: &crate::realm::Realm) -> EmailRealm {
        EmailRealm {
            name: realm.name.clone(),
            display_name: realm.attributes.get("displayName").cloned(),
            email_theme: realm
                .column_str("email_theme")
                .filter(|t| !t.is_empty())
                .map(str::to_owned),
            internationalization_enabled: realm.column_bool("internationalization_enabled"),
            default_locale: realm.column_str("default_locale").map(str::to_owned),
            localization_texts: HashMap::new(),
        }
    }

    fn locales(&self) -> RealmLocales {
        RealmLocales {
            internationalization_enabled: self.internationalization_enabled,
            default_locale: self.default_locale.clone(),
        }
    }

    /// `getRealmName()`: the display name, else the name with its first character upper-cased
    /// (`ObjectUtil.capitalize`).
    pub fn realm_name(&self) -> String {
        if let Some(d) = &self.display_name {
            return d.clone();
        }
        let mut chars = self.name.chars();
        match chars.next() {
            Some(first) => first.to_uppercase().chain(chars).collect(),
            None => String::new(),
        }
    }

    /// `ThemeManager.getTheme(EMAIL)`: the realm's email theme or the default one.
    pub fn theme(&self) -> Theme {
        let name = self
            .email_theme
            .clone()
            .unwrap_or_else(|| super::default_theme_name(ThemeType::Email));
        super::theme(&name, ThemeType::Email)
    }
}

/// What `ProfileBean` reads of the user.
#[derive(Clone, Debug, Default)]
pub struct EmailUser {
    pub username: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
    /// (name, value) in stored order; the first value of each name is the bean's.
    pub attributes: Vec<(String, String)>,
}

impl EmailUser {
    pub fn of(user: &crate::users::User) -> EmailUser {
        EmailUser {
            username: user.username.clone(),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            email: user.email.clone(),
            attributes: user.attributes.clone(),
        }
    }
}

/// An event as `EventBean` reads it.
#[derive(Clone, Debug, Default)]
pub struct EmailEvent {
    /// `EventType` name, e.g. `LOGIN_ERROR`.
    pub event_type: String,
    pub time: i64,
    pub client_id: Option<String>,
    pub ip_address: Option<String>,
    /// `None` for an event without a details map.
    pub details: Option<Vec<(String, String)>>,
}

/// A value of `setAttribute(name, value)` or of a template attribute map.
#[derive(Clone, Debug)]
pub enum Attribute {
    Str(String),
    Int(i32),
    Long(i64),
    Strings(Vec<String>),
}

impl Attribute {
    fn model(&self) -> Model {
        match self {
            Attribute::Str(s) => SimpleScalar::model(s.clone()),
            Attribute::Int(i) => SimpleNumber::model(Number::Int(*i)),
            Attribute::Long(l) => SimpleNumber::model(Number::Long(*l)),
            Attribute::Strings(v) => SimpleSequence::model(
                v.iter()
                    .map(|s| Some(SimpleScalar::model(s.clone())))
                    .collect(),
            ),
        }
    }
}

/// A rendered mail (`EmailTemplate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailTemplate {
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// The `EmailException` a template failure becomes: its message and the cause chain (for the log).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateFailure {
    pub message: String,
    pub cause: String,
}

const FAILED: &str = "Failed to template email";

/// A `FreeMarkerEmailTemplateProvider` with its realm, user, resolved locale and attributes set.
#[derive(Clone, Debug)]
pub struct EmailTemplates {
    pub realm: EmailRealm,
    pub user: EmailUser,
    /// `session.getContext().resolveLocale(user)`, resolved by the caller.
    pub locale: Locale,
    /// `setAttribute`s.
    pub attributes: Vec<(String, Attribute)>,
}

/// `SimpleDate` of a `java.util.Date` bean property (`DefaultObjectWrapper`, date type unknown).
struct SimpleDate(i64);

impl TemplateModel for SimpleDate {
    fn class_name(&self) -> &str {
        "freemarker.template.SimpleDate"
    }

    fn as_date(&self) -> Option<&dyn DateModel> {
        Some(self)
    }
}

impl DateModel for SimpleDate {
    fn get_as_millis(&self) -> ModelResult<i64> {
        Ok(self.0)
    }

    fn date_type(&self) -> DateType {
        DateType::Unknown
    }
}

/// Characters of right-to-left scripts (bidi classes R and AL, and Arabic numbers), which make `Bidi.isLeftToRight`
/// false.
fn is_rtl_char(c: char) -> bool {
    matches!(c as u32,
        0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF | 0x10800..=0x10FFF | 0x1E800..=0x1EFFF)
}

/// Languages whose display name (in their own language) is written right to left.
const RTL_LANGUAGES: &[&str] = &[
    "ar", "fa", "he", "iw", "ur", "ps", "yi", "ji", "ckb", "sd", "ug", "dv", "syr", "ks", "pa-Arab",
];

impl EmailTemplates {
    pub fn new(realm: EmailRealm, user: EmailUser, locale: Locale) -> EmailTemplates {
        EmailTemplates {
            realm,
            user,
            locale,
            attributes: Vec::new(),
        }
    }

    pub fn set_attribute(&mut self, name: &str, value: Attribute) -> &mut EmailTemplates {
        self.attributes.retain(|(k, _)| k != name);
        self.attributes.push((name.to_owned(), value));
        self
    }

    fn base_attributes(&self) -> Vec<(String, Model)> {
        self.attributes
            .iter()
            .map(|(k, v)| (k.clone(), v.model()))
            .collect()
    }

    /// `ltr`: `new Bidi(messages.getProperty("locale_" + language, language)).isLeftToRight()`. Without a bundle or
    /// realm label the theme supplies `locale_<l>` for each of its `locales` (`ExtendingTheme.addlocaleTranslations`:
    /// the JDK display name), which is right to left exactly for the right-to-left languages.
    fn ltr(&self, theme: &Theme, messages: &Messages) -> bool {
        let language = &self.locale.language;
        let label = match messages.get(&format!("locale_{language}")) {
            Some(l) => l.to_owned(),
            None => {
                let listed = theme
                    .property("locales")
                    .unwrap_or("")
                    .split(',')
                    .any(|l| l.trim() == language);
                if listed && RTL_LANGUAGES.contains(&language.as_str()) {
                    return false;
                }
                language.clone()
            }
        };
        !label.chars().any(is_rtl_char)
    }

    /// `addLinkInfoIntoAttributes`.
    fn link_attributes(
        &self,
        theme: &Theme,
        link: &str,
        expiration_minutes: i64,
    ) -> Vec<(String, Model)> {
        let plain = Rc::new(theme.messages("messages", &self.locale, &self.realm.locales(), None));
        vec![
            ("link".into(), SimpleScalar::model(link)),
            (
                "linkExpiration".into(),
                SimpleNumber::model(Number::Long(expiration_minutes)),
            ),
            (
                "linkExpirationFormatter".into(),
                link_expiration_formatter(plain),
            ),
        ]
    }

    /// `processTemplate(subjectKey, subjectAttributes, template, attributes)`.
    pub fn process(
        &self,
        subject_key: &str,
        subject_args: &[Arg],
        template: &str,
        extra: Vec<(String, Model)>,
    ) -> Result<EmailTemplate, TemplateFailure> {
        let theme = self.realm.theme();
        self.process_in(&theme, subject_key, subject_args, template, extra)
    }

    fn process_in(
        &self,
        theme: &Theme,
        subject_key: &str,
        subject_args: &[Arg],
        template: &str,
        extra: Vec<(String, Model)>,
    ) -> Result<EmailTemplate, TemplateFailure> {
        let messages = Rc::new(theme.messages(
            "messages",
            &self.locale,
            &self.realm.locales(),
            Some(&self.realm.localization_texts),
        ));
        let data = SimpleHash::new();
        for (k, v) in self.base_attributes().into_iter().chain(extra) {
            data.put(&k, v);
        }
        data.put("locale", locale_model(&self.locale));
        data.put("ltr", BooleanValue::model(self.ltr(theme, &messages)));
        data.put(
            "msg",
            messages::msg_method_in(messages.clone(), self.locale.clone()),
        );
        let properties = SimpleHash::new();
        for (k, v) in theme.properties() {
            properties.put(k, SimpleScalar::model(v.clone()));
        }
        data.put("properties", Rc::new(properties));
        data.put("realmName", SimpleScalar::model(self.realm.realm_name()));
        data.put("user", profile_model(&self.user));
        data.put("kcSanitize", kc_sanitize_method());
        let data: Model = Rc::new(data);

        let subject = MessageFormat::new_in(
            messages.get(subject_key).unwrap_or(subject_key),
            &self.locale,
        )
        .and_then(|f| f.format(subject_args))
        .map_err(|e| TemplateFailure {
            message: FAILED.into(),
            cause: format!("java.lang.IllegalArgumentException: {e}"),
        })?;
        let render = |path: String, which: &str| {
            super::process_cached(&theme, &path, data.clone()).map_err(|e| TemplateFailure {
                message: FAILED.into(),
                cause: format!(
                    "org.keycloak.email.EmailException: Failed to template {which} email. <- org.keycloak.theme.FreeMarkerException: Failed to process template {path} <- {}: {}",
                    e.class, e.message
                ),
            })
        };
        let text = render(format!("text/{template}"), "plain text")?;
        let html = render(format!("html/{template}"), "html")?;
        Ok(EmailTemplate {
            subject,
            text,
            html,
        })
    }

    /// `sendSmtpTestEmail`: `emailTestSubject`, `email-test.ftl`.
    pub fn smtp_test(&self) -> Result<EmailTemplate, TemplateFailure> {
        self.process("emailTestSubject", &[], "email-test.ftl", Vec::new())
    }

    /// `sendEvent`: `event<Type>Subject`, `event-<type>.ftl`.
    pub fn event(&self, event: &EmailEvent) -> Result<EmailTemplate, TemplateFailure> {
        let subject: String = std::iter::once("event".to_owned())
            .chain(event.event_type.to_lowercase().split('_').map(|s| {
                let mut c = s.chars();
                match c.next() {
                    Some(f) => f.to_uppercase().chain(c).collect(),
                    None => String::new(),
                }
            }))
            .collect();
        self.process(
            &format!("{subject}Subject"),
            &[],
            &format!("event-{}.ftl", event.event_type.to_lowercase()),
            vec![("event".into(), event_model(event))],
        )
    }

    /// `sendPasswordReset`.
    pub fn password_reset(
        &self,
        link: &str,
        expiration_minutes: i64,
    ) -> Result<EmailTemplate, TemplateFailure> {
        let theme = self.realm.theme();
        let attrs = self.link_attributes(&theme, link, expiration_minutes);
        self.process_in(
            &theme,
            "passwordResetSubject",
            &[],
            "password-reset.ftl",
            attrs,
        )
    }

    /// `sendExecuteActions` (the actions are the `requiredActions` attribute).
    pub fn execute_actions(
        &self,
        link: &str,
        expiration_minutes: i64,
    ) -> Result<EmailTemplate, TemplateFailure> {
        let theme = self.realm.theme();
        let attrs = self.link_attributes(&theme, link, expiration_minutes);
        self.process_in(
            &theme,
            "executeActionsSubject",
            &[],
            "executeActions.ftl",
            attrs,
        )
    }

    /// `sendVerifyEmail`.
    pub fn verify_email(
        &self,
        link: &str,
        expiration_minutes: i64,
    ) -> Result<EmailTemplate, TemplateFailure> {
        let theme = self.realm.theme();
        let attrs = self.link_attributes(&theme, link, expiration_minutes);
        self.process_in(
            &theme,
            "emailVerificationSubject",
            &[],
            "email-verification.ftl",
            attrs,
        )
    }

    /// `sendEmailUpdateConfirmation` (the mail goes to `new_email`).
    pub fn email_update_confirmation(
        &self,
        link: &str,
        expiration_minutes: i64,
        new_email: &str,
    ) -> Result<EmailTemplate, TemplateFailure> {
        let theme = self.realm.theme();
        let mut attrs = self.link_attributes(&theme, link, expiration_minutes);
        attrs.push(("newEmail".into(), SimpleScalar::model(new_email)));
        self.process_in(
            &theme,
            "emailUpdateConfirmationSubject",
            &[],
            "email-update-confirmation.ftl",
            attrs,
        )
    }

    /// `sendOrgInviteEmail`.
    pub fn org_invite(
        &self,
        organization_name: &str,
        link: &str,
        expiration_minutes: i64,
    ) -> Result<EmailTemplate, TemplateFailure> {
        let theme = self.realm.theme();
        let mut attrs = self.link_attributes(&theme, link, expiration_minutes);
        attrs.push((
            "organization".into(),
            Bean::new("org.keycloak.models.jpa.OrganizationAdapter")
                .string("name", Some(organization_name))
                .model(),
        ));
        if let (Some(first), Some(last)) = (&self.user.first_name, &self.user.last_name) {
            attrs.push(("firstName".into(), SimpleScalar::model(first.clone())));
            attrs.push(("lastName".into(), SimpleScalar::model(last.clone())));
        }
        self.process_in(
            &theme,
            "orgInviteSubject",
            &[Arg::Str(organization_name.to_owned())],
            "org-invite.ftl",
            attrs,
        )
    }

    /// `sendConfirmIdentityBrokerLink`: the brokered identity's provider alias and display name and its username.
    pub fn identity_provider_link(
        &self,
        alias: &str,
        display_name: Option<&str>,
        brokered_username: Option<&str>,
        link: &str,
        expiration_minutes: i64,
    ) -> Result<EmailTemplate, TemplateFailure> {
        let theme = self.realm.theme();
        let mut attrs = self.link_attributes(&theme, link, expiration_minutes);
        let shown = match display_name.filter(|d| !d.trim().is_empty()) {
            Some(d) => d.to_owned(),
            None => {
                let mut c = alias.chars();
                match c.next() {
                    Some(f) => f.to_uppercase().chain(c).collect(),
                    None => String::new(),
                }
            }
        };
        attrs.push((
            "identityProviderContext".into(),
            Bean::new("org.keycloak.broker.provider.BrokeredIdentityContext")
                .string("username", brokered_username)
                .model(),
        ));
        attrs.push(("identityProviderAlias".into(), SimpleScalar::model(alias)));
        attrs.push((
            "identityProviderDisplayName".into(),
            SimpleScalar::model(shown.clone()),
        ));
        self.process_in(
            &theme,
            "identityProviderLinkSubject",
            &[Arg::Str(shown)],
            "identity-provider-link.ftl",
            attrs,
        )
    }

    /// `send(subjectFormatKey, bodyTemplate, bodyAttributes)` (e.g. the workflows' `workflow-notification.ftl`).
    pub fn send(
        &self,
        subject_key: &str,
        template: &str,
        attributes: &[(String, Attribute)],
    ) -> Result<EmailTemplate, TemplateFailure> {
        self.process(
            subject_key,
            &[],
            template,
            attributes
                .iter()
                .map(|(k, v)| (k.clone(), v.model()))
                .collect(),
        )
    }
}

/// `java.util.Locale` as a bean.
fn locale_model(locale: &Locale) -> Model {
    Bean::new("java.util.Locale")
        .string("language", Some(&locale.language))
        .string("country", Some(&locale.country))
        .string("variant", Some(&locale.variant))
        .string("script", Some(&locale.script))
        .model()
}

/// `email.freemarker.beans.ProfileBean`.
fn profile_model(user: &EmailUser) -> Model {
    let attributes = SimpleHash::new();
    let mut seen = std::collections::HashSet::new();
    for (k, v) in &user.attributes {
        if seen.insert(k.as_str()) {
            attributes.put(k, SimpleScalar::model(v.clone()));
        }
    }
    Bean::new("org.keycloak.email.freemarker.beans.ProfileBean")
        .string("username", Some(&user.username))
        .string("firstName", user.first_name.as_deref())
        .string("lastName", user.last_name.as_deref())
        .string("email", user.email.as_deref())
        .put("attributes", Some(Rc::new(attributes)))
        .put("organizations", Some(SimpleSequence::model(Vec::new())))
        .model()
}

/// `EventBean`.
fn event_model(event: &EmailEvent) -> Model {
    let details = event.details.clone();
    let detail_beans: Vec<Option<Model>> = details
        .iter()
        .flatten()
        .map(|(k, v)| {
            Some(
                Bean::new("org.keycloak.email.freemarker.beans.EventBean$DetailBean")
                    .string("key", Some(k))
                    .string("value", Some(&v.replace('_', " ")))
                    .model(),
            )
        })
        .collect();
    Bean::new("org.keycloak.email.freemarker.beans.EventBean")
        .put("date", Some(Rc::new(SimpleDate(event.time))))
        .string(
            "event",
            Some(&event.event_type.to_lowercase().replace('_', " ")),
        )
        .string("client", event.client_id.as_deref())
        .string("ipAddress", event.ip_address.as_deref())
        .put("details", Some(SimpleSequence::model(detail_beans)))
        .method("getDetail", move |args: Args| {
            let name = string_arg(&args, 0)?.unwrap_or_default();
            Ok(details
                .iter()
                .flatten()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| SimpleScalar::model(v.clone())))
        })
        .model()
}

/// `LinkExpirationFormatterMethod(getMessages(locale), locale)`: minutes as `<n> <unit>`, the unit from
/// `linkExpirationFormatter.timePeriodUnit.<unit>` through the static `MessageFormat.format` (default locale).
fn link_expiration_formatter(messages: Rc<Messages>) -> Model {
    freemarker::model::FnMethod::model(move |args: Args| {
        let Some(Some(val)) = args.first() else {
            return Ok(Some(SimpleScalar::model("")));
        };
        let text = if let Some(n) = val.as_number() {
            n.get_as_number()?.to_java_string()
        } else if let Some(s) = val.as_scalar() {
            s.get_as_string()?.unwrap_or_default()
        } else {
            val.class_name().to_owned()
        };
        let Ok(minutes) = text.trim().parse::<i64>() else {
            return Ok(Some(SimpleScalar::model(text)));
        };
        let mut value = minutes.saturating_mul(60);
        let mut unit = "seconds";
        if value > 0 && value % 60 == 0 {
            unit = "minutes";
            value /= 60;
            if value % 60 == 0 {
                unit = "hours";
                value /= 60;
                if value % 24 == 0 {
                    unit = "days";
                    value /= 24;
                }
            }
        }
        let key = format!("linkExpirationFormatter.timePeriodUnit.{unit}");
        let Some(pattern) = messages.get(&key) else {
            return Err(ModelError::new("java.lang.NullPointerException"));
        };
        let formatted = MessageFormat::new_in(pattern, &Locale::for_language_tag("en-US"))
            .and_then(|f| f.format(&[Arg::Num(Number::Long(value))]))
            .map_err(ModelError::new)?;
        Ok(Some(SimpleScalar::model(format!("{value} {formatted}"))))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;

    fn s(v: &Value, k: &str) -> Option<String> {
        v.get(k).and_then(Value::as_str).map(str::to_owned)
    }

    fn realm(v: &Value) -> EmailRealm {
        let mut texts = HashMap::new();
        if let Some(t) = v.get("texts").and_then(Value::as_object) {
            for (locale, m) in t {
                texts.insert(
                    locale.clone(),
                    m.as_object()
                        .unwrap()
                        .iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
                        .collect(),
                );
            }
        }
        EmailRealm {
            name: s(v, "name").unwrap(),
            display_name: s(v, "displayName"),
            email_theme: None,
            internationalization_enabled: v.get("i18n").and_then(Value::as_bool).unwrap_or(false),
            default_locale: s(v, "defaultLocale"),
            localization_texts: texts,
        }
    }

    fn user(v: &Value) -> EmailUser {
        EmailUser {
            username: s(v, "username").unwrap(),
            first_name: s(v, "firstName"),
            last_name: s(v, "lastName"),
            email: s(v, "email"),
            attributes: Vec::new(),
        }
    }

    /// One harness case rendered here.
    pub(crate) fn render_case(c: &Value) -> Result<EmailTemplate, TemplateFailure> {
        let mut p = EmailTemplates::new(
            realm(&c["realm"]),
            user(&c["user"]),
            Locale::for_language_tag(c["locale"].as_str().unwrap_or("en")),
        );
        if let Some(a) = c.get("requiredActions").and_then(Value::as_array) {
            p.set_attribute(
                "requiredActions",
                Attribute::Strings(a.iter().map(|v| v.as_str().unwrap().to_owned()).collect()),
            );
        }
        let link = s(c, "link").unwrap_or_default();
        let exp = c.get("expiration").and_then(Value::as_i64).unwrap_or(0);
        match c["method"].as_str().unwrap() {
            "sendSmtpTestEmail" => p.smtp_test(),
            "sendVerifyEmail" => p.verify_email(&link, exp),
            "sendPasswordReset" => p.password_reset(&link, exp),
            "sendExecuteActions" => p.execute_actions(&link, exp),
            "sendEmailUpdateConfirmation" => {
                p.email_update_confirmation(&link, exp, &s(c, "newEmail").unwrap())
            }
            "sendOrgInviteEmail" => p.org_invite(&s(c, "organization").unwrap(), &link, exp),
            "sendConfirmIdentityBrokerLink" => {
                let i = &c["idp"];
                p.identity_provider_link(
                    &s(i, "alias").unwrap(),
                    s(i, "displayName").as_deref(),
                    s(i, "username").as_deref(),
                    &link,
                    exp,
                )
            }
            "sendEvent" => {
                let e = &c["event"];
                p.event(&EmailEvent {
                    event_type: s(e, "type").unwrap(),
                    time: e["time"].as_i64().unwrap(),
                    client_id: None,
                    ip_address: s(e, "ip"),
                    details: e.get("details").and_then(Value::as_object).map(|d| {
                        d.iter()
                            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
                            .collect()
                    }),
                })
            }
            "send" => {
                let attrs: Vec<(String, Attribute)> = c["attributes"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.clone(),
                            match v.as_i64() {
                                Some(i) => Attribute::Int(i as i32),
                                None => Attribute::Str(v.as_str().unwrap().to_owned()),
                            },
                        )
                    })
                    .collect();
                p.send(
                    &s(c, "subjectKey").unwrap(),
                    &s(c, "template").unwrap(),
                    &attrs,
                )
            }
            m => panic!("unknown method {m}"),
        }
    }

    /// Every case of `src/email/golden/cases.json` against what the oracle's provider rendered for it.
    #[test]
    fn every_case_matches_the_oracle_provider() {
        let cases: Value =
            serde_json::from_str(include_str!("../email/golden/cases.json")).unwrap();
        let vectors: Value =
            serde_json::from_str(include_str!("../email/golden/vectors.json")).unwrap();
        let mut failures = Vec::new();
        let cases = cases["cases"].as_array().unwrap();
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let expected = &vectors[name];
            let actual = render_case(c);
            let ok = match (&actual, expected.get("error")) {
                (Ok(m), None) => {
                    let mut diffs = Vec::new();
                    for (field, value) in [
                        ("subject", &m.subject),
                        ("text", &m.text),
                        ("html", &m.html),
                    ] {
                        if expected[field].as_str() != Some(value.as_str()) {
                            diffs.push(format!(
                                "{field}:\n  oracle: {:?}\n  rs:     {:?}",
                                expected[field].as_str().unwrap_or("<none>"),
                                value
                            ));
                        }
                    }
                    if diffs.is_empty() {
                        true
                    } else {
                        failures.push(format!("{name}\n{}", diffs.join("\n")));
                        false
                    }
                }
                (Err(_), Some(_)) => true,
                (a, e) => {
                    failures.push(format!("{name}: rs {a:?}, oracle {e:?}"));
                    false
                }
            };
            let _ = ok;
        }
        assert!(
            failures.is_empty(),
            "{} of {} cases differ:\n{}",
            failures.len(),
            cases.len(),
            failures.join("\n\n")
        );
    }
}
