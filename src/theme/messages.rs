//! Message bundles and the template methods over them: `java.util.Locale` as far as bundles need it,
//! `LocaleUtil.getParentLocale`/`getApplicableLocales`, `TemplatingUtil.resolveVariables`, and the `msg`
//! (`MessageFormatterMethod`) and `advancedMsg` (`AdvancedMessageFormatterMethod`) methods.

use std::collections::BTreeMap;
use std::rc::Rc;

use freemarker::model::{Args, FnMethod, Model, ModelError, SimpleScalar};

use super::message_format::{Arg, MessageFormat};

/// Locale selection and the login theme's locale labels.
#[path = "locale.rs"]
pub mod locale;

/// A `java.util.Locale`: language, script, country and variant as `Locale.forLanguageTag` normalises them.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct Locale {
    pub language: String,
    pub script: String,
    pub country: String,
    pub variant: String,
}

impl Locale {
    /// `Locale.ENGLISH`.
    pub fn english() -> Locale {
        Locale {
            language: "en".into(),
            ..Locale::default()
        }
    }

    /// `Locale.forLanguageTag`: `language[-script][-region][-variant...]`; an ill-formed tag yields what was read
    /// before the first ill-formed subtag.
    pub fn for_language_tag(tag: &str) -> Locale {
        let mut l = Locale::default();
        let mut subtags = tag.split(['-', '_']).peekable();
        match subtags.next() {
            Some(lang)
                if (2..=8).contains(&lang.len())
                    && lang.chars().all(|c| c.is_ascii_alphabetic()) =>
            {
                l.language = lang.to_ascii_lowercase();
            }
            _ => return l,
        }
        if let Some(s) = subtags.peek()
            && s.len() == 4
            && s.chars().all(|c| c.is_ascii_alphabetic())
        {
            let mut chars = s.chars();
            let first = chars.next().unwrap().to_ascii_uppercase();
            l.script = std::iter::once(first)
                .chain(chars.map(|c| c.to_ascii_lowercase()))
                .collect();
            subtags.next();
        }
        if let Some(r) = subtags.peek()
            && ((r.len() == 2 && r.chars().all(|c| c.is_ascii_alphabetic()))
                || (r.len() == 3 && r.chars().all(|c| c.is_ascii_digit())))
        {
            l.country = r.to_ascii_uppercase();
            subtags.next();
        }
        let variants: Vec<&str> = subtags
            .take_while(|v| {
                (5..=8).contains(&v.len())
                    || (v.len() == 4 && v.starts_with(|c: char| c.is_ascii_digit()))
            })
            .collect();
        l.variant = variants.join("_");
        l
    }

    /// `toLanguageTag()`.
    pub fn to_language_tag(&self) -> String {
        if self.language.is_empty() {
            return "und".into();
        }
        let mut parts = vec![self.language.clone()];
        if !self.script.is_empty() {
            parts.push(self.script.clone());
        }
        if !self.country.is_empty() {
            parts.push(self.country.clone());
        }
        if !self.variant.is_empty() {
            parts.extend(self.variant.split('_').map(str::to_owned));
        }
        parts.join("-")
    }

    /// `toString()` (extensions aside): `language_COUNTRY_VARIANT` and `_#Script`, as `Locale.toString` joins them
    /// (`zh__#Hans`, `de_CH`).
    pub fn to_java_string(&self) -> String {
        let (l, s, r, v) = (
            !self.language.is_empty(),
            !self.script.is_empty(),
            !self.country.is_empty(),
            !self.variant.is_empty(),
        );
        let mut out = self.language.clone();
        if r || (l && (v || s)) {
            out.push('_');
            out.push_str(&self.country);
        }
        if v && (l || r) {
            out.push('_');
            out.push_str(&self.variant);
        }
        if s && (l || r) {
            out.push_str("_#");
            out.push_str(&self.script);
        }
        out
    }

    /// `FileBasedTheme.toBundleName` (the JDK's `ResourceBundle.Control.toBundleName`).
    pub fn bundle_name(&self, base: &str) -> String {
        if self.language.is_empty() && self.country.is_empty() && self.variant.is_empty() {
            return base.to_owned();
        }
        let mut s = format!("{base}_");
        let fields: Vec<&str> = if !self.script.is_empty() {
            if !self.variant.is_empty() {
                vec![&self.language, &self.script, &self.country, &self.variant]
            } else if !self.country.is_empty() {
                vec![&self.language, &self.script, &self.country]
            } else {
                vec![&self.language, &self.script]
            }
        } else if !self.variant.is_empty() {
            vec![&self.language, &self.country, &self.variant]
        } else if !self.country.is_empty() {
            vec![&self.language, &self.country]
        } else {
            vec![&self.language]
        };
        s.push_str(&fields.join("_"));
        s
    }
}

/// What `LocaleUtil.getParentLocale` reads of the realm.
#[derive(Clone, Debug, Default)]
pub struct RealmLocales {
    pub internationalization_enabled: bool,
    pub default_locale: Option<String>,
}

/// `LocaleUtil.getParentLocale(locale, realm)`.
pub fn parent_locale(locale: &Locale, realm: &RealmLocales) -> Option<Locale> {
    if *locale == Locale::english() {
        return None;
    }
    if !locale.variant.is_empty() {
        return Some(Locale {
            language: locale.language.clone(),
            country: locale.country.clone(),
            ..Locale::default()
        });
    }
    if !locale.country.is_empty() {
        return Some(Locale {
            language: locale.language.clone(),
            ..Locale::default()
        });
    }
    if realm.internationalization_enabled
        && let Some(default) = &realm.default_locale
    {
        let default = Locale::for_language_tag(default);
        if default.language == locale.language {
            return Some(Locale::english());
        }
        return Some(default);
    }
    Some(Locale::english())
}

/// `LocaleUtil.getApplicableLocales`: the locale and its parents, most specific first.
pub fn applicable_locales(locale: &Locale, realm: &RealmLocales) -> Vec<Locale> {
    let mut out = Vec::new();
    let mut current = Some(locale.clone());
    while let Some(l) = current {
        if out.contains(&l) || out.len() > 8 {
            break;
        }
        current = parent_locale(&l, realm);
        out.push(l);
    }
    out
}

/// A merged message bundle (`Properties`).
#[derive(Clone, Debug, Default)]
pub struct Messages(pub BTreeMap<String, String>);

impl Messages {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// `TemplatingUtil.resolveVariables(text, props)`: `${key}` replaced by the property (or the key itself).
    pub fn resolve_variables(&self, text: &str) -> String {
        let Some(mut s) = text.find("${") else {
            return text.to_owned();
        };
        let mut sb = String::new();
        let mut e = 0;
        loop {
            if e < s {
                sb.push_str(&text[e..s]);
            }
            match text[s + 2..].find('}').map(|i| i + s + 2) {
                Some(end) => {
                    let key = &text[s + 2..end];
                    sb.push_str(self.get(key).unwrap_or(key));
                    e = end + 1;
                    match text[e..].find("${") {
                        Some(next) => s = e + next,
                        None => break,
                    }
                }
                None => {
                    e = s;
                    break;
                }
            }
        }
        if e < text.len() {
            sb.push_str(&text[e..]);
        }
        sb
    }

    /// `MessageFormatterMethod.exec` without the template wrapping: the message of `key` (or the key), its `${...}`
    /// resolved, formatted with the arguments (string arguments resolved too).
    pub fn format(&self, key: &str, args: &[Arg]) -> Result<String, String> {
        self.format_in(key, args, &Locale::english())
    }

    /// [`Messages::format`] with `new MessageFormat(value, locale)`.
    pub fn format_in(&self, key: &str, args: &[Arg], locale: &Locale) -> Result<String, String> {
        let resolved: Vec<Arg> = args
            .iter()
            .map(|a| match a {
                Arg::Str(s) => Arg::Str(self.resolve_variables(s)),
                other => other.clone(),
            })
            .collect();
        let value = self.resolve_variables(self.get(key).unwrap_or(key));
        MessageFormat::new_in(&value, locale)?.format(&resolved)
    }
}

/// A template argument as `MessageFormat` sees it: `SimpleScalar` and `SimpleNumber` unwrapped, anything else by its
/// string value.
fn arg_of(model: &Option<Model>) -> Result<Arg, ModelError> {
    let Some(m) = model else {
        return Ok(Arg::Null);
    };
    if let Some(s) = m.as_scalar() {
        return Ok(s.get_as_string()?.map_or(Arg::Null, Arg::Str));
    }
    if let Some(n) = m.as_number() {
        return Ok(Arg::Num(n.get_as_number()?));
    }
    if let Some(d) = m.as_date() {
        return Ok(Arg::Date(d.get_as_millis()?));
    }
    if let Some(b) = m.as_boolean() {
        return Ok(Arg::Str(
            if b.get_as_boolean()? { "TRUE" } else { "FALSE" }.into(),
        ));
    }
    if let Some(markup) = m.as_markup() {
        return Ok(Arg::Str(markup.markup()));
    }
    Ok(Arg::Str(m.class_name().to_owned()))
}

/// `list.get(0).toString()` of the key argument.
fn key_of(model: &Option<Model>) -> Result<String, ModelError> {
    match arg_of(model)? {
        Arg::Str(s) => Ok(s),
        Arg::Num(n) => Ok(n.to_java_string()),
        Arg::Date(_) => Ok("java.util.Date".into()),
        Arg::Null => Err(ModelError::new("java.lang.NullPointerException")),
    }
}

/// The `msg` method (`MessageFormatterMethod(Locale.ENGLISH, messages)`).
pub fn msg_method(messages: Rc<Messages>) -> Model {
    msg_method_in(messages, Locale::english())
}

/// The `msg` method: `MessageFormatterMethod(locale, messages)`.
pub fn msg_method_in(messages: Rc<Messages>, locale: Locale) -> Model {
    FnMethod::model(move |args: Args| {
        let Some(first) = args.first() else {
            return Ok(None);
        };
        let key = key_of(first)?;
        let rest = args[1..]
            .iter()
            .map(arg_of)
            .collect::<Result<Vec<_>, _>>()?;
        let text = messages
            .format_in(&key, &rest, &locale)
            .map_err(ModelError::new)?;
        Ok(Some(SimpleScalar::model(text)))
    })
}

/// The `advancedMsg` method: `${key}` formatted from the bundle, anything else returned as it is.
pub fn advanced_msg_method(messages: Rc<Messages>) -> Model {
    advanced_msg_method_in(messages, Locale::english())
}

/// The `advancedMsg` method: `AdvancedMessageFormatterMethod(locale, messages)`.
pub fn advanced_msg_method_in(messages: Rc<Messages>, locale: Locale) -> Model {
    FnMethod::model(move |args: Args| {
        let Some(first) = args.first() else {
            return Ok(None);
        };
        let key = key_of(first)?;
        if let Some(inner) = key.strip_prefix("${").and_then(|k| k.strip_suffix('}')) {
            let rest = args[1..]
                .iter()
                .map(arg_of)
                .collect::<Result<Vec<_>, _>>()?;
            let pattern = messages.get(inner).unwrap_or(inner);
            let text = MessageFormat::new_in(pattern, &locale)
                .and_then(|f| f.format(&rest))
                .map_err(ModelError::new)?;
            Ok(Some(SimpleScalar::model(text)))
        } else {
            Ok(Some(SimpleScalar::model(key)))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{ThemeType, theme};

    #[test]
    fn language_tags() {
        let l = Locale::for_language_tag("pt-BR");
        assert_eq!((l.language.as_str(), l.country.as_str()), ("pt", "BR"));
        assert_eq!(l.bundle_name("messages"), "messages_pt_BR");
        let z = Locale::for_language_tag("zh-hans");
        assert_eq!(z.script, "Hans");
        assert_eq!(z.bundle_name("messages"), "messages_zh_Hans");
        assert_eq!(
            Locale::for_language_tag("de-CH-1996").to_language_tag(),
            "de-CH-1996"
        );
    }

    #[test]
    fn parents() {
        let realm = RealmLocales::default();
        let chain: Vec<String> = applicable_locales(&Locale::for_language_tag("de-CH"), &realm)
            .iter()
            .map(Locale::to_language_tag)
            .collect();
        assert_eq!(chain, ["de-CH", "de", "en"]);
        let realm = RealmLocales {
            internationalization_enabled: true,
            default_locale: Some("fr".into()),
        };
        let chain: Vec<String> = applicable_locales(&Locale::for_language_tag("de"), &realm)
            .iter()
            .map(Locale::to_language_tag)
            .collect();
        assert_eq!(chain, ["de", "fr", "en"]);
    }

    #[test]
    fn variables() {
        let m = Messages(BTreeMap::from([("a".to_owned(), "A".to_owned())]));
        assert_eq!(m.resolve_variables("x ${a} ${b} ${c"), "x A b ${c");
    }

    #[test]
    fn english_login_bundle_through_the_chain() {
        let t = theme("keycloak.v2", ThemeType::Login);
        let m = t.messages(
            "messages",
            &Locale::english(),
            &RealmLocales::default(),
            None,
        );
        assert_eq!(
            m.format("loginTitle", &[Arg::Str("Keycloak".into())])
                .unwrap(),
            "Sign in to Keycloak"
        );
        assert_eq!(m.format("doLogIn", &[]).unwrap(), "Sign In");
        assert_eq!(m.format("unknownKey", &[]).unwrap(), "unknownKey");
        let de = t.messages(
            "messages",
            &Locale::for_language_tag("de"),
            &RealmLocales::default(),
            None,
        );
        assert_eq!(de.format("doLogIn", &[]).unwrap(), "Anmelden");
    }
}
