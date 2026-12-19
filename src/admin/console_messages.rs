//! `AdminConsole.getMessages` (`/admin/{realm}/console/messages.json`): `AdminRoot.getMessages(session, realm, lang,
//! "admin-messages")`, the admin theme's `admin-messages` bundle for `Locale.forLanguageTag(lang)` (`Locale.ENGLISH`
//! without `lang`) as `ExtendingTheme.getMessages(baseBundlename, locale)` merges it, written as a JSON object.
//!
//! No theme JAR of 26.5.3 ships an `admin-messages` bundle, so for the built-in themes the answer is the
//! `locale_<l>` labels `ExtendingTheme.addlocaleTranslations` adds for each of the theme's `locales`.

use std::collections::BTreeMap;

use crate::json::json_string;
use crate::realm::Realm;
use crate::theme::Theme;
use crate::theme::messages::{Locale, RealmLocales};

/// `AdminConsole.getMessages(lang)`: the JSON object of the merged bundle. RESTEasy hands an empty `lang` over as
/// absent.
pub fn messages_json(theme: &Theme, realm: &Realm, lang: Option<&str>) -> String {
    let locale = match lang.filter(|l| !l.is_empty()) {
        Some(l) => Locale::for_language_tag(l),
        None => Locale::english(),
    };
    let realm_locales = RealmLocales {
        internationalization_enabled: realm.column_bool("internationalization_enabled"),
        default_locale: realm.default_locale().map(str::to_owned),
    };
    let mut merged = theme
        .messages("admin-messages", &locale, &realm_locales, None)
        .0;
    // Every locale's bundle gets its labels, so the requested locale's own labels decide each key its bundle does not
    // define. The bundle of the requested locale alone is not reachable here; the merged one stands in for it, which
    // differs only for a theme whose `admin-messages` defines `locale_<l>` keys in a parent locale only.
    for (key, label) in locale_labels(theme, &locale) {
        merged.entry(key).or_insert(label);
    }
    let members: Vec<String> = merged
        .iter()
        .map(|(k, v)| format!("{}:{}", json_string(k), json_string(v)))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// The JDK's locale names (`src/theme/locale_names.tsv`): by display locale, then locale, the name in the display
/// locale and the name in the locale itself.
fn jdk_name(display: &str, locale: &str) -> Option<(&'static str, &'static str)> {
    include_str!("../theme/locale_names.tsv")
        .lines()
        .find_map(|line| {
            let mut f = line.split('\t');
            (f.next()? == display && f.next()? == locale).then_some(())?;
            Some((f.next()?, f.next()?))
        })
}

/// `ExtendingTheme.addlocaleTranslations(locale, m)` for an empty bundle: `locale_<l>` for each of the theme's
/// `locales`, `capitalize(loc.getDisplayName(locale))` plus ` (capitalize(loc.getDisplayName(loc)))` unless `loc` is
/// `locale` (`zh-CN` and `zh-TW` named as `zh-Hans` and `zh-Hant`). The display names follow the JDK's resource
/// fallback: the display locale's tag, its language and country, its language, then the root bundle (English names).
fn locale_labels(theme: &Theme, locale: &Locale) -> BTreeMap<String, String> {
    let lang_country = Locale {
        language: locale.language.clone(),
        country: locale.country.clone(),
        ..Locale::default()
    }
    .to_language_tag();
    let displays = [
        locale.to_language_tag(),
        lang_country,
        locale.language.clone(),
        "en".to_owned(),
    ];
    let mut out = BTreeMap::new();
    for l in theme.property("locales").unwrap_or("").split(',') {
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        let Some((name, own)) = displays.iter().find_map(|d| jdk_name(d, l)) else {
            continue;
        };
        let rl = match l {
            "zh-CN" => "zh-Hans",
            "zh-TW" => "zh-Hant",
            other => other,
        };
        let mut label = name.to_owned();
        if Locale::for_language_tag(rl) != *locale {
            label.push_str(&format!(" ({own})"));
        }
        out.insert(format!("locale_{l}"), label);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ThemeType;

    #[test]
    fn labels_in_the_requested_locale_with_root_names_for_unknown_ones() {
        let t = crate::theme::theme("keycloak.v2", ThemeType::Admin);
        let en = locale_labels(&t, &Locale::english());
        assert_eq!(en.get("locale_en").map(String::as_str), Some("English"));
        assert_eq!(
            en.get("locale_de").map(String::as_str),
            Some("German (Deutsch)")
        );
        let unknown = locale_labels(&t, &Locale::for_language_tag("xx"));
        assert_eq!(
            unknown.get("locale_en").map(String::as_str),
            Some("English (English)")
        );
        let de_at = locale_labels(&t, &Locale::for_language_tag("de-AT"));
        assert_eq!(
            de_at.get("locale_de").map(String::as_str),
            Some("Deutsch (Deutsch)")
        );
        assert_eq!(en.len(), 29);
    }
}
