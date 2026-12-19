//! Locale selection and the locale beans of the login theme:
//!
//! - [`resolve`]: `DefaultLocaleSelectorProvider.resolveLocale` (the `kc_locale` request, the user's `locale`
//!   attribute, `ui_locales`, the `KEYCLOAK_LOCALE` cookie, `Accept-Language`, the realm's default) with
//!   `findBestMatchingLocale`.
//! - [`requested`] / [`set_requested`]: the `locale_user_requested` auth note (`LocaleUtil.processLocaleParam`), kept
//!   beside the authentication session's tab.
//! - [`enhanced_messages`]: `getEnhancedMessages` with `ExtendingTheme.addlocaleTranslations`, the `locale_<tag>`
//!   labels from the JDK's `Locale.getDisplayName`. The JDK names come from `locale_names.tsv`, generated on the
//!   oracle's JVM (21.0.10) for every pair of the base login theme's `locales`: display locale, locale, the locale's
//!   name in the display locale and in itself, both through `ExtendingTheme.capitalize`.
//! - [`is_left_to_right`]: `LocaleBean.isLeftToRight` (`java.text.Bidi`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};

use super::{Locale, Messages, RealmLocales, applicable_locales};
use crate::theme::Theme;

/// `LocaleSelectorProvider.KC_LOCALE_PARAM`.
pub const KC_LOCALE_PARAM: &str = "kc_locale";
/// `LocaleSelectorProvider.CLIENT_REQUEST_LOCALE`: the client note `ui_locales` is kept under.
pub const CLIENT_REQUEST_LOCALE: &str = "locale_client_requested";

/// What `resolveLocale` reads of the realm.
#[derive(Clone, Debug, Default)]
pub struct RealmI18n {
    pub internationalization_enabled: bool,
    pub default_locale: Option<String>,
    /// `getSupportedLocalesStream()`.
    pub supported_locales: Vec<String>,
}

/// What `resolveLocale` reads of the request, the authentication session and the user.
#[derive(Clone, Debug, Default)]
pub struct LocaleInputs {
    /// The `locale_user_requested` auth note (or session attribute on a page without authentication session).
    pub user_requested: Option<String>,
    /// The user's first `locale` attribute.
    pub user_attribute: Option<String>,
    /// The `locale_client_requested` client note (`ui_locales`).
    pub client_requested: Option<String>,
    /// The `KEYCLOAK_LOCALE` cookie.
    pub cookie: Option<String>,
    /// The `Accept-Language` header.
    pub accept_language: Option<String>,
}

/// `DefaultLocaleSelectorProvider.resolveLocale(realm, user)`.
pub fn resolve(realm: &RealmI18n, inputs: &LocaleInputs) -> Locale {
    if !realm.internationalization_enabled {
        return Locale::english();
    }
    let find = |tags: &[&str]| find_locale(&realm.supported_locales, tags);
    let found = inputs
        .user_requested
        .as_deref()
        .and_then(|l| find(&[l]))
        .or_else(|| inputs.user_attribute.as_deref().and_then(|l| find(&[l])))
        .or_else(|| {
            inputs.client_requested.as_deref().and_then(|l| {
                let tags: Vec<&str> = l.split(' ').collect();
                find(&tags)
            })
        })
        .or_else(|| inputs.cookie.as_deref().and_then(|l| find(&[l])))
        .or_else(|| {
            acceptable_languages(inputs.accept_language.as_deref()?)
                .iter()
                .find_map(|l| find(&[&Locale::for_language_tag(l).to_language_tag()]))
        });
    if let Some(locale) = found {
        return locale;
    }
    match &realm.default_locale {
        Some(default) => Locale::for_language_tag(default),
        None => Locale::english(),
    }
}

/// `findLocale(realm, localeStrings)`: the supported locales as `Locale.forLanguageTag` reads them, best match first.
fn find_locale(supported: &[String], tags: &[&str]) -> Option<Locale> {
    let supported: Vec<Locale> = supported
        .iter()
        .map(|l| Locale::for_language_tag(l))
        .collect();
    find_best_matching_locale(&supported, tags)
}

/// `DefaultLocaleSelectorProvider.findBestMatchingLocale`.
pub fn find_best_matching_locale(supported: &[Locale], tags: &[&str]) -> Option<Locale> {
    for tag in tags {
        let search = Locale::for_language_tag(tag);
        let mut result: Option<&Locale> = None;
        for candidate in supported {
            if locale_matches(&search, candidate)
                && result.is_none_or(|r| better_match(candidate, r, &search))
            {
                result = Some(candidate);
            }
        }
        if let Some(r) = result {
            return Some(r.clone());
        }
    }
    None
}

/// `doesLocaleMatch`.
fn locale_matches(candidate: &Locale, supported: &Locale) -> bool {
    candidate.language == supported.language
        && ((candidate.country.is_empty() ^ supported.country.is_empty())
            || candidate.country == supported.country)
}

/// `doesFirstLocaleBetterMatchThanSecondLocale`.
fn better_match(first: &Locale, second: &Locale, search: &Locale) -> bool {
    if first.language == search.language && second.language != search.language {
        return true;
    }
    if first.country == search.country && second.country != search.country {
        return true;
    }
    first.variant == search.variant && second.variant != search.variant
}

/// `HttpHeaders.getAcceptableLanguages`: the ranges by descending quality (stable), quality 0 left out.
pub fn acceptable_languages(header: &str) -> Vec<String> {
    let mut ranges: Vec<(f32, String)> = header
        .split(',')
        .filter_map(|item| {
            let mut parts = item.split(';');
            let tag = parts.next()?.trim();
            if tag.is_empty() {
                return None;
            }
            let q = parts
                .filter_map(|p| {
                    let p = p.trim();
                    p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))
                })
                .find_map(|q| q.trim().parse::<f32>().ok())
                .unwrap_or(1.0);
            (q > 0.0).then(|| (q, tag.to_owned()))
        })
        .collect();
    ranges.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    ranges.into_iter().map(|(_, t)| t).collect()
}

/// The `locale_user_requested` notes by tab id, with the time they were set (epoch seconds).
fn notes() -> &'static Mutex<HashMap<String, (String, i64)>> {
    static NOTES: OnceLock<Mutex<HashMap<String, (String, i64)>>> = OnceLock::new();
    NOTES.get_or_init(Default::default)
}

/// How long a note outlives its last write: the longest authentication session lifespan Keycloak allows by default
/// (`accessCodeLifespanLogin`, 30 minutes) with room to spare.
const NOTE_LIFESPAN: i64 = 24 * 3600;

/// `authSession.setAuthNote(USER_REQUEST_LOCALE, locale)`.
pub fn set_requested(tab_id: &str, locale: &str) {
    let now = crate::clock::current_time();
    let mut notes = notes().lock().unwrap();
    notes.retain(|_, (_, at)| now - *at < NOTE_LIFESPAN);
    notes.insert(tab_id.to_owned(), (locale.to_owned(), now));
}

/// `authSession.getAuthNote(USER_REQUEST_LOCALE)`.
pub fn requested(tab_id: &str) -> Option<String> {
    notes()
        .lock()
        .unwrap()
        .get(tab_id)
        .map(|(locale, _)| locale.clone())
}

/// The note goes with its tab.
pub fn forget_requested(tab_id: &str) {
    notes().lock().unwrap().remove(tab_id);
}

/// The JDK's names of the base login theme's locales: by display locale, then locale, the name in the display locale
/// and the name in the locale itself.
fn jdk_names() -> &'static HashMap<(&'static str, &'static str), (&'static str, &'static str)> {
    static NAMES: OnceLock<HashMap<(&str, &str), (&str, &str)>> = OnceLock::new();
    NAMES.get_or_init(|| {
        include_str!("locale_names.tsv")
            .lines()
            .filter_map(|line| {
                let mut f = line.split('\t');
                Some(((f.next()?, f.next()?), (f.next()?, f.next()?)))
            })
            .collect()
    })
}

/// `ExtendingTheme.addlocaleTranslations` for one bundle locale: `locale_<l>` for each of the theme's `locales` the
/// bundle does not define, `capitalize(loc.getDisplayName(locale))` plus ` (capitalize(loc.getDisplayName(loc)))`
/// unless the locale is the bundle's own (`zh-CN` and `zh-TW` named as `zh-Hans` and `zh-Hant`). A display locale
/// the table lacks reads its language's names (the JDK's resource fallback); a locale it lacks is left out.
fn add_locale_translations(theme: &Theme, locale: &Locale, m: &mut BTreeMap<String, String>) {
    let names = jdk_names();
    let display = locale.to_language_tag();
    for l in theme.property("locales").unwrap_or("").split(',') {
        let l = l.trim();
        let key = format!("locale_{l}");
        if m.contains_key(&key) {
            continue;
        }
        if l.is_empty() {
            // `Locale.ROOT`, whose display names are empty: a theme chain without `locales` gets `locale_` = ` ()`.
            m.insert(key, " ()".to_owned());
            continue;
        }
        let Some((name, own)) = names
            .get(&(display.as_str(), l))
            .or_else(|| names.get(&(locale.language.as_str(), l)))
        else {
            continue;
        };
        let rl = match l {
            "zh-CN" => "zh-Hans",
            "zh-TW" => "zh-Hant",
            other => other,
        };
        let mut label = (*name).to_owned();
        if Locale::for_language_tag(rl) != *locale {
            label.push_str(&format!(" ({own})"));
        }
        m.insert(key, label);
    }
}

/// `theme.getEnhancedMessages(realm, locale)`: per applicable locale, least specific first, the theme chain's bundle
/// with the locale labels added, then the realm's localization texts of that locale over it.
pub fn enhanced_messages(
    theme: &Theme,
    locale: &Locale,
    realm: &RealmLocales,
    realm_texts: &HashMap<String, BTreeMap<String, String>>,
) -> Messages {
    let mut merged = BTreeMap::new();
    for l in applicable_locales(locale, realm).iter().rev() {
        let mut m = theme.locale_messages("messages", l);
        add_locale_translations(theme, l, &mut m);
        merged.extend(m);
        if let Some(texts) = realm_texts.get(&l.to_language_tag()) {
            merged.extend(texts.clone());
        }
    }
    Messages(merged)
}

/// Characters of right-to-left scripts (bidi classes R and AL, and Arabic numbers).
fn is_rtl_char(c: char) -> bool {
    matches!(c as u32,
        0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF | 0x10800..=0x10FFF | 0x1E800..=0x1EFFF)
}

/// `new Bidi(text, Bidi.DIRECTION_DEFAULT_LEFT_TO_RIGHT).isLeftToRight()`: no right-to-left character at all.
pub fn is_left_to_right(text: &str) -> bool {
    !text.chars().any(is_rtl_char)
}

/// `Collator.getInstance(locale)` at `PRIMARY` strength, approximated by case folding: the templates sort the
/// labels again (`?sort_by("label")`, FreeMarker's collator), so only the order of labels equal to it shows.
pub fn primary_key(label: &str) -> String {
    label.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn realm(supported: &[&str], default: Option<&str>) -> RealmI18n {
        RealmI18n {
            internationalization_enabled: true,
            default_locale: default.map(str::to_owned),
            supported_locales: supported.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn tag(realm: &RealmI18n, inputs: LocaleInputs) -> String {
        resolve(realm, &inputs).to_language_tag()
    }

    #[test]
    fn selection_order() {
        let r = realm(&["de", "en", "pt-BR"], None);
        assert_eq!(tag(&r, LocaleInputs::default()), "en");
        let accept = |h: &str| LocaleInputs {
            accept_language: Some(h.into()),
            ..LocaleInputs::default()
        };
        assert_eq!(tag(&r, accept("fr;q=0.9, de-AT;q=0.5, en;q=0.1")), "de");
        assert_eq!(tag(&r, accept("pt")), "pt-BR");
        let ui = LocaleInputs {
            client_requested: Some("fr de".into()),
            cookie: Some("en".into()),
            ..accept("en")
        };
        assert_eq!(tag(&r, ui), "de");
        let requested = LocaleInputs {
            user_requested: Some("pt-BR".into()),
            client_requested: Some("de".into()),
            ..LocaleInputs::default()
        };
        assert_eq!(tag(&r, requested), "pt-BR");
        assert_eq!(tag(&realm(&["de", "fr"], Some("fr")), accept("ja")), "fr");
        let mut off = realm(&["de"], Some("de"));
        off.internationalization_enabled = false;
        assert_eq!(tag(&off, accept("de")), "en");
    }

    #[test]
    fn labels_from_the_jdk() {
        let t = crate::theme::theme("keycloak.v2", crate::theme::ThemeType::Login);
        let m = enhanced_messages(
            &t,
            &Locale::for_language_tag("de"),
            &RealmLocales::default(),
            &HashMap::new(),
        );
        assert_eq!(m.get("locale_de"), Some("Deutsch"));
        assert_eq!(m.get("locale_en"), Some("Englisch (English)"));
        assert_eq!(
            m.get("locale_zh-CN"),
            Some("Chinesisch (Vereinfacht) (中文 (简体))")
        );
        assert!(!is_left_to_right("العربية"));
        assert!(is_left_to_right("中文 (简体) (中文 (简体))"));
    }
}
