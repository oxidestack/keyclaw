//! The locale-dependent parts of `java.text` that message formatting reaches (JDK 21, CLDR provider, in the oracle
//! image's JVM: default locale `en-US`, zone GMT): `DateFormat.getDateTimeInstance(SHORT, SHORT, locale)` for a
//! `java.util.Date` argument of `MessageFormat`, and the `DecimalFormatSymbols` of `NumberFormat.getInstance(locale)`.
//!
//! The data (`java_locales.json`) was dumped from the image's JVM by `src/email/golden/Harness.java` for the locales
//! of Keycloak's message bundles; a locale outside the table falls back to its language, then to the root locale
//! (`y-MM-dd HH:mm`), where the JDK would have its own CLDR data for it. Only the pattern letters the short patterns
//! use are formatted (`y M d H h K k m a` and quoted text); `th-TH` counts years in the Buddhist era, as
//! `Calendar.getInstance(th_TH)` does.

use std::collections::HashMap;
use std::sync::OnceLock;

use freemarker::number::{Number, SimpleDecimalFormat};

use super::messages::Locale;

/// One locale's data.
#[derive(Debug, Clone)]
pub struct LocaleData {
    /// The SHORT/SHORT date-time pattern.
    pub pattern: String,
    pub am: String,
    pub pm: String,
    pub zero: char,
    pub grouping: char,
    pub decimal: char,
    /// The negative prefix of `#,##0.###` (bidi marks included).
    pub negative: String,
}

fn table() -> &'static HashMap<String, LocaleData> {
    static TABLE: OnceLock<HashMap<String, LocaleData>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("java_locales.json")).expect("java_locales.json");
        let first =
            |v: &serde_json::Value| v.as_str().and_then(|s| s.chars().next()).unwrap_or('?');
        json["locales"]
            .as_object()
            .expect("locales")
            .iter()
            .map(|(tag, v)| {
                (
                    tag.clone(),
                    LocaleData {
                        pattern: v["pattern"].as_str().unwrap_or_default().to_owned(),
                        am: v["ampm"][0].as_str().unwrap_or("AM").to_owned(),
                        pm: v["ampm"][1].as_str().unwrap_or("PM").to_owned(),
                        zero: first(&v["zero"]),
                        grouping: first(&v["grouping"]),
                        decimal: first(&v["decimal"]),
                        negative: v["negative"].as_str().unwrap_or("-").to_owned(),
                    },
                )
            })
            .collect()
    })
}

/// The data of `locale`: the exact tag, then language-script, language-country, language, then the root locale.
pub fn data(locale: &Locale) -> &'static LocaleData {
    let t = table();
    let mut candidates = vec![locale.to_language_tag()];
    if !locale.script.is_empty() {
        candidates.push(format!("{}-{}", locale.language, locale.script));
    }
    if !locale.country.is_empty() {
        candidates.push(format!("{}-{}", locale.language, locale.country));
    }
    candidates.push(locale.language.clone());
    candidates
        .iter()
        .find_map(|c| t.get(c))
        .unwrap_or_else(|| &t["und"])
}

fn localize_digits(s: &str, zero: char) -> String {
    if zero == '0' {
        return s.to_owned();
    }
    s.chars()
        .map(|c| match c.to_digit(10) {
            Some(d) => char::from_u32(zero as u32 + d).unwrap_or(c),
            None => c,
        })
        .collect()
}

/// `n` formatted by an en-US `DecimalFormat`, carried over to `locale`'s symbols and digits.
pub fn localize_number(en_us: &str, locale: &Locale) -> String {
    let d = data(locale);
    let (negative, body) = match en_us.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, en_us),
    };
    let mapped: String = body
        .chars()
        .map(|c| match c {
            ',' => d.grouping,
            '.' => d.decimal,
            c => c,
        })
        .collect();
    let mapped = localize_digits(&mapped, d.zero);
    if negative {
        format!("{}{mapped}", d.negative)
    } else {
        mapped
    }
}

/// `NumberFormat.getInstance(locale).format(n)`.
pub fn format_number(n: &Number, locale: &Locale) -> String {
    localize_number(&SimpleDecimalFormat::NUMBER_EN_US.format(n), locale)
}

fn pad(value: i64, width: usize) -> String {
    format!("{value:0width$}")
}

/// `DateFormat.getDateTimeInstance(SHORT, SHORT, locale).format(new Date(millis))` in GMT.
pub fn format_short_date_time(millis: i64, locale: &Locale) -> String {
    let d = data(locale);
    let c = crate::crypto::civil(millis.div_euclid(1000));
    let year = if locale.language == "th" && locale.country == "TH" {
        c.year + 543
    } else {
        c.year
    };
    let hour = i64::from(c.hour);
    let chars: Vec<char> = d.pattern.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            // Quoted text; `''` is a quote.
            if chars.get(i + 1) == Some(&'\'') {
                out.push('\'');
                i += 2;
                continue;
            }
            i += 1;
            while i < chars.len() {
                if chars[i] == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        out.push('\'');
                        i += 2;
                        continue;
                    }
                    break;
                }
                out.push(chars[i]);
                i += 1;
            }
            i += 1;
            continue;
        }
        if !ch.is_ascii_alphabetic() {
            out.push(ch);
            i += 1;
            continue;
        }
        let mut count = 1;
        while chars.get(i + count) == Some(&ch) {
            count += 1;
        }
        i += count;
        let field = match ch {
            // `y`/`yyyy`: the full year; `yy`: two digits.
            'y' if count == 2 => pad(year.rem_euclid(100), 2),
            'y' => pad(year, count),
            'M' => pad(i64::from(c.month), count),
            'd' => pad(i64::from(c.day), count),
            'H' => pad(hour, count),
            'k' => pad(if hour == 0 { 24 } else { hour }, count),
            'K' => pad(hour % 12, count),
            'h' => pad(if hour % 12 == 0 { 12 } else { hour % 12 }, count),
            'm' => pad(i64::from(c.minute), count),
            's' => pad(i64::from(c.second), count),
            'a' => {
                out.push_str(if hour < 12 { &d.am } else { &d.pm });
                continue;
            }
            other => other.to_string().repeat(count),
        };
        out.push_str(&localize_digits(&field, d.zero));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every probe the oracle's JVM formatted (`src/email/golden/locales.json`): dates and numbers through
    /// `new MessageFormat("{0}", locale)`.
    #[test]
    fn probes_match_the_oracle_jvm() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../email/golden/locales.json")).unwrap();
        let mut checked = 0;
        for (tag, v) in json.as_object().unwrap() {
            if !v.is_object() {
                continue;
            }
            let locale = Locale::for_language_tag(tag);
            for p in v["probes"].as_array().unwrap() {
                let millis = p["millis"].as_i64().unwrap();
                assert_eq!(
                    format_short_date_time(millis, &locale),
                    p["date"].as_str().unwrap(),
                    "{tag} {millis}"
                );
                checked += 1;
            }
            for (n, expected) in v["numbers"].as_object().unwrap() {
                let number = if n.contains('.') {
                    Number::Double(n.parse().unwrap())
                } else {
                    Number::Long(n.parse().unwrap())
                };
                assert_eq!(
                    format_number(&number, &locale),
                    expected.as_str().unwrap(),
                    "{tag} {n}"
                );
                checked += 1;
            }
        }
        assert!(checked > 400);
    }

    #[test]
    fn unknown_locales_fall_back() {
        assert_eq!(
            format_short_date_time(0, &Locale::for_language_tag("de-AT")),
            "01.01.70, 00:00"
        );
        assert_eq!(
            format_short_date_time(0, &Locale::for_language_tag("tlh")),
            "1970-01-01 00:00"
        );
    }
}
