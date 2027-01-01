//! Java formatting helpers (`Double.toString`, `HashSet<String>.toString()`).
//!
//! Java collection iteration order is not emulated in general: code uses ordinary Rust collections, and
//! the set-valued fields whose order the oracle leaves to a `HashMap`/`HashSet` are declared in the comparison rules
//! (`tests/common/canonical.rs`). The one exception is [`hash_set_to_string`], used
//! only for a set printed into a text an upstream test compares whole; each caller cites that text.

pub mod ip;
pub mod jser;
pub mod pattern;
mod unicode_names;
pub mod uri;

/// `Double.toString` (OpenJDK 19+, shortest digits that round-trip): plain notation with at least one fraction digit
/// for magnitudes in [10^-3, 10^7), computerised scientific notation (`8.347E10`, `1.0E-4`) otherwise.
pub fn double_to_string(v: f64) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let a = v.abs();
    if (1e-3..1e7).contains(&a) {
        let s = format!("{v}");
        return if s.contains('.') { s } else { s + ".0" };
    }
    let s = format!("{v:e}");
    let (mantissa, exponent) = s.split_once('e').unwrap_or((&s, "0"));
    let mantissa = if mantissa.contains('.') {
        mantissa.to_owned()
    } else {
        format!("{mantissa}.0")
    };
    format!("{mantissa}E{exponent}")
}

/// `HashSet<String>.toString()` (`[a, b]`) of `new HashSet<>()` after `add` of each of `added` in order, then removal of
/// every element `keep` rejects (`removeAll`, `retainAll`). Iteration order is bucket order: `String.hashCode()`
/// spread by `HashMap.hash` (`h ^ h >>> 16`) masked to the table size, insertion order inside a bucket (`resize`
/// keeps it when it splits a bucket). The table starts at 16 and doubles past load factor 0.75; removal never shrinks
/// it, which is why the removed elements are an input. Bins treeified at 8 colliding entries (tables of 64 and more)
/// are not modelled.
///
/// Only for a set printed into a text an upstream test compares whole.
pub fn hash_set_to_string(added: &[&str], keep: impl Fn(&str) -> bool) -> String {
    let mut distinct: Vec<&str> = Vec::with_capacity(added.len());
    for s in added {
        if !distinct.contains(s) {
            distinct.push(s);
        }
    }
    let mut table: usize = 16;
    while distinct.len() > table / 4 * 3 {
        table *= 2;
    }
    let bucket = |s: &str| {
        let h = s
            .encode_utf16()
            .fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(i32::from(c)))
            as u32;
        ((h ^ (h >> 16)) as usize) & (table - 1)
    };
    let mut kept: Vec<(usize, usize, &str)> = distinct
        .into_iter()
        .enumerate()
        .filter(|(_, s)| keep(s))
        .map(|(i, s)| (bucket(s), i, s))
        .collect();
    kept.sort_unstable();
    let items: Vec<&str> = kept.into_iter().map(|(_, _, s)| s).collect();
    format!("[{}]", items.join(", "))
}

/// `java.util.Date.toString` in GMT: `EEE MMM dd HH:mm:ss zzz yyyy`.
pub(crate) fn date_string(millis: i64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = millis.div_euclid(1000);
    let c = crate::crypto::civil(secs);
    let weekday = (secs.div_euclid(86_400) + 4).rem_euclid(7) as usize;
    format!(
        "{} {} {:02} {:02}:{:02}:{:02} GMT {}",
        DAYS[weekday],
        MONTHS[c.month as usize - 1],
        c.day,
        c.hour,
        c.minute,
        c.second,
        c.year
    )
}

#[cfg(test)]
mod double_tests {
    use super::double_to_string;

    #[test]
    fn matches_java_double_to_string() {
        for (v, java) in [
            (0.0, "0.0"),
            (1.0, "1.0"),
            (0.069, "0.069"),
            (134422.0, "134422.0"),
            (8.347e10, "8.347E10"),
            (8.4e10, "8.4E10"),
            (1e7, "1.0E7"),
            (9999999.0, "9999999.0"),
            (0.001, "0.001"),
            (0.0001, "1.0E-4"),
            (0.275219542, "0.275219542"),
            (-2.5e-5, "-2.5E-5"),
            (1.048576e-3, "0.001048576"),
        ] {
            assert_eq!(double_to_string(v), java, "{v}");
        }
    }
}

#[cfg(test)]
mod hash_set_tests {
    use super::hash_set_to_string;

    /// Texts asserted whole by upstream tests: `JWTAuthorizationGrantDownscopeClientPoliciesTest.java:52,57` and
    /// `StandardTokenExchangeV2Test.java:1095-1111`.
    #[test]
    fn matches_upstream_asserted_texts() {
        let keep_all = |_: &str| true;
        assert_eq!(
            hash_set_to_string(&["email", "profile"], keep_all),
            "[profile, email]"
        );
        assert_eq!(
            hash_set_to_string(&["profile", "email"], keep_all),
            "[profile, email]"
        );
        assert_eq!(
            hash_set_to_string(&["email", "address"], keep_all),
            "[address, email]"
        );
        assert_eq!(
            hash_set_to_string(&["optional-scope2", "profile", "email"], keep_all),
            "[optional-scope2, profile, email]"
        );
        assert_eq!(hash_set_to_string(&[], keep_all), "[]");
        assert_eq!(hash_set_to_string(&["a", "a"], keep_all), "[a]");
    }

    /// Expected values printed by OpenJDK 25 (`Collectors.toSet()`, then `removeAll`).
    #[test]
    fn matches_java_table_growth_and_bucket_order() {
        let keep_all = |_: &str| true;
        assert_eq!(
            hash_set_to_string(&["phone", "profile"], keep_all),
            "[phone, profile]"
        );
        // 13 distinct adds grow the table to 32; removing 11 does not shrink it.
        let fillers: Vec<String> = (1..=11).map(|i| format!("c{i}")).collect();
        let mut added = vec!["phone", "profile"];
        added.extend(fillers.iter().map(String::as_str));
        assert_eq!(
            hash_set_to_string(&added, |s| !fillers.iter().any(|f| f == s)),
            "[profile, phone]"
        );
        // "Aa" and "BB" share a hash code: insertion order inside the bucket.
        assert_eq!(hash_set_to_string(&["BB", "Aa"], keep_all), "[BB, Aa]");
        assert_eq!(hash_set_to_string(&["Aa", "BB"], keep_all), "[Aa, BB]");
    }
}
