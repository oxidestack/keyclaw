//! `DurationConverter.parseDuration` (common, 26.5.3) over `java.time.Duration.parse`, in milliseconds.

/// The duration in milliseconds; `Ok(None)` for a missing or blank value, `Err` where Java throws
/// `IllegalArgumentException`.
pub fn parse(value: Option<&str>) -> Result<Option<i128>, ()> {
    let Some(value) = value else { return Ok(None) };
    if value.trim().is_empty() {
        return Ok(None);
    }
    let sign_digits = |s: &str| {
        let d = s.strip_prefix(['-', '+']).unwrap_or(s);
        !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())
    };
    if sign_digits(value) {
        // `Long.parseLong`: out of range throws `NumberFormatException`, an `IllegalArgumentException`.
        return value
            .parse::<i64>()
            .map(|s| Some(i128::from(s) * 1000))
            .map_err(|_| ());
    }
    let lower = value.to_ascii_lowercase();
    if let Some(n) = lower.strip_suffix("ms")
        && sign_digits(n)
    {
        return n
            .parse::<i64>()
            .map(|ms| Some(i128::from(ms)))
            .map_err(|_| ());
    }
    if digits_and_unit(value) {
        return iso(&format!("PT{value}")).map(Some);
    }
    if let Some(n) = lower.strip_suffix('d')
        && sign_digits(n)
    {
        return iso(&format!("P{value}")).map(Some);
    }
    iso(value).map(Some)
}

/// `isPositiveDuration`; an unparseable value throws upstream, which callers see as not positive here only where
/// the value was validated before.
pub fn is_positive(value: Option<&str>) -> bool {
    matches!(parse(value), Ok(Some(ms)) if ms > 0)
}

/// `^(?:[-+]?\d+(?:\.\d+)?(?i)[hms])+$`.
fn digits_and_unit(value: &str) -> bool {
    let b = value.as_bytes();
    let mut i = 0;
    if b.is_empty() {
        return false;
    }
    while i < b.len() {
        if matches!(b[i], b'-' | b'+') {
            i += 1;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            let f = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i == f {
                return false;
            }
        }
        if i >= b.len() || !matches!(b[i].to_ascii_lowercase(), b'h' | b'm' | b's') {
            return false;
        }
        i += 1;
    }
    true
}

/// `Duration.parse`: `[-+]P[nD][T[nH][nM][n[.f]S]]`, case-insensitive, each number signed, at least one part.
fn iso(text: &str) -> Result<i128, ()> {
    let upper = text.to_ascii_uppercase();
    let mut s = upper.as_str();
    let mut negate = false;
    if let Some(r) = s.strip_prefix('-') {
        negate = true;
        s = r;
    } else if let Some(r) = s.strip_prefix('+') {
        s = r;
    }
    let s = s.strip_prefix('P').ok_or(())?;
    let (date, time) = match s.split_once('T') {
        Some((d, t)) => {
            if t.is_empty() {
                return Err(());
            }
            (d, Some(t))
        }
        None => (s, None),
    };
    let mut total: i128 = 0;
    let mut any = false;
    if !date.is_empty() {
        let n = date.strip_suffix('D').ok_or(())?;
        total += number(n)? * 86_400_000;
        any = true;
    }
    if let Some(mut t) = time {
        for (unit, factor) in [('H', 3_600_000i128), ('M', 60_000)] {
            if let Some(pos) = t.find(unit) {
                let n = &t[..pos];
                if n.contains('.') {
                    return Err(());
                }
                total += number(n)? * factor;
                t = &t[pos + 1..];
                any = true;
            }
        }
        if !t.is_empty() {
            let n = t.strip_suffix('S').ok_or(())?;
            let (whole, fraction) = n.split_once('.').unwrap_or((n, ""));
            if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let secs = number(whole)?;
            let mut frac_ms: i128 = 0;
            if !fraction.is_empty() {
                let padded = format!("{fraction:0<9}");
                let nanos: i128 = padded.parse().map_err(|_| ())?;
                frac_ms = nanos / 1_000_000;
                if whole.starts_with('-') {
                    frac_ms = -frac_ms;
                }
            }
            total += secs * 1000 + frac_ms;
            any = true;
        }
    }
    if !any {
        return Err(());
    }
    Ok(if negate { -total } else { total })
}

fn number(n: &str) -> Result<i128, ()> {
    let d = n.strip_prefix(['-', '+']).unwrap_or(n);
    if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    n.parse::<i64>().map(i128::from).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_converter() {
        assert_eq!(parse(Some("432000")), Ok(Some(432_000_000)));
        assert_eq!(parse(Some("-5")), Ok(Some(-5000)));
        assert_eq!(parse(Some("100ms")), Ok(Some(100)));
        assert_eq!(parse(Some("1s")), Ok(Some(1000)));
        assert_eq!(parse(Some("1h30m")), Ok(Some(5_400_000)));
        assert_eq!(parse(Some("1.5s")), Ok(Some(1500)));
        assert_eq!(parse(Some("5d")), Ok(Some(432_000_000)));
        assert_eq!(parse(Some("PT10S")), Ok(Some(10_000)));
        assert_eq!(parse(Some("P1DT1H")), Ok(Some(90_000_000)));
        assert_eq!(parse(Some("abc")), Err(()));
        assert_eq!(parse(Some(" ")), Ok(None));
        assert_eq!(parse(None), Ok(None));
        assert!(!is_positive(Some("0")));
        assert!(is_positive(Some("10")));
    }
}
