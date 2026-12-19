//! `java.text.MessageFormat` (JDK 21) as the theme methods use it: `new MessageFormat(pattern, locale).format(args)`.
//! The pattern grammar, quoting and errors are the JDK's; arguments without a format type print strings as they
//! are, numbers with `NumberFormat.getInstance(locale)` and dates with `DateFormat.getDateTimeInstance(SHORT, SHORT,
//! locale)` ([`super::java_text`]); `{n,number}` (default, `integer`, `percent`) and `{n,choice,...}`
//! (`ChoiceFormat`, with nested patterns formatted again) are formatted, `date`/`time` format types are not
//! (refused, so a page using one fails loudly rather than rendering differently).
//!
//! Numbers are formatted with the `#,##0.###` pattern and the locale's symbols and digits.

use freemarker::number::{Number, SimpleDecimalFormat};

use super::java_text;
use super::messages::Locale;

/// An argument of `format(Object[])`.
#[derive(Clone, Debug)]
pub enum Arg {
    Null,
    Str(String),
    Num(Number),
    /// A `java.util.Date`, as milliseconds since the epoch.
    Date(i64),
}

#[derive(Clone, Debug)]
enum Format {
    /// No format type.
    None,
    Number(NumberStyle),
    Choice(Vec<(f64, String)>),
}

#[derive(Clone, Copy, Debug)]
enum NumberStyle {
    Default,
    Integer,
    Percent,
}

#[derive(Clone, Debug)]
struct Argument {
    index: usize,
    format: Format,
}

/// A parsed pattern: literal text and arguments, alternating.
#[derive(Clone, Debug)]
pub struct MessageFormat {
    parts: Vec<(String, Option<Argument>)>,
    locale: Locale,
}

impl MessageFormat {
    /// `new MessageFormat(pattern, Locale.ENGLISH)`.
    pub fn new(pattern: &str) -> Result<MessageFormat, String> {
        MessageFormat::new_in(pattern, &Locale::english())
    }

    /// `new MessageFormat(pattern, locale)` (`applyPattern`: `IllegalArgumentException` messages as the JDK's).
    pub fn new_in(pattern: &str, locale: &Locale) -> Result<MessageFormat, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut parts: Vec<(String, Option<Argument>)> = Vec::new();
        let mut raw = String::new();
        let mut segments = [String::new(), String::new(), String::new()];
        let mut part = 0usize;
        let mut in_quote = false;
        let mut brace_stack = 0;
        let mut i = 0;
        while i < chars.len() {
            let ch = chars[i];
            if part == 0 {
                if ch == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        raw.push(ch);
                        i += 1;
                    } else {
                        in_quote = !in_quote;
                    }
                } else if ch == '{' && !in_quote {
                    part = 1;
                    segments = [String::new(), String::new(), String::new()];
                } else {
                    raw.push(ch);
                }
            } else if in_quote {
                segments[part - 1].push(ch);
                if ch == '\'' {
                    in_quote = false;
                }
            } else {
                match ch {
                    ',' => {
                        if part < 3 {
                            part += 1;
                        } else {
                            segments[part - 1].push(ch);
                        }
                    }
                    '{' => {
                        brace_stack += 1;
                        segments[part - 1].push(ch);
                    }
                    '}' => {
                        if brace_stack == 0 {
                            part = 0;
                            let argument = make_format(&segments)?;
                            parts.push((std::mem::take(&mut raw), Some(argument)));
                        } else {
                            brace_stack -= 1;
                            segments[part - 1].push(ch);
                        }
                    }
                    ' ' => {
                        if part != 2 || !segments[1].is_empty() {
                            segments[part - 1].push(ch);
                        }
                    }
                    '\'' => {
                        in_quote = true;
                        segments[part - 1].push(ch);
                    }
                    _ => segments[part - 1].push(ch),
                }
            }
            i += 1;
        }
        if brace_stack == 0 && part != 0 {
            return Err("Unmatched braces in the pattern.".into());
        }
        parts.push((raw, None));
        Ok(MessageFormat {
            parts,
            locale: locale.clone(),
        })
    }

    /// `format(Object[])`.
    pub fn format(&self, args: &[Arg]) -> Result<String, String> {
        let mut out = String::new();
        for (text, argument) in &self.parts {
            out.push_str(text);
            let Some(a) = argument else { continue };
            let Some(arg) = args.get(a.index) else {
                out.push('{');
                out.push_str(&a.index.to_string());
                out.push('}');
                continue;
            };
            match (arg, &a.format) {
                (Arg::Null, _) => out.push_str("null"),
                (Arg::Str(s), Format::None) => out.push_str(s),
                (Arg::Num(n), Format::None) => {
                    out.push_str(&java_text::format_number(n, &self.locale))
                }
                (Arg::Num(n), Format::Number(style)) => out.push_str(&java_text::localize_number(
                    &number_style(n, *style),
                    &self.locale,
                )),
                (Arg::Num(n), Format::Choice(choices)) => {
                    let text = choose(choices, n.to_f64());
                    if text.contains('{') {
                        out.push_str(&MessageFormat::new_in(&text, &self.locale)?.format(args)?);
                    } else {
                        out.push_str(&text);
                    }
                }
                (Arg::Date(millis), Format::None) => {
                    out.push_str(&java_text::format_short_date_time(*millis, &self.locale))
                }
                (Arg::Str(_) | Arg::Date(_), _) => {
                    return Err("Cannot format given Object as a Number".into());
                }
            }
        }
        Ok(out)
    }
}

/// `MessageFormat.makeFormat`.
fn make_format(segments: &[String; 3]) -> Result<Argument, String> {
    let index_text = &segments[0];
    let digits = index_text.strip_prefix(['+', '-']).unwrap_or(index_text);
    let index: i64 = if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        index_text
            .parse::<i32>()
            .map_err(|_| format!("can't parse argument number: {index_text}"))? as i64
    } else {
        return Err(format!("can't parse argument number: {index_text}"));
    };
    if index < 0 {
        return Err(format!("negative argument number: {index}"));
    }
    let kind = segments[1].trim().to_lowercase();
    let modifier = &segments[2];
    let format = match kind.as_str() {
        "" => Format::None,
        "number" => match modifier.trim().to_lowercase().as_str() {
            "" => Format::Number(NumberStyle::Default),
            "integer" => Format::Number(NumberStyle::Integer),
            "percent" => Format::Number(NumberStyle::Percent),
            _ => {
                return Err(format!(
                    "keyclaw does not format the number style {modifier:?}"
                ));
            }
        },
        "choice" => Format::Choice(choice_pattern(modifier)?),
        "date" | "time" => return Err(format!("keyclaw does not format {kind} arguments")),
        _ => return Err(format!("unknown format type: {}", segments[1])),
    };
    Ok(Argument {
        index: index as usize,
        format,
    })
}

/// `ChoiceFormat.applyPattern`: `limit#text`, `limit<text` (the next double above the limit) or `limit≤text`,
/// separated by `|`; `'` quotes, `''` is a quote.
fn choice_pattern(pattern: &str) -> Result<Vec<(f64, String)>, String> {
    let mut out = Vec::new();
    let mut segments = [String::new(), String::new()];
    let mut part = 0;
    let mut in_quote = false;
    let mut start_value = 0.0;
    let mut old_start = f64::NAN;
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' {
            if chars.get(i + 1) == Some(&'\'') {
                segments[part].push(ch);
                i += 1;
            } else {
                in_quote = !in_quote;
            }
        } else if in_quote {
            segments[part].push(ch);
        } else if ch == '<' || ch == '#' || ch == '\u{2264}' {
            if segments[0].is_empty() {
                return Err("Each interval must contain a number before a format".to_owned());
            }
            let limit = segments[0].trim();
            start_value = match limit {
                "\u{221e}" => f64::INFINITY,
                "-\u{221e}" => f64::NEG_INFINITY,
                _ => limit
                    .parse::<f64>()
                    .map_err(|_| format!("For input string: \"{limit}\""))?,
            };
            if ch == '<' && start_value.is_finite() {
                start_value = next_double(start_value);
            }
            if start_value <= old_start {
                return Err("Incorrect order of intervals, must be in ascending order".to_owned());
            }
            segments[0].clear();
            part = 1;
        } else if ch == '|' {
            out.push((start_value, std::mem::take(&mut segments[1])));
            old_start = start_value;
            part = 0;
        } else {
            segments[part].push(ch);
        }
        i += 1;
    }
    if part == 1 {
        out.push((start_value, std::mem::take(&mut segments[1])));
    }
    Ok(out)
}

/// `ChoiceFormat.nextDouble`.
fn next_double(d: f64) -> f64 {
    if d.is_nan() || d == f64::INFINITY {
        return d;
    }
    if d == 0.0 {
        return f64::from_bits(1);
    }
    let bits = d.to_bits();
    if d > 0.0 {
        f64::from_bits(bits + 1)
    } else {
        f64::from_bits(bits - 1)
    }
}

/// `ChoiceFormat.format(double)`.
fn choose(choices: &[(f64, String)], number: f64) -> String {
    let mut i = 0;
    while i < choices.len() {
        // `!(number >= limit)`: a NaN stops at the first limit, as in Java.
        #[allow(clippy::neg_cmp_op_on_partial_ord)]
        if !(number >= choices[i].0) {
            break;
        }
        i += 1;
    }
    let i = i.saturating_sub(1);
    choices.get(i).map(|c| c.1.clone()).unwrap_or_default()
}

/// `NumberFormat.getInstance(locale).format(n)`.
fn number_instance(n: &Number) -> String {
    SimpleDecimalFormat::NUMBER_EN_US.format(n)
}

fn number_style(n: &Number, style: NumberStyle) -> String {
    match style {
        NumberStyle::Default => number_instance(n),
        NumberStyle::Integer => SimpleDecimalFormat {
            max_frac: 0,
            ..SimpleDecimalFormat::NUMBER_EN_US
        }
        .format(n),
        NumberStyle::Percent => {
            let scaled = Number::Double(n.to_f64() * 100.0);
            let s = SimpleDecimalFormat {
                max_frac: 0,
                ..SimpleDecimalFormat::NUMBER_EN_US
            }
            .format(&scaled);
            format!("{s}%")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fmt(pattern: &str, args: &[Arg]) -> Result<String, String> {
        MessageFormat::new(pattern)?.format(args)
    }

    fn s(v: &str) -> Arg {
        Arg::Str(v.into())
    }

    #[test]
    fn quoting_and_arguments() {
        assert_eq!(
            fmt("Sign in to {0}", &[s("Keycloak")]).unwrap(),
            "Sign in to Keycloak"
        );
        assert_eq!(fmt("it''s {0}", &[s("x")]).unwrap(), "it's x");
        assert_eq!(fmt("'{0}' is {0}", &[s("x")]).unwrap(), "{0} is x");
        assert_eq!(fmt("missing {1}", &[s("x")]).unwrap(), "missing {1}");
        assert_eq!(
            fmt("n {0}", &[Arg::Num(Number::Int(12345))]).unwrap(),
            "n 12,345"
        );
        assert_eq!(fmt("null {0}", &[Arg::Null]).unwrap(), "null null");
        assert_eq!(
            fmt("{0", &[]).unwrap_err(),
            "Unmatched braces in the pattern."
        );
        assert_eq!(
            fmt("{x}", &[]).unwrap_err(),
            "can't parse argument number: x"
        );
        assert_eq!(fmt("{0,foo}", &[]).unwrap_err(), "unknown format type: foo");
    }

    #[test]
    fn choices() {
        let p = "{0} {0,choice,0#minutes|1#minute|1<minutes}";
        assert_eq!(fmt(p, &[Arg::Num(Number::Int(1))]).unwrap(), "1 minute");
        assert_eq!(fmt(p, &[Arg::Num(Number::Int(5))]).unwrap(), "5 minutes");
        assert_eq!(fmt(p, &[Arg::Num(Number::Int(0))]).unwrap(), "0 minutes");
        assert_eq!(
            fmt("{0,choice,0#none|1#{0} one}", &[Arg::Num(Number::Int(1))]).unwrap(),
            "1 one"
        );
    }
}
