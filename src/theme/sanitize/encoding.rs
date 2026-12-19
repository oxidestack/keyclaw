//! `org.owasp.html.Encoding` and `HtmlEntities.appendDecodedEntity` (owasp-java-html-sanitizer 20260101.1).
//!
//! Decoding runs on UTF-16 code units as Java does: entity names are bounded by `LONGEST_ENTITY_NAME` code units,
//! numeric references overflow like Java's `int`, and a reference to a surrogate may pair with the next one before
//! `stripBannedCodeunits` drops what is left unpaired.

use super::entities::{ENTITIES, LONGEST_ENTITY_NAME};

/// `Encoding.decodeHtml(s, inAttribute)`.
pub fn decode_html(s: &str, in_attribute: bool) -> String {
    if !s.contains('&') && first_banned(s).is_none() {
        return s.to_owned();
    }
    let html: Vec<u16> = s.encode_utf16().collect();
    let mut sb: Vec<u16> = Vec::with_capacity(html.len());
    let n = html.len();
    let mut pos = 0;
    let mut amp = html.iter().position(|&c| c == u16::from(b'&'));
    while let Some(a) = amp {
        sb.extend_from_slice(&html[pos..a]);
        let end = append_decoded_entity(&html, a, n, in_attribute, &mut sb);
        pos = end;
        amp = html[end..]
            .iter()
            .position(|&c| c == u16::from(b'&'))
            .map(|i| end + i);
    }
    sb.extend_from_slice(&html[pos..]);
    strip_banned_units(&sb)
}

/// `Encoding.stripBannedCodeunits(String)`: C0 controls other than tab, LF and CR, U+FFFE/U+FFFF and their
/// supplementary-plane analogues' BMP forms (`(ch & 0xfffe) == 0xfffe`) removed.
pub fn strip_banned(s: &str) -> String {
    if first_banned(s).is_none() {
        return s.to_owned();
    }
    s.chars().filter(|&c| !banned(c)).collect()
}

fn banned(c: char) -> bool {
    let c = c as u32;
    (c < 0x20 && !matches!(c, 0x09 | 0x0a | 0x0d))
        || ((0xe000..=0xffff).contains(&c) && c & 0xfffe == 0xfffe)
}

fn first_banned(s: &str) -> Option<usize> {
    s.chars().position(banned)
}

/// `stripBannedCodeunits(StringBuilder)` on code units, unpaired surrogates included; then to a `String`.
fn strip_banned_units(units: &[u16]) -> String {
    let mut kept = Vec::with_capacity(units.len());
    let mut i = 0;
    while i < units.len() {
        let ch = units[i];
        if ch < 0x20 {
            if !matches!(ch, 0x09 | 0x0a | 0x0d) {
                i += 1;
                continue;
            }
        } else if ch >= 0xd800 {
            if ch <= 0xdfff {
                if ch <= 0xdbff
                    && units
                        .get(i + 1)
                        .is_some_and(|n| (0xdc00..=0xdfff).contains(n))
                {
                    kept.push(ch);
                    kept.push(units[i + 1]);
                    i += 1;
                }
                i += 1;
                continue;
            } else if ch & 0xfffe == 0xfffe {
                i += 1;
                continue;
            }
        }
        kept.push(ch);
        i += 1;
    }
    String::from_utf16(&kept).expect("unpaired surrogates were stripped")
}

fn is_html_id_continue(ch: u16) -> bool {
    let lower = ch | 32;
    (u16::from(b'0')..=u16::from(b'9')).contains(&ch)
        || (u16::from(b'a')..=u16::from(b'z')).contains(&lower)
        || ch == u16::from(b'-')
}

fn continues_character_reference_name(ch: u16) -> bool {
    let lower = ch | 32;
    (u16::from(b'0')..=u16::from(b'9')).contains(&ch)
        || (u16::from(b'a')..=u16::from(b'z')).contains(&lower)
        || ch == u16::from(b'=')
}

fn may_complete(in_attribute: bool, html: &[u16], i: usize, limit: usize) -> bool {
    !(in_attribute
        && html[i] != u16::from(b';')
        && i + 1 < limit
        && continues_character_reference_name(html[i + 1]))
}

/// The entity whose name is `name` exactly, and whether some longer name starts with it (`Trie.lookup`).
fn lookup(name: &str) -> (Option<&'static str>, bool) {
    let at = ENTITIES.partition_point(|(k, _)| *k < name);
    let exact = ENTITIES
        .get(at)
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| *v);
    let next = if exact.is_some() { at + 1 } else { at };
    let longer = ENTITIES.get(next).is_some_and(|(k, _)| k.starts_with(name));
    (exact, longer || exact.is_some())
}

/// Longest named reference at `html[offset + 1 .. limit]`, names folded to lower case when `fold`.
fn longest_named(
    html: &[u16],
    offset: usize,
    limit: usize,
    in_attribute: bool,
    fold: bool,
) -> Option<(&'static str, usize)> {
    let mut found = None;
    let mut name = String::new();
    for i in offset + 1..limit {
        let mut ch = html[i];
        if fold && (u16::from(b'A')..=u16::from(b'Z')).contains(&ch) {
            ch |= 32;
        }
        // Entity names are ASCII; any other code unit ends the walk (`lookup` returns null).
        let Some(c) = char::from_u32(u32::from(ch)).filter(char::is_ascii) else {
            break;
        };
        name.push(c);
        let (exact, prefix) = lookup(&name);
        if !prefix {
            break;
        }
        if let Some(v) = exact
            && may_complete(in_attribute, html, i, limit)
        {
            found = Some((v, i + 1));
        }
    }
    found
}

/// `HtmlEntities.appendDecodedEntity`: decodes the reference at `offset`, returns the index after it.
fn append_decoded_entity(
    html: &[u16],
    offset: usize,
    limit: usize,
    in_attribute: bool,
    sb: &mut Vec<u16>,
) -> usize {
    let ch = html[offset];
    if ch != u16::from(b'&') {
        sb.push(ch);
        return offset + 1;
    }
    if offset + 2 >= limit {
        sb.push(ch);
        return offset + 1;
    }
    let limit = limit.min(offset + 1 + LONGEST_ENTITY_NAME);
    let ch1 = html[offset + 1];
    let ch2 = html[offset + 2];
    let mut codepoint: i32 = -1;
    let mut tail = limit;
    if ch1 == u16::from(b'#') {
        let hex = ch2 == u16::from(b'x') || ch2 == u16::from(b'X');
        let start = if hex { offset + 3 } else { offset + 2 };
        if hex && limit == offset + 3 {
            sb.push(u16::from(b'&'));
            return offset + 1;
        }
        codepoint = 0;
        let mut i = start;
        while i < limit {
            let digit = html[i];
            if !is_html_id_continue(digit) {
                if i == start {
                    codepoint = -1;
                }
                if digit == u16::from(b';') {
                    i += 1;
                }
                tail = i;
                break;
            }
            match (digit & 0xfff8, hex) {
                (0x30 | 0x38, true) => {
                    let d = i32::from(digit & 0xf);
                    if d < 10 {
                        codepoint = (codepoint << 4) | d;
                    } else {
                        codepoint = -1;
                        break;
                    }
                }
                (0x40 | 0x60, true) => {
                    let d = i32::from(digit & 0x7);
                    if d != 0 && d < 7 {
                        codepoint = (codepoint << 4) | (d + 9);
                    } else {
                        codepoint = -1;
                        break;
                    }
                }
                (0x30 | 0x38, false) => {
                    let d = i32::from(digit) - i32::from(b'0');
                    if d < 10 {
                        codepoint = codepoint.wrapping_mul(10).wrapping_add(d);
                    } else {
                        codepoint = -1;
                        break;
                    }
                }
                _ => {
                    codepoint = -1;
                    break;
                }
            }
            i += 1;
        }
        if codepoint > 0x10ffff {
            codepoint = 0xfffd;
        }
    } else {
        let found = longest_named(html, offset, limit, in_attribute, false)
            .or_else(|| longest_named(html, offset, limit, in_attribute, true));
        if let Some((value, tail)) = found {
            sb.extend(value.encode_utf16());
            return tail;
        }
    }
    if codepoint < 0 {
        sb.push(u16::from(b'&'));
        offset + 1
    } else {
        // `appendCodePoint`: a surrogate code point is appended as a lone code unit.
        let cp = codepoint as u32;
        if cp >= 0x10000 {
            let v = cp - 0x10000;
            sb.push(0xd800 | (v >> 10) as u16);
            sb.push(0xdc00 | (v & 0x3ff) as u16);
        } else {
            sb.push(cp as u16);
        }
        tail
    }
}

/// `Encoding.encodePcdataOnto`.
pub fn encode_pcdata_onto(plain: &str, out: &mut String) {
    encode_html_onto(plain, out, "{<!-- -->");
}

/// `Encoding.encodeRcdataOnto` and `encodeHtmlAttribOnto`.
pub fn encode_rcdata_onto(plain: &str, out: &mut String) {
    encode_html_onto(plain, out, "{\u{200b}");
}

fn replacement(c: char) -> Option<&'static str> {
    Some(match c {
        '\0'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' => "",
        '"' => "&#34;",
        '&' => "&amp;",
        '\'' => "&#39;",
        '+' => "&#43;",
        '<' => "&lt;",
        '=' => "&#61;",
        '>' => "&gt;",
        '@' => "&#64;",
        '`' => "&#96;",
        _ => return None,
    })
}

fn encode_html_onto(plain: &str, out: &mut String, brace_replacement: &str) {
    let chars: Vec<char> = plain.chars().collect();
    // `pending` holds the input characters not yet copied (`plainText[pos, i)` in Java).
    let mut pending = String::new();
    for (i, &c) in chars.iter().enumerate() {
        let ch = c as u32;
        if ch < 0x80 {
            let mut repl = replacement(c);
            if c == '{' && (i + 1 == chars.len() || chars[i + 1] == '{') {
                repl = Some(brace_replacement);
            }
            match repl {
                Some(r) => {
                    out.push_str(&pending);
                    pending.clear();
                    out.push_str(r);
                }
                None => pending.push(c),
            }
        } else if (0x93a..=0xc4c).contains(&ch)
            && (ch <= 0x94f
                || (0x985..=0x994).contains(&ch)
                || (0x9be..0x9cc).contains(&ch)
                || (0x9e0..=0x9e3).contains(&ch)
                || (0xc05..=0xc14).contains(&ch)
                || (0xc3e <= ch && ch != 0xc48))
        {
            // A zero-width non-joiner before a dependent vowel is dropped.
            if !pending.is_empty() {
                if pending.ends_with('\u{200c}') {
                    pending.pop();
                }
            } else if out.ends_with('\u{200c}') {
                out.pop();
            }
            pending.push(c);
        } else if ch >= 0x10000 {
            out.push_str(&pending);
            pending.clear();
            append_numeric_entity(ch, out);
        } else if ch >= 0xfe60 {
            out.push_str(&pending);
            pending.clear();
            if ch & 0xfffe != 0xfffe {
                append_numeric_entity(ch, out);
            }
        } else if ch == 0x1fef {
            out.push_str(&pending);
            pending.clear();
            out.push_str("&#8175;");
        } else {
            pending.push(c);
        }
    }
    out.push_str(&pending);
}

/// `Encoding.appendNumericEntity`.
pub fn append_numeric_entity(cp: u32, out: &mut String) {
    use std::fmt::Write;
    if cp < 100 {
        let _ = write!(out, "&#{cp};");
    } else {
        let digits = if cp < 0x100 {
            2
        } else if cp < 0x1000 {
            3
        } else if cp < 0x10000 {
            4
        } else if cp < 0x100000 {
            5
        } else {
            6
        };
        let _ = write!(out, "&#x{cp:0digits$x};");
    }
}
