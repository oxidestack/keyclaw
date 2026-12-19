//! `CssTokens`, `CssGrammar.parsePropertyGroup` and `StylingPolicy` over `CssSchema.DEFAULT`
//! (owasp-java-html-sanitizer 20260101.1), the `style` attribute policy of `allowStyling()`.
//!
//! The port works on UTF-16 code units, as upstream does: token lengths, escapes that decode to surrogates and
//! `readCodepoint` behave as in Java. URLs in styles are always dropped: Keycloak's policy leaves `allowUrlsInStyles`
//! at its reject-all default, which the joined rewriter keeps.

use super::css_schema::PROPERTIES;

const fn u(c: char) -> u16 {
    c as u16
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum T {
    Ident,
    DotIdent,
    Function,
    At,
    HashId,
    HashUnrestricted,
    String,
    Url,
    Delim,
    Number,
    Percentage,
    Dimension,
    BadDimension,
    UnicodeRange,
    Match,
    Column,
    Whitespace,
    Colon,
    Semicolon,
    Comma,
    LeftSquare,
    RightSquare,
    LeftParen,
    RightParen,
    LeftCurly,
    RightCurly,
}

struct Tokens {
    normalized: Vec<u16>,
    /// Pairs (token index, partner token index), sorted by the first.
    brackets: Vec<i64>,
    breaks: Vec<usize>,
    types: Vec<T>,
}

impl Tokens {
    fn partner(&self, token: usize) -> Option<usize> {
        let (mut left, mut right) = (0, self.brackets.len() >> 1);
        while left < right {
            let mid = left + ((right - left) >> 1);
            let v = self.brackets[mid << 1];
            if v == token as i64 {
                let p = self.brackets[(mid << 1) + 1];
                return (p >= 0).then_some(p as usize);
            }
            if v < token as i64 {
                left = mid + 1;
            } else {
                right = mid;
            }
        }
        None
    }
}

struct Iter<'a> {
    tokens: &'a Tokens,
    index: usize,
    limit: usize,
}

impl<'a> Iter<'a> {
    fn has(&self) -> bool {
        self.index < self.limit
    }

    fn has_after_space(&mut self) -> bool {
        while self.has() {
            if self.ty() != T::Whitespace {
                return true;
            }
            self.index += 1;
        }
        false
    }

    fn ty(&self) -> T {
        self.tokens.types[self.index]
    }

    fn token(&self) -> &'a [u16] {
        &self.tokens.normalized[self.tokens.breaks[self.index]..self.tokens.breaks[self.index + 1]]
    }

    fn splice_to_end(&mut self) -> Option<Iter<'a>> {
        let end = self.tokens.partner(self.index)?;
        let between = Iter {
            tokens: self.tokens,
            index: self.index + 1,
            limit: end,
        };
        self.index = end + 1;
        Some(between)
    }
}

fn is_line_terminator(c: u16) -> bool {
    matches!(c, 0x0a | 0x0d | 0x0c)
}

fn is_decimal(c: u16) -> bool {
    (u('0')..=u('9')).contains(&c)
}

fn is_hex_lower(c: u16) -> bool {
    let l = c | 32;
    is_decimal(c) || (u('a')..=u('f')).contains(&l)
}

/// `Character.isDefined`: not general category Cn (unassigned).
fn is_defined(cp: u32) -> bool {
    if (0xd800..=0xdfff).contains(&cp) {
        return true;
    }
    let Some(c) = char::from_u32(cp) else {
        return false;
    };
    static RE: std::sync::OnceLock<fancy_regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| fancy_regex::Regex::new(r"^\p{Cn}$").unwrap());
    let mut buf = [0; 4];
    !re.is_match(c.encode_utf8(&mut buf)).unwrap_or(false)
}

fn is_ident_part(cp: i64) -> bool {
    if cp < 0 {
        return false;
    }
    if cp >= 0x80 {
        return is_defined(cp as u32) && cp != 0xfeff;
    }
    let c = cp as u8;
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

fn push_code_point(sb: &mut Vec<u16>, cp: i64) {
    let cp = cp as u32;
    if cp >= 0x10000 {
        let v = cp - 0x10000;
        sb.push(0xd800 | (v >> 10) as u16);
        sb.push(0xdc00 | (v & 0x3ff) as u16);
    } else {
        sb.push(cp as u16);
    }
}

const UNITS: &[&str] = &[
    "em", "ex", "ch", "rem", "vh", "vw", "vmin", "vmax", "px", "mm", "cm", "in", "pt", "pc", "deg",
    "rad", "grad", "turn", "s", "ms", "hz", "khz", "dpi", "dpcm", "dppx",
];

fn is_well_known_unit(s: &[u16]) -> bool {
    !s.is_empty()
        && UNITS.iter().any(|unit| {
            unit.len() == s.len()
                && unit.bytes().zip(s).all(|(a, &b)| {
                    u16::from(a)
                        == if (u('A')..=u('Z')).contains(&b) {
                            b | 32
                        } else {
                            b
                        }
                })
        })
}

fn url_safe(c: i64) -> bool {
    (0..128).contains(&c) && {
        let b = c as u8;
        b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&+,;=%".contains(&b)
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

struct Lexer {
    css: Vec<u16>,
    sb: Vec<u16>,
    pos: usize,
    types: Option<Vec<T>>,
    breaks: Vec<usize>,
    brackets: Vec<i64>,
    open: Vec<i64>,
}

impl Lexer {
    fn at(&self, i: usize) -> u16 {
        self.css[i]
    }

    fn limit(&self) -> usize {
        self.css.len()
    }

    fn open_bracket(&mut self, c: u16) -> T {
        let (close, ty) = match c {
            0x28 => (u(')'), T::LeftParen),
            0x5b => (u(']'), T::LeftSquare),
            _ => (u('}'), T::LeftCurly),
        };
        self.open.push(self.brackets.len() as i64);
        self.open.push(i64::from(close));
        self.brackets.push(self.breaks.len() as i64);
        self.brackets.push(-1);
        self.sb.push(c);
        ty
    }

    fn close_bracket(&mut self, c: u16) {
        let mut after = self.open.len();
        loop {
            if after == 0 {
                self.break_output();
                return;
            }
            after -= 2;
            if self.open[after + 1] == i64::from(c) {
                break;
            }
        }
        self.close_brackets(after);
    }

    fn close_brackets(&mut self, after: usize) {
        let mut close_token = self.breaks.len() as i64;
        while self.open.len() > after {
            let close = self.open.pop().unwrap();
            let open_index = self.open.pop().unwrap() as usize;
            let open_token = self.brackets[open_index];
            self.brackets[open_index + 1] = close_token;
            self.brackets.push(close_token);
            self.brackets.push(open_token);
            self.sb.push(close as u16);
            close_token += 1;
        }
    }

    fn build(mut self) -> Tokens {
        let start = self.sb.len();
        self.close_brackets(0);
        let end = self.sb.len();
        self.emit_merged(start, end);
        let Some(mut types) = self.types.take() else {
            return Tokens {
                normalized: Vec::new(),
                brackets: Vec::new(),
                breaks: Vec::new(),
                types: Vec::new(),
            };
        };
        let mut css_end = self.sb.len();
        if css_end > 0 && self.sb[css_end - 1] == u(' ') {
            css_end -= 1;
            self.breaks.pop();
            types.pop();
        }
        self.sb.truncate(css_end);
        self.breaks.push(css_end);
        Tokens {
            normalized: self.sb,
            brackets: self.brackets,
            breaks: self.breaks,
            types,
        }
    }

    fn lex(&mut self) {
        self.consume_ignorable();
        self.sb.clear();
        if self.pos == self.limit() {
            return;
        }
        self.types = Some(Vec::new());
        let limit = self.limit();
        while self.pos < limit {
            let ch = self.at(self.pos);
            let start_of_token = self.pos;
            let mut start_out = self.sb.len();
            let la = |s: &Self, k: usize| {
                if s.pos + k < limit {
                    s.at(s.pos + k)
                } else {
                    0
                }
            };
            let mut ty: Option<T> = match ch {
                0x09 | 0x0a | 0x0c | 0x0d | 0x20 | 0xfeff => {
                    self.consume_ignorable();
                    Some(T::Whitespace)
                }
                0x2f => {
                    let l = la(self, 1);
                    if l == u('/') || l == u('*') {
                        self.consume_ignorable();
                        Some(T::Whitespace)
                    } else {
                        self.consume_delim(ch);
                        Some(T::Delim)
                    }
                }
                0x3c => {
                    if self.consume_ignorable() {
                        Some(T::Whitespace)
                    } else {
                        self.consume_delim(ch);
                        Some(T::Delim)
                    }
                }
                0x3e => {
                    self.break_output();
                    self.sb.push(u('>'));
                    self.pos += 1;
                    Some(T::Delim)
                }
                0x40 => {
                    if self.consume_at_keyword() {
                        Some(T::At)
                    } else {
                        self.consume_delim(ch);
                        Some(T::Delim)
                    }
                }
                0x23 => {
                    self.sb.push(u('#'));
                    match self.consume_hash() {
                        Some(t) => Some(t),
                        None => {
                            self.pos += 1;
                            self.sb.push(u(' '));
                            Some(T::Delim)
                        }
                    }
                }
                0x22 | 0x27 => Some(self.consume_string()),
                0x55 | 0x75 => {
                    if self.consume_unicode_range() {
                        Some(T::UnicodeRange)
                    } else {
                        self.consume_ident_or_url_or_function()
                    }
                }
                0x30..=0x39 => Some(self.consume_number()),
                0x2b | 0x2d | 0x2e => {
                    let l = la(self, 1);
                    if is_decimal(l)
                        || (l == u('.')
                            && self.pos + 2 < limit
                            && is_decimal(self.at(self.pos + 2)))
                    {
                        Some(self.consume_number())
                    } else if ch == u('+') {
                        self.consume_delim(ch);
                        Some(T::Delim)
                    } else if ch == u('-') {
                        if self.consume_ignorable() {
                            Some(T::Whitespace)
                        } else {
                            match self.consume_ident_or_url_or_function() {
                                Some(t) => Some(t),
                                None => {
                                    self.break_output();
                                    self.consume_delim(ch);
                                    Some(T::Delim)
                                }
                            }
                        }
                    } else if is_ident_part(i64::from(l)) {
                        self.sb.push(u('.'));
                        self.pos += 1;
                        self.consume_ident(false);
                        if self.pos != start_of_token + 1 {
                            if self.pos < limit && self.at(self.pos) == u('(') {
                                self.sb.push(u(' '));
                            }
                            Some(T::DotIdent)
                        } else {
                            self.sb.push(u(' '));
                            Some(T::Delim)
                        }
                    } else {
                        self.consume_delim(u('.'));
                        Some(T::Delim)
                    }
                }
                0x3a => {
                    self.consume_delim(ch);
                    Some(T::Colon)
                }
                0x3b => {
                    self.consume_delim(ch);
                    Some(T::Semicolon)
                }
                0x2c => {
                    self.consume_delim(ch);
                    Some(T::Comma)
                }
                0x5b | 0x28 | 0x7b => {
                    let t = self.open_bracket(ch);
                    self.pos += 1;
                    Some(t)
                }
                0x7d | 0x29 | 0x5d => {
                    self.close_bracket(ch);
                    self.pos += 1;
                    Some(T::Delim)
                }
                0x7e | 0x7c | 0x5e | 0x24 | 0x2a => {
                    let l = la(self, 1);
                    if l == u('=') {
                        self.pos += 2;
                        self.sb.push(ch);
                        self.sb.push(u('='));
                        Some(T::Match)
                    } else if ch == u('|') && l == u('|') {
                        self.pos += 2;
                        self.sb.push(u('|'));
                        self.sb.push(u('|'));
                        Some(T::Column)
                    } else {
                        self.consume_delim(ch);
                        Some(T::Delim)
                    }
                }
                0x5f | 0x5c => match self.consume_ident_or_url_or_function() {
                    Some(t) => Some(t),
                    None => {
                        self.pos += 1;
                        self.break_output();
                        Some(T::Whitespace)
                    }
                },
                _ => {
                    let lower = ch | 32;
                    if (u('a')..=u('z')).contains(&lower) || ch >= 0x80 {
                        match self.consume_ident_or_url_or_function() {
                            Some(t) => Some(t),
                            None => {
                                self.pos += 1;
                                self.break_output();
                                Some(T::Whitespace)
                            }
                        }
                    } else if ch > 0x20 {
                        self.consume_delim(ch);
                        Some(T::Delim)
                    } else {
                        self.consume_ignorable();
                        Some(T::Whitespace)
                    }
                }
            };
            if ty.is_none() && self.pos == start_of_token {
                ty = Some(T::Whitespace);
                self.break_output();
                self.pos += 1;
            }
            let ty = ty.expect("token type");
            let end_out = self.sb.len();
            if end_out > start_out {
                if ty == T::Delim {
                    self.emit_merged(start_out, end_out);
                } else {
                    if ty != T::Whitespace && self.sb[start_out] == u(' ') {
                        self.emit(T::Whitespace, start_out);
                        start_out += 1;
                    }
                    self.emit(ty, start_out);
                    if ty != T::Whitespace {
                        let len = self.sb.len();
                        if start_out + 1 < len && self.sb[len - 1] == u(' ') {
                            self.emit(T::Whitespace, len - 1);
                        }
                    }
                }
            }
        }
    }

    fn emit_merged(&mut self, start: usize, end: usize) {
        for e in start..end {
            let t = match self.sb[e] {
                0x20 => T::Whitespace,
                0x7d => T::RightCurly,
                0x29 => T::RightParen,
                0x5d => T::RightSquare,
                _ => T::Delim,
            };
            self.emit(t, e);
        }
    }

    fn emit(&mut self, ty: T, start: usize) {
        if self.breaks.last() != Some(&start) {
            self.breaks.push(start);
            self.types.as_mut().expect("lexing").push(ty);
        }
    }

    fn consume_delim(&mut self, ch: u16) {
        self.sb.push(ch);
        if matches!(
            ch,
            0x7e | 0x7c | 0x5e | 0x24 | 0x5c | 0x2e | 0x2b | 0x2d | 0x40 | 0x2f | 0x3c
        ) {
            self.sb.push(u(' '));
        }
        self.pos += 1;
    }

    fn consume_ignorable(&mut self) -> bool {
        let limit = self.limit();
        let before = self.pos;
        while self.pos < limit {
            let ch = self.at(self.pos);
            if ch <= 0x20 || ch == 0xfeff {
                self.pos += 1;
            } else if self.pos + 1 == limit {
                break;
            } else if ch == u('/') {
                let next = self.at(self.pos + 1);
                if next == u('*') {
                    self.pos += 2;
                    while self.pos < limit {
                        match self.css[self.pos..].iter().position(|&c| c == u('*')) {
                            None => {
                                self.pos = limit;
                                break;
                            }
                            Some(a) => {
                                self.pos += a + 1;
                                while self.pos < limit && self.at(self.pos) == u('*') {
                                    self.pos += 1;
                                }
                                if self.pos < limit && self.at(self.pos) == u('/') {
                                    self.pos += 1;
                                    break;
                                }
                            }
                        }
                    }
                } else if next == u('/') {
                    loop {
                        self.pos += 1;
                        if self.pos >= limit || is_line_terminator(self.at(self.pos)) {
                            break;
                        }
                    }
                } else {
                    break;
                }
            } else if ch == u('<') {
                if self.pos + 3 < limit
                    && self.at(self.pos + 1) == u('!')
                    && self.at(self.pos + 2) == u('-')
                    && self.at(self.pos + 3) == u('-')
                {
                    self.pos += 4;
                } else {
                    break;
                }
            } else if ch == u('-') {
                if self.pos + 2 < limit
                    && self.at(self.pos + 1) == u('-')
                    && self.at(self.pos + 2) == u('>')
                {
                    self.pos += 3;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if self.pos == before {
            false
        } else {
            self.break_output();
            true
        }
    }

    fn break_output(&mut self) {
        if self.sb.last().is_some_and(|&c| c != u(' ')) {
            self.sb.push(u(' '));
        }
    }

    fn read_code_point(&mut self) -> i64 {
        let ch = self.at(self.pos);
        if (0xd800..=0xdbff).contains(&ch) && self.pos + 1 < self.limit() {
            let next = self.at(self.pos + 1);
            if (0xdc00..=0xdfff).contains(&next) {
                self.pos += 1;
                return 0x10000 + ((i64::from(ch - 0xd800) << 10) | i64::from(next - 0xdc00));
            }
        }
        i64::from(ch)
    }

    fn consume_ident(&mut self, allow_first_digit: bool) {
        let limit = self.limit();
        let mut last: i64 = -1;
        let mut n = 0;
        let sb_start = self.sb.len();
        let pos_start = self.pos;
        while self.pos < limit {
            let before = self.pos;
            let mut decoded = self.read_code_point();
            if decoded == i64::from(u('\\')) {
                decoded = self.consume_escape();
            } else {
                self.pos += 1;
            }
            if decoded >= 0 && is_ident_part(decoded) {
                if !allow_first_digit
                    && n < 2
                    && (0x30..=0x39).contains(&decoded)
                    && (last == 0x2d || last == -1)
                {
                    self.pos = pos_start;
                    self.sb.truncate(sb_start);
                    return;
                }
                push_code_point(&mut self.sb, decoded);
                last = decoded;
                n += 1;
            } else {
                self.pos = before;
                return;
            }
        }
    }

    fn consume_at_keyword(&mut self) -> bool {
        let before = self.sb.len();
        self.sb.push(u('@'));
        self.pos += 1;
        let after_at = self.pos;
        self.consume_ident(false);
        if self.pos == after_at {
            self.pos -= 1;
            self.sb.truncate(before);
            false
        } else {
            true
        }
    }

    fn consume_escape(&mut self) -> i64 {
        let limit = self.limit();
        if self.pos + 1 >= limit {
            return -1;
        }
        let mut esc = self.at(self.pos + 1);
        if is_line_terminator(esc) {
            return -1;
        }
        if is_hex_lower(esc) {
            let mut value: i64 = 0;
            let hex_limit = (self.pos + 7).min(limit);
            let mut hex_end = self.pos + 1;
            loop {
                let lower = esc | 32;
                value = (value << 4)
                    | i64::from(if esc <= u('9') {
                        esc - u('0')
                    } else {
                        lower - (u('a') - 10)
                    });
                hex_end += 1;
                if hex_end == hex_limit {
                    break;
                }
                esc = self.at(hex_end);
                if !is_hex_lower(esc) {
                    break;
                }
            }
            if !is_defined(value as u32) {
                value = 0xfffd;
            }
            self.pos = hex_end;
            if self.pos < limit {
                let next = self.at(self.pos);
                if next == u(' ') || next == u('\t') || is_line_terminator(next) {
                    self.pos += 1;
                }
            }
            return value;
        }
        self.pos += 2;
        i64::from(esc)
    }

    fn encode_char(&mut self, cp: i64, last: i64) {
        let s: Option<&str> = match cp {
            0x5c => Some("\\\\"),
            0x00 => Some("\\0"),
            0x0a => Some("\\a"),
            0x0c => Some("\\c"),
            0x0d => Some("\\d"),
            0x22 => Some("\\22"),
            0x26 => Some("\\26"),
            0x27 => Some("\\27"),
            0x3c => Some("\\3c"),
            0x3e => Some("\\3e"),
            _ => None,
        };
        if let Some(s) = s {
            self.sb.extend(s.encode_utf16());
            return;
        }
        let hex_encoded = |c: i64| {
            (0..63).contains(&c)
                && matches!(c, 0 | 0x0a | 0x0d | 0x0c | 0x22 | 0x27 | 0x26 | 0x3c | 0x3e)
        };
        if cp != 0x2d
            && hex_encoded(last)
            && (cp == 0x20
                || cp == 0x09
                || (0x30..=0x39).contains(&cp)
                || (0x61..=0x66).contains(&(cp | 32)))
        {
            self.sb.push(u(' '));
        }
        push_code_point(&mut self.sb, cp);
    }

    fn consume_number(&mut self) -> T {
        let limit = self.limit();
        let css = &self.css;
        let mut is_zero = true;
        let mut int_start = self.pos;
        if int_start < limit && (css[int_start] == u('-') || css[int_start] == u('+')) {
            int_start += 1;
        }
        let mut int_end = int_start;
        while int_end < limit && is_decimal(css[int_end]) {
            if css[int_end] != u('0') {
                is_zero = false;
            }
            int_end += 1;
        }
        let fraction_start = int_end;
        let mut fraction_end = fraction_start;
        if fraction_end < limit && css[fraction_end] == u('.') {
            fraction_end += 1;
            while fraction_end < limit && is_decimal(css[fraction_end]) {
                if css[fraction_end] != u('0') {
                    is_zero = false;
                }
                fraction_end += 1;
            }
        }
        let exponent_start = fraction_end;
        let mut exponent_int_start = exponent_start;
        let mut exponent_end = exponent_start;
        let mut is_exponent_zero = true;
        if exponent_start < limit && (css[exponent_start] | 32) == u('e') {
            exponent_end = exponent_start + 1;
            if exponent_end < limit && (css[exponent_end] == u('+') || css[exponent_end] == u('-'))
            {
                exponent_end += 1;
            }
            exponent_int_start = exponent_end;
            while exponent_end < limit && is_decimal(css[exponent_end]) {
                if css[exponent_end] != u('0') {
                    is_exponent_zero = false;
                }
                exponent_end += 1;
            }
            if exponent_end == exponent_int_start {
                exponent_int_start = exponent_start;
                exponent_end = exponent_start;
                is_exponent_zero = true;
            }
        }
        let mut unit_start = exponent_end;
        while unit_start < limit
            && (css[unit_start] == u(' ') || is_line_terminator(css[unit_start]))
        {
            unit_start += 1;
        }
        let css = self.css.clone();
        if self.sb.last().is_some_and(|&c| is_ident_part(i64::from(c))) {
            self.sb.push(u(' '));
        }
        if int_start != self.pos && css[self.pos] == u('-') && !is_zero {
            self.sb.push(u('-'));
        }
        if is_zero {
            self.sb.push(u('0'));
        } else {
            while int_start < int_end && css[int_start] == u('0') {
                int_start += 1;
            }
            while fraction_end > fraction_start && css[fraction_end - 1] == u('0') {
                fraction_end -= 1;
            }
            if int_start == int_end {
                self.sb.push(u('0'));
            } else {
                self.sb.extend_from_slice(&css[int_start..int_end]);
            }
            if fraction_end > fraction_start + 1 {
                self.sb
                    .extend_from_slice(&css[fraction_start..fraction_end]);
            }
            if !is_exponent_zero {
                self.sb.push(u('e'));
                if css[exponent_int_start - 1] == u('-') {
                    self.sb.push(u('-'));
                }
                while exponent_int_start < exponent_end && css[exponent_int_start] == u('0') {
                    exponent_int_start += 1;
                }
                self.sb
                    .extend_from_slice(&css[exponent_int_start..exponent_end]);
            }
        }
        let unit_end;
        let ty;
        if unit_start < limit && css[unit_start] == u('%') {
            unit_end = unit_start + 1;
            ty = T::Percentage;
            self.sb.push(u('%'));
        } else {
            let before_unit = self.sb.len();
            self.pos = unit_start;
            self.consume_ident(false);
            let after_unit = self.sb.len();
            let known = is_well_known_unit(&self.sb[before_unit..after_unit]);
            if unit_start == exponent_end || known {
                unit_end = self.pos;
                for c in &mut self.sb[before_unit..after_unit] {
                    if (u('A')..=u('Z')).contains(c) {
                        *c |= 32;
                    }
                }
            } else {
                unit_start = exponent_end;
                unit_end = exponent_end;
                self.sb.truncate(before_unit);
            }
            ty = if unit_start == unit_end {
                T::Number
            } else if known {
                T::Dimension
            } else {
                T::BadDimension
            };
        }
        self.pos = unit_end;
        if ty != T::Percentage && self.pos < limit && css[self.pos] == u('.') {
            self.sb.push(u(' '));
        }
        ty
    }

    fn consume_string(&mut self) -> T {
        let limit = self.limit();
        let delim = self.at(self.pos);
        self.pos += 1;
        let start_out = self.sb.len();
        self.sb.push(u('\''));
        let mut last: i64 = -1;
        let mut closed = false;
        while self.pos < limit {
            let ch = self.at(self.pos);
            if ch == delim {
                self.pos += 1;
                closed = true;
                break;
            }
            if is_line_terminator(ch) {
                break;
            }
            let mut decoded = i64::from(ch);
            if ch == u('\\') {
                if self.pos + 1 < limit && is_line_terminator(self.at(self.pos + 1)) {
                    if self.pos + 2 < limit
                        && self.at(self.pos + 1) == 0x0d
                        && self.at(self.pos + 2) == 0x0a
                    {
                        self.pos += 3;
                    } else {
                        self.pos += 2;
                    }
                    continue;
                }
                decoded = self.consume_escape();
                if decoded < 0 {
                    break;
                }
            } else {
                self.pos += 1;
            }
            self.encode_char(decoded, last);
            last = decoded;
        }
        if closed {
            self.sb.push(u('\''));
            T::String
        } else {
            self.sb.truncate(start_out);
            self.break_output();
            T::Whitespace
        }
    }

    fn consume_hash(&mut self) -> Option<T> {
        self.pos += 1;
        let before = self.pos;
        self.consume_ident(true);
        if self.pos == before {
            self.pos = before - 1;
            return None;
        }
        let all_hex = self.css[before..self.pos].iter().all(|&c| is_hex_lower(c));
        Some(if all_hex {
            T::HashUnrestricted
        } else {
            T::HashId
        })
    }

    fn consume_unicode_range(&mut self) -> bool {
        let limit = self.limit();
        let start = self.pos;
        let start_out = self.sb.len();
        self.pos += 1;
        let ok = (|| {
            if self.pos == limit || self.at(self.pos) != u('+') {
                return false;
            }
            self.pos += 1;
            self.sb.extend("U+".encode_utf16());
            let mut digits = 0;
            while self.pos < limit && digits < 6 {
                let l = self.at(self.pos) | 32;
                if is_decimal(l) || (u('a')..=u('f')).contains(&l) {
                    self.sb.push(l);
                    digits += 1;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if digits == 0 {
                return false;
            }
            let mut qmark = false;
            while self.pos < limit && digits < 6 && self.at(self.pos) == u('?') {
                qmark = true;
                self.sb.push(u('?'));
                digits += 1;
                self.pos += 1;
            }
            if self.pos < limit && self.at(self.pos) == u('-') {
                if !qmark {
                    self.pos += 1;
                    self.sb.push(u('-'));
                    let mut end_digits = 0;
                    while self.pos < limit && end_digits < 6 {
                        let l = self.at(self.pos) | 32;
                        if is_decimal(l) || (u('a')..=u('f')).contains(&l) {
                            end_digits += 1;
                            self.pos += 1;
                            self.sb.push(l);
                        } else {
                            break;
                        }
                    }
                    if end_digits == 0 {
                        self.pos -= 1;
                        self.sb.push(u(' '));
                    }
                } else {
                    self.sb.push(u(' '));
                }
            }
            true
        })();
        if !ok {
            self.pos = start;
            self.sb.truncate(start_out);
        }
        ok
    }

    fn consume_ident_or_url_or_function(&mut self) -> Option<T> {
        let limit = self.limit();
        let buf_start = self.sb.len();
        let before = self.pos;
        self.consume_ident(false);
        if self.pos == before {
            return None;
        }
        let paren_after = self.pos < limit && self.at(self.pos) == u('(');
        let word = &self.sb[buf_start..];
        if word.len() == 3
            && word[0] | 32 == u('u')
            && word[1] | 32 == u('r')
            && word[2] | 32 == u('l')
        {
            if paren_after && self.consume_url_value() {
                self.sb[buf_start] = u('u');
                self.sb[buf_start + 1] = u('r');
                self.sb[buf_start + 2] = u('l');
                Some(T::Url)
            } else {
                self.sb.truncate(buf_start);
                self.break_output();
                Some(T::Whitespace)
            }
        } else if paren_after {
            self.open_bracket(u('('));
            self.pos += 1;
            Some(T::Function)
        } else {
            if self.pos + 1 < limit
                && self.at(self.pos) == u('.')
                && is_decimal(self.at(self.pos + 1))
            {
                self.sb.push(u(' '));
            }
            Some(T::Ident)
        }
    }

    fn consume_url_value(&mut self) -> bool {
        let limit = self.limit();
        if self.pos == limit || self.at(self.pos) != u('(') {
            return false;
        }
        self.pos += 1;
        while self.pos < limit {
            let c = self.at(self.pos);
            if c != u(' ') && !is_line_terminator(c) {
                break;
            }
            self.pos += 1;
        }
        if self.pos >= limit {
            return false;
        }
        let c = self.at(self.pos);
        let delim: i64 = if c == u('"') || c == u('\'') {
            self.pos += 1;
            i64::from(c)
        } else {
            0
        };
        self.sb.extend("('".encode_utf16());
        while self.pos < limit {
            let mut decoded = self.read_code_point();
            if delim != 0 {
                if decoded == delim {
                    self.pos += 1;
                    break;
                }
            } else if decoded <= 0x20 || decoded == i64::from(u(')')) {
                break;
            }
            if decoded == i64::from(u('\\')) {
                decoded = self.consume_escape();
                if decoded < 0 {
                    return false;
                }
            } else {
                self.pos += 1;
            }
            if url_safe(decoded) {
                push_code_point(&mut self.sb, decoded);
            } else {
                let mut buf = [0u8; 4];
                let bytes: Vec<u8> = match char::from_u32(decoded as u32) {
                    Some(c) => c.encode_utf8(&mut buf).bytes().collect(),
                    // A surrogate code point: Java's three-byte form.
                    None => {
                        let d = decoded as u32;
                        vec![
                            (0xe0 | ((d >> 12) & 0xf)) as u8,
                            (0x80 | ((d >> 6) & 0x3f)) as u8,
                            (0x80 | (d & 0x3f)) as u8,
                        ]
                    }
                };
                for b in bytes {
                    self.sb.push(u('%'));
                    self.sb.push(u16::from(HEX[usize::from(b >> 4)]));
                    self.sb.push(u16::from(HEX[usize::from(b & 0xf)]));
                }
            }
        }
        while self.pos < limit {
            let c = self.at(self.pos);
            if c != u(' ') && !is_line_terminator(c) {
                break;
            }
            self.pos += 1;
        }
        if self.pos < limit && self.at(self.pos) == u(')') {
            self.pos += 1;
        }
        self.sb.extend("')".encode_utf16());
        true
    }
}

fn lex(css: &[u16]) -> Tokens {
    let mut lexer = Lexer {
        css: css.to_vec(),
        sb: Vec::new(),
        pos: 0,
        types: None,
        breaks: Vec::new(),
        brackets: Vec::new(),
        open: Vec::new(),
    };
    lexer.lex();
    lexer.build()
}

// ---------------------------------------------------------------------------------------------------------------
// CssGrammar and StylingPolicy

const BIT_QUANTITY: u32 = 1;
const BIT_HASH_VALUE: u32 = 2;
const BIT_NEGATIVE: u32 = 4;
const BIT_STRING: u32 = 8;
const BIT_URL: u32 = 16;
const BIT_UNRESERVED_WORD: u32 = 64;

#[derive(Clone, Copy)]
struct Property {
    /// False only for `CssSchema.DISALLOWED`.
    allowed: bool,
    bits: u32,
    literals: &'static [&'static str],
    fn_keys: &'static [(&'static str, &'static str)],
}

const DISALLOWED: Property = Property {
    allowed: false,
    bits: 0,
    literals: &[],
    fn_keys: &[],
};

impl Property {
    fn has_literal(&self, token: &[u16]) -> bool {
        self.literals
            .iter()
            .any(|l| l.encode_utf16().eq(token.iter().copied()))
    }
}

fn lookup(name: &str) -> Option<Property> {
    PROPERTIES
        .binary_search_by(|(n, ..)| (*n).cmp(name))
        .ok()
        .map(|i| {
            let (_, bits, literals, fn_keys) = PROPERTIES[i];
            Property {
                allowed: true,
                bits,
                literals,
                fn_keys,
            }
        })
}

/// `CssSchema.forKey`.
fn for_key(name: &[u16]) -> Property {
    let canon = String::from_utf16_lossy(&lower(name));
    if let Some(p) = lookup(&canon) {
        return p;
    }
    if canon.starts_with('-') {
        let bare = ["-ms-", "-moz-", "-o-", "-webkit-"]
            .iter()
            .find_map(|p| canon.strip_prefix(p));
        if let Some(p) = bare.and_then(lookup) {
            return p;
        }
    }
    DISALLOWED
}

fn lower(s: &[u16]) -> Vec<u16> {
    s.iter()
        .map(|&c| {
            if (u('A')..=u('Z')).contains(&c) {
                c | 32
            } else {
                c
            }
        })
        .collect()
}

fn eq(token: &[u16], s: &str) -> bool {
    s.encode_utf16().eq(token.iter().copied())
}

/// The `PropertyHandler` of `StylingPolicy.sanitizeCssProperties`.
struct Styler {
    out: Vec<u16>,
    property: Property,
    stack: Vec<Property>,
    property_start: usize,
    has_tokens: bool,
    in_quoted_idents: bool,
    last_token: Option<Vec<u16>>,
}

impl Styler {
    fn emit(&mut self, token: &[u16]) {
        self.close_quoted_idents();
        if self.has_tokens {
            self.out.push(u(' '));
        }
        self.out.extend_from_slice(token);
        self.has_tokens = true;
    }

    fn close_quoted_idents(&mut self) {
        if self.in_quoted_idents {
            self.out.push(u('\''));
            self.in_quoted_idents = false;
        }
    }

    fn url(&mut self, token: &[u16]) {
        self.close_quoted_idents();
        // The URL rewriter rejects every URL (see the module comment), so nothing is appended.
        self.last_token = Some(token.to_vec());
    }

    fn start_property(&mut self, name: &[u16]) {
        self.stack.clear();
        self.property = for_key(name);
        self.has_tokens = false;
        self.property_start = self.out.len();
        if !self.out.is_empty() {
            self.out.push(u(';'));
        }
        self.out.extend_from_slice(name);
        self.out.push(u(':'));
    }

    fn start_function(&mut self, uncanon: &[u16]) {
        self.close_quoted_idents();
        self.stack.push(self.property);
        let token = lower(uncanon);
        let key = self
            .property
            .fn_keys
            .iter()
            .find(|(f, _)| eq(&token, f))
            .map(|(_, k)| *k);
        self.property = key.and_then(lookup).unwrap_or(DISALLOWED);
        if self.property.allowed {
            self.emit(&token);
        }
        self.last_token = Some(token);
    }

    fn quoted_string(&mut self, token: &[u16]) {
        self.close_quoted_idents();
        let meaning = self.property.bits & (BIT_UNRESERVED_WORD | BIT_URL);
        if meaning & meaning.wrapping_sub(1) == 0
            && meaning == BIT_UNRESERVED_WORD
            && token.len() > 2
            && is_alnum_space_hyphen(&token[1..token.len() - 1])
        {
            self.emit(&lower(token));
        }
        self.last_token = Some(token.to_vec());
    }

    fn quantity(&mut self, token: &[u16]) {
        let test = if token.first() == Some(&u('-')) {
            BIT_NEGATIVE
        } else {
            BIT_QUANTITY
        };
        if self.property.bits & test != 0 || self.property.has_literal(token) {
            self.emit(token);
        }
        self.last_token = Some(token.to_vec());
    }

    fn punctuation(&mut self, token: &[u16]) {
        self.close_quoted_idents();
        if self.property.has_literal(token) {
            self.emit(token);
        }
        self.last_token = Some(token.to_vec());
    }

    fn identifier(&mut self, uncanon: &[u16]) {
        let token = lower(uncanon);
        if self.last_token.as_deref().is_some_and(|l| eq(l, "!")) && eq(&token, "important") {
            self.emit(&"!important".encode_utf16().collect::<Vec<_>>());
        } else if self.property.has_literal(&token) {
            self.emit(&token);
        } else if self.property.bits & (BIT_UNRESERVED_WORD | BIT_STRING)
            == (BIT_UNRESERVED_WORD | BIT_STRING)
        {
            if !self.in_quoted_idents {
                self.in_quoted_idents = true;
                if self.has_tokens {
                    self.out.push(u(' '));
                }
                self.out.push(u('\''));
                self.has_tokens = true;
            } else {
                self.out.push(u(' '));
            }
            self.out.extend_from_slice(&token);
        }
        self.last_token = Some(token);
    }

    fn hash(&mut self, token: &[u16]) {
        self.close_quoted_idents();
        if self.property.bits & BIT_HASH_VALUE != 0 {
            self.emit(&lower(token));
        }
        self.last_token = Some(token.to_vec());
    }

    fn end_property(&mut self) {
        if !self.has_tokens {
            self.out.truncate(self.property_start);
        } else {
            self.close_quoted_idents();
        }
        self.last_token = None;
    }

    fn end_function(&mut self) {
        if self.property.allowed {
            self.emit(&[u(')')]);
        }
        self.property = self.stack.pop().unwrap_or(DISALLOWED);
        self.last_token = Some(vec![u(')')]);
    }
}

fn is_alnum_space_hyphen(s: &[u16]) -> bool {
    s.iter().all(|&c| {
        if c <= 0x20 {
            c == u('\t') || c == u(' ')
        } else {
            let l = c | 32;
            is_decimal(l) || (u('a')..=u('z')).contains(&l) || c == u('-')
        }
    })
}

fn error_recovery(it: &mut Iter) {
    let mut depth = 0i32;
    while it.has() {
        match it.ty() {
            T::Semicolon => {
                it.index += 1;
                return;
            }
            T::LeftCurly | T::LeftParen | T::LeftSquare => depth += 1,
            T::RightCurly | T::RightParen | T::RightSquare => {
                depth -= 1;
                if depth <= 0 {
                    if depth != 0 {
                        it.index += 1;
                    }
                    return;
                }
            }
            _ => {}
        }
        it.index += 1;
    }
}

fn parse_property_value(it: &mut Iter, h: &mut Styler) {
    while it.has() {
        let ty = it.ty();
        let token = it.token();
        match ty {
            T::Semicolon => {
                it.index += 1;
                break;
            }
            T::Function => {
                let actuals = it.splice_to_end();
                h.start_function(token);
                if let Some(mut actuals) = actuals {
                    parse_property_value(&mut actuals, h);
                }
                h.end_function();
                continue;
            }
            T::Ident => h.identifier(token),
            T::HashUnrestricted => {
                if token.len() == 4 || token.len() == 7 {
                    h.hash(token);
                }
            }
            T::String => h.quoted_string(token),
            T::Url => h.url(token),
            T::Dimension | T::Number | T::Percentage => h.quantity(token),
            T::At
            | T::BadDimension
            | T::Column
            | T::DotIdent
            | T::HashId
            | T::Match
            | T::UnicodeRange
            | T::Whitespace => {}
            T::LeftCurly
            | T::LeftParen
            | T::LeftSquare
            | T::RightCurly
            | T::RightParen
            | T::RightSquare
            | T::Comma
            | T::Colon
            | T::Delim => h.punctuation(token),
        }
        it.index += 1;
    }
}

/// `StylingPolicy.sanitizeCssProperties`: `None` when nothing survives.
pub fn sanitize_css_properties(style: &str) -> Option<String> {
    let css: Vec<u16> = style.encode_utf16().collect();
    let tokens = lex(&css);
    let mut it = Iter {
        tokens: &tokens,
        index: 0,
        limit: tokens.types.len(),
    };
    let mut h = Styler {
        out: Vec::new(),
        property: DISALLOWED,
        stack: Vec::new(),
        property_start: 0,
        has_tokens: false,
        in_quoted_idents: false,
        last_token: None,
    };
    while it.has_after_space() {
        if it.ty() != T::Ident {
            error_recovery(&mut it);
            continue;
        }
        let name = it.token();
        it.index += 1;
        if !(it.has_after_space() && eq(it.token(), ":")) {
            error_recovery(&mut it);
            continue;
        }
        it.index += 1;
        h.start_property(&lower(name));
        parse_property_value(&mut it, &mut h);
        h.end_property();
    }
    if h.out.is_empty() {
        return None;
    }
    // Unpaired surrogates (from escapes) are dropped, as the attribute encoder drops them.
    let mut out = String::with_capacity(h.out.len());
    for c in char::decode_utf16(h.out.iter().copied()).flatten() {
        out.push(c);
    }
    Some(out)
}
