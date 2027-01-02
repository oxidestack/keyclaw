//! `java.net.URI` and `java.net.URL` as Keycloak's validators see them: `new URI(s)` (OpenJDK's `URI.Parser`, RFC 2396
//! with the JDK's deviations), `getScheme`, `getHost`, `getFragment`, `toURL()` and `new URL(s)` with the JDK 21
//! built-in protocol handlers.
//!
//! The one port of `new URI(...)` and `new URL(...)` in the crate: the user profile `uri` validator,
//! client validation, pairwise sector identifiers, client registration trusted hosts, the `hostname*` options, the
//! realm `frontendUrl` and the HTTP request-target check all parse here. Checked against the oracle's Java 21 runtime
//! (dispatch items 012-2, 106, 108: the tables below, and 458269 generated inputs agreeing on the `URISyntaxException`
//! message, scheme, host, port, raw path, user info, query and fragment, and on `new URL`'s protocol, host and
//! `MalformedURLException` message).

/// A parsed `java.net.URI`: the components as its getters answer them. Raw components are still escaped;
/// [`decode`] gives the decoded getter (`getFragment()`, `getQuery()`, `getUserInfo()`, `getPath()`).
#[derive(Debug, PartialEq, Eq)]
pub struct JavaUri {
    pub scheme: Option<String>,
    /// `getRawFragment()`.
    pub fragment: Option<String>,
    /// `getRawAuthority()`: server-based or registry-based.
    pub authority: Option<String>,
    /// `getHost()`: the host of a server-based authority (an IPv6 literal with its brackets), `None` otherwise.
    pub host: Option<String>,
    /// `getPort()`: the port of a server-based authority, -1 when it has none (or the authority is registry-based).
    pub port: i32,
    /// `getRawUserInfo()` of a server-based authority.
    pub user_info: Option<String>,
    /// `getRawPath()`: empty for a hierarchical URI without one, `None` for an opaque URI.
    pub path: Option<String>,
    /// `getRawQuery()`.
    pub query: Option<String>,
}

impl JavaUri {
    /// `getUserInfo()`.
    pub fn get_user_info(&self) -> Option<String> {
        self.user_info.as_deref().map(decode)
    }

    /// `getPath()`.
    pub fn get_path(&self) -> Option<String> {
        self.path.as_deref().map(decode)
    }

    /// `getQuery()`.
    pub fn get_query(&self) -> Option<String> {
        self.query.as_deref().map(decode)
    }

    /// `getFragment()`.
    pub fn get_fragment(&self) -> Option<String> {
        self.fragment.as_deref().map(decode)
    }
}

/// `new URI(String)` (`java.net.URI.Parser.parse(false)`: RFC 2396 with the JDK's deviations); the error is
/// `URISyntaxException.getMessage()`. Indices count UTF-16 units, as Java's do.
pub fn parse(input: &str) -> Result<JavaUri, String> {
    JavaUriParser {
        s: input.encode_utf16().collect(),
        input,
        ipv6_bytes: 0,
        authority: None,
        host: None,
        port: -1,
        user_info: None,
        path: None,
        query: None,
    }
    .parse()
}

/// `new URI(String)` of a request target Netty decoded byte for byte as ISO-8859-1: each byte is one Java `char`.
pub fn parse_latin1(bytes: &[u8]) -> Result<JavaUri, String> {
    parse(&bytes.iter().map(|&b| char::from(b)).collect::<String>())
}

// `java.net.URI` character classes, as (low, high) masks over US-ASCII; bit 0 of the low mask (NUL, never matched)
// marks classes that admit escapes and visible non-US-ASCII characters (`L_ESCAPED`).
const fn uri_mask(chars: &str) -> (u64, u64) {
    let b = chars.as_bytes();
    let (mut lo, mut hi) = (0u64, 0u64);
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c < 64 {
            lo |= 1 << c;
        } else {
            hi |= 1 << (c - 64);
        }
        i += 1;
    }
    (lo, hi)
}
const fn uri_or(a: (u64, u64), b: (u64, u64)) -> (u64, u64) {
    (a.0 | b.0, a.1 | b.1)
}
const U_DIGIT: (u64, u64) = uri_mask("0123456789");
const U_ALPHA: (u64, u64) = uri_mask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
const U_ALPHANUM: (u64, u64) = uri_or(U_DIGIT, U_ALPHA);
const U_HEX: (u64, u64) = uri_or(U_DIGIT, uri_mask("ABCDEFabcdef"));
const U_ESCAPED: (u64, u64) = (1, 0);
const U_UNRESERVED: (u64, u64) = uri_or(U_ALPHANUM, uri_mask("-_.!~*'()"));
const U_URIC: (u64, u64) = uri_or(uri_or(uri_mask(";/?:@&=+$,[]"), U_UNRESERVED), U_ESCAPED);
const U_PCHAR: (u64, u64) = uri_or(uri_or(U_UNRESERVED, U_ESCAPED), uri_mask(":@&=+$,"));
const U_PATH: (u64, u64) = uri_or(U_PCHAR, uri_mask(";/"));
const U_DASH: (u64, u64) = uri_mask("-");
const U_DOT: (u64, u64) = uri_mask(".");
const U_USERINFO: (u64, u64) = uri_or(uri_or(U_UNRESERVED, U_ESCAPED), uri_mask(";:&=+$,"));
const U_REG_NAME: (u64, u64) = uri_or(uri_or(U_UNRESERVED, U_ESCAPED), uri_mask("$,;:@&=+"));
const U_SERVER: (u64, u64) = uri_or(
    uri_or(U_USERINFO, U_ALPHANUM),
    uri_or(U_DASH, uri_mask(".:@[]")),
);
const U_SERVER_PERCENT: (u64, u64) = uri_or(U_SERVER, uri_mask("%"));
const U_SCHEME: (u64, u64) = uri_or(uri_or(U_ALPHA, U_DIGIT), uri_mask("+-."));
const U_SCOPE_ID: (u64, u64) = uri_or(U_ALPHANUM, uri_mask("_."));

fn uri_match(c: u16, (lo, hi): (u64, u64)) -> bool {
    match c {
        0 => false,
        1..=63 => lo & (1 << c) != 0,
        64..=127 => hi & (1 << (c - 64)) != 0,
        _ => false,
    }
}

/// `Character.isSpaceChar` (Zs, Zl, Zp) for a UTF-16 unit.
fn java_space_char(c: u16) -> bool {
    matches!(
        c,
        0x20 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
    )
}

struct JavaUriParser<'a> {
    s: Vec<u16>,
    input: &'a str,
    ipv6_bytes: usize,
    authority: Option<String>,
    host: Option<String>,
    port: i32,
    user_info: Option<String>,
    path: Option<String>,
    query: Option<String>,
}

impl JavaUriParser<'_> {
    fn n(&self) -> usize {
        self.s.len()
    }

    fn fail(&self, reason: &str, index: Option<usize>) -> String {
        match index {
            Some(i) => format!("{reason} at index {i}: {}", self.input),
            None => format!("{reason}: {}", self.input),
        }
    }

    fn expecting(&self, what: &str, p: usize) -> String {
        self.fail(&format!("Expected {what}"), Some(p))
    }

    fn at(&self, p: usize, end: usize, c: u8) -> bool {
        p < end && self.s[p] == u16::from(c)
    }

    fn at2(&self, p: usize, end: usize, a: u8, b: u8) -> bool {
        self.at(p, end, a) && self.at(p + 1, end, b)
    }

    /// `scan(start, end, err, stop)`: the index of the first `stop` character, `None` (-1) at an `err` one first,
    /// `end` when neither occurs.
    fn scan_stop(&self, start: usize, end: usize, err: &str, stop: &str) -> Option<usize> {
        let mut p = start;
        while p < end {
            let c = self.s[p];
            if c < 128 && err.as_bytes().contains(&(c as u8)) {
                return None;
            }
            if c < 128 && stop.as_bytes().contains(&(c as u8)) {
                break;
            }
            p += 1;
        }
        Some(p)
    }

    /// `scan(start, end, c)`: one past `c` when it is at `start`.
    fn scan_char(&self, start: usize, end: usize, c: u8) -> usize {
        if self.at(start, end, c) {
            start + 1
        } else {
            start
        }
    }

    fn scan_escape(&self, p: usize, end: usize) -> Result<usize, String> {
        let c = self.s[p];
        if c == u16::from(b'%') {
            if p + 3 <= end && uri_match(self.s[p + 1], U_HEX) && uri_match(self.s[p + 2], U_HEX) {
                return Ok(p + 3);
            }
            return Err(self.fail("Malformed escape pair", Some(p)));
        }
        // Visible non-US-ASCII characters are allowed unescaped.
        if c > 128 && !java_space_char(c) && !(0x7F..=0x9F).contains(&c) {
            return Ok(p + 1);
        }
        Ok(p)
    }

    /// `scan(start, end, lowMask, highMask)`.
    fn scan(&self, start: usize, end: usize, mask: (u64, u64)) -> Result<usize, String> {
        let mut p = start;
        while p < end {
            let c = self.s[p];
            if uri_match(c, mask) {
                p += 1;
                continue;
            }
            if mask.0 & 1 != 0 {
                let q = self.scan_escape(p, end)?;
                if q > p {
                    p = q;
                    continue;
                }
            }
            break;
        }
        Ok(p)
    }

    fn check_chars(
        &self,
        start: usize,
        end: usize,
        mask: (u64, u64),
        what: &str,
    ) -> Result<(), String> {
        let p = self.scan(start, end, mask)?;
        if p < end {
            return Err(self.fail(&format!("Illegal character in {what}"), Some(p)));
        }
        Ok(())
    }

    fn sub(&self, start: usize, end: usize) -> String {
        String::from_utf16_lossy(&self.s[start..end])
    }

    fn parse(mut self) -> Result<JavaUri, String> {
        let n = self.n();
        let mut scheme = None;
        let mut p = self.scan_stop(0, n, "/?#", ":").unwrap_or(usize::MAX);
        if p != usize::MAX && self.at(p, n, b':') {
            if p == 0 {
                return Err(self.expecting("scheme name", 0));
            }
            if !uri_match(self.s[0], U_ALPHA) {
                return Err(self.fail("Illegal character in scheme name", Some(0)));
            }
            self.check_chars(1, p, U_SCHEME, "scheme name")?;
            scheme = Some(self.sub(0, p));
            p += 1;
            if self.at(p, n, b'/') {
                p = self.parse_hierarchical(p, n)?;
            } else {
                let q = self.scan_stop(p, n, "", "#").unwrap_or(n);
                if q <= p {
                    return Err(self.expecting("scheme-specific part", p));
                }
                self.check_chars(p, q, U_URIC, "opaque part")?;
                p = q;
            }
        } else {
            p = self.parse_hierarchical(0, n)?;
        }
        let mut fragment = None;
        if self.at(p, n, b'#') {
            self.check_chars(p + 1, n, U_URIC, "fragment")?;
            fragment = Some(self.sub(p + 1, n));
            p = n;
        }
        if p < n {
            return Err(self.expecting("end of URI", p));
        }
        Ok(JavaUri {
            scheme,
            fragment,
            authority: self.authority.take(),
            host: self.host.take(),
            port: self.port,
            user_info: self.user_info.take(),
            path: self.path.take(),
            query: self.query.take(),
        })
    }

    fn parse_hierarchical(&mut self, start: usize, n: usize) -> Result<usize, String> {
        let mut p = start;
        if self.at2(p, n, b'/', b'/') {
            p += 2;
            let q = self.scan_stop(p, n, "", "/?#").unwrap_or(n);
            if q > p {
                self.authority = Some(self.sub(p, q));
                p = self.parse_authority(p, q)?;
            } else if q >= n {
                return Err(self.expecting("authority", p));
            }
        }
        let q = self.scan_stop(p, n, "", "?#").unwrap_or(n);
        self.check_chars(p, q, U_PATH, "path")?;
        self.path = Some(self.sub(p, q));
        p = q;
        if self.at(p, n, b'?') {
            p += 1;
            let q = self.scan_stop(p, n, "", "#").unwrap_or(n);
            self.check_chars(p, q, U_URIC, "query")?;
            self.query = Some(self.sub(p, q));
            p = q;
        }
        Ok(p)
    }

    fn parse_authority(&mut self, start: usize, n: usize) -> Result<usize, String> {
        let p = start;
        // `scan(p, n, "", "]") > p`: true for any non-empty authority.
        let server_chars = if self.scan_stop(p, n, "", "]").is_some_and(|q| q > p) {
            self.scan(p, n, U_SERVER_PERCENT)? == n
        } else {
            self.scan(p, n, U_SERVER)? == n
        };
        let qreg = self.scan(p, n, U_REG_NAME)?;
        let reg_chars = qreg == n;
        if reg_chars && !server_chars {
            return Ok(n);
        }
        let mut q = p;
        let mut ex = None;
        if server_chars {
            // A failed server parse is undone, and the authority retried as registry-based.
            let parsed = match self.parse_server(p, n) {
                Ok(end) if end < n => Err(self.expecting("end of authority", end)),
                other => other,
            };
            match parsed {
                Ok(end) => q = end,
                Err(e) => {
                    self.host = None;
                    self.user_info = None;
                    self.port = -1;
                    ex = Some(e);
                    q = p;
                }
            }
        }
        if q < n {
            if reg_chars {
                // A registry-based authority: no host, user info or port.
                return Ok(n);
            }
            if let Some(e) = ex {
                return Err(e);
            }
            return Err(self.fail(
                "Illegal character in authority",
                Some(if server_chars { q } else { qreg }),
            ));
        }
        Ok(n)
    }

    fn parse_server(&mut self, start: usize, n: usize) -> Result<usize, String> {
        let mut p = start;
        if let Some(q) = self.scan_stop(p, n, "/?#", "@")
            && self.at(q, n, b'@')
        {
            self.check_chars(p, q, U_USERINFO, "user info")?;
            self.user_info = Some(self.sub(p, q));
            p = q + 1;
        }
        if self.at(p, n, b'[') {
            p += 1;
            let q = self.scan_stop(p, n, "/?#", "]");
            match q {
                Some(q) if q > p && self.at(q, n, b']') => {
                    let r = self.scan_stop(p, q, "", "%").unwrap_or(q);
                    if r > p && r < q {
                        self.parse_ipv6_reference(p, r)?;
                        if r + 1 == q {
                            return Err(self.fail("scope id expected", None));
                        }
                        self.check_chars(r + 1, q, U_SCOPE_ID, "scope id")?;
                    } else {
                        self.parse_ipv6_reference(p, q)?;
                    }
                    self.host = Some(self.sub(p - 1, q + 1));
                    p = q + 1;
                }
                // `failExpecting(..., q)` with q = -1 when an err character came first.
                Some(q) => return Err(self.expecting("closing bracket for IPv6 address", q)),
                None => return Err(self.fail("Expected closing bracket for IPv6 address", None)),
            }
        } else {
            let h = p;
            let q = self.parse_ipv4_address(p, n);
            p = match q {
                Some(q) if q > p => q,
                _ => self.parse_hostname(p, n)?,
            };
            self.host = Some(self.sub(h, p));
        }
        if self.at(p, n, b':') {
            p += 1;
            let q = self.scan_stop(p, n, "", "/").unwrap_or(n);
            if q > p {
                self.check_chars(p, q, U_DIGIT, "port number")?;
                self.port = self
                    .sub(p, q)
                    .parse::<i32>()
                    .map_err(|_| self.fail("Malformed port number", Some(p)))?;
                p = q;
            }
        }
        if p < n {
            return Err(self.expecting("port number", p));
        }
        Ok(p)
    }

    fn parse_hostname(&self, start: usize, n: usize) -> Result<usize, String> {
        let mut p = start;
        let mut last: Option<usize> = None;
        loop {
            let q = self.scan(p, n, U_ALPHANUM)?;
            if q <= p {
                break;
            }
            last = Some(p);
            p = q;
            let q = self.scan(p, n, uri_or(U_ALPHANUM, U_DASH))?;
            if q > p {
                if self.s[q - 1] == u16::from(b'-') {
                    return Err(self.fail("Illegal character in hostname", Some(q - 1)));
                }
                p = q;
            }
            let q = self.scan_char(p, n, b'.');
            if q <= p {
                break;
            }
            p = q;
            if p >= n {
                break;
            }
        }
        if p < n && !self.at(p, n, b':') {
            return Err(self.fail("Illegal character in hostname", Some(p)));
        }
        let Some(l) = last else {
            return Err(self.expecting("hostname", start));
        };
        if l > start && !uri_match(self.s[l], U_ALPHA) {
            return Err(self.fail("Illegal character in hostname", Some(l)));
        }
        Ok(p)
    }

    /// `scanByte`: up to the digits when they make a value up to 255; digits that overflow an `int` act like
    /// `> 255` (the oracle's JDK 21 answers `Malformed IPv4 address`, no `NumberFormatException`).
    /// `Err(())` only when the scan itself fails.
    fn scan_byte(&self, start: usize, n: usize) -> Result<usize, ()> {
        let q = self.scan(start, n, U_DIGIT).map_err(|_| ())?;
        if q <= start {
            return Ok(q);
        }
        match self.sub(start, q).parse::<i32>() {
            Ok(v) if v > 255 => Ok(start),
            Ok(_) => Ok(q),
            Err(_) => Ok(start),
        }
    }

    /// `scanIPv4Address`: `Ok(None)` for -1, `Err` for `Malformed IPv4 address` (`Err(None)`: a
    /// `NumberFormatException`).
    fn scan_ipv4_address(
        &self,
        start: usize,
        n: usize,
        strict: bool,
    ) -> Result<Option<usize>, Option<String>> {
        let mut p = start;
        let m = self.scan(p, n, uri_or(U_DIGIT, U_DOT)).map_err(Some)?;
        if m <= p || (strict && m != n) {
            return Ok(None);
        }
        let mut q = self.scan_byte(p, m).map_err(|_| None)?;
        if q > p {
            p = q;
            for _ in 0..3 {
                q = self.scan_char(p, m, b'.');
                if q <= p {
                    return Err(Some(self.fail("Malformed IPv4 address", Some(q))));
                }
                p = q;
                q = self.scan_byte(p, m).map_err(|_| None)?;
                if q <= p {
                    return Err(Some(self.fail("Malformed IPv4 address", Some(q))));
                }
                p = q;
            }
            if q >= m {
                return Ok(Some(q));
            }
        }
        Err(Some(self.fail("Malformed IPv4 address", Some(q))))
    }

    fn parse_ipv4_address(&self, start: usize, n: usize) -> Option<usize> {
        let p = self.scan_ipv4_address(start, n, false).ok()??;
        if p > start && p < n && self.s[p] != u16::from(b':') {
            return None;
        }
        Some(p)
    }

    fn take_ipv4_address(&self, start: usize, n: usize, expected: &str) -> Result<usize, String> {
        match self.scan_ipv4_address(start, n, true) {
            Ok(Some(p)) if p > start => Ok(p),
            Ok(_) => Err(self.expecting(expected, start)),
            Err(Some(e)) => Err(e),
            // A `NumberFormatException` escapes `new URI` in Java; treated as a syntax error here.
            Err(None) => Err(self.expecting(expected, start)),
        }
    }

    fn parse_ipv6_reference(&mut self, start: usize, n: usize) -> Result<usize, String> {
        let mut p = start;
        let mut compressed = false;
        match self.scan_hex_seq(p, n)? {
            Some(q) if q > p => {
                p = q;
                if self.at2(p, n, b':', b':') {
                    compressed = true;
                    p = self.scan_hex_post(p + 2, n)?;
                } else if self.at(p, n, b':') {
                    p = self.take_ipv4_address(p + 1, n, "IPv4 address")?;
                    self.ipv6_bytes += 4;
                }
            }
            _ => {
                if self.at2(p, n, b':', b':') {
                    compressed = true;
                    p = self.scan_hex_post(p + 2, n)?;
                }
            }
        }
        if p < n {
            return Err(self.fail("Malformed IPv6 address", Some(start)));
        }
        if self.ipv6_bytes > 16 {
            return Err(self.fail("IPv6 address too long", Some(start)));
        }
        if !compressed && self.ipv6_bytes < 16 {
            return Err(self.fail("IPv6 address too short", Some(start)));
        }
        if compressed && self.ipv6_bytes == 16 {
            return Err(self.fail("Malformed IPv6 address", Some(start)));
        }
        Ok(p)
    }

    fn scan_hex_post(&mut self, start: usize, n: usize) -> Result<usize, String> {
        let mut p = start;
        if p == n {
            return Ok(p);
        }
        match self.scan_hex_seq(p, n)? {
            Some(q) if q > p => {
                p = q;
                if self.at(p, n, b':') {
                    p = self.take_ipv4_address(p + 1, n, "hex digits or IPv4 address")?;
                    self.ipv6_bytes += 4;
                }
            }
            _ => {
                p = self.take_ipv4_address(p, n, "hex digits or IPv4 address")?;
                self.ipv6_bytes += 4;
            }
        }
        Ok(p)
    }

    fn scan_hex_seq(&mut self, start: usize, n: usize) -> Result<Option<usize>, String> {
        let mut p = start;
        let q = self.scan(p, n, U_HEX)?;
        if q <= p || self.at(q, n, b'.') {
            return Ok(None);
        }
        if q > p + 4 {
            return Err(self.fail("IPv6 hexadecimal digit sequence too long", Some(p)));
        }
        self.ipv6_bytes += 2;
        p = q;
        while p < n {
            if !self.at(p, n, b':') || self.at(p + 1, n, b':') {
                break;
            }
            p += 1;
            let q = self.scan(p, n, U_HEX)?;
            if q <= p {
                return Err(self.expecting("digits for an IPv6 address", p));
            }
            if self.at(q, n, b'.') {
                p -= 1;
                break;
            }
            if q > p + 4 {
                return Err(self.fail("IPv6 hexadecimal digit sequence too long", Some(p)));
            }
            self.ipv6_bytes += 2;
            p = q;
        }
        Ok(Some(p))
    }
}

/// `URI.decode` (as `getFragment()` applies it): runs of `%XX` decoded as UTF-8, malformed input replaced.
pub fn decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let mut out = String::new();
    let mut bytes: Vec<u8> = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            let hi = chars.next().and_then(|h| h.to_digit(16));
            let lo = chars.next().and_then(|l| l.to_digit(16));
            if let (Some(hi), Some(lo)) = (hi, lo) {
                bytes.push((hi * 16 + lo) as u8);
            }
            if chars.peek() != Some(&'%') {
                out.push_str(&String::from_utf8_lossy(&bytes));
                bytes.clear();
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The zero of each BMP Unicode decimal-digit block (`Character.digit(char, 10)` and `Character.isDigit(char)` as
/// Java 21 has them).
const BMP_DIGIT_ZEROS: [u16; 37] = [
    0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66,
    0xDE6, 0xE50, 0xED0, 0xF20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80, 0x1A90,
    0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0, 0xFF10,
];

/// `Character.digit(char, 10)`.
pub(crate) fn java_digit(c: u16) -> Option<u32> {
    BMP_DIGIT_ZEROS
        .iter()
        .find(|z| (**z..**z + 10).contains(&c))
        .map(|z| u32::from(c - z))
}

/// `Integer.parseInt(s, 10)`, failing with `NumberFormatException.forCharSequence`'s message.
fn java_parse_int(s: &[u16]) -> Result<i32, String> {
    let fail = |i: usize| {
        Err(format!(
            "Error at index {i} in: \"{}\"",
            String::from_utf16_lossy(s)
        ))
    };
    if s.is_empty() {
        return Err(String::new());
    }
    let mut i = 0;
    let mut negative = false;
    if s[0] < u16::from(b'0') {
        if s[0] == u16::from(b'-') {
            negative = true;
        } else if s[0] != u16::from(b'+') {
            return fail(0);
        }
        i = 1;
        if s.len() == 1 {
            return fail(1);
        }
    }
    let limit: i64 = if negative {
        i64::from(i32::MIN)
    } else {
        -i64::from(i32::MAX)
    };
    let mut result: i64 = 0;
    while i < s.len() {
        let Some(d) = java_digit(s[i]) else {
            return fail(i);
        };
        result = result * 10 - i64::from(d);
        if result < limit {
            return fail(i);
        }
        i += 1;
    }
    Ok(if negative {
        result as i32
    } else {
        (-result) as i32
    })
}

/// `Integer.parseInt(s)`: `None` for a `NumberFormatException`.
pub fn parse_int(s: &str) -> Option<i32> {
    java_parse_int(&s.encode_utf16().collect::<Vec<u16>>()).ok()
}

/// A `java.net.URL` that `new URL(spec)` made: `getProtocol()` and `getHost()`.
#[derive(Debug, PartialEq, Eq)]
pub struct JavaUrl {
    pub protocol: String,
    /// `getHost()`: empty without an authority (and for `mailto` and `jar`), an IPv6 literal with its brackets.
    pub host: String,
}

/// `new URL(spec)` with the JDK 21 built-in handlers (`http`, `https`, `ftp`, `file`, `jar`, `mailto`, `jrt`, `jmod`);
/// the error is the `MalformedURLException` message.
pub fn parse_url(spec: &str) -> Result<JavaUrl, String> {
    url_utf16(&spec.encode_utf16().collect::<Vec<u16>>())
}

/// `new URL(spec)`: the `MalformedURLException` message, `None` when the URL is made.
pub fn url_problem(spec: &str) -> Option<String> {
    parse_url(spec).err()
}

/// `getProtocol()` and `getHost()` of a URL [`url_problem`] accepted; both empty for one it did not.
pub fn url_protocol_host(spec: &str) -> (String, String) {
    parse_url(spec)
        .map(|u| (u.protocol, u.host))
        .unwrap_or_default()
}

/// `URI.toURL()` for a URI that parsed (`URL.of(uri, null)`): the `MalformedURLException` / `IllegalArgumentException`
/// message, `None` when the URL is made.
pub fn to_url_problem(input: &str, uri: &JavaUri) -> Option<String> {
    if uri.scheme.is_none() {
        return Some("URI is not absolute".into());
    }
    url_problem(input)
}

fn u16_find(s: &[u16], from: usize, to: usize, c: u8) -> Option<usize> {
    s.get(from..to)?
        .iter()
        .position(|x| *x == u16::from(c))
        .map(|i| from + i)
}

/// `Character.isWhitespace` for a UTF-16 unit.
fn java_whitespace(c: u16) -> bool {
    matches!(c, 0x09..=0x0D | 0x1C..=0x20 | 0x1680 | 0x2000..=0x2006 | 0x2008..=0x200A | 0x2028 | 0x2029 | 0x205F | 0x3000)
}

/// `URL(URL context, String spec, URLStreamHandler handler)` without a context.
fn url_utf16(spec: &[u16]) -> Result<JavaUrl, String> {
    let original = String::from_utf16_lossy(spec);
    let mut limit = spec.len();
    while limit > 0 && spec[limit - 1] <= 0x20 {
        limit -= 1;
    }
    let mut start = 0;
    while start < limit && spec[start] <= 0x20 {
        start += 1;
    }
    let lower = |a: usize, b: usize| String::from_utf16_lossy(&spec[a..b]).to_lowercase();
    if start + 4 <= spec.len() && lower(start, start + 4) == "url:" {
        start += 4;
    }
    let mut protocol = None;
    if spec.get(start) != Some(&u16::from(b'#')) {
        let mut i = start;
        while i < limit && spec[i] != u16::from(b'/') {
            if spec[i] == u16::from(b':') {
                let candidate = lower(start, i);
                let mut chars = candidate.chars();
                let valid = chars.next().is_some_and(char::is_alphabetic)
                    && chars.all(|c| c.is_alphanumeric() || matches!(c, '.' | '+' | '-'));
                if valid {
                    protocol = Some(candidate);
                    start = i + 1;
                }
                break;
            }
            i += 1;
        }
    }
    let Some(protocol) = protocol else {
        return Err(format!("no protocol: {original}"));
    };
    if ![
        "http", "https", "ftp", "file", "jar", "mailto", "jrt", "jmod",
    ]
    .contains(&protocol.as_str())
    {
        return Err(format!("unknown protocol: {protocol}"));
    }
    if let Some(i) = u16_find(spec, start, spec.len(), b'#') {
        limit = i;
    }
    let host = match protocol.as_str() {
        // `sun.net.www.protocol.mailto.Handler`: a non-blank address, no host.
        "mailto" => {
            if spec
                .get(start..limit)
                .unwrap_or(&[])
                .iter()
                .all(|c| java_whitespace(*c))
            {
                return Err("No email address".into());
            }
            String::new()
        }
        "jar" => {
            // `JarHandler.parseAbsoluteSpec`: the last `!/`, then the inner URL.
            let body = spec.get(start..limit).unwrap_or(&[]);
            let body_text = String::from_utf16_lossy(body);
            let bang = (0..body.len().saturating_sub(1))
                .rev()
                .find(|i| body[*i] == u16::from(b'!') && body[*i + 1] == u16::from(b'/'));
            let Some(bang) = bang else {
                return Err("no !/ in spec".into());
            };
            let inner = &body[..bang];
            if String::from_utf16_lossy(inner)
                .to_lowercase()
                .starts_with("jar:")
            {
                return Err("Nested JAR URLs are not supported".into());
            }
            if let Err(m) = url_utf16(inner) {
                return Err(format!(
                    "invalid url: {body_text} (java.net.MalformedURLException: {m})"
                ));
            }
            String::new()
        }
        _ => stream_handler_host(spec, start, limit)?,
    };
    Ok(JavaUrl { protocol, host })
}

/// `URLStreamHandler.parseURL` (authority, host and port; the path cannot fail), then `setURL`'s checks of the host,
/// user info and authority (`IPAddressUtil`, early parsing, the JDK 21 default). The result is `getHost()`.
fn stream_handler_host(spec: &[u16], start: usize, limit: usize) -> Result<String, String> {
    let mut limit = limit;
    if start < limit
        && let Some(q) = u16_find(spec, 0, spec.len(), b'?').filter(|q| *q < limit)
    {
        limit = q;
    }
    let slash = u16::from(b'/');
    let unc = start + 4 <= limit && spec[start..start + 4].iter().all(|c| *c == slash);
    if unc || start + 2 > limit || spec[start] != slash || spec[start + 1] != slash {
        return Ok(String::new());
    }
    let from = start + 2;
    let end = u16_find(spec, from, limit, b'/').unwrap_or(limit);
    let authority = &spec[from..end];
    let text = |s: &[u16]| String::from_utf16_lossy(s);
    let at = u16::from(b'@');
    let (user_info, host): (Option<&[u16]>, Option<&[u16]>) =
        match authority.iter().position(|c| *c == at) {
            Some(i) if authority.iter().rposition(|c| *c == at) != Some(i) => (None, None),
            Some(i) => (Some(&authority[..i]), Some(&authority[i + 1..])),
            None => (None, Some(authority)),
        };
    let mut port = -1;
    let host: &[u16] = match host {
        None => &[],
        Some(host) if host.first() == Some(&u16::from(b'[')) => {
            let close = host
                .iter()
                .position(|c| *c == u16::from(b']'))
                .filter(|i| *i > 2);
            let Some(close) = close else {
                return Err(format!("Invalid authority field: {}", text(authority)));
            };
            if !ipv6_literal(&host[1..close]) {
                return Err(format!("Invalid host: {}", text(&host[..=close])));
            }
            match host.get(close + 1) {
                None => {}
                Some(c) if *c == u16::from(b':') => {
                    if host.len() > close + 2 {
                        port = java_parse_int(&host[close + 2..])?;
                    }
                }
                Some(_) => return Err(format!("Invalid authority field: {}", text(authority))),
            }
            &host[..=close]
        }
        Some(host) => match host.iter().position(|c| *c == u16::from(b':')) {
            Some(colon) => {
                if host.len() > colon + 1 {
                    port = java_parse_int(&host[colon + 1..])?;
                }
                &host[..colon]
            }
            None => host,
        },
    };
    if port < -1 {
        return Err(format!("Invalid port number :{port}"));
    }
    check_host(host)?;
    if let Some(u) = user_info
        && let Some(i) = mask_scan(u, USERINFO_MASK, false)
    {
        return Err(format!(
            "Illegal character found in user-info: {}",
            describe_char(u[i])
        ));
    }
    if let Some(i) = mask_scan(authority, AUTH_MASK, false) {
        return Err(format!(
            "Illegal character found in authority: {}",
            describe_char(authority[i])
        ));
    }
    Ok(text(host))
}

// `sun.net.util.IPAddressUtil` masks (low, high) as JDK 21 has them with early URL parsing (the default).
const IPA_EXCLUDE: (u64, u64) = (0x8400_8008_ffff_ffff, 0x8000_0000_3800_0001);
const IPA_NON_PRINTABLE: (u64, u64) = (0xffff_ffff, 0x8000_0000_0000_0000);
const IPA_HOSTNAME: (u64, u64) = (
    IPA_NON_PRINTABLE.0 | 0x8000_0000_0000 | 0x5000_0005_0000_0000,
    IPA_NON_PRINTABLE.1 | 0x3800_0001_7800_0000,
);
const USERINFO_MASK: (u64, u64) = (IPA_EXCLUDE.0 & !0x400_0000_0000_0000, IPA_EXCLUDE.1);
const AUTH_MASK: (u64, u64) = (
    IPA_EXCLUDE.0 & !0x400_0000_0000_0000,
    IPA_EXCLUDE.1 & !0x2800_0001,
);
const SCOPE_MASK: (u64, u64) = (
    IPA_NON_PRINTABLE.0 | 0x8000_0000_0000 | 0x8_0000_0000 | 0x8000_0000_0000_0000,
    IPA_NON_PRINTABLE.1 | 0x2800_0000 | 0x1000_0000,
);
/// `IPAddressUtil.OTHERS`: non-ASCII look-alikes of URL delimiters, refused in a host.
const IPA_OTHERS: [u16; 17] = [
    8263, 8264, 8265, 8448, 8449, 8453, 8454, 10868, 65109, 65110, 65119, 65131, 65283, 65295,
    65306, 65311, 65312,
];

/// `IPAddressUtil.scan(s, lowMask, highMask[, OTHERS])`: the index of the first character in the mask.
fn mask_scan(s: &[u16], (lo, hi): (u64, u64), others: bool) -> Option<usize> {
    s.iter().position(|&c| match c {
        0..=63 => lo & (1 << c) != 0,
        64..=127 => hi & (1 << (c - 64)) != 0,
        _ => others && IPA_OTHERS.contains(&c),
    })
}

/// `IPAddressUtil.describeChar`.
fn describe_char(c: u16) -> String {
    match c {
        0x0A => "LF".into(),
        0x0D => "CR".into(),
        0..=31 | 127 => format!("control char (code={c})"),
        _ => format!("'{}'", String::from_utf16_lossy(&[c])),
    }
}

/// `IPAddressUtil.checkHost`.
fn check_host(host: &[u16]) -> Result<(), String> {
    if host.len() >= 2 && host[0] == u16::from(b'[') && host[host.len() - 1] == u16::from(b']') {
        let inner = &host[1..host.len() - 1];
        if !ipv6_literal(inner) {
            return Err("Unrecognized IPv6 address format".into());
        }
        if let Some(pc) = inner.iter().position(|c| *c == u16::from(b'%')) {
            let scope = &inner[pc..];
            if let Some(i) = mask_scan(scope, SCOPE_MASK, false) {
                return Err(format!(
                    "Illegal character found in IPv6 scoped address: {}",
                    describe_char(scope[i])
                ));
            }
        }
        return Ok(());
    }
    let mask = (
        IPA_EXCLUDE.0 | IPA_HOSTNAME.0,
        IPA_EXCLUDE.1 | IPA_HOSTNAME.1,
    );
    match mask_scan(host, mask, true) {
        Some(i) => Err(format!(
            "Illegal character found in host: {}",
            describe_char(host[i])
        )),
        None => Ok(()),
    }
}

/// `IPAddressUtil.digit(ch, 16)` without ambiguous literals: ASCII hex digits only.
fn ascii_hex(c: u16) -> Option<u32> {
    char::from_u32(u32::from(c)).and_then(|c| if c.is_ascii() { c.to_digit(16) } else { None })
}

/// `IPAddressUtil.textToNumericFormatV4(src) != null`.
fn ipv4_literal(src: &[u16]) -> bool {
    if src.is_empty() || src.len() > 15 {
        return false;
    }
    let (mut value, mut byte, mut new_octet) = (0i64, 0u32, true);
    for &c in src {
        if c == u16::from(b'.') {
            if new_octet || value > 0xff || byte == 3 {
                return false;
            }
            byte += 1;
            value = 0;
            new_octet = true;
        } else {
            let Some(d) = (u16::from(b'0')..=u16::from(b'9'))
                .contains(&c)
                .then(|| i64::from(c - u16::from(b'0')))
            else {
                return false;
            };
            value = value * 10 + d;
            new_octet = false;
        }
    }
    !new_octet && value < (1i64 << ((4 - byte) * 8))
}

/// `IPAddressUtil.isIPv6LiteralAddress` (`textToNumericFormatV6(src) != null`).
fn ipv6_literal(src: &[u16]) -> bool {
    const SIZE: usize = 16;
    if src.len() < 2 {
        return false;
    }
    let colon = u16::from(b':');
    let pc = src.iter().position(|c| *c == u16::from(b'%'));
    if pc == Some(src.len() - 1) {
        return false;
    }
    let len = pc.unwrap_or(src.len());
    let mut colonp: Option<usize> = None;
    let (mut i, mut j) = (0usize, 0usize);
    if src[i] == colon {
        i += 1;
        if src[i] != colon {
            return false;
        }
    }
    let mut curtok = i;
    let mut saw_xdigit = false;
    let mut val: u32 = 0;
    while i < len {
        let ch = src[i];
        i += 1;
        if let Some(d) = ascii_hex(ch) {
            val = (val << 4) | d;
            if val > 0xffff {
                return false;
            }
            saw_xdigit = true;
            continue;
        }
        if ch == colon {
            curtok = i;
            if !saw_xdigit {
                if colonp.is_some() {
                    return false;
                }
                colonp = Some(j);
                continue;
            } else if i == len {
                return false;
            }
            if j + 2 > SIZE {
                return false;
            }
            j += 2;
            saw_xdigit = false;
            val = 0;
            continue;
        }
        if ch == u16::from(b'.') && j + 4 <= SIZE {
            let ia4 = &src[curtok..len];
            if ia4.iter().filter(|c| **c == u16::from(b'.')).count() != 3 || !ipv4_literal(ia4) {
                return false;
            }
            j += 4;
            saw_xdigit = false;
            break;
        }
        return false;
    }
    if saw_xdigit {
        if j + 2 > SIZE {
            return false;
        }
        j += 2;
    }
    if colonp.is_some() {
        if j == SIZE {
            return false;
        }
        j = SIZE;
    }
    j == SIZE
}

/// Answers of `new URI(s)` (`getFragment()`, `getHost()`, `getPort()`, `getRawPath()`, `getRawUserInfo()`,
/// `getRawQuery()`), `toURL()` and `new URL(s)` from the Java 21 runtime of the oracle image
/// (`quay.io/keycloak/keycloak:26.5.3`), recorded 2026-10-04 (dispatch items 012-2, 106 and 108).
#[cfg(test)]
mod tests {
    use super::*;

    /// `new URI(s).getHost()` (`ERR`: a `URISyntaxException`), recorded from the oracle image's Java 21 runtime
    /// 2026-10-04 (dispatch item 106).
    const HOSTS: &[(&str, &str)] = &[
        (
            "https://sector.example.com/redirects.json",
            "sector.example.com",
        ),
        ("sector.example.com/x", "null"),
        ("https://under_score.example/x", "null"),
        ("https://a.example:8443/cb", "a.example"),
        ("http://root.example/cb", "root.example"),
        ("https://h/p", "h"),
        ("urn:x", "null"),
        ("https://h/a b", "ERR"),
        ("//h/p", "h"),
        ("//h:x/", "null"),
        ("//h:/", "h"),
        ("http://user@Host.example:8443/x", "Host.example"),
        ("http://a:b@h:1/p?q#f", "h"),
        ("http://a@b@c/", "null"),
        ("http://[::1]/", "[::1]"),
        ("http://[::1]:80/", "[::1]"),
        ("http://[fe80::1%eth0]/", "[fe80::1%eth0]"),
        ("http://[::1.2.3.04]/", "[::1.2.3.04]"),
        ("http://1.2.3.4/", "1.2.3.4"),
        ("http://1.2.3.256/", "null"),
        ("http://1.2.3/", "null"),
        ("http://1.2.3.4.5/", "null"),
        ("http://1.2.3.4x/", "null"),
        ("http://01.2.3.4/", "01.2.3.4"),
        ("http://0x7f.1/", "null"),
        ("http://a.1b/", "null"),
        ("http://a.b1/", "a.b1"),
        ("http://host./", "host."),
        ("http://.host/", "null"),
        ("http://a..b/", "null"),
        ("http://host-/", "null"),
        ("http://-host/", "null"),
        ("http://ho_st/", "null"),
        ("http://a%41b/", "null"),
        ("http://;/", "null"),
        ("http://$/", "null"),
        ("http://a,b/", "null"),
        ("http://hé/", "null"),
        ("http://h:x/", "null"),
        ("http://h:-1/", "null"),
        ("http://h:99999999999/", "null"),
        ("http://h:80:80/", "null"),
        ("http://[::1]x/", "ERR"),
        ("http:///path", "null"),
        ("http:foo", "null"),
        ("mailto:a@b.c", "null"),
        ("x://h?q", "h"),
        ("x://h#f", "h"),
        ("x://h.:0", "h."),
        ("//1.2.3.4:80", "1.2.3.4"),
        ("///p", "null"),
        ("", "null"),
        ("https://localhost:8443/", "localhost"),
        ("http://127.0.0.1/", "127.0.0.1"),
        ("https://EXAMPLE.com/", "EXAMPLE.com"),
    ];

    /// Whether `new URI(target)` parses a request target Netty decoded as ISO-8859-1 (`VertxHttpRecorder.uriValid`),
    /// recorded from the oracle image's Java 21 runtime 2026-10-04 (dispatch item 106).
    const REQUEST_TARGETS: &[(&[u8], bool)] = &[
        (b"/", true),
        (b"*", true),
        (b"/realms/master", true),
        (b"/a b", false),
        (b"/a%20b", true),
        (b"/%zz", false),
        (b"/%", false),
        (b"/a?b=%zz", false),
        (b"/a?q=[x]", true),
        (b"/[x]", false),
        (b"/a|b", false),
        (b"/a\\b", false),
        (b"/a{b}", false),
        (b"/a^b", false),
        (b"/a`b", false),
        (b"/a\"b", false),
        (b"/a<b>", false),
        (b"/#f", true),
        (b"/a#b#c", false),
        (b"/\x7f", false),
        (b"/\x80", false),
        (b"/\x9f", false),
        (b"/\xa0", false),
        (b"/\xa1", true),
        (b"/\xe9", true),
        (b"/\xff", true),
        (b"/?\xe9", true),
        (b"/a;b", true),
        (b"//", false),
        (b"//h/p", true),
        (b"//[::1]/p", true),
        (b"//[::1.2.3.04]/", true),
        (b"//[::1.2.3.256]/", false),
        (b"//[fe80::1%eth0]/", true),
        (b"//[fe80::1%]/", false),
        (b"//[x]/", false),
        (b"//h%zz/", false),
        (b"//a%41/", true),
        (b"http://h/p", true),
        (b"http://h:80/p?q", true),
        (b"http://[::1]:x/", false),
        (b"http:", false),
        (b"http://", false),
        (b"ht tp://h/", false),
        (b"1h://h/", false),
        (b"h:p", true),
        (b":p", false),
        (b"x:/\xe9", true),
        (b"/a\x09b", false),
        (b"/\x00", false),
    ];

    /// `new URI(s)`: `getPort() | getRawPath() | getRawUserInfo() | getRawQuery()` (`ERR`: a `URISyntaxException`),
    /// recorded from the oracle image's Java 21 runtime 2026-10-04 (dispatch item 108).
    const PARTS: &[(&str, &str)] = &[
        ("https://kc.example:8443/auth", "8443 | /auth | null | null"),
        ("https://kc.example/auth/", "-1 | /auth/ | null | null"),
        ("http://kc.example", "-1 |  | null | null"),
        ("http://kc.example:", "-1 |  | null | null"),
        ("http://kc.example:/x", "-1 | /x | null | null"),
        ("http://kc.example:0", "0 |  | null | null"),
        ("http://kc.example:65536/", "65536 | / | null | null"),
        (
            "http://kc.example:2147483647/",
            "2147483647 | / | null | null",
        ),
        ("http://kc.example:2147483648/", "-1 | / | null | null"),
        ("http://kc.example:08/", "8 | / | null | null"),
        ("http://kc_x:8080/auth", "-1 | /auth | null | null"),
        ("http://kc_x:+1", "-1 |  | null | null"),
        ("http://u@h:1/p", "1 | /p | u | null"),
        ("http://a:b@h/p?q#f", "-1 | /p | a:b | q"),
        ("http://%41@h/", "-1 | / | %41 | null"),
        ("http://a@b@c/p", "-1 | /p | null | null"),
        ("http://u@h_x/p", "-1 | /p | null | null"),
        ("http://[::1]:80/p", "80 | /p | null | null"),
        ("http://[::1]:/p", "-1 | /p | null | null"),
        ("http://[::1]x/", "ERR"),
        ("http://h:x/", "-1 | / | null | null"),
        ("http://h:80:80/", "-1 | / | null | null"),
        ("http:///auth", "-1 | /auth | null | null"),
        ("http:/auth", "-1 | /auth | null | null"),
        ("http:foo", "-1 | null | null | null"),
        ("mailto:a@b.c", "-1 | null | null | null"),
        ("urn:isbn:1?x", "-1 | null | null | null"),
        ("//h:5/p", "5 | /p | null | null"),
        ("/p?q", "-1 | /p | null | q"),
        ("?q", "-1 |  | null | q"),
        ("p", "-1 | p | null | null"),
        ("http://h?q=1", "-1 |  | null | q=1"),
        ("http://h?", "-1 |  | null | "),
        ("http://h/?#", "-1 | / | null | "),
        ("http://h/a%20b?c%20d", "-1 | /a%20b | null | c%20d"),
        ("http://u%20r@h/", "-1 | / | u%20r | null"),
        ("x://h:5?q#f", "5 |  | null | q"),
        ("http://1.2.3.4:5/", "5 | / | null | null"),
        ("http://1.2.3.256:5/", "-1 | / | null | null"),
        ("http://[fe80::1%eth0]:8/", "8 | / | null | null"),
        ("//", "ERR"),
    ];

    /// `new URL(s)`: `getProtocol() getHost()`, or `MAL` and the `MalformedURLException` message, recorded from the
    /// oracle image's Java 21 runtime 2026-10-04 (dispatch item 108).
    const URLS: &[(&str, &str)] = &[
        (
            "https://user@Host.example:8443/x?y",
            "OK https Host.example",
        ),
        ("http://[::1]:80/", "OK http [::1]"),
        ("foo://x", "MAL unknown protocol: foo"),
        ("no-scheme", "MAL no protocol: no-scheme"),
        ("mailto://h/x", "OK mailto "),
        ("mailto:", "MAL No email address"),
        ("mailto:#x", "MAL No email address"),
        ("mailto: ", "MAL No email address"),
        ("http://a b/", "MAL Illegal character found in host: ' '"),
        (
            "http://h\t/",
            "MAL Illegal character found in host: control char (code=9)",
        ),
        ("http://h:80:80/", "MAL Error at index 2 in: \"80:80\""),
        ("http://h:-2/", "MAL Invalid port number :-2"),
        ("http://[00001::]/", "OK http [00001::]"),
        ("http://[::1%eth0]/", "OK http [::1%eth0]"),
        ("http://[fe80::1%25eth0]/", "OK http [fe80::1%25eth0]"),
        ("http://[v1.x]/", "MAL Invalid host: [v1.x]"),
        ("http://[::1]x/", "MAL Invalid authority field: [::1]x"),
        ("http://a@b@c/", "OK http "),
        (
            "http://u[@h/",
            "MAL Illegal character found in user-info: '['",
        ),
        ("http://h]/", "MAL Illegal character found in host: ']'"),
        ("http://h|x/", "MAL Illegal character found in host: '|'"),
        ("http://h\\x/", "MAL Illegal character found in host: '\\'"),
        ("////h/p", "MAL no protocol: ////h/p"),
        ("http://h?x@y/z", "OK http h"),
        ("url:http://h/", "OK http h"),
        ("HTTP://H/", "OK http H"),
        ("jar:http://x/a.jar!/b", "OK jar "),
        ("file://h:x/", "MAL Error at index 0 in: \"x\""),
    ];

    const URIS: &[(&str, &str)] = &[
        ("http://example.com", "OK http null "),
        ("https://example.com/a?b=c#frag", "OK https frag "),
        ("ftp://x", "OK ftp null "),
        ("HTTP://x", "OK HTTP null "),
        ("http:foo", "OK http null "),
        ("http:", "Expected scheme-specific part at index 5: http:"),
        ("http://", "Expected authority at index 7: http://"),
        ("http:///path", "OK http null "),
        ("//host/path", "OK null null URI is not absolute"),
        ("relative/path", "OK null null URI is not absolute"),
        ("/abs", "OK null null URI is not absolute"),
        ("#frag", "OK null frag URI is not absolute"),
        ("?q", "OK null null URI is not absolute"),
        (":foo", "Expected scheme name at index 0: :foo"),
        (
            "1http://x",
            "Illegal character in scheme name at index 0: 1http://x",
        ),
        (
            "ht tp://x",
            "Illegal character in scheme name at index 2: ht tp://x",
        ),
        (
            "h_t://x",
            "Illegal character in scheme name at index 1: h_t://x",
        ),
        ("a+b-c.d://x", "OK a+b-c.d null unknown protocol: a+b-c.d"),
        (
            "http://a b",
            "Illegal character in authority at index 8: http://a b",
        ),
        ("http://host:80/", "OK http null "),
        ("http://host:/", "OK http null "),
        (
            "http://host:abc/",
            "OK http null Error at index 0 in: \"abc\"",
        ),
        (
            "http://host:99999999999/",
            "OK http null Error at index 9 in: \"99999999999\"",
        ),
        ("http://user@host", "OK http null "),
        (
            "http://us er@host",
            "Illegal character in authority at index 9: http://us er@host",
        ),
        ("http://[::1]/", "OK http null "),
        (
            "http://[::1",
            "Expected closing bracket for IPv6 address at index 11: http://[::1",
        ),
        (
            "http://[::1]x/",
            "Expected port number at index 12: http://[::1]x/",
        ),
        ("http://[1:2:3:4:5:6:7:8]/", "OK http null "),
        (
            "http://[1:2:3:4:5:6:7]/",
            "IPv6 address too short at index 8: http://[1:2:3:4:5:6:7]/",
        ),
        (
            "http://[1:2:3:4:5:6:7:8:9]/",
            "IPv6 address too long at index 8: http://[1:2:3:4:5:6:7:8:9]/",
        ),
        ("http://[::1.2.3.4]/", "OK http null "),
        (
            "http://[::ffff:1.2.3]/",
            "Malformed IPv4 address at index 20: http://[::ffff:1.2.3]/",
        ),
        (
            "http://[12345::1]/",
            "IPv6 hexadecimal digit sequence too long at index 8: http://[12345::1]/",
        ),
        ("http://[fe80::1%eth0]/", "OK http null "),
        (
            "http://[fe80::1%]/",
            "scope id expected: http://[fe80::1%]/",
        ),
        (
            "http://[]/",
            "Expected closing bracket for IPv6 address at index 8: http://[]/",
        ),
        (
            "http://[::1:]/",
            "Expected digits for an IPv6 address at index 12: http://[::1:]/",
        ),
        ("http://1.2.3.4/", "OK http null "),
        ("http://1.2.3.256/", "OK http null "),
        ("http://1.2.3/", "OK http null "),
        ("http://host-/", "OK http null "),
        ("http://-host/", "OK http null "),
        ("http://ho_st/", "OK http null "),
        ("http://a.1b/", "OK http null "),
        ("http://a.b1/", "OK http null "),
        ("http://host./", "OK http null "),
        ("http://.host/", "OK http null "),
        ("http://a..b/", "OK http null "),
        ("http://a%41b/", "OK http null "),
        ("http://%41/", "OK http null "),
        (
            "http://a%4/",
            "Malformed escape pair at index 8: http://a%4/",
        ),
        (
            "http://h/%zz",
            "Malformed escape pair at index 9: http://h/%zz",
        ),
        (
            "http://h/a%2",
            "Malformed escape pair at index 10: http://h/a%2",
        ),
        ("http://h/ü", "OK http null "),
        (
            "http://h/",
            "Illegal character in path at index 9: http://h/",
        ),
        (
            "http://h/ ",
            "Illegal character in path at index 9: http://h/ ",
        ),
        (
            "http://h/ ",
            "Illegal character in path at index 9: http://h/ ",
        ),
        ("http://h/😀", "OK http null "),
        (
            "http://h/a b",
            "Illegal character in path at index 10: http://h/a b",
        ),
        (
            "http://h/[x]",
            "Illegal character in path at index 9: http://h/[x]",
        ),
        ("http://h/?q=[x]", "OK http null "),
        (
            "http://h/#a#b",
            "Illegal character in fragment at index 11: http://h/#a#b",
        ),
        (
            "http://h/#a b",
            "Illegal character in fragment at index 11: http://h/#a b",
        ),
        ("http://h/#%41%C3%A9", "OK http Aé "),
        ("http://h/#%ff", "OK http � "),
        (
            "http://h/\\",
            "Illegal character in path at index 9: http://h/\\",
        ),
        (
            "http://h/|",
            "Illegal character in path at index 9: http://h/|",
        ),
        (
            "http://h/{}",
            "Illegal character in path at index 9: http://h/{}",
        ),
        (
            "http://h/`",
            "Illegal character in path at index 9: http://h/`",
        ),
        (
            "http://h/^",
            "Illegal character in path at index 9: http://h/^",
        ),
        (
            "http://h/\"",
            "Illegal character in path at index 9: http://h/\"",
        ),
        (
            "http://h/<>",
            "Illegal character in path at index 9: http://h/<>",
        ),
        (
            "http://h:80:80/",
            "OK http null Error at index 2 in: \"80:80\"",
        ),
        ("http://a@b@c/", "OK http null "),
        ("http://;/", "OK http null "),
        ("http://$/", "OK http null "),
        ("http://a,b/", "OK http null "),
        ("mailto:a@b.c", "OK mailto null "),
        (
            "mailto:",
            "Expected scheme-specific part at index 7: mailto:",
        ),
        ("urn:isbn:123", "OK urn null unknown protocol: urn"),
        ("file:///etc/passwd", "OK file null "),
        ("file:/x", "OK file null "),
        ("jar:http://x/a.jar!/b", "OK jar null "),
        ("jar:http://x/a.jar", "OK jar null no !/ in spec"),
        ("foo://x", "OK foo null unknown protocol: foo"),
        (
            "javascript:alert(1)",
            "OK javascript null unknown protocol: javascript",
        ),
        ("data:text/plain,hi", "OK data null unknown protocol: data"),
        (
            "http://h/\t",
            "Illegal character in path at index 9: http://h/\t",
        ),
        (
            "http://h/\n",
            "Illegal character in path at index 9: http://h/\n",
        ),
        ("x:#f", "Expected scheme-specific part at index 2: x:#f"),
        (
            "http://[v1.x]/",
            "Malformed IPv6 address at index 8: http://[v1.x]/",
        ),
        ("http://[::1]:80/", "OK http null "),
        (
            "http://[::1]:x/",
            "Illegal character in port number at index 13: http://[::1]:x/",
        ),
        ("http://h:080/", "OK http null "),
        (
            "http://h:2147483648/",
            "OK http null Error at index 9 in: \"2147483648\"",
        ),
        ("http://h:-1/", "OK http null "),
        ("http://0x7f.1/", "OK http null "),
        ("http://1.2.3.4.5/", "OK http null "),
        ("http://1.2.3.4:80/", "OK http null "),
        ("http://1.2.3.4x/", "OK http null "),
        ("http://a:b@h:1/p?q#f", "OK http f "),
        ("http:/path", "OK http null "),
        ("http:?q", "OK http null "),
        (
            "http:#f",
            "Expected scheme-specific part at index 5: http:#f",
        ),
        ("s://h:1", "OK s null unknown protocol: s"),
        ("http://h?#", "OK http  "),
        ("http://h#", "OK http  "),
        ("http://h?", "OK http null "),
        ("FOO://x", "OK FOO null unknown protocol: foo"),
        ("http://h:-1/", "OK http null "),
        ("http://h:-2/", "OK http null Invalid port number :-2"),
        ("http://h:+5/", "OK http null "),
        ("http://h:-/", "OK http null Error at index 1 in: \"-\""),
        ("http://h:1a/", "OK http null Error at index 1 in: \"1a\""),
        ("http://a@b:x@c/", "OK http null "),
        ("http://[::1]:/", "OK http null "),
        ("https://h:7/", "OK https null "),
        ("ftp://h:x/", "OK ftp null Error at index 0 in: \"x\""),
        ("file://h:x/", "OK file null Error at index 0 in: \"x\""),
        ("mailto:x#y", "OK mailto y "),
        ("http://h:2147483647/", "OK http null "),
        (
            "http://h:2147483648/",
            "OK http null Error at index 9 in: \"2147483648\"",
        ),
        (
            "http://h:-2147483648/",
            "OK http null Invalid port number :-2147483648",
        ),
        (
            "http://h:-2147483649/",
            "OK http null Error at index 10 in: \"-2147483649\"",
        ),
        ("http://a:b:c/", "OK http null Error at index 0 in: \"b:c\""),
    ];

    #[test]
    fn uris_parse_and_convert_as_java_net_uri_does() {
        for (input, expected) in URIS {
            let got = match parse(input) {
                Err(message) => message,
                Ok(uri) => format!(
                    "OK {} {} {}",
                    uri.scheme.as_deref().unwrap_or("null"),
                    uri.fragment.as_deref().map_or("null".into(), decode),
                    to_url_problem(input, &uri).unwrap_or_default()
                ),
            };
            assert_eq!(&got, expected, "{input:?}");
        }
    }

    #[test]
    fn hosts_are_java_net_uri_get_host() {
        for (input, expected) in HOSTS {
            let got = match parse(input) {
                Err(_) => "ERR".to_owned(),
                Ok(uri) => uri.host.unwrap_or_else(|| "null".into()),
            };
            assert_eq!(&got, expected, "{input:?}");
        }
    }

    #[test]
    fn ports_paths_user_info_and_queries_are_java_net_uri_getters() {
        let n = |o: &Option<String>| o.clone().unwrap_or_else(|| "null".into());
        for (input, expected) in PARTS {
            let got = match parse(input) {
                Err(_) => "ERR".to_owned(),
                Ok(uri) => format!(
                    "{} | {} | {} | {}",
                    uri.port,
                    n(&uri.path),
                    n(&uri.user_info),
                    n(&uri.query)
                ),
            };
            assert_eq!(&got, expected, "{input:?}");
        }
        let uri = parse("http://u%20r@h/a%20b?c%20d#e%20f").unwrap();
        assert_eq!(uri.get_user_info().as_deref(), Some("u r"));
        assert_eq!(uri.get_path().as_deref(), Some("/a b"));
        assert_eq!(uri.get_query().as_deref(), Some("c d"));
        assert_eq!(uri.get_fragment().as_deref(), Some("e f"));
    }

    #[test]
    fn urls_are_java_net_url() {
        for (input, expected) in URLS {
            let got = match parse_url(input) {
                Ok(u) => format!("OK {} {}", u.protocol, u.host),
                Err(m) => format!("MAL {m}"),
            };
            assert_eq!(&got, expected, "{input:?}");
        }
    }

    #[test]
    fn request_targets_parse_as_latin1_java_strings() {
        for (target, expected) in REQUEST_TARGETS {
            assert_eq!(parse_latin1(target).is_ok(), *expected, "{target:?}");
        }
    }
}
