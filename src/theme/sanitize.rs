//! `kcSanitize` (`KeycloakSanitizerMethod`): the text fully HTML-decoded (at most five rounds, else empty), cleaned by
//! `KeycloakSanitizerPolicy` (owasp-java-html-sanitizer 20260101.1), and `href` values un-escaped again.
//!
//! The sanitizer is a port of the library as Keycloak runs it: `Encoding` with the full HTML5 entity table
//! ([`encoding`], [`entities`]), `HtmlLexer` ([`lexer`]), `TagBalancingHtmlStreamEventReceiver` over
//! `HtmlElementTables` ([`balancer`], [`element_tables`]), `ElementAndAttributePolicyBasedSanitizerPolicy` with the
//! policy `KeycloakSanitizerPolicy` builds (below), `StylingPolicy` over `CssSchema.DEFAULT` ([`css`],
//! [`css_schema`]) and `HtmlStreamRenderer` (below). `sanitize/vectors.json` holds the oracle's answers
//! (`sanitize/record.sh`).

mod balancer;
mod css;
mod css_schema;
mod element_tables;
mod encoding;
mod entities;
mod lexer;

use lexer::{Receiver, canonical_attribute_name, canonical_element_name, is_void};

/// `KeycloakSanitizerMethod.exec`.
pub fn kc_sanitize(html: &str) -> String {
    let decoded = decode_html_full(html);
    fix_urls(&sanitize(&decoded))
}

fn decode_html_full(html: &str) -> String {
    let mut html = html.to_owned();
    for _ in 0..5 {
        let decoded = encoding::decode_html(&html, false);
        if decoded == html {
            return html;
        }
        html = decoded;
    }
    String::new()
}

/// `KeycloakSanitizerMethod.fixURLs`: in each ` href="..."`, `&#61;` → `=`, `..` → `.`, `&amp;` → `&`.
fn fix_urls(msg: &str) -> String {
    static RE: std::sync::OnceLock<fancy_regex::Regex> = std::sync::OnceLock::new();
    let re =
        RE.get_or_init(|| fancy_regex::Regex::new(r#"[ \t\n\x0B\f\r]+href="([^"]*)""#).unwrap());
    let mut out = String::with_capacity(msg.len());
    let mut last = 0;
    for c in re.captures_iter(msg).flatten() {
        let g = c.get(1).unwrap();
        let href = g
            .as_str()
            .replace("&#61;", "=")
            .replace("..", ".")
            .replace("&amp;", "&");
        out.push_str(&msg[last..g.start()]);
        out.push_str(&href);
        last = g.end();
    }
    out.push_str(&msg[last..]);
    out
}

/// `PolicyFactory.sanitize` with Keycloak's policy: lexer → balancer (nesting limit 256) → policy → renderer.
fn sanitize(html: &str) -> String {
    let renderer = Renderer::default();
    let policy = Policy {
        out: renderer,
        skip_text: true,
        stack: Vec::new(),
    };
    let mut balancer = balancer::Balancer::new(policy, 256);
    lexer::sanitize_tokens(html, &mut balancer);
    balancer.underlying.out.output
}

// ---------------------------------------------------------------------------------------------------------------
// KeycloakSanitizerPolicy as HtmlPolicyBuilder compiles it

const ALLOWED: &[&str] = &[
    "a",
    "label",
    "noscript",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "p",
    "i",
    "b",
    "u",
    "strong",
    "em",
    "small",
    "big",
    "pre",
    "code",
    "cite",
    "samp",
    "sub",
    "sup",
    "strike",
    "center",
    "blockquote",
    "hr",
    "br",
    "col",
    "font",
    "map",
    "span",
    "div",
    "img",
    "ul",
    "ol",
    "li",
    "dd",
    "dt",
    "dl",
    "tbody",
    "thead",
    "tfoot",
    "table",
    "td",
    "th",
    "tr",
    "colgroup",
    "fieldset",
    "legend",
];

/// Allowed elements that are text containers (`HtmlElementTables.canContainPlainText`, `iframe` excepted).
fn is_text_container(name: &str) -> bool {
    !matches!(
        name,
        "br" | "col" | "colgroup" | "hr" | "img" | "table" | "tbody" | "tfoot" | "thead" | "tr"
    )
}

/// `HtmlTagSkipType.skipAvailability`: `DEFAULT_SKIP_IF_EMPTY` minus `allowWithoutAttributes("span")`.
fn skip_if_no_attributes(name: &str) -> bool {
    matches!(name, "a" | "font" | "img" | "input")
}

fn regex(cell: &'static std::sync::OnceLock<fancy_regex::Regex>, re: &str, value: &str) -> bool {
    cell.get_or_init(|| fancy_regex::Regex::new(re).unwrap())
        .is_match(value)
        .unwrap_or(false)
}

macro_rules! pattern {
    ($name:ident, $re:expr) => {
        fn $name(v: &str) -> bool {
            static CELL: std::sync::OnceLock<fancy_regex::Regex> = std::sync::OnceLock::new();
            regex(&CELL, $re, v)
        }
    };
}

// Java's `\s` is ASCII `[ \t\n\x0B\f\r]` and `\w` is `[a-zA-Z_0-9]`; both are spelled out.
pattern!(html_id, r"^[a-zA-Z0-9:\-_.]+$");
pattern!(html_class, r"^[a-zA-Z0-9 \t\n\x0B\f\r,\-_]+$");
pattern!(lang, r"^[a-zA-Z]{2,20}$");
pattern!(
    html_title,
    r"^[\p{L}\p{N} \t\n\x0B\f\r\-_',:\[\]!./\\()&]*$"
);
pattern!(
    paragraph,
    r"^(?:[\p{L}\p{N},'. \t\n\x0B\f\r\-_()]|&[0-9]{2};)*$"
);
pattern!(
    onsite_url,
    r"^(?:[\p{L}\p{N}\\.#@$%+&;\-_~,?=/!]+|#[a-zA-Z0-9_]+)$"
);
pattern!(
    offsite_url,
    r"^[ \t\n\x0B\f\r]*(?:(?:ht|f)tps?://|mailto:)[\p{L}\p{N}](?>[\p{L}\p{N}\p{Zs}.#@$%+&;:\-_~,?=/!()]*)[ \t\n\x0B\f\r]*$"
);
pattern!(number, r"^[+-]?(?:(?:[0-9]+(?:\.[0-9]*)?)|\.[0-9]+)$");
pattern!(name_pattern, r"^[a-zA-Z0-9\-_$]+$");
pattern!(number_or_percent, r"^[0-9]+%?$");
pattern!(
    color,
    r"^(?:(?:aqua|black|blue|fuchsia|gray|grey|green|lime|maroon|navy|olive|purple|red|silver|teal|white|yellow)|#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3})?)$"
);
pattern!(face, r"^[a-zA-Z0-9_;, \-]+$");
pattern!(history_back, r"^(?:javascript:)?history\.go\(-1\)$");

fn onsite_or_offsite_url(v: &str) -> bool {
    onsite_url(v) || offsite_url(v)
}

/// `(?i)` patterns: Java folds ASCII only.
fn one_of_ignore_case(v: &str, values: &[&str]) -> bool {
    values.iter().any(|x| v.eq_ignore_ascii_case(x))
}

fn is_html_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{c}' | '\r')
}

/// `StandardUrlAttributePolicy` (http, https, mailto) with `FilterUrlByProtocolAttributePolicy.normalizeUri`.
fn standard_url(value: &str) -> Option<String> {
    let url = value.trim_matches(is_html_space);
    for (i, c) in url.char_indices() {
        match c {
            '/' | '#' | '?' => break,
            ':' => {
                let ok = match i {
                    4 => url[..4].eq_ignore_ascii_case("http"),
                    5 => url[..5].eq_ignore_ascii_case("https"),
                    6 => url[..6].eq_ignore_ascii_case("mailto"),
                    _ => false,
                };
                if !ok {
                    return None;
                }
                break;
            }
            _ => {}
        }
    }
    Some(normalize_uri(url))
}

fn normalize_uri(s: &str) -> String {
    let mut colons_irrelevant = false;
    for (i, c) in s.char_indices() {
        match c {
            '/' | '#' | '?' | ':' => colons_irrelevant = true,
            '(' | ')' | '{' | '}' => return normalize_uri_from(s, i, colons_irrelevant),
            '\u{589}' | '\u{5c3}' | '\u{2236}' | '\u{ff1a}' if !colons_irrelevant => {
                return normalize_uri_from(s, i, false);
            }
            c if c <= ' ' => return normalize_uri_from(s, i, false),
            _ => {}
        }
    }
    s.to_owned()
}

fn normalize_uri_from(s: &str, start: usize, colons_irrelevant: bool) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    out.push_str(&s[..start]);
    for c in s[start..].chars() {
        match c {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '{' => out.push_str("%7b"),
            '}' => out.push_str("%7d"),
            '\u{589}' if !colons_irrelevant => out.push_str("%d6%89"),
            '\u{5c3}' if !colons_irrelevant => out.push_str("%d7%83"),
            '\u{2236}' if !colons_irrelevant => out.push_str("%e2%88%b6"),
            '\u{ff1a}' if !colons_irrelevant => out.push_str("%ef%bc%9a"),
            '\0' => {}
            c if c <= ' ' => out.push_str(&format!("%{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The compiled attribute policy for `name` on `element`: `None` when the attribute is not allowed there, else
/// the policy's answer (`Some(None)` rejects the value).
fn attribute_policy(element: &str, name: &str, value: &str) -> Option<Option<String>> {
    let on = |els: &[&str]| els.contains(&element);
    let keep = |ok: bool| Some(ok.then(|| value.to_owned()));
    // URL attributes are guarded by the protocol policy first, then matched.
    let url = |matcher: fn(&str) -> bool| Some(standard_url(value).filter(|v| matcher(v)));
    const CELLS: &[&str] = &[
        "td", "th", "tr", "colgroup", "col", "thead", "tbody", "tfoot",
    ];
    match name {
        "id" => keep(html_id(value)),
        "class" => keep(html_class(value)),
        "lang" => keep(lang(value)),
        "title" => keep(html_title(value)),
        "style" => Some(css::sanitize_css_properties(value)),
        "align"
            if on(&[
                "p", "table", "thead", "tbody", "tfoot", "img", "td", "th", "tr", "colgroup", "col",
            ]) =>
        {
            keep(one_of_ignore_case(
                value,
                &["center", "left", "right", "justify", "char"],
            ))
        }
        "for" if on(&["label"]) => keep(html_id(value)),
        "color" if on(&["font"]) => keep(color(value)),
        "face" if on(&["font"]) => keep(face(value)),
        "size" if on(&["font"]) => keep(number(value)),
        "href" if on(&["a"]) => url(onsite_or_offsite_url),
        "nohref" if on(&["a"]) => keep(true),
        "name" if on(&["a", "img"]) => keep(name_pattern(value)),
        "target" if on(&["a"]) => keep(value == "_blank"),
        "onfocus" | "onblur" | "onclick" | "onmousedown" | "onmouseup" if on(&["a"]) => {
            keep(history_back(value))
        }
        "src" if on(&["img"]) => url(onsite_or_offsite_url),
        "alt" if on(&["img"]) => keep(paragraph(value)),
        "border" | "hspace" | "vspace" if on(&["img"]) => keep(number(value)),
        "border" | "cellpadding" | "cellspacing" if on(&["table"]) => keep(number(value)),
        "bgcolor" if on(&["table", "td", "th"]) => keep(color(value)),
        "background" if on(&["table", "td", "th", "tr"]) => url(onsite_url),
        "noresize" if on(&["table"]) => keep(value.eq_ignore_ascii_case("noresize")),
        "abbr" if on(&["td", "th"]) => keep(paragraph(value)),
        "axis" | "headers" if on(&["td", "th"]) => keep(name_pattern(value)),
        "scope" if on(&["td", "th"]) => keep(one_of_ignore_case(
            value,
            &["row", "col", "rowgroup", "colgroup"],
        )),
        "nowrap" if on(&["td", "th"]) => keep(true),
        "height" | "width" if on(&["table", "td", "th", "tr", "img"]) => {
            keep(number_or_percent(value))
        }
        "valign" if on(CELLS) => keep(one_of_ignore_case(
            value,
            &["baseline", "bottom", "middle", "top"],
        )),
        "charoff" if on(CELLS) => keep(number_or_percent(value)),
        "char" if on(CELLS) => keep(value.chars().count() <= 1),
        "colspan" | "rowspan" if on(&["td", "th"]) => keep(number(value)),
        "span" | "width" if on(&["colgroup", "col"]) => keep(number_or_percent(value)),
        _ => None,
    }
}

/// `ElementAndAttributePolicyBasedSanitizerPolicy.removeDuplicateAttributes`: a later attribute is dropped when its
/// name equals any earlier kept entry, names and values alike, once its first letter has been seen.
fn remove_duplicate_attributes(attrs: &mut Vec<String>) {
    let mut first_letters: u32 = 0;
    let mut kept: Vec<String> = Vec::with_capacity(attrs.len());
    for pair in attrs.chunks(2) {
        let name = &pair[0];
        if name.is_empty() {
            continue;
        }
        let first = i64::from(name.encode_utf16().next().unwrap()) - i64::from(b'a');
        let mut check = true;
        if (0..=26).contains(&first) {
            let bit = 1u32 << first;
            if first_letters & bit == 0 {
                first_letters |= bit;
                check = false;
            }
        }
        if check && kept.iter().any(|k| k == name) {
            continue;
        }
        kept.push(name.clone());
        kept.push(pair.get(1).cloned().unwrap_or_default());
    }
    *attrs = kept;
}

/// `RelsOnLinksPolicy` with `requireRelNofollowOnLinks()`: `rel` is never an allowed attribute, so it is added.
fn rels_on_links(attrs: &mut Vec<String>) {
    let has = |n: &str| attrs.chunks(2).any(|p| p[0] == n);
    if has("href") {
        let rel = if has("target") {
            "nofollow noopener noreferrer"
        } else {
            "nofollow"
        };
        attrs.push("rel".into());
        attrs.push(rel.into());
    }
}

/// `ElementAndAttributePolicyBasedSanitizerPolicy`.
struct Policy<R> {
    out: R,
    skip_text: bool,
    /// Pairs of (element name, adjusted name or `None` when deferred).
    stack: Vec<(String, Option<String>)>,
}

const SKIPPABLE_ELEMENT_CONTENT: &[&str] = &[
    "script", "style", "noscript", "nostyle", "noembed", "noframes", "iframe", "object", "frame",
    "frameset", "title",
];

impl<R: Receiver> Policy<R> {
    fn defer_open_tag(&mut self, name: String) {
        self.skip_text = SKIPPABLE_ELEMENT_CONTENT.contains(&name.as_str());
        if !is_void(&name) {
            self.stack.push((name, None));
        }
    }
}

impl<R: Receiver> Receiver for Policy<R> {
    fn open_document(&mut self) {
        self.skip_text = false;
        self.stack.clear();
        self.out.open_document();
    }

    fn close_document(&mut self) {
        for (_, adjusted) in std::mem::take(&mut self.stack).into_iter().rev() {
            if let Some(a) = adjusted {
                self.out.close_tag(a);
            }
        }
        self.skip_text = true;
        self.out.close_document();
    }

    fn text(&mut self, text: String) {
        // No allowed element is `script` or `style`, so `stripDisallowedTags` never applies.
        if !self.skip_text {
            self.out.text(text);
        }
    }

    fn open_tag(&mut self, element: String, mut attrs: Vec<String>) {
        if !ALLOWED.contains(&element.as_str()) {
            self.defer_open_tag(element);
            return;
        }
        let mut filtered = Vec::with_capacity(attrs.len());
        for pair in attrs.chunks(2) {
            let (name, value) = (&pair[0], pair.get(1).map_or("", String::as_str));
            if let Some(Some(v)) = attribute_policy(&element, name, value) {
                filtered.push(name.clone());
                filtered.push(v);
            }
        }
        attrs = filtered;
        remove_duplicate_attributes(&mut attrs);
        if element == "a" {
            rels_on_links(&mut attrs);
        }
        let adjusted = canonical_element_name(&element);
        if attrs.is_empty() && skip_if_no_attributes(&element) {
            self.defer_open_tag(element);
            return;
        }
        if !is_void(&adjusted) {
            self.skip_text = !is_text_container(&adjusted);
            self.stack.push((element, Some(adjusted.clone())));
        }
        self.out.open_tag(adjusted, attrs);
    }

    fn close_tag(&mut self, element: String) {
        if let Some(i) = self.stack.iter().rposition(|(n, _)| *n == element) {
            for (_, adjusted) in self.stack.drain(i..).rev().collect::<Vec<_>>() {
                if let Some(a) = adjusted {
                    self.out.close_tag(a);
                }
            }
        }
        self.skip_text = false;
        if let Some(adjusted) = self.stack.iter().rev().find_map(|(_, a)| a.as_ref()) {
            self.skip_text = !is_text_container(adjusted);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// HtmlStreamRenderer

#[derive(Default)]
struct Renderer {
    output: String,
    /// `RCDATA` for the element last opened (only `textarea`/`title`, never allowed by the policy).
    rcdata: bool,
}

/// `HtmlStreamRenderer.isValidHtmlName`.
fn is_valid_html_name(name: &str) -> bool {
    let b: Vec<char> = name.chars().collect();
    let n = b.len();
    if n == 0 || name.encode_utf16().count() > 128 {
        return false;
    }
    let mut namespaced = false;
    for (i, &c) in b.iter().enumerate() {
        match c {
            ':' => {
                if namespaced || i == 0 || i + 1 == n {
                    return false;
                }
                namespaced = true;
            }
            '-' | '_' => {
                if i == 0 || i + 1 == n {
                    return false;
                }
            }
            c if c <= '9' => {
                if i == 0 || c < '0' {
                    return false;
                }
            }
            c if ('A'..='z').contains(&c) => {
                if ('Z' < c) && (c < 'a') {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// `HtmlStreamRenderer.safeName`.
fn safe_name(name: &str) -> String {
    let name = canonical_element_name(name);
    match name.as_str() {
        "xmp" | "listing" | "plaintext" => "pre".into(),
        _ => name,
    }
}

impl Receiver for Renderer {
    fn open_tag(&mut self, name: String, attrs: Vec<String>) {
        let name = safe_name(&name);
        if !is_valid_html_name(&name) {
            return;
        }
        // Only allowed elements reach the renderer: none is `svg`/`math` or has CDATA content.
        self.rcdata = matches!(name.as_str(), "textarea" | "title");
        self.output.push('<');
        self.output.push_str(&name);
        for pair in attrs.chunks(2) {
            let attr = canonical_attribute_name(&pair[0]);
            if !is_valid_html_name(&attr) {
                continue;
            }
            let value = pair.get(1).map_or("", String::as_str);
            self.output.push(' ');
            self.output.push_str(&attr);
            self.output.push_str("=\"");
            encoding::encode_rcdata_onto(value, &mut self.output);
            if value.contains('`') {
                self.output.push(' ');
            }
            self.output.push('"');
        }
        if is_void(&name) {
            self.output.push_str(" /");
        }
        self.output.push('>');
    }

    fn close_tag(&mut self, name: String) {
        let name = canonical_element_name(&safe_name(&name));
        if !is_valid_html_name(&name) {
            return;
        }
        self.output.push_str("</");
        self.output.push_str(&name);
        self.output.push('>');
    }

    fn text(&mut self, text: String) {
        if self.rcdata {
            encoding::encode_rcdata_onto(&text, &mut self.output);
        } else {
            encoding::encode_pcdata_onto(&text, &mut self.output);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::kc_sanitize;

    /// Recorded from 26.5.3's `KeycloakSanitizerMethod` (`sanitize/record.sh`), a subset re-checked through the login
    /// page header (a realm's `displayNameHtml`).
    #[test]
    fn oracle_vectors() {
        let vectors: Vec<(String, String)> =
            serde_json::from_str(include_str!("sanitize/vectors.json")).unwrap();
        let mut failures = Vec::new();
        for (input, expected) in &vectors {
            let actual = kc_sanitize(input);
            if &actual != expected {
                failures.push(format!(
                    "input:    {input:?}\nexpected: {expected:?}\nactual:   {actual:?}"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "{} of {} vectors differ:\n{}",
            failures.len(),
            vectors.len(),
            failures.join("\n\n")
        );
    }
}
