//! `HtmlInputSplitter`, `HtmlLexer` and the token loop of `HtmlSanitizer.sanitize` (owasp-java-html-sanitizer
//! 20260101.1).

use std::collections::VecDeque;

use super::encoding::{decode_html, strip_banned};

/// What the token loop hands on (`HtmlStreamEventReceiver`).
pub trait Receiver {
    fn open_document(&mut self) {}
    fn close_document(&mut self) {}
    /// `attrs`: alternating names and values, values decoded.
    fn open_tag(&mut self, name: String, attrs: Vec<String>);
    fn close_tag(&mut self, name: String);
    fn text(&mut self, text: String);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Type {
    Text,
    Unescaped,
    TagBegin,
    TagEnd,
    AttrName,
    AttrValue,
    QString,
    Ignorable,
    Comment,
    Directive,
    ServerCode,
    QMarkMeta,
}

#[derive(Clone, Copy, Debug)]
struct Token {
    start: usize,
    end: usize,
    ty: Type,
}

impl Token {
    fn new(start: usize, end: usize, ty: Type) -> Self {
        Token { start, end, ty }
    }

    fn is(&self, input: &[char], s: &str) -> bool {
        self.end - self.start == s.chars().count()
            && input[self.start..self.end].iter().copied().eq(s.chars())
    }
}

/// `Character.isWhitespace`.
pub fn is_java_whitespace(c: char) -> bool {
    matches!(
        c as u32,
        0x09..=0x0d | 0x1c..=0x20 | 0x1680 | 0x2000..=0x2006 | 0x2008..=0x200a | 0x2028 | 0x2029 | 0x205f | 0x3000
    )
}

/// `Character.isLetter`: general category L.
pub fn is_java_letter(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphabetic();
    }
    static RE: std::sync::OnceLock<fancy_regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| fancy_regex::Regex::new(r"^\p{L}$").unwrap());
    let mut buf = [0; 4];
    re.is_match(c.encode_utf8(&mut buf)).unwrap_or(false)
}

/// `Strings.toLowerCase`: ASCII only.
pub fn to_lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

const MIXED_CASE_ELEMENTS: &[&str] = &[
    "animateColor",
    "animateMotion",
    "animateTransform",
    "clipPath",
    "feBlend",
    "feColorMatrix",
    "feComponentTransfer",
    "feComposite",
    "feConvolveMatrix",
    "feDiffuseLighting",
    "feDisplacementMap",
    "feDistantLight",
    "feDropShadow",
    "feFlood",
    "feFuncA",
    "feFuncB",
    "feFuncG",
    "feFuncR",
    "feGaussianBlur",
    "feImage",
    "feMerge",
    "feMergeNode",
    "feMorphology",
    "feOffset",
    "fePointLight",
    "feSpecularLighting",
    "feSpotLight",
    "feTile",
    "feTurbulence",
    "foreignObject",
    "linearGradient",
    "radialGradient",
    "solidColor",
    "textArea",
    "textPath",
];

const MIXED_CASE_ATTRIBUTES: &[&str] = &[
    "attributeName",
    "attributeType",
    "baseFrequency",
    "baseProfile",
    "calcMode",
    "clipPathUnits",
    "contentScriptType",
    "defaultAction",
    "definitionURL",
    "diffuseConstant",
    "edgeMode",
    "externalResourcesRequired",
    "filterUnits",
    "focusHighlight",
    "gradientTransform",
    "gradientUnits",
    "initialVisibility",
    "kernelMatrix",
    "kernelUnitLength",
    "keyPoints",
    "keySplines",
    "keyTimes",
    "lengthAdjust",
    "limitingConeAngle",
    "markerHeight",
    "markerUnits",
    "markerWidth",
    "maskContentUnits",
    "maskUnits",
    "mediaCharacterEncoding",
    "mediaContentEncodings",
    "mediaSize",
    "mediaTime",
    "numOctaves",
    "pathLength",
    "patternContentUnits",
    "patternTransform",
    "patternUnits",
    "playbackOrder",
    "pointsAtX",
    "pointsAtY",
    "pointsAtZ",
    "preserveAlpha",
    "preserveAspectRatio",
    "primitiveUnits",
    "refX",
    "refY",
    "repeatCount",
    "repeatDur",
    "requiredExtensions",
    "requiredFeatures",
    "requiredFonts",
    "requiredFormats",
    "schemaLocation",
    "snapshotTime",
    "specularConstant",
    "specularExponent",
    "spreadMethod",
    "startOffset",
    "stdDeviation",
    "stitchTiles",
    "surfaceScale",
    "syncBehavior",
    "syncBehaviorDefault",
    "syncMaster",
    "syncTolerance",
    "syncToleranceDefault",
    "systemLanguage",
    "tableValues",
    "targetX",
    "targetY",
    "textLength",
    "timelineBegin",
    "transformBehavior",
    "viewBox",
    "xChannelSelector",
    "yChannelSelector",
    "zoomAndPan",
];

const VALUELESS_ATTRIBUTES: &[&str] = &[
    "checked", "compact", "declare", "defer", "disabled", "ismap", "multiple", "nohref",
    "noresize", "noshade", "nowrap", "readonly", "selected",
];

/// `HtmlLexer.canonicalElementName`.
pub fn canonical_element_name(name: &str) -> String {
    if name.contains(':') || MIXED_CASE_ELEMENTS.contains(&name) {
        name.to_owned()
    } else {
        to_lower(name)
    }
}

/// `HtmlLexer.canonicalAttributeName`.
pub fn canonical_attribute_name(name: &str) -> String {
    if name.contains(':') || MIXED_CASE_ATTRIBUTES.contains(&name) {
        name.to_owned()
    } else {
        to_lower(name)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Pcdata,
    Cdata,
    CdataSometimes,
    Rcdata,
    PlainText,
    Void,
}

/// `HtmlTextEscapingMode.getModeForTag`.
fn mode_for_tag(name: &str) -> Mode {
    match name {
        "iframe" | "xmp" | "script" | "style" => Mode::Cdata,
        "listing" | "comment" => Mode::CdataSometimes,
        "plaintext" => Mode::PlainText,
        "textarea" | "title" => Mode::Rcdata,
        "area" | "base" | "br" | "col" | "command" | "embed" | "hr" | "img" | "input"
        | "keygen" | "link" | "meta" | "param" | "source" | "track" | "wbr" | "basefont"
        | "isindex" => Mode::Void,
        _ => Mode::Pcdata,
    }
}

/// `HtmlTextEscapingMode.isTagFollowedByLiteralContent`.
pub fn is_literal_content(name: &str) -> bool {
    !matches!(mode_for_tag(name), Mode::Pcdata | Mode::Void)
}

/// `HtmlTextEscapingMode.isVoidElement`.
pub fn is_void(name: &str) -> bool {
    mode_for_tag(name) == Mode::Void
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SplitState {
    TagName,
    Slash,
    Bang,
    BangDash,
    Comment,
    CommentDash,
    CommentDashDash,
    Directive,
    Done,
    BogusComment,
    ServerCode,
    ServerCodePct,
}

/// `HtmlInputSplitter`.
struct Splitter<'a> {
    input: &'a [char],
    offset: usize,
    in_tag: bool,
    in_escape_exempt_block: bool,
    escape_exempt_tag_name: Option<String>,
    mode: Option<Mode>,
    last_non_ignorable: Option<Token>,
}

impl<'a> Splitter<'a> {
    fn new(input: &'a [char]) -> Self {
        Splitter {
            input,
            offset: 0,
            in_tag: false,
            in_escape_exempt_block: false,
            escape_exempt_tag_name: None,
            mode: None,
            last_non_ignorable: None,
        }
    }

    fn name(&self, start: usize, end: usize) -> String {
        canonical_element_name(&self.input[start..end].iter().collect::<String>())
    }

    fn next(&mut self) -> Option<Token> {
        let mut token = self.parse_token()?;
        if self.in_escape_exempt_block {
            if token.ty != Type::ServerCode {
                token.ty = if self.mode == Some(Mode::Rcdata) {
                    Type::Text
                } else {
                    Type::Unescaped
                };
            }
        } else {
            match token.ty {
                Type::TagBegin => {
                    let name = self.name(token.start + 1, token.end);
                    if is_literal_content(&name) {
                        self.mode = Some(mode_for_tag(&name));
                        self.escape_exempt_tag_name = Some(name);
                    }
                }
                Type::TagEnd => self.in_escape_exempt_block = self.escape_exempt_tag_name.is_some(),
                _ => {}
            }
        }
        Some(token)
    }

    fn parse_token(&mut self) -> Option<Token> {
        let input = self.input;
        let start = self.offset;
        let limit = input.len();
        if start == limit {
            return None;
        }
        let mut end = start + 1;
        let mut ty: Option<Type>;
        let ch = input[start];
        if self.in_tag {
            if ch == '>' {
                ty = Some(Type::TagEnd);
                self.in_tag = false;
            } else if ch == '/' {
                if end != limit && input[end] == '>' {
                    ty = Some(Type::TagEnd);
                    self.in_tag = false;
                    end += 1;
                } else {
                    ty = Some(Type::Text);
                }
            } else if ch == '=' {
                ty = Some(Type::Text);
            } else if ch == '"' || ch == '\'' {
                ty = Some(Type::QString);
                while end < limit {
                    if input[end] == ch {
                        end += 1;
                        break;
                    }
                    end += 1;
                }
            } else if !is_java_whitespace(ch) {
                ty = Some(Type::Text);
                while end < limit {
                    let c = input[end];
                    // `/>` ends the tag unless the token is an unquoted value (after `=`).
                    let self_closing = !self.last_non_ignorable.is_some_and(|t| t.is(input, "="))
                        && c == '/'
                        && end + 1 < limit
                        && input[end + 1] == '>';
                    if self_closing || c == '>' || c == '=' || is_java_whitespace(c) {
                        break;
                    } else if (c == '"' || c == '\'')
                        && end + 1 < limit
                        && (is_java_whitespace(input[end + 1])
                            || input[end + 1] == '>'
                            || input[end + 1] == '/')
                    {
                        end += 1;
                        break;
                    }
                    end += 1;
                }
            } else {
                ty = Some(Type::Ignorable);
                while end < limit && is_java_whitespace(input[end]) {
                    end += 1;
                }
            }
        } else if ch == '<' {
            if end == limit {
                ty = Some(Type::Text);
            } else {
                let c = input[end];
                ty = None;
                let mut state = None;
                match c {
                    '/' => {
                        state = Some(SplitState::Slash);
                        end += 1;
                    }
                    '!' => {
                        if !self.in_escape_exempt_block {
                            state = Some(SplitState::Bang);
                        }
                        end += 1;
                    }
                    '?' => {
                        if !self.in_escape_exempt_block {
                            state = Some(SplitState::BogusComment);
                        }
                        end += 1;
                    }
                    '%' => {
                        state = Some(SplitState::ServerCode);
                        end += 1;
                    }
                    _ => {
                        if is_ident_start(c) && !self.in_escape_exempt_block {
                            state = Some(SplitState::TagName);
                            end += 1;
                        } else if c == '<' {
                            ty = Some(Type::Text);
                        } else {
                            end += 1;
                        }
                    }
                }
                if let Some(mut st) = state {
                    while end < limit {
                        let c = input[end];
                        match st {
                            SplitState::TagName => {
                                if is_java_whitespace(c) || c == '>' || c == '/' || c == '<' {
                                    if self.in_escape_exempt_block
                                        && input[start + 1] == '/'
                                        && self.mode != Some(Mode::PlainText)
                                        && Some(self.name(start + 2, end))
                                            == self.escape_exempt_tag_name
                                    {
                                        self.in_escape_exempt_block = false;
                                        self.escape_exempt_tag_name = None;
                                        self.mode = None;
                                    }
                                    ty = Some(Type::TagBegin);
                                    self.in_tag = !self.in_escape_exempt_block;
                                    st = SplitState::Done;
                                    break;
                                }
                            }
                            SplitState::Slash => {
                                if is_java_letter(c) {
                                    st = SplitState::TagName;
                                } else {
                                    if c == '<' {
                                        ty = Some(Type::Text);
                                    } else {
                                        end += 1;
                                    }
                                    break;
                                }
                            }
                            SplitState::Bang => {
                                st = if c == '-' {
                                    SplitState::BangDash
                                } else {
                                    SplitState::Directive
                                }
                            }
                            SplitState::BangDash => {
                                st = if c == '-' {
                                    SplitState::Comment
                                } else {
                                    SplitState::Directive
                                }
                            }
                            SplitState::Comment => {
                                if c == '-' {
                                    st = SplitState::CommentDash;
                                }
                            }
                            SplitState::CommentDash => {
                                st = if c == '-' {
                                    SplitState::CommentDashDash
                                } else {
                                    SplitState::CommentDash
                                }
                            }
                            SplitState::CommentDashDash => {
                                if c == '>' {
                                    st = SplitState::Done;
                                    ty = Some(Type::Comment);
                                } else if c != '-' {
                                    st = SplitState::CommentDash;
                                }
                            }
                            SplitState::Directive => {
                                if c == '>' {
                                    ty = Some(Type::Directive);
                                    st = SplitState::Done;
                                }
                            }
                            SplitState::BogusComment => {
                                if c == '>' {
                                    ty = Some(Type::QMarkMeta);
                                    st = SplitState::Done;
                                }
                            }
                            SplitState::ServerCode => {
                                if c == '%' {
                                    st = SplitState::ServerCodePct;
                                }
                            }
                            SplitState::ServerCodePct => {
                                if c == '>' {
                                    ty = Some(Type::ServerCode);
                                    st = SplitState::Done;
                                } else if c != '%' {
                                    st = SplitState::ServerCode;
                                }
                            }
                            SplitState::Done => unreachable!("DONE while lexing"),
                        }
                        end += 1;
                        if st == SplitState::Done {
                            break;
                        }
                    }
                    if end == limit {
                        match st {
                            SplitState::Done => {}
                            SplitState::BogusComment => ty = Some(Type::QMarkMeta),
                            SplitState::Comment
                            | SplitState::CommentDash
                            | SplitState::CommentDashDash => ty = Some(Type::Comment),
                            SplitState::Directive
                            | SplitState::ServerCode
                            | SplitState::ServerCodePct => ty = Some(Type::ServerCode),
                            SplitState::TagName => ty = Some(Type::TagBegin),
                            _ => ty = Some(Type::Text),
                        }
                    }
                }
            }
        } else {
            ty = None;
        }
        let ty = match ty {
            Some(t) => t,
            None => {
                while end < limit && input[end] != '<' {
                    end += 1;
                }
                Type::Text
            }
        };
        self.offset = end;
        let token = Token::new(start, end, ty);
        if ty != Type::Ignorable {
            self.last_non_ignorable = Some(token);
        }
        Some(token)
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexState {
    OutsideTag,
    InTag,
    SawName,
    SawEq,
}

/// `HtmlLexer`.
struct Lexer<'a> {
    input: &'a [char],
    splitter: Splitter<'a>,
    state: LexState,
    lookahead: VecDeque<Token>,
}

impl<'a> Lexer<'a> {
    fn new(input: &'a [char]) -> Self {
        Lexer {
            input,
            splitter: Splitter::new(input),
            state: LexState::OutsideTag,
            lookahead: VecDeque::new(),
        }
    }

    fn read_token(&mut self) -> Option<Token> {
        self.lookahead.pop_front().or_else(|| self.splitter.next())
    }

    fn peek_token(&mut self, i: usize) -> Option<Token> {
        while self.lookahead.len() <= i {
            match self.splitter.next() {
                Some(t) => self.lookahead.push_back(t),
                None => break,
            }
        }
        self.lookahead.get(i).copied()
    }

    fn next(&mut self) -> Option<Token> {
        loop {
            let mut token = self.read_token()?;
            match token.ty {
                Type::TagBegin => self.state = LexState::InTag,
                Type::TagEnd => {
                    if self.state == LexState::SawEq {
                        self.lookahead.push_front(token);
                        self.state = LexState::InTag;
                        return Some(Token::new(token.start, token.start, Type::AttrValue));
                    }
                    self.state = LexState::OutsideTag;
                }
                Type::Ignorable => continue,
                _ => match self.state {
                    LexState::OutsideTag => {
                        if matches!(token.ty, Type::Text | Type::Unescaped) {
                            while let Some(next) = self.peek_token(0).filter(|n| n.ty == token.ty) {
                                token.end = next.end;
                                self.read_token();
                            }
                        }
                    }
                    LexState::InTag => {
                        if token.ty == Type::Text && !token.is(self.input, "=") {
                            token.ty = Type::AttrName;
                            self.state = LexState::SawName;
                        }
                    }
                    LexState::SawName => {
                        if token.ty == Type::Text {
                            if token.is(self.input, "=") {
                                self.state = LexState::SawEq;
                                continue;
                            }
                            token.ty = Type::AttrName;
                        } else {
                            self.state = LexState::InTag;
                        }
                    }
                    LexState::SawEq => {
                        if matches!(token.ty, Type::Text | Type::QString) {
                            if token.ty == Type::Text {
                                token = self.collapse_attribute_name(token);
                            }
                            token.ty = Type::AttrValue;
                            self.state = LexState::InTag;
                        }
                    }
                },
            }
            return Some(token);
        }
    }

    fn collapse_attribute_name(&mut self, token: Token) -> Token {
        let mut n = 0;
        while let Some(t) = self.peek_token(n) {
            if t.ty == Type::Ignorable {
                let Some(tok) = self.peek_token(n + 1) else {
                    break;
                };
                if tok.ty != Type::Text {
                    break;
                }
                let name: String = self.input[tok.start..tok.end].iter().collect();
                if VALUELESS_ATTRIBUTES.contains(&canonical_attribute_name(&name).as_str()) {
                    break;
                }
                let mut eq = self.peek_token(n + 2);
                if eq.is_some_and(|e| e.ty == Type::Ignorable) {
                    eq = self.peek_token(n + 3);
                }
                if eq.is_none_or(|e| e.is(self.input, "=")) {
                    break;
                }
            } else if t.ty != Type::Text {
                break;
            }
            n += 1;
        }
        if n == 0 {
            return token;
        }
        let mut end = token.end;
        for _ in 0..n {
            end = self.read_token().expect("peeked").end;
        }
        Token::new(token.start, end, Type::Text)
    }
}

fn strip_quotes(s: &[char]) -> &[char] {
    let n = s.len();
    if n > 0 {
        let last = s[n - 1];
        if last == '"' || last == '\'' {
            let start = if n != 1 && last == s[0] { 1 } else { 0 };
            return &s[start..n - 1];
        }
    }
    s
}

/// `HtmlSanitizer.sanitize`'s token loop, minus the balancer the caller wraps `receiver` in.
pub fn sanitize_tokens(html: &str, receiver: &mut impl Receiver) {
    let input: Vec<char> = html.chars().collect();
    let sub = |a: usize, b: usize| input[a..b].iter().collect::<String>();
    receiver.open_document();
    let mut lexer = Lexer::new(&input);
    while let Some(token) = lexer.next() {
        match token.ty {
            Type::Text => receiver.text(decode_html(&sub(token.start, token.end), false)),
            Type::Unescaped => receiver.text(strip_banned(&sub(token.start, token.end))),
            Type::TagBegin => {
                if input[token.start + 1] == '/' {
                    receiver.close_tag(canonical_element_name(&sub(token.start + 2, token.end)));
                    while let Some(t) = lexer.next() {
                        if t.ty == Type::TagEnd {
                            break;
                        }
                    }
                } else {
                    let mut attrs: Vec<String> = Vec::new();
                    let mut ready_for_name = true;
                    while let Some(t) = lexer.next() {
                        match t.ty {
                            Type::AttrName => {
                                if !ready_for_name {
                                    attrs.push(attrs.last().unwrap().clone());
                                } else {
                                    ready_for_name = false;
                                }
                                attrs.push(canonical_attribute_name(&sub(t.start, t.end)));
                            }
                            Type::AttrValue => {
                                let raw: String =
                                    strip_quotes(&input[t.start..t.end]).iter().collect();
                                attrs.push(decode_html(&raw, true));
                                ready_for_name = true;
                            }
                            Type::TagEnd => break,
                            _ => {}
                        }
                    }
                    if !ready_for_name {
                        attrs.push(attrs.last().unwrap().clone());
                    }
                    receiver.open_tag(
                        canonical_element_name(&sub(token.start + 1, token.end)),
                        attrs,
                    );
                }
            }
            _ => {}
        }
    }
    receiver.close_document();
}
