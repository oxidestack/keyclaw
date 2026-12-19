//! `Pattern.compile(String)` of OpenJDK 21 (the oracle's JVM), as far as it decides whether a pattern compiles and
//! with which `PatternSyntaxException.getMessage()`: a port of `java.util.regex.Pattern`'s recursive-descent parser
//! (`expr`, `sequence`, `atom`, `closure`, `group0`, `clazz`, `range`, `family`, `escape` and the escape helpers),
//! cursor arithmetic included, since the message carries `cursor - 1` as its index. The node tree is kept only as far
//! as `TreeInfo` needs it: a look-behind fails when `study` finds no valid maximum length.
//!
//! What is not ported: matching (the user profile matches with `fancy-regex`), `CANON_EQ` normalisation (a compile
//! flag `Pattern.compile(String)` never sets; the inline `(?c)` only changes node types, which is kept), and
//! `StackOverflowError` (nesting past the [`MAX_DEPTH`] stack budget answers Java's message at the cursor where it stops).

use super::unicode_names::{BLOCKS, SCRIPTS};

const UNIX_LINES: u32 = 0x01;
const CASE_INSENSITIVE: u32 = 0x02;
const COMMENTS: u32 = 0x04;
const MULTILINE: u32 = 0x08;
const DOTALL: u32 = 0x20;
const UNICODE_CASE: u32 = 0x40;
const CANON_EQ: u32 = 0x80;
const UNICODE_CHARACTER_CLASS: u32 = 0x100;

const MAX_REPS: i32 = 0x7FFF_FFFF;

/// The stack budget at which the port gives up with Java's `StackOverflowError` message, in units of [`CLASS_COST`].
/// The oracle's JVM (OpenJDK 21.0.10 on arm64, Keycloak's executor thread) overflows where its stack runs out, which
/// depends on the JIT state: measured on a fresh oracle, nested groups (`((((a))))`, `(?:` too) compile up to 3632
/// levels and fail from 3640, nested classes (`[[[[a]]]]`) up to 8828 and fail from 8832; after the JIT has compiled
/// `Pattern` the same patterns go deeper (groups past 5000, classes past 20000), so no fixed number is the oracle's.
/// The port takes the fresh JVM's numbers: a group costs [`GROUP_COST`] units, a class [`CLASS_COST`], and
/// 61812 / 17 = 3636, 61812 / 7 = 8830. Mixed nesting spends both.
pub(super) const MAX_DEPTH: usize = 61812;

/// Stack units one nested group spends of [`MAX_DEPTH`].
const GROUP_COST: usize = 17;

/// Stack units one nested character class spends of [`MAX_DEPTH`].
const CLASS_COST: usize = 7;

/// Why `Pattern.compile` refused a pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub description: String,
    /// `cursor - 1`, in code points of the (`\Q...\E`-rewritten) pattern; negative means none.
    pub index: i64,
}

impl Error {
    /// `PatternSyntaxException.getMessage()` with Linux's line separator.
    pub fn message(&self, pattern: &str) -> String {
        let mut out = self.description.clone();
        if self.index >= 0 {
            out.push_str(&format!(" near index {}", self.index));
        }
        out.push('\n');
        out.push_str(pattern);
        let units: Vec<u16> = pattern.encode_utf16().collect();
        if self.index >= 0 && (self.index as usize) < units.len() {
            out.push('\n');
            for &u in &units[..self.index as usize] {
                out.push(if u == u16::from(b'\t') { '\t' } else { ' ' });
            }
            out.push('^');
        }
        out
    }
}

/// Patterns this long or shorter are parsed on the caller's stack: their nesting cannot get deep enough to matter.
const INLINE_LEN: usize = 256;

/// Stack of the thread a longer pattern is parsed on: room for [`MAX_DEPTH`] levels of the recursive descent.
const PARSE_STACK: usize = 256 << 20;

/// `Pattern.compile(pattern)`'s `PatternSyntaxException.getMessage()` (description, `near index`, the pattern and a
/// caret line), or `None` when Java compiles the pattern.
pub fn error(pattern: &str) -> Option<String> {
    check(pattern).err().map(|e| e.message(pattern))
}

/// `Pattern.compile(pattern)`: `Ok` when Java compiles it.
pub fn check(pattern: &str) -> Result<(), Error> {
    if pattern.len() <= INLINE_LEN {
        return check_on_this_stack(pattern);
    }
    // Deeply nested patterns recurse far beyond a worker thread's stack; the parse runs on a thread of its own whose
    // stack is only touched as deep as the pattern nests.
    std::thread::scope(|scope| {
        match std::thread::Builder::new()
            .stack_size(PARSE_STACK)
            .spawn_scoped(scope, || check_on_this_stack(pattern))
        {
            Ok(handle) => handle
                .join()
                .unwrap_or_else(|e| std::panic::resume_unwind(e)),
            Err(_) => check_on_this_stack(pattern),
        }
    })
}

fn check_on_this_stack(pattern: &str) -> Result<(), Error> {
    if pattern.is_empty() {
        return Ok(());
    }
    let mut temp: Vec<i32> = pattern.chars().map(|c| c as i32).collect();
    let mut len = temp.len();
    temp.extend([0, 0]);
    remove_qe_quoting(&mut temp, &mut len);
    let mut p = Parser {
        temp,
        len,
        cursor: 0,
        flags: 0,
        groups: 1,
        named: Vec::new(),
        depth: 0,
    };
    p.expr()?;
    if p.len != p.cursor {
        if p.peek() == ')' as i32 {
            return Err(p.error("Unmatched closing ')'"));
        } else if p.cursor == p.len + 1 && p.temp[p.len - 1] == '\\' as i32 {
            return Err(p.error("Unescaped trailing backslash"));
        } else {
            return Err(p.error("Unexpected internal error"));
        }
    }
    Ok(())
}

/// `Pattern.RemoveQEQuoting`: `\Q...\E` rewritten into escaped characters before parsing.
fn remove_qe_quoting(temp: &mut Vec<i32>, len: &mut usize) {
    let p_len = *len;
    let mut i = 0;
    while i + 1 < p_len {
        if temp[i] != '\\' as i32 {
            i += 1;
        } else if temp[i + 1] != 'Q' as i32 {
            i += 2;
        } else {
            break;
        }
    }
    if i + 1 >= p_len {
        return;
    }
    let mut j = i;
    i += 2;
    let mut new: Vec<i32> = temp[..j].to_vec();
    let push = |new: &mut Vec<i32>, j: &mut usize, c: i32| {
        new.push(c);
        *j += 1;
    };
    let mut in_quote = true;
    let mut begin_quote = true;
    while i < p_len {
        let c = temp[i];
        i += 1;
        if !is_ascii(c) || ascii_alpha(c) {
            push(&mut new, &mut j, c);
        } else if ascii_digit(c) {
            if begin_quote {
                for x in ['\\', 'x', '3'] {
                    push(&mut new, &mut j, x as i32);
                }
            }
            push(&mut new, &mut j, c);
        } else if c != '\\' as i32 {
            if in_quote {
                push(&mut new, &mut j, '\\' as i32);
            }
            push(&mut new, &mut j, c);
        } else if in_quote {
            if temp[i] == 'E' as i32 {
                i += 1;
                in_quote = false;
            } else {
                push(&mut new, &mut j, '\\' as i32);
                push(&mut new, &mut j, '\\' as i32);
            }
        } else if temp[i] == 'Q' as i32 {
            i += 1;
            in_quote = true;
            begin_quote = true;
            continue;
        } else {
            push(&mut new, &mut j, c);
            if i != p_len {
                push(&mut new, &mut j, temp[i]);
                i += 1;
            }
        }
        begin_quote = false;
    }
    *len = j;
    new.extend([0, 0]);
    *temp = new;
}

fn is_ascii(c: i32) -> bool {
    (c as u32 & 0xFFFF_FF80) == 0
}
fn ascii_alpha(c: i32) -> bool {
    is_ascii(c) && (c as u8).is_ascii_alphabetic()
}
fn ascii_digit(c: i32) -> bool {
    ('0' as i32..='9' as i32).contains(&c)
}
fn ascii_alnum(c: i32) -> bool {
    is_ascii(c) && (c as u8).is_ascii_alphanumeric()
}
fn ascii_hex(c: i32) -> bool {
    is_ascii(c) && (c as u8).is_ascii_hexdigit()
}
/// `ASCII.isSpace`: tab, LF, VT, FF, CR, space.
fn ascii_space(c: i32) -> bool {
    matches!(c, 0x09..=0x0D | 0x20)
}
fn hex_value(c: i32) -> i32 {
    (c as u8 as char).to_digit(16).unwrap_or(0) as i32
}

/// The parts of Java's node tree `TreeInfo` reads (`Node.study` of each node class).
#[derive(Debug)]
enum N {
    /// `CharProperty` / `BmpCharProperty`: one character.
    Char,
    /// `NFCCharProperty`, `XGrapheme`: at least one character, maximum not counted.
    Unbounded1,
    /// `SliceNode` of the given length.
    Slice(i32),
    /// Zero-length nodes (anchors, boundaries, look-arounds, group heads and tails).
    Zero,
    /// `LineEnding` (`\R`): one or two characters.
    LineEnding,
    /// `BackRef` / `CIBackRef`.
    BackRef,
    /// `Ques`: `independent` for `(?>...)`.
    Ques { atom: Vec<N>, independent: bool },
    /// `Curly` / `GroupCurly`.
    Curly { atom: Vec<N>, cmin: i32, cmax: i32 },
    /// `CharPropertyGreedy`: `x*`, `x+`, `x{n,}` of a single character.
    Greedy { cmin: i32 },
    /// `Branch`: alternatives (`None` for an empty one); what follows the branch is the rest of the sequence.
    Branch(Vec<Option<Vec<N>>>),
    /// `Prolog` / `Loop` / `LazyLoop`: a non-deterministic group under a quantifier.
    Loop,
}

#[derive(Clone, Copy)]
struct Info {
    min: i32,
    max: i32,
    max_valid: bool,
    deterministic: bool,
}

impl Info {
    fn new() -> Self {
        Info {
            min: 0,
            max: 0,
            max_valid: true,
            deterministic: true,
        }
    }
}

/// `Node.study` along a chain; the return value is the chain's `study` result.
fn study(nodes: &[N], info: &mut Info) -> bool {
    for (i, node) in nodes.iter().enumerate() {
        match node {
            N::Char => {
                info.min = info.min.wrapping_add(1);
                info.max = info.max.wrapping_add(1);
            }
            N::Unbounded1 => {
                info.min = info.min.wrapping_add(1);
                info.deterministic = false;
            }
            N::Slice(len) => {
                info.min = info.min.wrapping_add(*len);
                info.max = info.max.wrapping_add(*len);
            }
            N::Zero => {}
            N::LineEnding => {
                info.min = info.min.wrapping_add(1);
                info.max = info.max.wrapping_add(2);
            }
            N::BackRef => info.max_valid = false,
            N::Ques { atom, independent } => {
                if *independent {
                    study(atom, info);
                } else {
                    let min = info.min;
                    study(atom, info);
                    info.min = min;
                    info.deterministic = false;
                }
            }
            N::Greedy { cmin } => {
                info.min = info.min.wrapping_add(*cmin);
                if info.max_valid {
                    info.max = info.max.wrapping_add(MAX_REPS);
                }
                info.deterministic = false;
            }
            N::Curly { atom, cmin, cmax } => {
                let saved = *info;
                *info = Info::new();
                study(atom, info);
                let mut temp = info.min.wrapping_mul(*cmin).wrapping_add(saved.min);
                if temp < saved.min {
                    temp = 0xFFFFFFF;
                }
                info.min = temp;
                if saved.max_valid & info.max_valid {
                    let temp = info.max.wrapping_mul(*cmax).wrapping_add(saved.max);
                    info.max = temp;
                    if temp < saved.max {
                        info.max_valid = false;
                    }
                } else {
                    info.max_valid = false;
                }
                info.deterministic = info.deterministic && cmin == cmax && saved.deterministic;
            }
            N::Loop => {
                info.max_valid = false;
                info.deterministic = false;
                return false;
            }
            N::Branch(alternatives) => {
                let (mut min, mut max, mut max_valid) = (info.min, info.max, info.max_valid);
                let (mut min2, mut max2) = (i32::MAX, -1i32);
                for alternative in alternatives {
                    *info = Info::new();
                    if let Some(atom) = alternative {
                        study(atom, info);
                    }
                    min2 = min2.min(info.min);
                    max2 = max2.max(info.max);
                    max_valid &= info.max_valid;
                }
                min = min.wrapping_add(min2);
                max = max.wrapping_add(max2);
                *info = Info::new();
                study(&nodes[i + 1..], info);
                info.min = info.min.wrapping_add(min);
                info.max = info.max.wrapping_add(max);
                info.max_valid &= max_valid;
                info.deterministic = false;
                return false;
            }
        }
    }
    info.deterministic
}

/// What `escape` produced: a character, or a node (`-1` in Java) with whether it is a `CharProperty`.
enum Escaped {
    Char(i32),
    Node(N, bool),
    /// A predicate inside a class (`\d` in `[...]`), or a node not created (`create == false`).
    Other,
}

struct Parser {
    temp: Vec<i32>,
    len: usize,
    cursor: usize,
    flags: u32,
    groups: i32,
    named: Vec<String>,
    depth: usize,
}

type R<T> = Result<T, Error>;

impl Parser {
    fn at(&self, i: usize) -> i32 {
        self.temp.get(i).copied().unwrap_or(0)
    }
    fn has(&self, f: u32) -> bool {
        self.flags & f != 0
    }
    fn error(&self, s: &str) -> Error {
        Error {
            description: s.to_owned(),
            index: self.cursor as i64 - 1,
        }
    }
    fn accept(&mut self, ch: i32, s: &str) -> R<()> {
        let mut test = self.at(self.cursor);
        self.cursor += 1;
        if self.has(COMMENTS) {
            test = self.parse_past_whitespace(test);
        }
        if ch != test {
            return Err(self.error(s));
        }
        Ok(())
    }
    fn mark(&mut self, c: i32) {
        let len = self.len;
        self.temp[len] = c;
    }
    fn peek(&mut self) -> i32 {
        let ch = self.at(self.cursor);
        if self.has(COMMENTS) {
            self.peek_past_whitespace(ch)
        } else {
            ch
        }
    }
    fn read(&mut self) -> i32 {
        let ch = self.at(self.cursor);
        self.cursor += 1;
        if self.has(COMMENTS) {
            self.parse_past_whitespace(ch)
        } else {
            ch
        }
    }
    fn next(&mut self) -> i32 {
        self.cursor += 1;
        let ch = self.at(self.cursor);
        if self.has(COMMENTS) {
            self.peek_past_whitespace(ch)
        } else {
            ch
        }
    }
    fn next_escaped(&mut self) -> i32 {
        self.cursor += 1;
        self.at(self.cursor)
    }
    fn peek_past_whitespace(&mut self, mut ch: i32) -> i32 {
        while ascii_space(ch) || ch == '#' as i32 {
            while ascii_space(ch) {
                self.cursor += 1;
                ch = self.at(self.cursor);
            }
            if ch == '#' as i32 {
                ch = self.peek_past_line();
            }
        }
        ch
    }
    fn parse_past_whitespace(&mut self, mut ch: i32) -> i32 {
        while ascii_space(ch) || ch == '#' as i32 {
            while ascii_space(ch) {
                ch = self.at(self.cursor);
                self.cursor += 1;
            }
            if ch == '#' as i32 {
                ch = self.parse_past_line();
            }
        }
        ch
    }
    fn parse_past_line(&mut self) -> i32 {
        let mut ch = self.at(self.cursor);
        self.cursor += 1;
        while ch != 0 && !self.is_line_separator(ch) {
            ch = self.at(self.cursor);
            self.cursor += 1;
        }
        if ch == 0 && self.cursor > self.len {
            self.cursor = self.len;
            ch = self.at(self.cursor);
            self.cursor += 1;
        }
        ch
    }
    fn peek_past_line(&mut self) -> i32 {
        self.cursor += 1;
        let mut ch = self.at(self.cursor);
        while ch != 0 && !self.is_line_separator(ch) {
            self.cursor += 1;
            ch = self.at(self.cursor);
        }
        if ch == 0 && self.cursor > self.len {
            self.cursor = self.len;
            ch = self.at(self.cursor);
        }
        ch
    }
    fn is_line_separator(&self, ch: i32) -> bool {
        if self.has(UNIX_LINES) {
            ch == '\n' as i32
        } else {
            ch == '\n' as i32 || ch == '\r' as i32 || (ch | 1) == 0x2029 || ch == 0x85
        }
    }
    fn skip(&mut self) -> i32 {
        let i = self.cursor;
        let ch = self.at(i + 1);
        self.cursor = i + 2;
        ch
    }
    fn unread(&mut self) {
        self.cursor -= 1;
    }

    /// `expr`: alternatives; the nodes are the sequence, or one `Branch`.
    fn expr(&mut self) -> R<Vec<N>> {
        let mut alternatives: Vec<Option<Vec<N>>> = Vec::new();
        loop {
            let seq = self.sequence()?;
            alternatives.push((!seq.is_empty()).then_some(seq));
            if self.peek() != '|' as i32 {
                break;
            }
            self.next();
        }
        if alternatives.len() == 1 {
            return Ok(alternatives.pop().flatten().unwrap_or_default());
        }
        Ok(vec![N::Branch(alternatives)])
    }

    fn sequence(&mut self) -> R<Vec<N>> {
        let mut nodes = Vec::new();
        loop {
            let ch = self.peek();
            let (node, is_char) = match u8::try_from(ch).map(char::from).unwrap_or('\u{FFFF}') {
                '(' => {
                    if let Some(group) = self.group0()? {
                        nodes.extend(group);
                    }
                    continue;
                }
                '[' => {
                    self.clazz(true)?;
                    if self.has(CANON_EQ) {
                        (N::Unbounded1, false)
                    } else {
                        (N::Char, true)
                    }
                }
                '\\' => {
                    let ch = self.next_escaped();
                    if ch == 'p' as i32 || ch == 'P' as i32 {
                        let mut one_letter = true;
                        let ch = self.next();
                        if ch != '{' as i32 {
                            self.unread();
                        } else {
                            one_letter = false;
                        }
                        self.family(one_letter)?;
                        if self.has(CANON_EQ) {
                            (N::Unbounded1, false)
                        } else {
                            (N::Char, true)
                        }
                    } else {
                        self.unread();
                        self.atom()?
                    }
                }
                '^' | '$' => {
                    self.next();
                    (N::Zero, false)
                }
                '.' => {
                    self.next();
                    (N::Char, true)
                }
                '|' | ')' => break,
                ']' | '}' => self.atom()?,
                '?' | '*' | '+' => {
                    self.next();
                    return Err(
                        self.error(&format!("Dangling meta character '{}'", ch as u8 as char))
                    );
                }
                '\0' if self.cursor >= self.len => break,
                _ => self.atom()?,
            };
            nodes.push(self.closure(vec![node], is_char)?);
        }
        Ok(nodes)
    }

    /// `atom`: a literal run (`Slice`), one character, or the node of an escape.
    fn atom(&mut self) -> R<(N, bool)> {
        let mut first = 0i32;
        let mut prev: Option<usize> = None;
        let mut ch = self.peek();
        loop {
            match u8::try_from(ch).map(char::from).unwrap_or('\u{FFFF}') {
                '*' | '+' | '?' | '{' => {
                    if first > 1 {
                        self.cursor = prev.expect("set with first");
                        first -= 1;
                    }
                    break;
                }
                '$' | '.' | '^' | '(' | '[' | '|' | ')' => break,
                '\\' => {
                    let c = self.next_escaped();
                    if c == 'p' as i32 || c == 'P' as i32 {
                        if first > 0 {
                            self.unread();
                            break;
                        }
                        let mut one_letter = true;
                        let c = self.next();
                        if c != '{' as i32 {
                            self.unread();
                        } else {
                            one_letter = false;
                        }
                        self.family(one_letter)?;
                        return Ok(if self.has(CANON_EQ) {
                            (N::Unbounded1, false)
                        } else {
                            (N::Char, true)
                        });
                    }
                    self.unread();
                    prev = Some(self.cursor);
                    match self.escape(false, first == 0, false)? {
                        Escaped::Char(_) => {
                            first += 1;
                            ch = self.peek();
                            continue;
                        }
                        Escaped::Node(node, is_char) if first == 0 => return Ok((node, is_char)),
                        _ => {}
                    }
                    self.cursor = prev.expect("just set");
                    break;
                }
                '\0' if self.cursor >= self.len => break,
                _ => {
                    prev = Some(self.cursor);
                    first += 1;
                    ch = self.next();
                    continue;
                }
            }
        }
        Ok(if first == 1 {
            (N::Char, true)
        } else {
            (N::Slice(first), false)
        })
    }

    /// `ref`: digits after `\n` taken while they name an existing group.
    fn reference(&mut self, mut num: i32) {
        loop {
            let ch = self.peek();
            if !ascii_digit(ch) {
                break;
            }
            let new = num.wrapping_mul(10).wrapping_add(ch - '0' as i32);
            if self.groups - 1 < new {
                break;
            }
            num = new;
            self.read();
        }
    }

    fn escape(&mut self, in_class: bool, create: bool, is_range: bool) -> R<Escaped> {
        let ch = self.skip();
        let node = |n: N, c: bool| {
            Ok(if create && !in_class {
                Escaped::Node(n, c)
            } else {
                Escaped::Other
            })
        };
        match u8::try_from(ch).map(char::from).unwrap_or('\u{FFFF}') {
            '0' => return self.octal().map(Escaped::Char),
            '1'..='9' if !in_class => {
                if create {
                    self.reference(ch - '0' as i32);
                }
                return node(N::BackRef, false);
            }
            'A' | 'B' | 'G' | 'Z' | 'z' if !in_class => return node(N::Zero, false),
            'D' | 'H' | 'S' | 'V' | 'W' | 'd' | 'h' | 's' | 'w' => return node(N::Char, true),
            'N' => return self.named_char().map(Escaped::Char),
            'R' if !in_class => return node(N::LineEnding, false),
            'X' if !in_class => return node(N::Unbounded1, false),
            'a' => return Ok(Escaped::Char(7)),
            'b' if !in_class => {
                if create && self.peek() == '{' as i32 {
                    if self.skip() == 'g' as i32 {
                        if self.read() == '}' as i32 {
                            return node(N::Zero, false);
                        }
                        return Err(self.error("Illegal/unsupported escape sequence"));
                    }
                    self.unread();
                    self.unread();
                }
                return node(N::Zero, false);
            }
            'c' => {
                if self.cursor < self.len {
                    return Ok(Escaped::Char(self.read() ^ 64));
                }
                return Err(self.error("Illegal control escape sequence"));
            }
            'e' => return Ok(Escaped::Char(0x1B)),
            'f' => return Ok(Escaped::Char(0x0C)),
            'k' if !in_class => {
                if self.read() != '<' as i32 {
                    return Err(self.error("\\k is not followed by '<' for named capturing group"));
                }
                let c = self.read();
                let name = self.group_name(c)?;
                if !self.named.contains(&name) {
                    return Err(
                        self.error(&format!("named capturing group <{name}> does not exist"))
                    );
                }
                return node(N::BackRef, false);
            }
            'n' => return Ok(Escaped::Char('\n' as i32)),
            'r' => return Ok(Escaped::Char('\r' as i32)),
            't' => return Ok(Escaped::Char('\t' as i32)),
            'u' => return self.unicode().map(Escaped::Char),
            'v' => {
                if is_range {
                    return Ok(Escaped::Char(0x0B));
                }
                return node(N::Char, true);
            }
            'x' => return self.hex().map(Escaped::Char),
            '1'..='9' | 'A' | 'B' | 'G' | 'Z' | 'z' | 'R' | 'X' | 'b' | 'k' => {}
            'C' | 'E' | 'F' | 'I' | 'J' | 'K' | 'L' | 'M' | 'O' | 'P' | 'Q' | 'T' | 'U' | 'Y'
            | 'g' | 'i' | 'j' | 'l' | 'm' | 'o' | 'p' | 'q' | 'y' => {}
            _ => return Ok(Escaped::Char(ch)),
        }
        Err(self.error("Illegal/unsupported escape sequence"))
    }

    /// `clazz`: a character class; `[` is under the cursor.
    fn clazz(&mut self, consume: bool) -> R<()> {
        self.depth += CLASS_COST;
        if self.depth > MAX_DEPTH {
            return Err(self.error("Stack overflow during pattern compilation"));
        }
        // `prev`/`curr` are only tracked as "set or not", which is all the errors look at.
        let mut prev = false;
        let mut curr = false;
        let mut has_bits = false;
        let mut ch = self.next();
        if ch == '^' as i32 && self.at(self.cursor - 1) == '[' as i32 {
            ch = self.next();
        }
        loop {
            match u8::try_from(ch).map(char::from).unwrap_or('\u{FFFF}') {
                '[' => {
                    self.clazz(true)?;
                    curr = true;
                    prev = true;
                    ch = self.peek();
                    continue;
                }
                '&' => {
                    ch = self.next();
                    if ch == '&' as i32 {
                        ch = self.next();
                        let mut right = false;
                        while ch != ']' as i32 && ch != '&' as i32 {
                            if ch == '[' as i32 {
                                self.clazz(true)?;
                            } else {
                                self.unread();
                                self.clazz(false)?;
                            }
                            right = true;
                            ch = self.peek();
                        }
                        if has_bits {
                            if !prev {
                                curr = true;
                            }
                            prev = true;
                            has_bits = false;
                        }
                        if right {
                            curr = true;
                        }
                        if !prev {
                            if !right {
                                return Err(self.error("Bad class syntax"));
                            }
                            prev = true;
                        } else if !curr {
                            return Err(self.error("Bad intersection syntax"));
                        }
                        continue;
                    }
                    self.unread();
                }
                '\0' if self.cursor >= self.len => {
                    return Err(self.error("Unclosed character class"));
                }
                ']' if prev || has_bits => {
                    if consume {
                        self.next();
                    }
                    self.depth -= CLASS_COST;
                    return Ok(());
                }
                _ => {}
            }
            if self.range()? {
                has_bits = true;
            } else {
                curr = true;
                prev = true;
            }
            ch = self.peek();
        }
    }

    /// `range`: one class member; `true` when it went into the `BitClass` (`bitsOrSingle` for a Latin-1 character).
    fn range(&mut self) -> R<bool> {
        let mut ch = self.peek();
        if ch == '\\' as i32 {
            ch = self.next_escaped();
            if ch == 'p' as i32 || ch == 'P' as i32 {
                let mut one_letter = true;
                let c = self.next();
                if c != '{' as i32 {
                    self.unread();
                } else {
                    one_letter = false;
                }
                self.family(one_letter)?;
                return Ok(false);
            }
            let is_range = self.at(self.cursor + 1) == '-' as i32;
            self.unread();
            match self.escape(true, true, is_range)? {
                Escaped::Char(c) => ch = c,
                _ => return Ok(false),
            }
        } else {
            self.next();
        }
        if ch >= 0 {
            if self.peek() == '-' as i32 {
                let end = self.at(self.cursor + 1);
                if end == '[' as i32 {
                    return Ok(self.bits_or_single(ch));
                }
                if end != ']' as i32 {
                    self.next();
                    let mut m = self.peek();
                    if m == '\\' as i32 {
                        m = match self.escape(true, false, true)? {
                            Escaped::Char(c) => c,
                            _ => -1,
                        };
                    } else {
                        self.next();
                    }
                    if m < ch {
                        return Err(self.error("Illegal character range"));
                    }
                    return Ok(false);
                }
            }
            return Ok(self.bits_or_single(ch));
        }
        Err(self.error(&format!("Unexpected character '{}'", ch as u16 as u32)))
    }

    /// `bitsOrSingle`: whether the character goes into the class's Latin-1 bits.
    fn bits_or_single(&self, ch: i32) -> bool {
        ch < 256
            && !(self.has(CASE_INSENSITIVE)
                && self.has(UNICODE_CASE)
                && matches!(
                    ch,
                    0xff | 0xb5 | 0x49 | 0x69 | 0x53 | 0x73 | 0x4b | 0x6b | 0xc5 | 0xe5
                ))
    }

    /// `family`: `\p` / `\P` with the name after it; the cursor is on the letter or the `{`.
    fn family(&mut self, single_letter: bool) -> R<()> {
        self.next();
        let name: String = if single_letter {
            let c = self.at(self.cursor);
            self.read();
            java_char(c).to_string()
        } else {
            let i = self.cursor;
            self.mark('}' as i32);
            while self.read() != '}' as i32 {}
            self.mark(0);
            let j = self.cursor;
            if j > self.len {
                return Err(self.error("Unclosed character family"));
            }
            if i + 1 >= j {
                return Err(self.error("Empty character family"));
            }
            self.temp[i..j - 1].iter().map(|&c| java_char(c)).collect()
        };
        let case_insensitive = self.has(CASE_INSENSITIVE);
        let _ = case_insensitive;
        if let Some((key, value)) = name.split_once('=') {
            let key = key.to_lowercase();
            let known = match key.as_str() {
                "sc" | "script" => unicode_script(value),
                "blk" | "block" => unicode_block(value),
                "gc" | "general_category" => property(value),
                _ => false,
            };
            if !known {
                return Err(self.error(&format!(
                    "Unknown Unicode property {{name=<{key}>, value=<{value}>}}"
                )));
            }
        } else {
            let known = if let Some(block) = name.strip_prefix("In") {
                unicode_block(block)
            } else if let Some(short) = name.strip_prefix("Is") {
                unicode_property(short) || property(short) || unicode_script(short)
            } else {
                (self.has(UNICODE_CHARACTER_CLASS) && posix_name(&name.to_uppercase()))
                    || property(&name)
            };
            if !known {
                return Err(self.error(&format!("Unknown character property name {{{name}}}")));
            }
        }
        Ok(())
    }

    /// `groupname`: ASCII letter, then ASCII letters and digits, then `>`.
    fn group_name(&mut self, mut ch: i32) -> R<String> {
        if !ascii_alpha(ch) {
            return Err(self.error("capturing group name does not start with a Latin letter"));
        }
        let mut name = String::new();
        loop {
            name.push(ch as u8 as char);
            ch = self.read();
            if !ascii_alnum(ch) {
                break;
            }
        }
        if ch != '>' as i32 {
            return Err(self.error("named capturing group is missing trailing '>'"));
        }
        Ok(name)
    }

    /// `group0`: the group's nodes, flattened into the sequence when no quantifier wraps it; `None` for a flags-only
    /// group.
    fn group0(&mut self) -> R<Option<Vec<N>>> {
        self.depth += GROUP_COST;
        if self.depth > MAX_DEPTH {
            return Err(self.error("Stack overflow during pattern compilation"));
        }
        let save = self.flags;
        let mut capturing = false;
        // `zero`: head == tail (look-arounds and independent groups are one node).
        let (content, zero): (Vec<N>, bool);
        let ch = self.next();
        if ch == '?' as i32 {
            let ch = self.skip();
            match u8::try_from(ch).map(char::from).unwrap_or('\u{FFFF}') {
                ':' => {
                    content = self.expr()?;
                    zero = false;
                }
                '=' | '!' => {
                    self.expr()?;
                    content = vec![N::Zero];
                    zero = true;
                }
                '>' => {
                    let atom = self.expr()?;
                    content = vec![N::Ques {
                        atom,
                        independent: true,
                    }];
                    zero = true;
                }
                '<' => {
                    let ch = self.read();
                    if ch != '=' as i32 && ch != '!' as i32 {
                        let name = self.group_name(ch)?;
                        if self.named.contains(&name) {
                            return Err(self.error(&format!(
                                "Named capturing group <{name}> is already defined"
                            )));
                        }
                        capturing = true;
                        self.groups += 1;
                        self.named.push(name);
                        content = self.expr()?;
                        zero = false;
                    } else {
                        let behind = self.expr()?;
                        let mut info = Info::new();
                        study(&behind, &mut info);
                        if !info.max_valid {
                            return Err(self.error(
                                "Look-behind group does not have an obvious maximum length",
                            ));
                        }
                        content = vec![N::Zero];
                        zero = true;
                    }
                }
                '$' | '@' => return Err(self.error("Unknown group type")),
                _ => {
                    self.unread();
                    self.add_flag();
                    let ch = self.read();
                    if ch == ')' as i32 {
                        self.depth -= GROUP_COST;
                        return Ok(None);
                    }
                    if ch != ':' as i32 {
                        return Err(self.error("Unknown inline modifier"));
                    }
                    content = self.expr()?;
                    zero = false;
                }
            }
        } else {
            capturing = true;
            self.groups += 1;
            content = self.expr()?;
            zero = false;
        }
        let _ = capturing;
        self.accept(')' as i32, "Unclosed group")?;
        self.flags = save;
        self.depth -= GROUP_COST;

        let (quantified, kind) = self.closure_kind()?;
        let Some(kind) = kind else {
            return Ok(Some(content));
        };
        let _ = quantified;
        if zero {
            return Ok(Some(vec![kind.wrap(content, false)]));
        }
        Ok(Some(vec![match kind {
            Quantifier::Ques { possessive: true } => N::Ques {
                atom: content,
                independent: false,
            },
            Quantifier::Ques { possessive: false } => N::Branch(vec![Some(content), None]),
            Quantifier::Curly {
                cmin,
                cmax,
                possessive,
                ..
            } => {
                if possessive {
                    N::Curly {
                        atom: content,
                        cmin,
                        cmax,
                    }
                } else {
                    let mut info = Info::new();
                    if study(&content, &mut info) {
                        N::Curly {
                            atom: content,
                            cmin,
                            cmax,
                        }
                    } else {
                        N::Loop
                    }
                }
            }
        }]))
    }

    fn add_flag(&mut self) {
        let mut ch = self.peek();
        loop {
            let f = match u8::try_from(ch).map(char::from).unwrap_or('\u{FFFF}') {
                'i' => CASE_INSENSITIVE,
                'm' => MULTILINE,
                's' => DOTALL,
                'd' => UNIX_LINES,
                'u' => UNICODE_CASE,
                'c' => CANON_EQ,
                'x' => COMMENTS,
                'U' => UNICODE_CHARACTER_CLASS | UNICODE_CASE,
                '-' => {
                    self.next();
                    self.sub_flag();
                    return;
                }
                _ => return,
            };
            self.flags |= f;
            ch = self.next();
        }
    }

    fn sub_flag(&mut self) {
        let mut ch = self.peek();
        loop {
            let f = match u8::try_from(ch).map(char::from).unwrap_or('\u{FFFF}') {
                'i' => CASE_INSENSITIVE,
                'm' => MULTILINE,
                's' => DOTALL,
                'd' => UNIX_LINES,
                'u' => UNICODE_CASE,
                'c' => CANON_EQ,
                'x' => COMMENTS,
                'U' => UNICODE_CHARACTER_CLASS | UNICODE_CASE,
                _ => return,
            };
            self.flags &= !f;
            ch = self.next();
        }
    }

    /// `qtype`: `true` for possessive (lazy and greedy study alike).
    fn qtype(&mut self) -> (bool, bool) {
        let ch = self.next();
        if ch == '?' as i32 {
            self.next();
            (false, true)
        } else if ch == '+' as i32 {
            self.next();
            (true, false)
        } else {
            (false, false)
        }
    }

    /// `closure` of a non-group node.
    fn closure(&mut self, atom: Vec<N>, is_char: bool) -> R<N> {
        let (_, kind) = self.closure_kind()?;
        let Some(kind) = kind else {
            return Ok(atom.into_iter().next().expect("one node"));
        };
        Ok(kind.wrap(atom, is_char))
    }

    /// The quantifier after the cursor, consumed (`closure` and `curly`).
    fn closure_kind(&mut self) -> R<(bool, Option<Quantifier>)> {
        let ch = self.peek();
        match u8::try_from(ch).map(char::from).unwrap_or('\u{FFFF}') {
            '?' => {
                let (possessive, _) = self.qtype();
                Ok((true, Some(Quantifier::Ques { possessive })))
            }
            '*' | '+' => {
                let cmin = i32::from(ch == '+' as i32);
                let (possessive, lazy) = self.qtype();
                Ok((
                    true,
                    Some(Quantifier::Curly {
                        cmin,
                        cmax: MAX_REPS,
                        possessive,
                        greedy_open: !possessive && !lazy,
                    }),
                ))
            }
            '{' => {
                let mut ch = self.skip();
                if !ascii_digit(ch) {
                    return Err(self.error("Illegal repetition"));
                }
                let mut cmin: i32 = 0;
                let overflow = || "Illegal repetition range";
                let cmax: i32;
                loop {
                    cmin = match cmin
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(ch - '0' as i32))
                    {
                        Some(v) => v,
                        None => return Err(self.error(overflow())),
                    };
                    ch = self.read();
                    if !ascii_digit(ch) {
                        break;
                    }
                }
                if ch == ',' as i32 {
                    ch = self.read();
                    if ch == '}' as i32 {
                        self.unread();
                        let (possessive, lazy) = self.qtype();
                        return Ok((
                            true,
                            Some(Quantifier::Curly {
                                cmin,
                                cmax: MAX_REPS,
                                possessive,
                                greedy_open: !possessive && !lazy,
                            }),
                        ));
                    }
                    let mut max: i32 = 0;
                    while ascii_digit(ch) {
                        max = match max
                            .checked_mul(10)
                            .and_then(|v| v.checked_add(ch - '0' as i32))
                        {
                            Some(v) => v,
                            None => return Err(self.error(overflow())),
                        };
                        ch = self.read();
                    }
                    cmax = max;
                } else {
                    cmax = cmin;
                }
                if ch != '}' as i32 {
                    return Err(self.error("Unclosed counted closure"));
                }
                if cmax < cmin {
                    return Err(self.error("Illegal repetition range"));
                }
                self.unread();
                let (possessive, _) = self.qtype();
                if cmin == 0 && cmax == 1 {
                    return Ok((true, Some(Quantifier::Ques { possessive })));
                }
                Ok((
                    true,
                    Some(Quantifier::Curly {
                        cmin,
                        cmax,
                        possessive,
                        greedy_open: false,
                    }),
                ))
            }
            _ => Ok((false, None)),
        }
    }

    /// `o`: up to three octal digits after `\0`.
    fn octal(&mut self) -> R<i32> {
        let octal = |c: i32| ('0' as i32..='7' as i32).contains(&c);
        let n = self.read();
        if octal(n) {
            let m = self.read();
            if octal(m) {
                let o = self.read();
                if octal(o) && ('0' as i32..='3' as i32).contains(&n) {
                    return Ok((n - '0' as i32) * 64 + (m - '0' as i32) * 8 + (o - '0' as i32));
                }
                self.unread();
                return Ok((n - '0' as i32) * 8 + (m - '0' as i32));
            }
            self.unread();
            return Ok(n - '0' as i32);
        }
        Err(self.error("Illegal octal escape sequence"))
    }

    /// `x`: `\xhh` or `\x{h...}`.
    fn hex(&mut self) -> R<i32> {
        let mut n = self.read();
        if ascii_hex(n) {
            let m = self.read();
            if ascii_hex(m) {
                return Ok(hex_value(n) * 16 + hex_value(m));
            }
        } else if n == '{' as i32 && {
            let p = self.peek();
            ascii_hex(p)
        } {
            let mut ch: i32 = 0;
            loop {
                n = self.read();
                if !ascii_hex(n) {
                    break;
                }
                ch = (ch << 4) + hex_value(n);
                if ch > 0x10FFFF {
                    return Err(self.error("Hexadecimal codepoint is too big"));
                }
            }
            if n != '}' as i32 {
                return Err(self.error("Unclosed hexadecimal escape sequence"));
            }
            return Ok(ch);
        }
        Err(self.error("Illegal hexadecimal escape sequence"))
    }

    fn uxxxx(&mut self) -> R<i32> {
        let mut n = 0;
        for _ in 0..4 {
            let ch = self.read();
            if !ascii_hex(ch) {
                return Err(self.error("Illegal Unicode escape sequence"));
            }
            n = n * 16 + hex_value(ch);
        }
        Ok(n)
    }

    /// `u`: `\uhhhh`, a surrogate pair of two of them as one code point.
    fn unicode(&mut self) -> R<i32> {
        let n = self.uxxxx()?;
        if (0xD800..=0xDBFF).contains(&n) {
            let cur = self.cursor;
            if self.read() == '\\' as i32 && self.read() == 'u' as i32 {
                let n2 = self.uxxxx()?;
                if (0xDC00..=0xDFFF).contains(&n2) {
                    return Ok(0x10000 + ((n - 0xD800) << 10) + (n2 - 0xDC00));
                }
            }
            self.cursor = cur;
        }
        Ok(n)
    }

    /// `N`: `\N{name}` through `Character.codePointOf`.
    fn named_char(&mut self) -> R<i32> {
        if self.read() == '{' as i32 {
            let i = self.cursor;
            while self.read() != '}' as i32 {
                if self.cursor >= self.len {
                    return Err(self.error("Unclosed character name escape sequence"));
                }
            }
            let name: String = self.temp[i..self.cursor - 1]
                .iter()
                .map(|&c| java_char(c))
                .collect();
            return match code_point_of(&name) {
                Some(c) => Ok(c),
                None => Err(self.error(&format!("Unknown character name [{name}]"))),
            };
        }
        Err(self.error("Illegal character name escape sequence"))
    }
}

/// A quantifier as `closure` builds it.
#[derive(Clone, Copy)]
enum Quantifier {
    Ques {
        possessive: bool,
    },
    Curly {
        cmin: i32,
        cmax: i32,
        possessive: bool,
        /// `curly()` (`*`, `+`, `{n,}`) with a greedy `qtype`: a `CharProperty` becomes `CharPropertyGreedy`.
        greedy_open: bool,
    },
}

impl Quantifier {
    fn wrap(self, atom: Vec<N>, is_char: bool) -> N {
        match self {
            Quantifier::Ques { .. } => N::Ques {
                atom,
                independent: false,
            },
            Quantifier::Curly {
                cmin, greedy_open, ..
            } if greedy_open && is_char => N::Greedy { cmin },
            Quantifier::Curly { cmin, cmax, .. } => N::Curly { atom, cmin, cmax },
        }
    }
}

/// A code point as Java's `(char)` / `String` would show it in a name (lone surrogates cannot occur in Rust input).
fn java_char(c: i32) -> char {
    char::from_u32(c as u32).unwrap_or('\u{FFFD}')
}

/// `Character.UnicodeScript.forName` (upper-cased with `Locale.ENGLISH`).
fn unicode_script(name: &str) -> bool {
    SCRIPTS.binary_search(&name.to_uppercase().as_str()).is_ok()
}

/// `Character.UnicodeBlock.forName` (upper-cased with `Locale.US`).
fn unicode_block(name: &str) -> bool {
    BLOCKS.binary_search(&name.to_uppercase().as_str()).is_ok()
}

/// `CharPredicates.forUnicodeProperty`: binary properties, then the POSIX names, upper-cased.
fn unicode_property(name: &str) -> bool {
    let upper = name.to_uppercase();
    matches!(
        upper.as_str(),
        "ALPHABETIC"
            | "ASSIGNED"
            | "CONTROL"
            | "EMOJI"
            | "EMOJI_PRESENTATION"
            | "EMOJI_MODIFIER"
            | "EMOJI_MODIFIER_BASE"
            | "EMOJI_COMPONENT"
            | "EXTENDED_PICTOGRAPHIC"
            | "HEXDIGIT"
            | "HEX_DIGIT"
            | "IDEOGRAPHIC"
            | "JOINCONTROL"
            | "JOIN_CONTROL"
            | "LETTER"
            | "LOWERCASE"
            | "NONCHARACTERCODEPOINT"
            | "NONCHARACTER_CODE_POINT"
            | "TITLECASE"
            | "PUNCTUATION"
            | "UPPERCASE"
            | "WHITESPACE"
            | "WHITE_SPACE"
            | "WORD"
    ) || posix_name(&upper)
}

/// `CharPredicates.getPosixPredicate` (the name already upper-cased).
fn posix_name(upper: &str) -> bool {
    matches!(
        upper,
        "ALPHA"
            | "LOWER"
            | "UPPER"
            | "SPACE"
            | "PUNCT"
            | "XDIGIT"
            | "ALNUM"
            | "CNTRL"
            | "DIGIT"
            | "BLANK"
            | "GRAPH"
            | "PRINT"
    )
}

/// `CharPredicates.forProperty`: categories, POSIX classes and `java*` methods, case-sensitive.
fn property(name: &str) -> bool {
    matches!(
        name,
        "Cn" | "Lu"
            | "Ll"
            | "Lt"
            | "Lm"
            | "Lo"
            | "Mn"
            | "Me"
            | "Mc"
            | "Nd"
            | "Nl"
            | "No"
            | "Zs"
            | "Zl"
            | "Zp"
            | "Cc"
            | "Cf"
            | "Co"
            | "Cs"
            | "Pd"
            | "Ps"
            | "Pe"
            | "Pc"
            | "Po"
            | "Sm"
            | "Sc"
            | "Sk"
            | "So"
            | "Pi"
            | "Pf"
            | "L"
            | "M"
            | "N"
            | "Z"
            | "C"
            | "P"
            | "S"
            | "LC"
            | "LD"
            | "L1"
            | "all"
            | "ASCII"
            | "Alnum"
            | "Alpha"
            | "Blank"
            | "Cntrl"
            | "Digit"
            | "Graph"
            | "Lower"
            | "Print"
            | "Punct"
            | "Space"
            | "Upper"
            | "XDigit"
            | "javaLowerCase"
            | "javaUpperCase"
            | "javaAlphabetic"
            | "javaIdeographic"
            | "javaTitleCase"
            | "javaDigit"
            | "javaDefined"
            | "javaLetter"
            | "javaLetterOrDigit"
            | "javaJavaIdentifierStart"
            | "javaJavaIdentifierPart"
            | "javaUnicodeIdentifierStart"
            | "javaUnicodeIdentifierPart"
            | "javaIdentifierIgnorable"
            | "javaSpaceChar"
            | "javaWhitespace"
            | "javaISOControl"
            | "javaMirrored"
    )
}

/// `Character.codePointOf`: `trim()`, upper-cased, then a name of `CharacterName` (the oracle JVM's table, front-coded
/// in `java_char_names.txt`: shared-prefix length, rest of the name, code point in hex), or the `getName` form of a
/// character without one (its block's name with spaces, a space, its code point in upper-case hex).
fn code_point_of(name: &str) -> Option<i32> {
    let name = name.trim_matches(|c: char| c <= ' ').to_uppercase();
    let mut previous = String::new();
    for line in include_str!("char_names.txt").lines() {
        let mut parts = line.splitn(3, ';');
        let (Some(shared), Some(rest), Some(hex)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        previous.truncate(shared.parse().unwrap_or(0));
        previous.push_str(rest);
        if previous == name {
            return i32::from_str_radix(hex, 16).ok();
        }
    }
    let (block, hex) = name.rsplit_once(' ')?;
    let cp = u32::from_str_radix(hex, 16).ok()?;
    UNNAMED
        .iter()
        .find(|(first, last, b)| (*first..=*last).contains(&cp) && *b == block)
        .filter(|_| format!("{cp:X}") == hex)
        .map(|_| cp as i32)
}

/// Assigned code points without a `CharacterName` entry, by block (`Character.getName`'s fallback), from the oracle's
/// JVM.
static UNNAMED: &[(u32, u32, &str)] = &[
    (0x84, 0x84, "LATIN 1 SUPPLEMENT"),
    (0x3400, 0x4DBF, "CJK UNIFIED IDEOGRAPHS EXTENSION A"),
    (0x4E00, 0x9FFF, "CJK UNIFIED IDEOGRAPHS"),
    (0xAC00, 0xD7A3, "HANGUL SYLLABLES"),
    (0xD800, 0xDB7F, "HIGH SURROGATES"),
    (0xDB80, 0xDBFF, "HIGH PRIVATE USE SURROGATES"),
    (0xDC00, 0xDFFF, "LOW SURROGATES"),
    (0xE000, 0xF8FF, "PRIVATE USE AREA"),
    (0x17000, 0x187F7, "TANGUT"),
    (0x18D00, 0x18D08, "TANGUT SUPPLEMENT"),
    (0x20000, 0x2A6DF, "CJK UNIFIED IDEOGRAPHS EXTENSION B"),
    (0x2A700, 0x2B739, "CJK UNIFIED IDEOGRAPHS EXTENSION C"),
    (0x2B740, 0x2B81D, "CJK UNIFIED IDEOGRAPHS EXTENSION D"),
    (0x2B820, 0x2CEA1, "CJK UNIFIED IDEOGRAPHS EXTENSION E"),
    (0x2CEB0, 0x2EBE0, "CJK UNIFIED IDEOGRAPHS EXTENSION F"),
    (0x30000, 0x3134A, "CJK UNIFIED IDEOGRAPHS EXTENSION G"),
    (0x31350, 0x323AF, "CJK UNIFIED IDEOGRAPHS EXTENSION H"),
    (0xF0000, 0xFFFFD, "SUPPLEMENTARY PRIVATE USE AREA A"),
    (0x100000, 0x10FFFD, "SUPPLEMENTARY PRIVATE USE AREA B"),
];

#[cfg(test)]
mod tests {
    use super::check;

    /// Answers of `Pattern.compile` on the oracle's JVM (`OK`, or `PatternSyntaxException.getMessage()`), one per
    /// kind of error; 44 018 random patterns agreed with that JVM before the table was frozen.
    #[test]
    fn compile_errors_are_javas() {
        let cases: &[(&str, Option<&str>)] = &[
            ("d0\\p{gc=Lu}\t", None),
            ("!\\p{IsLatin}", None),
            ("\\\\x4b-z]\\P{Lower}", None),
            ("(?i)(?-x)!", None),
            ("\\p{Alpha}u\\p{InBasic Latin}", None),
            ("Bs\\uD83D\\uDE00:x$9", None),
            ("d^ (?u)", None),
            ("XBB.k", None),
            ("*", Some("Dangling meta character '*' near index 0\n*\n^")),
            ("+", Some("Dangling meta character '+' near index 0\n+\n^")),
            ("?", Some("Dangling meta character '?' near index 0\n?\n^")),
            (
                "\\p{}",
                Some("Empty character family near index 3\n\\p{}\n   ^"),
            ),
            (
                "\\x{110000}",
                Some("Hexadecimal codepoint is too big near index 8\n\\x{110000}\n        ^"),
            ),
            (
                "\\u1",
                Some("Illegal Unicode escape sequence near index 3\n\\u1"),
            ),
            (
                "\\N",
                Some("Illegal character name escape sequence near index 2\n\\N"),
            ),
            ("[a-", Some("Illegal character range near index 3\n[a-")),
            (
                "\\c",
                Some("Illegal control escape sequence near index 1\n\\c\n ^"),
            ),
            (
                "\\x",
                Some("Illegal hexadecimal escape sequence near index 2\n\\x"),
            ),
            (
                "\\0",
                Some("Illegal octal escape sequence near index 2\n\\0"),
            ),
            ("{", Some("Illegal repetition near index 1\n{")),
            (
                "{3,1}",
                Some("Illegal repetition range near index 4\n{3,1}\n    ^"),
            ),
            (
                "\\E",
                Some("Illegal/unsupported escape sequence near index 1\n\\E\n ^"),
            ),
            (
                "(?<=\\1)",
                Some(
                    "Look-behind group does not have an obvious maximum length near index 5\n(?<=\\1)\n     ^",
                ),
            ),
            (
                "D(?<n>(?<n>>)* >",
                Some(
                    "Named capturing group <n> is already defined near index 10\nD(?<n>(?<n>>)* >\n          ^",
                ),
            ),
            ("[", Some("Unclosed character class near index 0\n[\n^")),
            (
                "\\N{abc",
                Some("Unclosed character name escape sequence near index 5\n\\N{abc\n     ^"),
            ),
            (
                "a*?\n{2",
                Some("Unclosed counted closure near index 6\na*?\n{2"),
            ),
            ("(", Some("Unclosed group near index 1\n(")),
            (
                "\\x{1,3}ab(?u)9",
                Some("Unclosed hexadecimal escape sequence near index 4\n\\x{1,3}ab(?u)9\n    ^"),
            ),
            ("\\", Some("Unescaped trailing backslash near index 1\n\\")),
            (
                "\\N{ADLAM SMALL LETTER BH}",
                Some(
                    "Unknown character name [ADLAM SMALL LETTER BH] near index 24\n\\N{ADLAM SMALL LETTER BH}\n                        ^",
                ),
            ),
            (
                "\\N{HANGUL SYLLABLES D5C}",
                Some(
                    "Unknown character name [HANGUL SYLLABLES D5C] near index 23\n\\N{HANGUL SYLLABLES D5C}\n                       ^",
                ),
            ),
            (
                "\\N{HENTAIGANA LETTER NA-}",
                Some(
                    "Unknown character name [HENTAIGANA LETTER NA-] near index 24\n\\N{HENTAIGANA LETTER NA-}\n                        ^",
                ),
            ),
            (
                "\\N{LINEAR A SIGN A50}",
                Some(
                    "Unknown character name [LINEAR A SIGN A50] near index 20\n\\N{LINEAR A SIGN A50}\n                    ^",
                ),
            ),
            (
                "\\P",
                Some("Unknown character property name {\u{0}} near index 2\n\\P"),
            ),
            (
                "(?$&(?>",
                Some("Unknown group type near index 2\n(?$&(?>\n  ^"),
            ),
            ("(?", Some("Unknown inline modifier near index 2\n(?")),
            (")", Some("Unmatched closing ')'\n)")),
            (
                "}\\ky$",
                Some(
                    "\\k is not followed by '<' for named capturing group near index 3\n}\\ky$\n   ^",
                ),
            ),
            (
                "(?<",
                Some("capturing group name does not start with a Latin letter near index 3\n(?<"),
            ),
            (
                "\\k<m>",
                Some("named capturing group <m> does not exist near index 4\n\\k<m>\n    ^"),
            ),
            (
                "\\k<n>",
                Some("named capturing group <n> does not exist near index 4\n\\k<n>\n    ^"),
            ),
            (
                "(?<B",
                Some("named capturing group is missing trailing '>' near index 4\n(?<B"),
            ),
        ];
        for (pattern, expected) in cases {
            let actual = check(pattern).err().map(|e| e.message(pattern));
            assert_eq!(actual.as_deref(), *expected, "{pattern:?}");
        }
    }

    /// The oracle's JVM on a fresh start: nested groups compile up to 3636 levels, nested classes up
    /// to 8830; one level more answers `Stack overflow during pattern compilation` at the cursor.
    #[test]
    fn nesting_overflows_where_a_fresh_jvm_does() {
        let nest = |open: &str, close: &str, depth: usize| {
            format!("{}a{}", open.repeat(depth), close.repeat(depth))
        };
        for (open, close, last_ok) in [("(", ")", 3636), ("(?:", ")", 3636), ("[", "]", 8830)] {
            assert_eq!(
                check(&nest(open, close, last_ok)),
                Ok(()),
                "{open} {last_ok}"
            );
            let over = nest(open, close, last_ok + 1);
            let e = check(&over).expect_err("overflow");
            assert_eq!(
                e.description, "Stack overflow during pattern compilation",
                "{open}"
            );
            assert!(e.index > 0, "{open}");
        }
        // Mixed nesting spends both: 2000 groups leave room for fewer than 8830 classes.
        let mixed = format!(
            "{}{}a{}{}",
            "(".repeat(2000),
            "[".repeat(3900),
            "]".repeat(3900),
            ")".repeat(2000)
        );
        assert_eq!(check(&mixed), Ok(()));
        let mixed = format!(
            "{}{}a{}{}",
            "(".repeat(2000),
            "[".repeat(4000),
            "]".repeat(4000),
            ")".repeat(2000)
        );
        assert!(check(&mixed).is_err());
    }
}
