//! `UPConfigUtils.parseConfig`: Jackson 2.19 (`UTF8StreamJsonParser` and the databind deserializers) reading a
//! `kc.user.profile.config` text into `UPConfig`, for the message `DeclarativeUserProfileProviderFactory`
//! answers when it fails (`ComponentValidationException(e.getMessage())`).
//!
//! The reader follows Jackson's streaming order: the first failure in document order decides, a field name is read
//! together with the head of its value, a string value is read only when a deserializer asks for its text, and the
//! location of each failure is the one Jackson reports (the current byte, the byte before it, or the start of the
//! current token, per failure). Deserializers prepend their reference to the failure's path as Jackson's do: a bean
//! property and a collection element always, a map entry only for a mapping failure. Whatever this reader cannot tell
//! for certain (a lone surrogate in a field name or a message, extreme nesting or lengths, a non-numeric infinity, a
//! large exponent) is [`Read::Unknown`], never a guess.
//!
//! [`normalized`] gives the text Jackson binds in a form keyclaw's own JSON reader takes: the root value without
//! the trailing content Jackson does not read, and each lone surrogate escape of a string value (a Java `String` holds
//! it; a Rust one cannot) as its stand-in character ([`crate::user_profile::lone_surrogate_char`]).

/// How Jackson reads a configuration text.
#[derive(Debug, PartialEq, Eq)]
pub enum Read {
    /// Bound to a `UPConfig` (trailing content after the root value is not read, as `readValue` does not).
    Bound {
        /// The root value ends before the end of the text.
        trailing: bool,
    },
    /// Jackson's exception message (before `MessageFormat`).
    Refused(String),
    /// Bound, but `UPConfigUtils.validate` meets a `null` (the root, or an attribute or group entry) and fails with a
    /// `NullPointerException`.
    NullEntry,
    /// keyclaw cannot tell what Jackson does.
    Unknown(String),
}

/// Reads `text` as `JsonSerialization.readValue(InputStream, UPConfig.class)` does.
pub fn read(text: &str) -> Read {
    let mut p = Parser::new(text.as_bytes());
    match p.root() {
        Ok(()) if p.saw_null => Read::NullEntry,
        Ok(()) => Read::Bound {
            trailing: !text.as_bytes()[p.i..]
                .iter()
                .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')),
        },
        Err(Stop::Fail(f)) => {
            let message = f.message();
            if message
                .chars()
                .any(|c| crate::user_profile::lone_surrogate(c).is_some())
            {
                Read::Unknown("a lone surrogate in Jackson's message".into())
            } else {
                Read::Refused(message)
            }
        }
        Err(Stop::Null) => Read::NullEntry,
        Err(Stop::Unknown(why)) => Read::Unknown(why),
    }
}

/// Reads `bytes` as `JsonSerialization.readValue(InputStream, Map.class)` does (an untyped `LinkedHashMap`): the same
/// streaming parser, the root bound as a map of untyped values. [`Read::NullEntry`] is a `null` root. With it, the
/// root object's member names in document order, each once, as far as the parser got.
pub fn read_map(bytes: &[u8]) -> (Read, Vec<String>) {
    let (read, names, _) = read_untyped_map(bytes);
    (read, names)
}

/// A value as Jackson's `UntypedObjectDeserializer` binds it (`USE_BIG_INTEGER_FOR_INTS` and
/// `USE_BIG_DECIMAL_FOR_FLOATS` off).
#[derive(Debug, Clone, PartialEq)]
pub enum Untyped {
    Null,
    Bool(bool),
    /// An `Integer`, `Long` or `BigInteger`, as its `toString()` (the text as written, but `-0` is the int `0`).
    Int(String),
    /// A `Double` (`Double.parseDouble`: beyond `Double.MAX_VALUE` it is infinite).
    Double(f64),
    Str(String),
    Array(Vec<Untyped>),
    /// A `LinkedHashMap`: a repeated name keeps its first position and takes the last value.
    Object(Vec<(String, Untyped)>),
}

impl Untyped {
    /// The integer's Java type: `int`, `long` or `BigInteger` (`None` for any other value).
    pub fn int_kind(&self) -> Option<&'static str> {
        let Untyped::Int(text) = self else {
            return None;
        };
        Some(if text.parse::<i32>().is_ok() {
            "int"
        } else if text.parse::<i64>().is_ok() {
            "long"
        } else {
            "BigInteger"
        })
    }
}

/// `LinkedHashMap.put`.
fn put(members: &mut Vec<(String, Untyped)>, key: String, value: Untyped) {
    match members.iter_mut().find(|(k, _)| *k == key) {
        Some(member) => member.1 = value,
        None => members.push((key, value)),
    }
}

/// [`read_map`] with the root object's members as Jackson binds them (when it binds a map: [`Read::Bound`]).
pub fn read_untyped_map(bytes: &[u8]) -> (Read, Vec<String>, Vec<(String, Untyped)>) {
    const MAP_OBJECT: &str = "java.util.LinkedHashMap<java.lang.Object,java.lang.Object>";
    // `ByteSourceJsonBootstrapper` skips a UTF-8 byte order mark.
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let mut p = Parser::new(bytes);
    let mut names: Vec<String> = Vec::new();
    let mut members: Vec<(String, Untyped)> = Vec::new();
    let result = match p.next_token() {
        Ok(None) => return (Read::Unknown("no content".into()), names, members),
        Ok(Some(Tok::Null)) => return (Read::NullEntry, names, members),
        // `MapDeserializer` over the root object, recording its member names.
        Ok(Some(Tok::StartObject)) => (|| loop {
            match p.next_token()? {
                Some(Tok::EndObject) => return Ok(()),
                Some(Tok::FieldName) => {}
                _ => return unknown("an object member that is no field name"),
            }
            let key = p.name.clone();
            if !names.contains(&key) {
                names.push(key.clone());
            }
            let value = p.next_token()?.unwrap_or(Tok::Null);
            let value = p.value(value).map_err(|e| wrap_entry(e, &key))?;
            put(&mut members, key, value);
        })(),
        Ok(Some(t)) => p.map(MAP_OBJECT, false, t),
        Err(e) => Err(e),
    };
    let read = match result {
        // A Java `String` holds a lone surrogate; a Rust one cannot.
        Ok(()) if !p.lone.is_empty() => {
            Read::Unknown("a lone surrogate escape in a string value".into())
        }
        Ok(()) => Read::Bound {
            trailing: !bytes[p.i..]
                .iter()
                .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')),
        },
        Err(Stop::Fail(f)) => {
            let message = f.message();
            if message
                .chars()
                .any(|c| crate::user_profile::lone_surrogate(c).is_some())
            {
                Read::Unknown("a lone surrogate in Jackson's message".into())
            } else {
                Read::Refused(message)
            }
        }
        Err(Stop::Null) => Read::NullEntry,
        Err(Stop::Unknown(why)) => Read::Unknown(why),
    };
    (read, names, members)
}

/// The text Jackson binds to a `UPConfig` without a `null` entry, as [`crate::json::parse`] reads it into the
/// same values: the root value only, lone surrogate escapes of string values as their stand-in characters. `None` when
/// Jackson does not bind it, or keyclaw cannot tell.
pub fn normalized(text: &str) -> Option<String> {
    let mut p = Parser::new(text.as_bytes());
    if p.root().is_err() || p.saw_null {
        return None;
    }
    let mut out = String::with_capacity(p.i);
    let mut at = 0;
    for &(start, end, unit) in &p.lone {
        out.push_str(&text[at..start]);
        out.push(crate::user_profile::lone_surrogate_char(unit));
        at = end;
    }
    out.push_str(&text[at..p.i]);
    Some(out)
}

const SOURCE: &str = "[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled)";
const VALID_VALUES: &str =
    "(JSON String, Number, Array, Object or token 'null', 'true' or 'false')";
const MAX_DEPTH: usize = 900;
const MAX_TOKEN: usize = 256;
const MAX_NUMBER: usize = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    StartObject,
    EndObject,
    StartArray,
    EndArray,
    FieldName,
    Str,
    Int,
    Float,
    True,
    False,
    Null,
}

impl Tok {
    /// `JsonToken.name()`.
    fn name(self) -> &'static str {
        match self {
            Tok::StartObject => "START_OBJECT",
            Tok::EndObject => "END_OBJECT",
            Tok::StartArray => "START_ARRAY",
            Tok::EndArray => "END_ARRAY",
            Tok::FieldName => "FIELD_NAME",
            Tok::Str => "VALUE_STRING",
            Tok::Int => "VALUE_NUMBER_INT",
            Tok::Float => "VALUE_NUMBER_FLOAT",
            Tok::True => "VALUE_TRUE",
            Tok::False => "VALUE_FALSE",
            Tok::Null => "VALUE_NULL",
        }
    }

    /// `JsonToken.valueDescFor`.
    fn shape(self) -> &'static str {
        match self {
            Tok::StartObject | Tok::EndObject | Tok::FieldName => "Object value",
            Tok::StartArray | Tok::EndArray => "Array value",
            Tok::Str => "String value",
            Tok::Int => "Integer value",
            Tok::Float => "Floating-point value",
            Tok::True | Tok::False => "Boolean value",
            Tok::Null => "Null value",
        }
    }
}

/// A Jackson exception: its original message with the location, the reference path, and whether it is a
/// `DatabindException` (map deserializers wrap only those).
#[derive(Debug)]
struct Fail {
    text: String,
    path: Vec<String>,
    databind: bool,
}

impl Fail {
    fn message(&self) -> String {
        if self.path.is_empty() {
            return self.text.clone();
        }
        format!(
            "{} (through reference chain: {})",
            self.text,
            self.path.join("->")
        )
    }
}

#[derive(Debug)]
enum Stop {
    Fail(Fail),
    Null,
    Unknown(String),
}

type R<T> = Result<T, Stop>;

fn unknown<T>(why: &str) -> R<T> {
    Err(Stop::Unknown(why.to_owned()))
}

/// `wrapAndThrow` of a bean property, or `JsonMappingException.wrapWithPath` of a collection element: always.
fn wrap(e: Stop, reference: String) -> Stop {
    match e {
        Stop::Fail(mut f) => {
            f.path.insert(0, reference);
            f.databind = true;
            Stop::Fail(f)
        }
        other => other,
    }
}

/// `ContainerDeserializerBase.wrapAndThrow` of a map entry: only a `DatabindException`.
fn wrap_entry(e: Stop, key: &str) -> Stop {
    match e {
        Stop::Fail(f) if f.databind => {
            wrap(Stop::Fail(f), format!("java.util.LinkedHashMap[\"{key}\"]"))
        }
        other => other,
    }
}

/// `ParserMinimalBase._getCharDesc`.
/// A field name's escaped unit as `_parseEscapedName` appends it to the name's bytes: UTF-8 of up to three bytes (a
/// surrogate unit on its own).
fn jackson_utf8(unit: u16, out: &mut Vec<u8>) {
    let ch = u32::from(unit);
    if ch < 0x80 {
        out.push(ch as u8);
    } else if ch < 0x800 {
        out.extend([0xC0 | (ch >> 6) as u8, 0x80 | (ch & 0x3F) as u8]);
    } else {
        out.extend([
            0xE0 | (ch >> 12) as u8,
            0x80 | ((ch >> 6) & 0x3F) as u8,
            0x80 | (ch & 0x3F) as u8,
        ]);
    }
}

fn char_desc(c: u32) -> R<String> {
    if c > 0xFFFF {
        return unknown("a supplementary character in a parser message");
    }
    if c < 0x20 || (0x7F..=0x9F).contains(&c) {
        return Ok(format!("(CTRL-CHAR, code {c})"));
    }
    let ch = char::from_u32(c).unwrap_or('\u{FFFD}');
    if c > 255 {
        return Ok(format!("'{ch}' (code {c} / 0x{c:x})"));
    }
    Ok(format!("'{ch}' (code {c})"))
}

/// `Character.isJavaIdentifierPart` of an ASCII character.
fn identifier_part(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || b == b'_'
        || b == b'$'
        || b <= 0x08
        || (0x0E..=0x1B).contains(&b)
        || b == 0x7F
}

/// `Character.isJavaIdentifierStart` of an ASCII character.
fn identifier_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

/// `Character.isJavaIdentifierStart` (`start`) or `isJavaIdentifierPart` of a Java `char` (a UTF-16 unit).
fn java_identifier(c: u32, start: bool) -> bool {
    static START: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[\p{L}\p{Nl}\p{Sc}\p{Pc}]$").expect("pattern")
    });
    static PART: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[\p{L}\p{Nl}\p{Sc}\p{Pc}\p{Nd}\p{Mn}\p{Mc}\p{Cf}]$").expect("pattern")
    });
    if let Ok(b) = u8::try_from(c)
        && b < 0x80
    {
        return if start {
            identifier_start(b)
        } else {
            identifier_part(b)
        };
    }
    // `isIdentifierIgnorable`'s C1 controls.
    if !start && (0x80..=0x9F).contains(&c) {
        return true;
    }
    // A surrogate unit is `Cs`: neither.
    char::from_u32(c).is_some_and(|ch| {
        let mut buf = [0u8; 4];
        let text = ch.encode_utf8(&mut buf);
        if start {
            START.is_match(text)
        } else {
            PART.is_match(text)
        }
    })
}

/// `String.trim`: every character up to U+0020 at either end.
fn java_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// `Double.toString` (JDK 19 and later: the shortest decimal that rounds to the value).
pub(crate) fn java_double(text: &str) -> Option<String> {
    let v: f64 = text.parse().ok()?;
    if !v.is_finite() {
        return None;
    }
    if v == 0.0 {
        return Some(if v.is_sign_negative() { "-0.0" } else { "0.0" }.to_owned());
    }
    if (1e-3..1e7).contains(&v.abs()) {
        let s = format!("{v}");
        return Some(if s.contains('.') { s } else { format!("{s}.0") });
    }
    let s = format!("{v:e}");
    let (mantissa, exponent) = s.split_once('e')?;
    let mantissa = if mantissa.contains('.') {
        mantissa.to_owned()
    } else {
        format!("{mantissa}.0")
    };
    Some(format!("{mantissa}E{exponent}"))
}

#[derive(Clone, Copy)]
enum Scope {
    Root,
    Array {
        line: usize,
        column: usize,
        entries: usize,
    },
    Object {
        line: usize,
        column: usize,
        entries: usize,
    },
}

/// The Java type of a `UPConfig` property.
#[derive(Clone, Copy)]
enum Ty {
    Str,
    /// `boolean`.
    Bool,
    /// `UPConfig.UnmanagedAttributePolicy`.
    Policy,
    Bean(&'static Bean),
    /// `List<bean>` (an `ArrayList`).
    List(&'static Bean),
    /// `Set<String>` (a `HashSet`).
    Strings,
    /// `Map<String, Object>` (a `LinkedHashMap`).
    Map,
    /// `Map<String, Map<String, Object>>`.
    MapOfMaps,
}

struct Bean {
    class: &'static str,
    properties: &'static [(&'static str, Ty)],
    /// `@JsonIgnore`d accessors: skipped.
    ignored: &'static [&'static str],
    /// The known-property clause of `UnrecognizedPropertyException`, in Jackson's (hash) order.
    known: &'static str,
    /// A single-`String` constructor (`UPAttribute(String)`, `UPGroup(String)`).
    from_string: bool,
}

const POLICY: &str =
    "org.keycloak.representations.userprofile.config.UPConfig$UnmanagedAttributePolicy";
const POLICY_VALUES: [&str; 3] = ["ENABLED", "ADMIN_VIEW", "ADMIN_EDIT"];

static UP_CONFIG: Bean = Bean {
    class: "org.keycloak.representations.userprofile.config.UPConfig",
    properties: &[
        ("attributes", Ty::List(&UP_ATTRIBUTE)),
        ("groups", Ty::List(&UP_GROUP)),
        ("unmanagedAttributePolicy", Ty::Policy),
    ],
    ignored: &[],
    known: r#"3 known properties: "unmanagedAttributePolicy", "groups", "attributes""#,
    from_string: false,
};

static UP_ATTRIBUTE: Bean = Bean {
    class: "org.keycloak.representations.userprofile.config.UPAttribute",
    properties: &[
        ("name", Ty::Str),
        ("displayName", Ty::Str),
        ("validations", Ty::MapOfMaps),
        ("annotations", Ty::Map),
        ("required", Ty::Bean(&UP_REQUIRED)),
        ("permissions", Ty::Bean(&UP_PERMISSIONS)),
        ("selector", Ty::Bean(&UP_SELECTOR)),
        ("group", Ty::Str),
        ("multivalued", Ty::Bool),
        ("defaultValue", Ty::Str),
    ],
    ignored: &[],
    known: r#"10 known properties: "defaultValue", "annotations", "validations", "name", "multivalued", "displayName", "required", "permissions", "selector", "group""#,
    from_string: true,
};

static UP_REQUIRED: Bean = Bean {
    class: "org.keycloak.representations.userprofile.config.UPAttributeRequired",
    properties: &[("roles", Ty::Strings), ("scopes", Ty::Strings)],
    ignored: &["always"],
    known: r#"2 known properties: "roles", "scopes""#,
    from_string: false,
};

static UP_PERMISSIONS: Bean = Bean {
    class: "org.keycloak.representations.userprofile.config.UPAttributePermissions",
    properties: &[("view", Ty::Strings), ("edit", Ty::Strings)],
    ignored: &["empty"],
    known: r#"2 known properties: "edit", "view""#,
    from_string: false,
};

static UP_SELECTOR: Bean = Bean {
    class: "org.keycloak.representations.userprofile.config.UPAttributeSelector",
    properties: &[("scopes", Ty::Strings)],
    ignored: &[],
    known: r#"one known property: "scopes""#,
    from_string: false,
};

static UP_GROUP: Bean = Bean {
    class: "org.keycloak.representations.userprofile.config.UPGroup",
    properties: &[
        ("name", Ty::Str),
        ("displayHeader", Ty::Str),
        ("displayDescription", Ty::Str),
        ("annotations", Ty::Map),
    ],
    ignored: &[],
    known: r#"4 known properties: "displayDescription", "name", "annotations", "displayHeader""#,
    from_string: true,
};

const MAP: &str = "java.util.LinkedHashMap<java.lang.String,java.lang.Object>";
const MAP_OF_MAPS: &str =
    "java.util.LinkedHashMap<java.lang.String,java.util.Map<java.lang.String,java.lang.Object>>";

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    /// 1-based row and the offset its first byte has.
    row: usize,
    row_start: usize,
    /// `_currToken` (`None` before the first token) and `_nextToken` (a value read with its field name).
    cur: Option<Tok>,
    next: Option<Tok>,
    /// A string value whose content is not read yet (`_tokenIncomplete`); its content starts at `i`.
    incomplete: bool,
    /// `currentTokenLocation()` of the last value token.
    token_row: usize,
    token_column: usize,
    name: String,
    number: String,
    scopes: Vec<Scope>,
    saw_null: bool,
    /// The byte range and unit of each lone surrogate escape in a string value, in document order.
    lone: Vec<(usize, usize, u16)>,
}

impl<'a> Parser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Parser {
            b,
            i: 0,
            row: 1,
            row_start: 0,
            cur: None,
            next: None,
            incomplete: false,
            token_row: 1,
            token_column: 1,
            name: String::new(),
            number: String::new(),
            scopes: vec![Scope::Root],
            saw_null: false,
            lone: Vec::new(),
        }
    }

    // ---- locations and parser failures ------------------------------------------------------------------------

    fn at(row: usize, column: usize) -> String {
        format!("{SOURCE}; line: {row}, column: {column}]")
    }

    /// `currentLocation()`.
    fn here(&self) -> String {
        Self::at(self.row, self.i - self.row_start + 1)
    }

    /// `_currentLocationMinusOne()`.
    fn before(&self) -> String {
        Self::at(self.row, self.i - self.row_start)
    }

    fn parse_error<T>(message: String, location: String) -> R<T> {
        Err(Stop::Fail(Fail {
            text: format!("{message}\n at {location}"),
            path: Vec::new(),
            databind: false,
        }))
    }

    /// `_reportUnexpectedChar`, at the character just read.
    fn unexpected<T>(&self, c: u32, comment: &str) -> R<T> {
        Self::parse_error(
            format!("Unexpected character ({}): {comment}", char_desc(c)?),
            self.before(),
        )
    }

    fn unexpected_number<T>(&self, c: u32, comment: &str) -> R<T> {
        Self::parse_error(
            format!(
                "Unexpected character ({}) in numeric value: {comment}",
                char_desc(c)?
            ),
            self.before(),
        )
    }

    /// `_reportInvalidEOF()`: " in " and the current token.
    fn eof_in_token<T>(&self) -> R<T> {
        let token = self.cur.map_or("null", Tok::name);
        Self::parse_error(format!("Unexpected end-of-input in {token}"), self.here())
    }

    /// `_decodeCharForError` of the byte just read: the whole UTF-8 character, consumed.
    fn char_just_read(&mut self) -> u32 {
        let start = self.i - 1;
        let len = match self.b[start] {
            b if b < 0x80 => 1,
            b if b >= 0xF0 => 4,
            b if b >= 0xE0 => 3,
            _ => 2,
        };
        let end = (start + len).min(self.b.len());
        self.i = end;
        std::str::from_utf8(&self.b[start..end])
            .ok()
            .and_then(|s| s.chars().next())
            .map_or(0xFFFD, u32::from)
    }

    fn scope_desc(&self) -> &'static str {
        match self.scopes.last() {
            Some(Scope::Array { .. }) => "Array",
            Some(Scope::Object { .. }) => "Object",
            _ => "root",
        }
    }

    fn in_root(&self) -> bool {
        matches!(self.scopes.last(), Some(Scope::Root) | None)
    }

    fn in_array(&self) -> bool {
        matches!(self.scopes.last(), Some(Scope::Array { .. }))
    }

    fn in_object(&self) -> bool {
        matches!(self.scopes.last(), Some(Scope::Object { .. }))
    }

    /// `JsonReadContext.expectComma()`.
    fn expect_comma(&mut self) -> bool {
        match self.scopes.last_mut() {
            Some(Scope::Array { entries, .. } | Scope::Object { entries, .. }) => {
                *entries += 1;
                *entries > 1
            }
            _ => false,
        }
    }

    fn push(&mut self, t: Tok) -> R<()> {
        if self.scopes.len() > MAX_DEPTH {
            return unknown("nesting deeper than keyclaw follows Jackson");
        }
        let (line, column) = (self.token_row, self.token_column);
        match t {
            Tok::StartArray => self.scopes.push(Scope::Array {
                line,
                column,
                entries: 0,
            }),
            Tok::StartObject => self.scopes.push(Scope::Object {
                line,
                column,
                entries: 0,
            }),
            _ => {}
        }
        Ok(())
    }

    // ---- white space ------------------------------------------------------------------------------------------

    /// One white-space byte at `i - 1` (already consumed): line breaks counted, other control bytes refused.
    fn space(&mut self, c: u8) -> R<()> {
        match c {
            b' ' | b'\t' => Ok(()),
            b'\n' => {
                self.row += 1;
                self.row_start = self.i;
                Ok(())
            }
            b'\r' => {
                if self.b.get(self.i) == Some(&b'\n') {
                    self.i += 1;
                }
                self.row += 1;
                self.row_start = self.i;
                Ok(())
            }
            _ => Self::parse_error(
                format!(
                    "Illegal character ({}): only regular white space (\\r, \\n, \\t) is allowed between tokens{}",
                    char_desc(u32::from(c))?,
                    if c == 0x1E {
                        " (consider enabling `JsonReadFeature.ALLOW_RS_CONTROL_CHAR` to allow use of Record \
                         Separators (\\u001E))"
                    } else {
                        ""
                    }
                ),
                self.here(),
            ),
        }
    }

    /// The next non-white-space byte, consumed; `None` at the end of the input.
    fn skip_space(&mut self) -> R<Option<u8>> {
        while let Some(&c) = self.b.get(self.i) {
            self.i += 1;
            if c > b' ' {
                if c == b'/' {
                    return self.unexpected(
                        u32::from(b'/'),
                        "maybe a (non-standard) comment? (not recognized as one since Feature 'ALLOW_COMMENTS' \
                         not enabled for parser)",
                    );
                }
                return Ok(Some(c));
            }
            self.space(c)?;
        }
        Ok(None)
    }

    /// `_skipWSOrEnd`: at the end of the input inside a scope, `_handleEOF`.
    fn skip_space_or_end(&mut self) -> R<Option<u8>> {
        let c = self.skip_space()?;
        if c.is_none() {
            match self.scopes.last() {
                Some(Scope::Array { line, column, .. }) => {
                    return Self::parse_error(
                        format!(
                            "Unexpected end-of-input: expected close marker for Array (start marker at {})",
                            Self::at(*line, *column)
                        ),
                        self.here(),
                    );
                }
                Some(Scope::Object { line, column, .. }) => {
                    return Self::parse_error(
                        format!(
                            "Unexpected end-of-input: expected close marker for Object (start marker at {})",
                            Self::at(*line, *column)
                        ),
                        self.here(),
                    );
                }
                _ => {}
            }
        }
        Ok(c)
    }

    /// `_skipWS`: the end of the input is an error.
    fn skip_space_within(&mut self) -> R<u8> {
        match self.skip_space()? {
            Some(c) => Ok(c),
            None => Self::parse_error(
                format!(
                    "Unexpected end-of-input within/between {} entries",
                    self.scope_desc()
                ),
                self.here(),
            ),
        }
    }

    /// `_skipColon`: the colon, then the first byte of the value.
    fn skip_colon(&mut self) -> R<u8> {
        let c = self.skip_space_within()?;
        if c != b':' {
            return self.unexpected(
                u32::from(c),
                "was expecting a colon to separate field name and value",
            );
        }
        self.skip_space_within()
    }

    // ---- tokens -----------------------------------------------------------------------------------------------

    /// `_updateLocation()` after the first byte of a token was read.
    fn mark_token(&mut self) {
        self.token_row = self.row;
        self.token_column = self.i - self.row_start;
    }

    /// `nextToken()` (and `nextFieldName()`, which reads the same way).
    fn next_token(&mut self) -> R<Option<Tok>> {
        if self.cur == Some(Tok::FieldName) {
            let t = self.next.take().unwrap_or(Tok::Null);
            self.push(t)?;
            self.cur = Some(t);
            return Ok(Some(t));
        }
        if self.incomplete {
            self.skip_string()?;
        }
        let Some(mut c) = self.skip_space_or_end()? else {
            self.cur = None;
            return Ok(None);
        };
        if c == b']' || c == b'}' {
            let (want, closes) = if c == b']' {
                (self.in_array(), '}')
            } else {
                (self.in_object(), ']')
            };
            if !want {
                return self.mismatched_close(c, closes);
            }
            self.scopes.pop();
            let t = if c == b']' {
                Tok::EndArray
            } else {
                Tok::EndObject
            };
            self.cur = Some(t);
            return Ok(Some(t));
        }
        if self.expect_comma() {
            if c != b',' {
                let comment = format!(
                    "was expecting comma to separate {} entries",
                    self.scope_desc()
                );
                return self.unexpected(u32::from(c), &comment);
            }
            c = self.skip_space_within()?;
        }
        if !self.in_object() {
            self.mark_token();
            let t = self.value_head(c)?;
            self.push(t)?;
            self.cur = Some(t);
            return Ok(Some(t));
        }
        self.name = self.field_name(c)?;
        self.cur = Some(Tok::FieldName);
        let c = self.skip_colon()?;
        self.mark_token();
        self.next = Some(self.value_head(c)?);
        Ok(Some(Tok::FieldName))
    }

    /// `_reportMismatchedEndMarker`.
    fn mismatched_close<T>(&self, actual: u8, expected: char) -> R<T> {
        let (line, column) = match self.scopes.last() {
            Some(Scope::Array { line, column, .. } | Scope::Object { line, column, .. }) => {
                (*line, *column)
            }
            _ => return unknown("a close marker at the root"),
        };
        Self::parse_error(
            format!(
                "Unexpected close marker '{}': expected '{expected}' (for {} starting at {})",
                actual as char,
                self.scope_desc(),
                Self::at(line, column)
            ),
            self.before(),
        )
    }

    /// The token a value starting with `c` (consumed) is; numbers and literals are read whole, a string only opened.
    fn value_head(&mut self, c: u8) -> R<Tok> {
        match c {
            b'"' => {
                self.incomplete = true;
                Ok(Tok::Str)
            }
            b'[' => Ok(Tok::StartArray),
            b'{' => Ok(Tok::StartObject),
            b't' => self.literal("true").map(|()| Tok::True),
            b'f' => self.literal("false").map(|()| Tok::False),
            b'n' => self.literal("null").map(|()| Tok::Null),
            b'-' => self.signed_number(),
            b'0'..=b'9' => self.unsigned_number(c),
            _ => self.unexpected_value(c),
        }
    }

    /// `_matchToken`: the rest of a literal, which must not run on into identifier characters.
    fn literal(&mut self, word: &str) -> R<()> {
        let w = word.as_bytes();
        for k in 1..w.len() {
            if self.b.get(self.i) != Some(&w[k]) {
                return self.invalid_token(&word[..k]);
            }
            self.i += 1;
        }
        match self.b.get(self.i) {
            None => Ok(()),
            Some(&c) if c < b'0' || c == b']' || c == b'}' => Ok(()),
            // `_checkMatchEnd`: `_decodeCharForError` of the lead byte, which is not consumed, so a valid lead byte reads
            // itself as its middle byte.
            Some(&c) if c >= 0x80 => {
                if c & 0xE0 == 0xC0 || c & 0xF0 == 0xE0 || c & 0xF8 == 0xF0 {
                    self.i += 1;
                    Self::parse_error(format!("Invalid UTF-8 middle byte 0x{c:x}"), self.here())
                } else {
                    Self::parse_error(format!("Invalid UTF-8 start byte 0x{c:x}"), self.here())
                }
            }
            Some(&c) if identifier_part(c) => self.invalid_token(word),
            Some(_) => Ok(()),
        }
    }

    /// `_reportInvalidToken`: the token runs on over identifier characters (each decoded by `_decodeCharForError`, a
    /// Java `char`); the first other character is consumed.
    fn invalid_token<T>(&mut self, matched: &str) -> R<T> {
        let mut token = matched.to_owned();
        let mut units = matched.encode_utf16().count();
        while let Some(&c) = self.b.get(self.i) {
            self.i += 1;
            // `(char) _decodeCharForError(i)`: a supplementary code point keeps its low 16 bits.
            let unit = self.decode_for_error(c)? & 0xFFFF;
            if !java_identifier(unit, false) {
                break;
            }
            match char::from_u32(unit) {
                Some(ch) => token.push(ch),
                None => return unknown("a surrogate unit in an invalid token"),
            }
            units += 1;
            if units >= MAX_TOKEN {
                return unknown("an invalid token longer than Jackson reports");
            }
        }
        Self::parse_error(
            format!("Unrecognized token '{token}': was expecting {VALID_VALUES}"),
            self.here(),
        )
    }

    /// `_decodeCharForError` of the byte `first` (consumed): the code point of the UTF-8 sequence it leads, its other
    /// bytes consumed, or Jackson's UTF-8 failure.
    fn decode_for_error(&mut self, first: u8) -> R<u32> {
        let (mut c, needed) = match first {
            b if b < 0x80 => return Ok(u32::from(b)),
            b if b & 0xE0 == 0xC0 => (u32::from(b & 0x1F), 1),
            b if b & 0xF0 == 0xE0 => (u32::from(b & 0x0F), 2),
            b if b & 0xF8 == 0xF0 => (u32::from(b & 0x07), 3),
            b => {
                return Self::parse_error(format!("Invalid UTF-8 start byte 0x{b:x}"), self.here());
            }
        };
        for _ in 0..needed {
            let Some(d) = self.next_byte() else {
                return self.eof_in_token();
            };
            if d & 0xC0 != 0x80 {
                return Self::parse_error(
                    format!("Invalid UTF-8 middle byte 0x{d:x}"),
                    self.here(),
                );
            }
            c = (c << 6) | u32::from(d & 0x3F);
        }
        Ok(c)
    }

    /// `_handleUnexpectedValue`.
    fn unexpected_value<T>(&mut self, c: u8) -> R<T> {
        match c {
            b']' if self.in_array() => self.unexpected(u32::from(c), "expected a value"),
            b',' | b'}' => self.unexpected(u32::from(c), "expected a value"),
            b'N' => {
                self.literal("NaN")?;
                Self::parse_error(
                    "Non-standard token 'NaN': enable `JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS` to allow".into(),
                    self.here(),
                )
            }
            b'I' => {
                self.literal("Infinity")?;
                Self::parse_error(
                    "Non-standard token 'Infinity': enable `JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS` to allow"
                        .into(),
                    self.here(),
                )
            }
            b'+' => {
                let Some(&next) = self.b.get(self.i) else {
                    return Self::parse_error(
                        "Unexpected end-of-input in a Number value".into(),
                        self.here(),
                    );
                };
                self.i += 1;
                if next == b'I' {
                    return unknown("a signed infinity");
                }
                self.unexpected_number(
                    u32::from(b'+'),
                    "JSON spec does not allow numbers to have plus signs: enable \
                     `JsonReadFeature.ALLOW_LEADING_PLUS_SIGN_FOR_NUMBERS` to allow",
                )
            }
            // The byte itself as a (Latin-1) Java `char`.
            c if java_identifier(u32::from(c), true) => {
                self.invalid_token(&(c as char).to_string())
            }
            c => self.unexpected(
                u32::from(c),
                &format!("expected a valid value {VALID_VALUES}"),
            ),
        }
    }

    // ---- numbers ----------------------------------------------------------------------------------------------

    fn next_byte(&mut self) -> Option<u8> {
        let c = *self.b.get(self.i)?;
        self.i += 1;
        Some(c)
    }

    /// `_verifyNoLeadingZeroes` after a `0`.
    fn no_leading_zeroes(&self) -> R<()> {
        match self.b.get(self.i) {
            Some(c) if c.is_ascii_digit() => Self::parse_error(
                "Invalid numeric value: Leading zeroes not allowed".into(),
                self.here(),
            ),
            _ => Ok(()),
        }
    }

    fn signed_number(&mut self) -> R<Tok> {
        self.number = "-".into();
        let Some(c) = self.next_byte() else {
            return self.eof_in_token();
        };
        if c == b'.' {
            return self.unexpected(
                u32::from(c),
                &format!("expected a valid value {VALID_VALUES}"),
            );
        }
        if !c.is_ascii_digit() {
            if c == b'I' {
                return unknown("a negative infinity");
            }
            return self.unexpected_number(
                u32::from(c),
                "expected digit (0-9) to follow minus sign, for valid numeric value",
            );
        }
        self.digits(c)
    }

    fn unsigned_number(&mut self, c: u8) -> R<Tok> {
        self.number.clear();
        self.digits(c)
    }

    /// The integer part from its first digit `c` (consumed), then a fraction or exponent.
    fn digits(&mut self, c: u8) -> R<Tok> {
        if c == b'0' {
            self.no_leading_zeroes()?;
        }
        self.number.push(c as char);
        loop {
            let Some(c) = self.next_byte() else {
                return self.number_done(Tok::Int);
            };
            if c.is_ascii_digit() {
                self.number.push(c as char);
                continue;
            }
            if c == b'.' || c == b'e' || c == b'E' {
                return self.fraction(c);
            }
            self.i -= 1;
            if self.in_root() {
                self.root_space(c)?;
            }
            return self.number_done(Tok::Int);
        }
    }

    /// `_parseFloat` from `c` (`.`, `e` or `E`, consumed).
    fn fraction(&mut self, mut c: u8) -> R<Tok> {
        let mut eof = false;
        if c == b'.' {
            self.number.push('.');
            let mut digits = 0;
            loop {
                let Some(d) = self.next_byte() else {
                    eof = true;
                    break;
                };
                c = d;
                if !d.is_ascii_digit() {
                    break;
                }
                digits += 1;
                self.number.push(d as char);
            }
            if digits == 0 {
                return self
                    .unexpected_number(u32::from(c), "Decimal point not followed by a digit");
            }
        }
        if !eof && (c == b'e' || c == b'E') {
            self.number.push(c as char);
            let Some(mut d) = self.next_byte() else {
                return self.eof_in_token();
            };
            if d == b'-' || d == b'+' {
                self.number.push(d as char);
                let Some(e) = self.next_byte() else {
                    return self.eof_in_token();
                };
                d = e;
            }
            let mut digits = 0;
            while d.is_ascii_digit() {
                digits += 1;
                self.number.push(d as char);
                match self.next_byte() {
                    Some(e) => d = e,
                    None => {
                        eof = true;
                        break;
                    }
                }
            }
            if digits == 0 {
                return self
                    .unexpected_number(u32::from(d), "Exponent indicator not followed by a digit");
            }
            c = d;
        }
        if !eof {
            self.i -= 1;
            if self.in_root() {
                self.root_space(c)?;
            }
        }
        self.number_done(Tok::Float)
    }

    fn number_done(&self, t: Tok) -> R<Tok> {
        if self.number.len() > MAX_NUMBER {
            return unknown("a number longer than keyclaw follows Jackson");
        }
        Ok(t)
    }

    /// `_verifyRootSpace`: a root number is followed by white space (`c` is at `i`).
    fn root_space(&mut self, c: u8) -> R<()> {
        self.i += 1;
        match c {
            b' ' | b'\t' => Ok(()),
            b'\r' => {
                self.i -= 1;
                Ok(())
            }
            b'\n' => {
                self.row += 1;
                self.row_start = self.i;
                Ok(())
            }
            _ => self.unexpected(u32::from(c), "Expected space separating root-level values"),
        }
    }

    // ---- strings ----------------------------------------------------------------------------------------------

    /// `_decodeEscaped` after a backslash: the UTF-16 unit(s) it stands for.
    fn escape(&mut self, out: &mut Vec<u16>) -> R<()> {
        let Some(c) = self.next_byte() else {
            return Self::parse_error(
                "Unexpected end-of-input in character escape sequence".into(),
                self.here(),
            );
        };
        let unit = match c {
            b'b' => 0x08,
            b't' => 0x09,
            b'n' => 0x0A,
            b'f' => 0x0C,
            b'r' => 0x0D,
            b'"' | b'/' | b'\\' => u16::from(c),
            b'u' => {
                let mut value = 0u16;
                for _ in 0..4 {
                    let Some(h) = self.next_byte() else {
                        return Self::parse_error(
                            "Unexpected end-of-input in character escape sequence".into(),
                            self.here(),
                        );
                    };
                    let Some(digit) = (h as char).to_digit(16) else {
                        return self.unexpected(
                            u32::from(h),
                            "expected a hex-digit for character escape sequence",
                        );
                    };
                    value = (value << 4) | digit as u16;
                }
                value
            }
            _ => {
                let ch = self.char_just_read();
                return Self::parse_error(
                    format!("Unrecognized character escape {}", char_desc(ch)?),
                    self.before(),
                );
            }
        };
        out.push(unit);
        Ok(())
    }

    /// The rest of a quoted text after its opening quote: string content (`what` names it in the control-character
    /// message), or `None` at the end of the input.
    ///
    /// A string value's UTF-8 is decoded as `_finishString2` (and checked as `_skipString`) decodes it: an invalid
    /// start byte or middle byte fails where it is read, the end of the input inside a character is the end of the
    /// input in the token; overlong forms are accepted. A field name's bytes are collected first (an escape as the
    /// UTF-8 `_parseEscapedName` appends) and decoded after its closing quote, as `addName` decodes its quads.
    fn quoted(&mut self, what: &str) -> R<Option<String>> {
        let name = what == "name";
        let mut units: Vec<u16> = Vec::new();
        // The byte range of the escape each unit came from.
        let mut spans: Vec<Option<(usize, usize)>> = Vec::new();
        // A field name's bytes, decoded after its closing quote.
        let mut name_bytes: Vec<u8> = Vec::new();
        // What keyclaw cannot hold, reported only once Jackson has read the whole text without failing.
        let mut odd: Option<&'static str> = None;
        loop {
            let Some(c) = self.next_byte() else {
                return Ok(None);
            };
            match c {
                b'"' => break,
                b'\\' => {
                    let start = self.i - 1;
                    let from = units.len();
                    self.escape(&mut units)?;
                    spans.push(Some((start, self.i)));
                    if name {
                        for unit in units.drain(from..) {
                            jackson_utf8(unit, &mut name_bytes);
                        }
                        spans.pop();
                    }
                }
                c if c < 0x20 => {
                    return Self::parse_error(
                        format!(
                            "Illegal unquoted character ({}): has to be escaped using backslash to be included in \
                             {what}",
                            char_desc(u32::from(c))?
                        ),
                        self.before(),
                    );
                }
                c if name => name_bytes.push(c),
                c if c < 0x80 => {
                    units.push(u16::from(c));
                    spans.push(None);
                }
                c => {
                    for unit in self.string_utf8(c, &mut odd)? {
                        units.push(unit);
                        spans.push(None);
                    }
                }
            }
        }
        if name {
            units = self.name_utf8(&name_bytes, &mut odd)?;
            spans = vec![None; units.len()];
        }
        if let Some(why) = odd {
            return unknown(why);
        }
        // `String::from_utf16`, but a lone surrogate escape is kept as its stand-in character.
        let mut s = String::with_capacity(units.len());
        let mut lone = Vec::new();
        let mut k = 0;
        while k < units.len() {
            let u = units[k];
            if (0xD800..0xDC00).contains(&u)
                && units
                    .get(k + 1)
                    .is_some_and(|l| (0xDC00..0xE000).contains(l))
            {
                let code =
                    0x10000 + ((u32::from(u) - 0xD800) << 10) + (u32::from(units[k + 1]) - 0xDC00);
                s.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                k += 2;
                continue;
            }
            if (0xD800..0xE000).contains(&u) {
                if name {
                    return unknown("a lone surrogate in a field name");
                }
                // A lone surrogate encoded in UTF-8 (CESU-8 halves apart): `lone` keeps escapes only.
                let Some((start, end)) = spans[k] else {
                    return unknown("a lone surrogate encoded in UTF-8");
                };
                s.push(crate::user_profile::lone_surrogate_char(u));
                lone.push((start, end, u));
            } else {
                let ch = char::from_u32(u32::from(u)).unwrap_or('\u{FFFD}');
                if crate::user_profile::lone_surrogate(ch).is_some() {
                    return unknown("a character keyclaw uses for lone surrogates");
                }
                s.push(ch);
            }
            k += 1;
        }
        self.lone.extend(lone);
        Ok(Some(s))
    }

    /// The next byte of a string value's multi-byte character (`_decodeUtf8_*`, `_skipUtf8_*`): the end of the input
    /// fails in the current token, a byte that is no continuation byte fails just after it.
    fn continuation(&mut self) -> R<u32> {
        let Some(d) = self.next_byte() else {
            return self.eof_in_token();
        };
        if d & 0xC0 != 0x80 {
            return Self::parse_error(format!("Invalid UTF-8 middle byte 0x{d:x}"), self.here());
        }
        Ok(u32::from(d & 0x3F))
    }

    /// The UTF-16 units of the string value character led by `c` (consumed, `>= 0x80`), as `_finishString2` writes
    /// them; `odd` notes a value keyclaw cannot hold.
    fn string_utf8(&mut self, c: u8, odd: &mut Option<&'static str>) -> R<Vec<u16>> {
        let c = u32::from(c);
        // `INPUT_CODES_UTF8`: 2, 3 or 4 by the lead byte's high bits, else `_reportInvalidChar`.
        let (mut code, needed) = if c & 0xE0 == 0xC0 {
            (c & 0x1F, 1)
        } else if c & 0xF0 == 0xE0 {
            (c & 0x0F, 2)
        } else if c & 0xF8 == 0xF0 {
            (c & 0x07, 3)
        } else {
            return Self::parse_error(format!("Invalid UTF-8 start byte 0x{c:x}"), self.here());
        };
        for _ in 0..needed {
            code = (code << 6) | self.continuation()?;
        }
        if needed < 3 {
            // A 3-byte surrogate stays a lone `char` unless the next unit completes it (checked by the caller).
            return Ok(vec![code as u16]);
        }
        // `_decodeUtf8_4` returns the value minus 0x10000; beyond the surrogate range it is no Unicode character.
        match code.checked_sub(0x10000) {
            Some(v) if v < 0x10_0000 => Ok(vec![
                (0xD800 | (v >> 10)) as u16,
                (0xDC00 | (v & 0x3FF)) as u16,
            ]),
            _ => {
                odd.get_or_insert("a 4-byte UTF-8 form outside U+10000..U+10FFFF");
                Ok(Vec::new())
            }
        }
    }

    /// `addName`: a field name's bytes (`b`) decoded after its closing quote, with its failures. A middle byte is
    /// shifted out of its 4-byte quad (big-endian, the last quad left-aligned), and the first two are not masked, so
    /// the message shows the bytes before it in its quad (sign-extended), as Jackson's does.
    fn name_utf8(&self, b: &[u8], odd: &mut Option<&'static str>) -> R<Vec<u16>> {
        let quad_shifted = |ix: usize| -> i32 {
            let q = ix & !3;
            let quad = (0..4).fold(0u32, |acc, k| {
                (acc << 8) | u32::from(b.get(q + k).copied().unwrap_or(0))
            });
            (quad as i32) >> ((3 - (ix & 3)) * 8)
        };
        let mut units = Vec::with_capacity(b.len());
        let mut ix = 0;
        while ix < b.len() {
            let mut ch = u32::from(b[ix]);
            ix += 1;
            if ch > 127 {
                let needed = if ch & 0xE0 == 0xC0 {
                    ch &= 0x1F;
                    1
                } else if ch & 0xF0 == 0xE0 {
                    ch &= 0x0F;
                    2
                } else if ch & 0xF8 == 0xF0 {
                    ch &= 0x07;
                    3
                } else {
                    return Self::parse_error(
                        format!("Invalid UTF-8 start byte 0x{ch:x}"),
                        self.here(),
                    );
                };
                if ix + needed > b.len() {
                    return Self::parse_error(
                        "Unexpected end-of-input in field name".into(),
                        self.here(),
                    );
                }
                for k in 0..needed {
                    let ch2 = quad_shifted(ix);
                    ix += 1;
                    if ch2 & 0xC0 != 0x80 {
                        // The third middle byte alone is masked to its byte.
                        let shown = if k == 2 { ch2 & 0xFF } else { ch2 };
                        return Self::parse_error(
                            format!("Invalid UTF-8 middle byte 0x{:x}", shown as u32),
                            self.here(),
                        );
                    }
                    ch = (ch << 6) | (ch2 as u32 & 0x3F);
                }
                if needed > 2 {
                    match ch.checked_sub(0x10000) {
                        Some(v) if v < 0x10_0000 => {
                            units.push((0xD800 + (v >> 10)) as u16);
                            ch = 0xDC00 | (v & 0x3FF);
                        }
                        _ => {
                            odd.get_or_insert("a 4-byte UTF-8 form outside U+10000..U+10FFFF");
                            continue;
                        }
                    }
                }
            }
            units.push(ch as u16);
        }
        Ok(units)
    }

    /// `getText()` of the current string value.
    fn text(&mut self) -> R<String> {
        if !self.incomplete {
            return unknown("a string read twice");
        }
        self.incomplete = false;
        match self.quoted("string value")? {
            Some(s) => Ok(s),
            None => self.eof_in_token(),
        }
    }

    /// `_skipString`.
    fn skip_string(&mut self) -> R<()> {
        self.incomplete = false;
        match self.quoted("string value") {
            Ok(Some(_)) => Ok(()),
            Ok(None) => self.eof_in_token(),
            // Content Jackson skips without decoding.
            Err(Stop::Unknown(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// `_parseName` from its first byte `c` (consumed).
    fn field_name(&mut self, c: u8) -> R<String> {
        if c != b'"' {
            let ch = self.char_just_read();
            return self.unexpected(ch, "was expecting double-quote to start field name");
        }
        match self.quoted("name")? {
            Some(name) => Ok(name),
            None => Self::parse_error("Unexpected end-of-input in field name".into(), self.here()),
        }
    }

    // ---- databind ---------------------------------------------------------------------------------------------

    fn mapping_error<T>(&self, message: String) -> R<T> {
        Err(Stop::Fail(Fail {
            text: format!(
                "{message}\n at {}",
                Self::at(self.token_row, self.token_column)
            ),
            path: Vec::new(),
            databind: true,
        }))
    }

    /// `handleUnexpectedToken`.
    fn mismatch<T>(&self, type_desc: &str, t: Tok) -> R<T> {
        self.mapping_error(format!(
            "Cannot deserialize value of type `{type_desc}` from {} (token `JsonToken.{}`)",
            t.shape(),
            t.name()
        ))
    }

    fn empty_string<T>(&self, target: &str) -> R<T> {
        self.mapping_error(format!(
            "Cannot coerce empty String (\"\") to {target} (but could if coercion was enabled using `CoercionConfig`)"
        ))
    }

    fn no_creator<T>(&self, class: &str, what: &str) -> R<T> {
        self.mapping_error(format!(
            "Cannot construct instance of `{class}` (although at least one Creator exists): {what}"
        ))
    }

    fn root(&mut self) -> R<()> {
        let Some(t) = self.next_token()? else {
            return unknown("no content");
        };
        if t == Tok::Null {
            return Err(Stop::Null);
        }
        self.bean(&UP_CONFIG, t)
    }

    /// `BeanDeserializer.deserialize` from the current token `t`.
    fn bean(&mut self, bean: &'static Bean, t: Tok) -> R<()> {
        match t {
            Tok::StartObject => {
                let mut t = self.next_token()?;
                while t == Some(Tok::FieldName) {
                    let name = self.name.clone();
                    let value = self.next_token()?.unwrap_or(Tok::Null);
                    if let Some((_, ty)) = bean.properties.iter().find(|(n, _)| *n == name) {
                        self.property(*ty, value)
                            .map_err(|e| wrap(e, format!("{}[\"{name}\"]", bean.class)))?;
                    } else if bean.ignored.contains(&name.as_str()) {
                        self.skip_children(value)?;
                    } else {
                        return Err(Stop::Fail(Fail {
                            text: format!(
                                "Unrecognized field \"{name}\" (class {}), not marked as ignorable ({}])\n at {}",
                                bean.class,
                                bean.known,
                                self.here()
                            ),
                            path: vec![format!("{}[\"{name}\"]", bean.class)],
                            databind: true,
                        }));
                    }
                    t = self.next_token()?;
                }
                match t {
                    Some(Tok::EndObject) => Ok(()),
                    _ => unknown("an object member that is no field name"),
                }
            }
            Tok::StartArray => self.mismatch(bean.class, t),
            Tok::Str => {
                let s = self.text()?;
                if bean.from_string {
                    Ok(())
                } else if java_trim(&s).is_empty() {
                    self.empty_string(&format!("`{}` value", bean.class))
                } else {
                    self.no_creator(
                        bean.class,
                        &format!("no String-argument constructor/factory method to deserialize from String value ('{s}')"),
                    )
                }
            }
            Tok::Int => {
                let kind = if self.number.parse::<i32>().is_ok() {
                    "int/Int"
                } else if self.number.parse::<i64>().is_ok() {
                    "long/Long"
                } else {
                    "BigInteger"
                };
                let value = self
                    .number
                    .parse::<i64>()
                    .map_or_else(|_| self.number.clone(), |v| v.to_string());
                self.no_creator(
                    bean.class,
                    &format!("no {kind}-argument constructor/factory method to deserialize from Number value ({value})"),
                )
            }
            Tok::Float => {
                let Some(value) = java_double(&self.number) else {
                    return unknown("a floating-point value Double.toString renders in a way keyclaw does not");
                };
                self.no_creator(
                    bean.class,
                    &format!("no double/Double-argument constructor/factory method to deserialize from Number value ({value})"),
                )
            }
            Tok::True | Tok::False => self.no_creator(
                bean.class,
                &format!(
                    "no boolean/Boolean-argument constructor/factory method to deserialize from boolean value ({})",
                    t == Tok::True
                ),
            ),
            Tok::Null => Ok(()),
            _ => unknown("a bean value starting with a close marker"),
        }
    }

    /// A property value of type `ty` from its current token `t`.
    fn property(&mut self, ty: Ty, t: Tok) -> R<()> {
        if t == Tok::Null {
            return Ok(());
        }
        match ty {
            Ty::Str => match t {
                Tok::Str => self.text().map(drop),
                Tok::StartArray | Tok::StartObject => self.mismatch("java.lang.String", t),
                _ => Ok(()),
            },
            Ty::Bool => match t {
                Tok::True | Tok::False | Tok::Int => Ok(()),
                Tok::Str => {
                    let s = self.text()?;
                    let trimmed = java_trim(&s);
                    if trimmed.is_empty()
                        || matches!(
                            trimmed,
                            "true" | "True" | "TRUE" | "false" | "False" | "FALSE" | "null"
                        )
                    {
                        Ok(())
                    } else {
                        self.mapping_error(format!(
                            "Cannot deserialize value of type `boolean` from String \"{trimmed}\": only \
                             \"true\"/\"True\"/\"TRUE\" or \"false\"/\"False\"/\"FALSE\" recognized"
                        ))
                    }
                }
                _ => self.mismatch("boolean", t),
            },
            Ty::Policy => self.policy(t),
            Ty::Bean(bean) => self.bean(bean, t),
            Ty::List(bean) => self.list(bean, t),
            Ty::Strings => self.strings(t),
            Ty::Map => self.map(MAP, false, t),
            Ty::MapOfMaps => self.map(MAP_OF_MAPS, true, t),
        }
    }

    /// `EnumDeserializer` for `UnmanagedAttributePolicy`.
    fn policy(&mut self, t: Tok) -> R<()> {
        match t {
            Tok::Str => {
                let s = self.text()?;
                let trimmed = java_trim(&s);
                if POLICY_VALUES.contains(&s.as_str()) || POLICY_VALUES.contains(&trimmed) {
                    return Ok(());
                }
                if trimmed.is_empty() {
                    return self.empty_string(&format!("`{POLICY}` value"));
                }
                let first = trimmed.as_bytes()[0];
                if first.is_ascii_digit() && !(first == b'0' && trimmed.len() > 1) {
                    if let Ok(index) = trimmed.parse::<i32>() {
                        if (0..3).contains(&index) {
                            return Ok(());
                        }
                    }
                }
                self.mapping_error(format!(
                    "Cannot deserialize value of type `{POLICY}` from String \"{trimmed}\": not one of the values \
                     accepted for Enum class: [ENABLED, ADMIN_EDIT, ADMIN_VIEW]"
                ))
            }
            Tok::Int => match self.number.parse::<i32>() {
                Ok(index) if (0..3).contains(&index) => Ok(()),
                Ok(index) => self.mapping_error(format!(
                    "Cannot deserialize value of type `{POLICY}` from number {index}: index value outside legal \
                     index range [0..2]"
                )),
                Err(_) => unknown("an enum index outside the int range"),
            },
            _ => self.mismatch(POLICY, t),
        }
    }

    /// `CollectionDeserializer` for an `ArrayList` of `bean`.
    fn list(&mut self, bean: &'static Bean, t: Tok) -> R<()> {
        if t != Tok::StartArray {
            if t == Tok::Str {
                self.text()?;
            }
            return self.mismatch(&format!("java.util.ArrayList<{}>", bean.class), t);
        }
        let mut index = 0;
        loop {
            let Some(item) = self.next_token()? else {
                return unknown("an array without end");
            };
            match item {
                Tok::EndArray => return Ok(()),
                Tok::Null => self.saw_null = true,
                _ => self
                    .bean(bean, item)
                    .map_err(|e| wrap(e, format!("java.util.ArrayList[{index}]")))?,
            }
            index += 1;
        }
    }

    /// `StringCollectionDeserializer` for a `HashSet<String>`: a failing element is named by the set's size.
    fn strings(&mut self, t: Tok) -> R<()> {
        match t {
            Tok::StartArray => {}
            Tok::Str => {
                let s = self.text()?;
                if java_trim(&s).is_empty() {
                    return self.empty_string("element of `java.util.HashSet`");
                }
                return self.no_creator(
                    "java.util.HashSet",
                    &format!("no String-argument constructor/factory method to deserialize from String value ('{s}')"),
                );
            }
            _ => return self.mismatch("java.util.HashSet<java.lang.String>", t),
        }
        let mut set: Vec<Option<String>> = Vec::new();
        loop {
            let Some(item) = self.next_token()? else {
                return unknown("an array without end");
            };
            let size = set.len();
            let value = match item {
                Tok::EndArray => return Ok(()),
                Tok::Null => None,
                Tok::Str => Some(
                    self.text()
                        .map_err(|e| wrap(e, format!("java.util.HashSet[{size}]")))?,
                ),
                Tok::Int | Tok::Float => Some(self.number.clone()),
                Tok::True => Some("true".to_owned()),
                Tok::False => Some("false".to_owned()),
                _ => {
                    return self
                        .mismatch("java.lang.String", item)
                        .map_err(|e| wrap(e, format!("java.util.HashSet[{size}]")));
                }
            };
            if !set.contains(&value) {
                set.push(value);
            }
        }
    }

    /// `MapDeserializer` for a `LinkedHashMap` of `Object` values, or (`nested`) of such maps.
    fn map(&mut self, type_desc: &str, nested: bool, t: Tok) -> R<()> {
        match t {
            Tok::StartObject => {}
            Tok::Str => {
                let s = self.text()?;
                if java_trim(&s).is_empty() {
                    return self.empty_string("element of `java.util.LinkedHashMap`");
                }
                return self.no_creator(
                    "java.util.LinkedHashMap",
                    &format!("no String-argument constructor/factory method to deserialize from String value ('{s}')"),
                );
            }
            _ => return self.mismatch(type_desc, t),
        }
        loop {
            match self.next_token()? {
                Some(Tok::EndObject) => return Ok(()),
                Some(Tok::FieldName) => {}
                _ => return unknown("an object member that is no field name"),
            }
            let key = self.name.clone();
            let value = self.next_token()?.unwrap_or(Tok::Null);
            if value == Tok::Null {
                continue;
            }
            let result = if nested {
                self.map(MAP, false, value)
            } else {
                self.any(value)
            };
            result.map_err(|e| wrap_entry(e, &key))?;
        }
    }

    /// `UntypedObjectDeserializer`: any value.
    fn any(&mut self, t: Tok) -> R<()> {
        match t {
            Tok::Str => self.text().map(drop),
            Tok::StartArray => loop {
                match self.next_token()? {
                    Some(Tok::EndArray) => return Ok(()),
                    Some(item) => self.any(item)?,
                    None => return unknown("an array without end"),
                }
            },
            Tok::StartObject => loop {
                match self.next_token()? {
                    Some(Tok::EndObject) => return Ok(()),
                    Some(Tok::FieldName) => {
                        let value = self.next_token()?.unwrap_or(Tok::Null);
                        self.any(value)?;
                    }
                    _ => return unknown("an object member that is no field name"),
                }
            },
            _ => Ok(()),
        }
    }

    /// `UntypedObjectDeserializer`: any value, as it binds it.
    fn value(&mut self, t: Tok) -> R<Untyped> {
        Ok(match t {
            Tok::Null => Untyped::Null,
            Tok::True => Untyped::Bool(true),
            Tok::False => Untyped::Bool(false),
            // `getNumberValue()`: an `int`, `long` or `BigInteger`; `-0` is the int `0`.
            Tok::Int if self.number == "-0" => Untyped::Int("0".into()),
            Tok::Int => Untyped::Int(self.number.clone()),
            Tok::Float => match self.number.parse::<f64>() {
                Ok(v) => Untyped::Double(v),
                Err(_) => return unknown("a floating-point text Rust does not parse"),
            },
            Tok::Str => Untyped::Str(self.text()?),
            Tok::StartArray => {
                let mut items = Vec::new();
                loop {
                    match self.next_token()? {
                        Some(Tok::EndArray) => break,
                        Some(item) => items.push(self.value(item)?),
                        None => return unknown("an array without end"),
                    }
                }
                Untyped::Array(items)
            }
            Tok::StartObject => {
                let mut members = Vec::new();
                loop {
                    match self.next_token()? {
                        Some(Tok::EndObject) => break,
                        Some(Tok::FieldName) => {
                            let key = self.name.clone();
                            let value = self.next_token()?.unwrap_or(Tok::Null);
                            let value = self.value(value)?;
                            put(&mut members, key, value);
                        }
                        _ => return unknown("an object member that is no field name"),
                    }
                }
                Untyped::Object(members)
            }
            Tok::EndArray | Tok::EndObject | Tok::FieldName => {
                return unknown("a value starting with a close marker");
            }
        })
    }

    /// `skipChildren()`: a structured value is read to its end; a string is left unread.
    fn skip_children(&mut self, t: Tok) -> R<()> {
        if !matches!(t, Tok::StartArray | Tok::StartObject) {
            return Ok(());
        }
        let mut open = 1;
        while open > 0 {
            match self.next_token()? {
                Some(Tok::StartArray | Tok::StartObject) => open += 1,
                Some(Tok::EndArray | Tok::EndObject) => open -= 1,
                Some(_) => {}
                None => return unknown("a skipped value without end"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> String {
        match read(text) {
            Read::Refused(m) => m
                .replace(SOURCE, "[S")
                .replace("org.keycloak.representations.userprofile.config.", ""),
            other => format!("{other:?}"),
        }
    }

    #[test]
    fn syntax_failures_are_located_as_jackson_locates_them() {
        assert_eq!(
            refused("x"),
            "Unrecognized token 'x': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or \
             'false')\n at [S; line: 1, column: 2]"
        );
        assert_eq!(
            refused(r#"{"attributes":[{"name":tru}]}"#),
            "Unrecognized token 'tru': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or \
             'false')\n at [S; line: 1, column: 28] (through reference chain: UPConfig[\"attributes\"]->\
             java.util.ArrayList[0])"
        );
        assert_eq!(
            refused("{"),
            "Unexpected end-of-input: expected close marker for Object (start marker at [S; line: 1, column: 1])\n \
             at [S; line: 1, column: 2]"
        );
        assert_eq!(
            refused("{€"),
            "Unexpected character ('€' (code 8364 / 0x20ac)): was expecting double-quote to start field name\n at \
             [S; line: 1, column: 4]"
        );
        assert_eq!(
            refused("{\r\n\"attributes\":\r\n[x]}"),
            "Unrecognized token 'x': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or \
             'false')\n at [S; line: 3, column: 4] (through reference chain: UPConfig[\"attributes\"])"
        );
        assert_eq!(
            refused("-"),
            "Unexpected end-of-input in null\n at [S; line: 1, column: 2]"
        );
        assert_eq!(
            refused(r#"{"attributes":[{"annotations":{"a":1e"#),
            "Unexpected end-of-input in FIELD_NAME\n at [S; line: 1, column: 38] (through reference chain: \
             UPConfig[\"attributes\"]->java.util.ArrayList[0]->UPAttribute[\"annotations\"])"
        );
        assert_eq!(
            refused(r#"{"attributes":[{"required":{"always":"x\q"}}]}"#),
            "Unrecognized character escape 'q' (code 113)\n at [S; line: 1, column: 41] (through reference chain: \
             UPConfig[\"attributes\"]->java.util.ArrayList[0]->UPAttribute[\"required\"])"
        );
    }

    #[test]
    fn mapping_failures_name_the_java_types() {
        assert_eq!(
            refused(r#"{"foo": 1}"#),
            "Unrecognized field \"foo\" (class UPConfig), not marked as ignorable (3 known properties: \
             \"unmanagedAttributePolicy\", \"groups\", \"attributes\"])\n at [S; line: 1, column: 10] (through \
             reference chain: UPConfig[\"foo\"])"
        );
        assert_eq!(
            refused(r#"{"attributes":[{"required":{"roles":[null,null,{}]}}]}"#),
            "Cannot deserialize value of type `java.lang.String` from Object value (token `JsonToken.START_OBJECT`)\n \
             at [S; line: 1, column: 48] (through reference chain: UPConfig[\"attributes\"]->java.util.ArrayList[0]\
             ->UPAttribute[\"required\"]->UPAttributeRequired[\"roles\"]->java.util.HashSet[1])"
        );
        assert_eq!(
            refused(r#"{"attributes":[1e2]}"#),
            "Cannot construct instance of `UPAttribute` (although at least one Creator exists): no \
             double/Double-argument constructor/factory method to deserialize from Number value (100.0)\n at [S; \
             line: 1, column: 16] (through reference chain: UPConfig[\"attributes\"]->java.util.ArrayList[0])"
        );
        assert_eq!(
            refused(r#"{"attributes":[{"validations":{"a":5}}]}"#),
            "Cannot deserialize value of type `java.util.LinkedHashMap<java.lang.String,java.lang.Object>` from \
             Integer value (token `JsonToken.VALUE_NUMBER_INT`)\n at [S; line: 1, column: 36] (through reference \
             chain: UPConfig[\"attributes\"]->java.util.ArrayList[0]->UPAttribute[\"validations\"]->\
             java.util.LinkedHashMap[\"a\"])"
        );
        assert_eq!(
            refused(r#"{"unmanagedAttributePolicy":"  "}"#),
            "Cannot coerce empty String (\"\") to `UPConfig$UnmanagedAttributePolicy` value (but could if coercion \
             was enabled using `CoercionConfig`)\n at [S; line: 1, column: 29] (through reference chain: \
             UPConfig[\"unmanagedAttributePolicy\"])"
        );
    }

    #[test]
    fn what_jackson_binds() {
        assert_eq!(
            read(r#"{"attributes":["x"],"groups":["g"]}"#),
            Read::Bound { trailing: false }
        );
        assert_eq!(
            read(r#"{"unmanagedAttributePolicy":" 1"}"#),
            Read::Bound { trailing: false }
        );
        assert_eq!(
            read(r#"{"attributes":[{"multivalued":" true","required":{"always":[1]}}]}"#),
            Read::Bound { trailing: false }
        );
        assert_eq!(read("{} x"), Read::Bound { trailing: true });
        assert_eq!(read("null"), Read::NullEntry);
        assert_eq!(read(r#"{"groups":[null]}"#), Read::NullEntry);
        assert_eq!(
            read(r#"{"attributes":[{"name":"\ud800"}]}"#),
            Read::Bound { trailing: false }
        );
        assert!(matches!(read(r#"{"\ud800":1}"#), Read::Unknown(_)));
        assert!(matches!(
            read(r#"{"unmanagedAttributePolicy":"\udc00"}"#),
            Read::Unknown(_)
        ));
        assert_eq!(
            normalized("{\"attributes\":[{\"name\":\"a\\ud800\\ud83d\\ude00\\\\ud800\"}]} x")
                .as_deref(),
            Some("{\"attributes\":[{\"name\":\"a\u{10F800}\\ud83d\\ude00\\\\ud800\"}]}")
        );
        assert_eq!(normalized(r#"{"groups":[null]}"#), None);
        assert_eq!(java_double("1.50").as_deref(), Some("1.5"));
        assert_eq!(java_double("-0.001").as_deref(), Some("-0.001"));
        assert_eq!(java_double("1e-4").as_deref(), Some("1.0E-4"));
        assert_eq!(java_double("12345678.5").as_deref(), Some("1.23456785E7"));
    }

    /// `readValue(InputStream, Map.class)` on Jackson 2.19.2: each text's exception message, or `None`
    /// where it binds.
    #[test]
    fn untyped_map_reads_as_jackson_reads_it() {
        let cases: &[(&[u8], Option<&str>)] = &[
            (
                b"{\x22a\x22: }\x0a",
                Some(
                    "Unexpected character ('}' (code 125)): expected a value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7]",
                ),
            ),
            (
                b"{\x22a\x22: 1,}\x0a",
                Some(
                    "Unexpected character ('}' (code 125)): was expecting double-quote to start field name\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: 1\x0a",
                Some(
                    "Unexpected end-of-input: expected close marker for Object (start marker at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1])\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 2, column: 1]",
                ),
            ),
            (
                b"{\x22a\x22 1}\x0a",
                Some(
                    "Unexpected character ('1' (code 49)): was expecting a colon to separate field name and value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 6]",
                ),
            ),
            (
                b"{'a': 1}\x0a",
                Some(
                    "Unexpected character (''' (code 39)): was expecting double-quote to start field name\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 2]",
                ),
            ),
            (
                b"{a: 1}\x0a",
                Some(
                    "Unexpected character ('a' (code 97)): was expecting double-quote to start field name\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 2]",
                ),
            ),
            (
                b"{\x22a\x22: tru}\x0a",
                Some(
                    "Unrecognized token 'tru': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
                ),
            ),
            (
                b"{\x22a\x22: [1, 2}\x0a",
                Some(
                    "Unexpected close marker '}': expected ']' (for Array starting at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7])\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
                ),
            ),
            (
                b"{\x22a\x22: \x22x\x0a",
                Some(
                    "Illegal unquoted character ((CTRL-CHAR, code 10)): has to be escaped using backslash to be included in string value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: 01}\x0a",
                Some(
                    "Invalid numeric value: Leading zeroes not allowed\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
                ),
            ),
            (
                b"{\x22a\x22: 1.}\x0a",
                Some(
                    "Unexpected character ('}' (code 125)) in numeric value: Decimal point not followed by a digit\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: -}\x0a",
                Some(
                    "Unexpected character ('}' (code 125)) in numeric value: expected digit (0-9) to follow minus sign, for valid numeric value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
                ),
            ),
            (
                b"{\x22a\x22: \x22\x5cq\x22}\x0a",
                Some(
                    "Unrecognized character escape 'q' (code 113)\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: NaN}\x0a",
                Some(
                    "Non-standard token 'NaN': enable `JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS` to allow\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
                ),
            ),
            (
                b"{\x0a  \x22issuer\x22: \x22x\x22,\x0a  \x22b\x22: [1 2]\x0a}\x0a",
                Some(
                    "Unexpected character ('2' (code 50)): was expecting comma to separate Array entries\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 3, column: 11]",
                ),
            ),
            (b"{\x22a\x22: 1} trailing\x0a", None),
            (
                b"{\x22a\x22: /* c */ 1}\x0a",
                Some(
                    "Unexpected character ('/' (code 47)): maybe a (non-standard) comment? (not recognized as one since Feature 'ALLOW_COMMENTS' not enabled for parser)\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7]",
                ),
            ),
            (
                b"{\x22a\x22: \x22\x01\x22}\x0a",
                Some(
                    "Illegal unquoted character ((CTRL-CHAR, code 1)): has to be escaped using backslash to be included in string value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
                ),
            ),
            (
                b"{\x22a\x22: 1]\x0a",
                Some(
                    "Unexpected close marker ']': expected '}' (for Object starting at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1])\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
                ),
            ),
            (
                b"{\x22a\x22:{\x22b\x22:1}\x0a",
                Some(
                    "Unexpected end-of-input: expected close marker for Object (start marker at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1])\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 2, column: 1]",
                ),
            ),
            (
                b"\x22abc\x0a",
                Some(
                    "Illegal unquoted character ((CTRL-CHAR, code 10)): has to be escaped using backslash to be included in string value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 5]",
                ),
            ),
            (
                b"[1,\x0a",
                Some(
                    "Cannot deserialize value of type `java.util.LinkedHashMap<java.lang.Object,java.lang.Object>` from Array value (token `JsonToken.START_ARRAY`)\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]",
                ),
            ),
            (
                b"12x\x0a",
                Some(
                    "Unexpected character ('x' (code 120)): Expected space separating root-level values\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 3]",
                ),
            ),
            (
                b"nul\x0a",
                Some(
                    "Unrecognized token 'nul': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 5]",
                ),
            ),
            (
                b"{\x22a\x22: 1e}\x0a",
                Some(
                    "Unexpected character ('}' (code 125)) in numeric value: Exponent indicator not followed by a digit\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: +1}\x0a",
                Some(
                    "Unexpected character ('+' (code 43)) in numeric value: JSON spec does not allow numbers to have plus signs: enable `JsonReadFeature.ALLOW_LEADING_PLUS_SIGN_FOR_NUMBERS` to allow\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
                ),
            ),
            (
                b"{\x22a\x22: .5}\x0a",
                Some(
                    "Unexpected character ('.' (code 46)): expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7]",
                ),
            ),
            (
                b"{\x22a\x0a",
                Some(
                    "Illegal unquoted character ((CTRL-CHAR, code 10)): has to be escaped using backslash to be included in name\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 4]",
                ),
            ),
            (
                b"{\x22a\x22: \x22\x5cu12\x22}\x0a",
                Some(
                    "Unexpected character ('\"' (code 34)): expected a hex-digit for character escape sequence\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
                ),
            ),
            (
                b"{,}\x0a",
                Some(
                    "Unexpected character (',' (code 44)): was expecting double-quote to start field name\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 2]",
                ),
            ),
            (b"{\x22a\x22: 1}}\x0a", None),
            (
                b"\x22 \x22\x0a",
                Some(
                    "Cannot coerce empty String (\"\") to element of `java.util.LinkedHashMap` (but could if coercion was enabled using `CoercionConfig`)\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]",
                ),
            ),
            (
                b"\x22\x22\x0a",
                Some(
                    "Cannot coerce empty String (\"\") to element of `java.util.LinkedHashMap` (but could if coercion was enabled using `CoercionConfig`)\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 1]",
                ),
            ),
            (b"{\x22a\x22:1, \x22a\x22:2}\x0a", None),
            (
                b"{\x22a\x22: falsey}\x0a",
                Some(
                    "Unrecognized token 'falsey': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 14]",
                ),
            ),
            (b"\xef\xbb\xbf{\x22a\x22: 1}\x0a", None),
            (
                b"{\x22a\x22: [}\x0a",
                Some(
                    "Unexpected close marker '}': expected ']' (for Array starting at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7])\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
                ),
            ),
            (
                b"{\x22a\x22: 1 \x22b\x22: 2}\x0a",
                Some(
                    "Unexpected character ('\"' (code 34)): was expecting comma to separate Object entries\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
        ];
        for (text, expected) in cases {
            let (read, _) = read_map(text);
            match expected {
                Some(message) => assert_eq!(
                    read,
                    Read::Refused((*message).to_owned()),
                    "{}",
                    String::from_utf8_lossy(text)
                ),
                None => assert!(
                    matches!(read, Read::Bound { .. }),
                    "{}: {read:?}",
                    String::from_utf8_lossy(text)
                ),
            }
        }
        assert_eq!(read_map(b"null").0, Read::NullEntry);
        assert_eq!(
            read_map(br#"{"b": 1, "a": {"c": 2}, "b": 3}"#).1,
            ["b", "a"]
        );
    }

    /// Faults at a non-ASCII byte, from Jackson 2.19.2 (`readValue(InputStream, Map.class)`): the lead byte read as a
    /// Latin-1 `char` where a value starts, `_decodeCharForError` in an invalid token and after a literal.
    #[test]
    fn non_ascii_faults_read_as_jackson_reads_them() {
        let cases: &[(&[u8], Option<&str>)] = &[
            (
                b"{\x22a\x22: \xc2\xa9}",
                Some(
                    "Invalid UTF-8 start byte 0xa9\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: t\xc2\xa9}",
                Some(
                    "Unrecognized token 't': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
                ),
            ),
            (
                b"{\x22a\x22: true\xc2\xa9}",
                Some(
                    "Invalid UTF-8 middle byte 0xc2\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
                ),
            ),
            (
                b"{\x22a\x22: x\xc2\xa9}",
                Some(
                    "Unrecognized token 'x': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
                ),
            ),
            (
                b"{\xc2\xa9: 1}",
                Some(
                    "Unexpected character ('©' (code 169)): was expecting double-quote to start field name\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 3]",
                ),
            ),
            (
                b"{\x22a\x22: 1\xc2\xa9}",
                Some(
                    "Unexpected character ('Â' (code 194)): was expecting comma to separate Object entries\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
                ),
            ),
            (
                b"{\x22a\x22 \xc2\xa9 1}",
                Some(
                    "Unexpected character ('Â' (code 194)): was expecting a colon to separate field name and value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 6]",
                ),
            ),
            (
                b"\xc2\xa9",
                Some(
                    "Invalid UTF-8 start byte 0xa9\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 3]",
                ),
            ),
            (
                b"1\xc2\xa9",
                Some(
                    "Unexpected character ('Â' (code 194)): Expected space separating root-level values\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 2]",
                ),
            ),
            (
                b"{\x22a\x22: \xe2\x82\xac}",
                Some(
                    "Invalid UTF-8 start byte 0x82\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: \xf0\x9f\x98\x80}",
                Some(
                    "Invalid UTF-8 start byte 0x9f\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: x\xc3\xa91 }",
                Some(
                    "Unrecognized token 'xé1': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
                ),
            ),
            (
                b"{\x22a\x22: \x22x\x22\xc2\xa9}",
                Some(
                    "Unexpected character ('Â' (code 194)): was expecting comma to separate Object entries\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
                ),
            ),
            (
                b"{\x22a\x22: nul\xc2\xa9}",
                Some(
                    "Unrecognized token 'nul': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
                ),
            ),
            (
                b"{\x22a\x22: xx\xf0\x9f\x98\x80}",
                Some(
                    "Unrecognized token 'xx': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 13]",
                ),
            ),
            (
                b"{\x22a\x22: true\xe2\x82\xac}",
                Some(
                    "Invalid UTF-8 middle byte 0xe2\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
                ),
            ),
            (
                b"{\x22a\x22: \xa2 }",
                Some(
                    "Unrecognized token '¢': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: x\xc3(}",
                Some(
                    "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
                ),
            ),
            (
                b"{\x22a\x22: \xc3(}",
                Some(
                    "Unrecognized token 'Ã': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: true\xff}",
                Some(
                    "Invalid UTF-8 start byte 0xff\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
                ),
            ),
            (
                b"{\x22a\x22: false\xc3\xa9}",
                Some(
                    "Invalid UTF-8 middle byte 0xc3\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 13]",
                ),
            ),
            (
                b"{\x22a\x22: -\xc2\xa9}",
                Some(
                    "Unexpected character ('Â' (code 194)) in numeric value: expected digit (0-9) to follow minus sign, for valid numeric value\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
                ),
            ),
            (
                b"{\x22a\x22: 1.\xc2\xa9}",
                Some(
                    "Unexpected character ('Â' (code 194)) in numeric value: Decimal point not followed by a digit\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: 1e\xc2\xa9}",
                Some(
                    "Unexpected character ('Â' (code 194)) in numeric value: Exponent indicator not followed by a digit\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: [tru\xc2\xa9]}",
                Some(
                    "Unrecognized token 'tru': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 13]",
                ),
            ),
            (
                b"{\x22a\x22: null\xc3\xa9}",
                Some(
                    "Invalid UTF-8 middle byte 0xc3\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
                ),
            ),
            (
                b"{\x22a\x22: x\xc3",
                Some(
                    "Unexpected end-of-input in FIELD_NAME\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
                ),
            ),
            (
                b"{\x22a\x22: x\xe4\xb8\xad\xe6\x96\x87 }",
                Some(
                    "Unrecognized token 'x中文': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 15]",
                ),
            ),
            (
                b"{\x22a\x22: x\xcc\x81y}",
                Some(
                    "Unrecognized token 'x́y': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
                ),
            ),
            (
                b"{\x22a\x22: x\xf0\xa0\x80\x80y}",
                Some(
                    "Unrecognized token 'x\u{0}y': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 14]",
                ),
            ),
            (
                b"{\x22a\x22: x\xc2\xaa\xe2\x82\xac }",
                Some(
                    "Unrecognized token 'xª€': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 14]",
                ),
            ),
            (
                b"{\x22a\x22: \xd7\x90}",
                Some(
                    "Unexpected character ('×' (code 215)): expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7]",
                ),
            ),
            (
                b"{\x22a\x22: \xa9 }",
                Some(
                    "Unexpected character ('©' (code 169)): expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7]",
                ),
            ),
            (
                b"{\x22a\x22:1,\x22b\x22:\xc3\x9cnknown}",
                Some(
                    "Invalid UTF-8 start byte 0x9c\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 14]",
                ),
            ),
            (
                b"{\x22a\x22: \x22\xc3\xa9\x22 , \x22b\x22: \xc3\xa9}",
                Some(
                    "Invalid UTF-8 start byte 0xa9\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 21]",
                ),
            ),
            (
                b"{\x22a\x22: [1, 2, \xc3\x91and\xc3\xba]}",
                Some(
                    "Invalid UTF-8 start byte 0x91\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 16]",
                ),
            ),
        ];
        for (text, expected) in cases {
            let (read, _) = read_map(text);
            let expected = Read::Refused(expected.expect("a fault").to_owned());
            assert_eq!(read, expected, "{}", String::from_utf8_lossy(text));
        }
    }

    /// Invalid UTF-8 inside a string value or a field name, as Jackson 2.19.2 (`readValue(InputStream, Map.class)`)
    /// refuses it (cases run on the 2.19.2 jars), and what it binds otherwise.
    #[test]
    fn invalid_utf8_in_strings_read_as_jackson_reads_it() {
        let refused: &[(&[u8], &str)] = &[
            (
                b"{\x22a\x22: \x22x\xc3(\x22}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
            ),
            (
                b"{\x22a\x22: \x22\xe2\x82(\x22}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
            ),
            (
                b"{\x22a\x22: \x22\xe2(\x22}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
            ),
            (
                b"{\x22a\x22: \x22\xf0\x9f\x98(\x22}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
            ),
            (
                b"{\x22a\x22: \x22\xf0(\x22}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
            ),
            (
                b"{\x22a\x22: \x22\xf0\x9f(\x22}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
            ),
            (
                b"{\x22a\x22: \x22\x80\x22}",
                "Invalid UTF-8 start byte 0x80\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
            ),
            (
                b"{\x22a\x22: \x22\xff\x22}",
                "Invalid UTF-8 start byte 0xff\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
            ),
            (
                b"{\x22a\x22: \x22\xf8\x22}",
                "Invalid UTF-8 start byte 0xf8\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
            ),
            (
                b"{\x22a\x22: \x22\xbf\x22}",
                "Invalid UTF-8 start byte 0xbf\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
            ),
            (
                b"{\x22a\x22: \x22\xe2\x82",
                "Unexpected end-of-input in VALUE_STRING\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
            ),
            (
                b"{\x22a\x22: \x22\xc3",
                "Unexpected end-of-input in VALUE_STRING\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
            ),
            (
                b"{\x22a\x22: \x22\xf0\x9f\x98",
                "Unexpected end-of-input in VALUE_STRING\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
            ),
            (
                b"{\x0a \x22a\x22: \x22ok\x22,\x0a \x22b\x22: \x22\xc3x\x22}",
                "Invalid UTF-8 middle byte 0x78\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 3, column: 10]",
            ),
            (
                b"{\x22a\x22: \x22\xc3\x22}",
                "Invalid UTF-8 middle byte 0x22\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
            ),
            (
                b"{\x22a\x22: [\x22\xc3x\x22]}",
                "Invalid UTF-8 middle byte 0x78\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
            ),
            (
                b"{\x22a\x22: {\x22b\x22: \x22q\xe2\x82\xac\xe2x\x22}}",
                "Invalid UTF-8 middle byte 0x78\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 20]",
            ),
            (
                b"{\x22a\x22: \x22\x5cn\xc3(\x22}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
            ),
            (
                b"{\x22a\x22: \x22\xe9t\xe9\x22}",
                "Invalid UTF-8 middle byte 0x74\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
            ),
            (
                b"{\x22\x80\x22: 1}",
                "Invalid UTF-8 start byte 0x80\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 5]",
            ),
            (
                b"{\x22\xff\x22: 1}",
                "Invalid UTF-8 start byte 0xff\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 5]",
            ),
            (
                b"{\x22\xe2\x82\x22: 1}",
                "Unexpected end-of-input in field name\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 6]",
            ),
            (
                b"{\x22\xc3\x22: 1}",
                "Unexpected end-of-input in field name\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 5]",
            ),
            (
                b"{\x22\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
            ),
            (
                b"{\x22\xf0\x9f(\x80\x22: 1}",
                "Invalid UTF-8 middle byte 0xfff09f28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
            ),
            (
                b"{\x22\x5cu00e9\xc3(\x22:1}",
                "Invalid UTF-8 middle byte 0xc3a9c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
            ),
            (
                b"{\x0a  \x22a\x22: 1,\x0a  \x22b\xc3(\x22: 2}",
                "Invalid UTF-8 middle byte 0x62c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 3, column: 8]",
            ),
            (
                b"{\x22x\x22: 1, \x22\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffe228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 15]",
            ),
            (
                b"{\x22\xe2\x82(\x22: 1}",
                "Invalid UTF-8 middle byte 0xffe28228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7]",
            ),
            (
                b"{\x22\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffc328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 6]",
            ),
            (
                b"{\x22a\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x61c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7]",
            ),
            (
                b"{\x22aa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x6161c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
            ),
            (
                b"{\x22aaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
            ),
            (
                b"{\x22aaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffc328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
            ),
            (
                b"{\x22aaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x61c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
            ),
            (
                b"{\x22aaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x6161c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
            ),
            (
                b"{\x22aaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 13]",
            ),
            (
                b"{\x22aaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffc328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 14]",
            ),
            (
                b"{\x22aaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x61c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 15]",
            ),
            (
                b"{\x22aaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x6161c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 16]",
            ),
            (
                b"{\x22aaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 17]",
            ),
            (
                b"{\x22aaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffc328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 18]",
            ),
            (
                b"{\x22aaaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x61c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 19]",
            ),
            (
                b"{\x22aaaaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x6161c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 20]",
            ),
            (
                b"{\x22aaaaaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 21]",
            ),
            (
                b"{\x22aaaaaaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffc328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 22]",
            ),
            (
                b"{\x22aaaaaaaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x61c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 23]",
            ),
            (
                b"{\x22aaaaaaaaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x6161c328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 24]",
            ),
            (
                b"{\x22aaaaaaaaaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 25]",
            ),
            (
                b"{\x22aaaaaaaaaaaaaaaaaaaa\xc3(\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffc328\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 26]",
            ),
            (
                b"{\x22\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
            ),
            (
                b"{\x22\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffe228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 7]",
            ),
            (
                b"{\x22a\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
            ),
            (
                b"{\x22a\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0x61e228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 8]",
            ),
            (
                b"{\x22aa\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
            ),
            (
                b"{\x22aa\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0x6161e228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 9]",
            ),
            (
                b"{\x22aaa\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
            ),
            (
                b"{\x22aaa\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 10]",
            ),
            (
                b"{\x22aaaa\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
            ),
            (
                b"{\x22aaaa\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffe228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 11]",
            ),
            (
                b"{\x22aaaaa\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 13]",
            ),
            (
                b"{\x22aaaaa\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0x61e228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 12]",
            ),
            (
                b"{\x22aaaaaa\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 14]",
            ),
            (
                b"{\x22aaaaaa\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0x6161e228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 13]",
            ),
            (
                b"{\x22aaaaaaa\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 15]",
            ),
            (
                b"{\x22aaaaaaa\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 14]",
            ),
            (
                b"{\x22aaaaaaaa\xf0\x9f\x98(\x22: 1}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 16]",
            ),
            (
                b"{\x22aaaaaaaa\xe2(\x82\x22: 1}",
                "Invalid UTF-8 middle byte 0xffffe228\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 15]",
            ),
            (
                b"{\x22a\x22: \x22\xf4\x90\x80\x80\xc3(\x22}",
                "Invalid UTF-8 middle byte 0x28\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 14]",
            ),
            (
                b"{\x22\x5cu00e9\x5cu20ac\x22: \x22\xc3\x22}",
                "Invalid UTF-8 middle byte 0x22\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column: 21]",
            ),
        ];
        for (text, expected) in refused {
            let (read, _) = read_map(text);
            assert_eq!(
                read,
                Read::Refused((*expected).to_owned()),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
        // Overlong forms are decoded; a CESU-8 surrogate pair is one character, in a value as in a name.
        let bound: &[(&[u8], (&str, Untyped))] = &[
            (
                b"{\x22a\x22: \x22\xc0\x80\x22}",
                ("a", Untyped::Str("\0".into())),
            ),
            (b"{\x22\xc0\x80\x22: 1}", ("\0", Untyped::Int("1".into()))),
            (
                b"{\x22a\x22: \x22\xed\xa0\xbd\xed\xb8\x80\x22}",
                ("a", Untyped::Str("\u{1F600}".into())),
            ),
            (
                b"{\x22\xed\xa0\xbd\xed\xb8\x80\x22: 1}",
                ("\u{1F600}", Untyped::Int("1".into())),
            ),
        ];
        for (text, (key, value)) in bound {
            let (read, _, members) = read_untyped_map(text);
            assert_eq!(
                read,
                Read::Bound { trailing: false },
                "{}",
                String::from_utf8_lossy(text)
            );
            assert_eq!(members, vec![((*key).to_owned(), value.clone())]);
        }
        // Jackson binds a lone surrogate (or, beyond U+10FFFF, odd units) that a Rust string cannot hold.
        let unknown: &[&[u8]] = &[
            b"{\x22a\x22: \x22\xed\xa0\x80\x22}",
            b"{\x22\xed\xa0\x80\x22: 1}",
            b"{\x22a\x22: \x22\xf4\x90\x80\x80\x22}",
            b"{\x22a\x22: \x22\xf0\x80\x80\x80\x22}",
            b"{\x22a\x22: \x22\xf7\xbf\xbf\xbf\x22}",
        ];
        for text in unknown {
            let (read, _) = read_map(text);
            assert!(
                matches!(read, Read::Unknown(_)),
                "{}: {read:?}",
                String::from_utf8_lossy(text)
            );
        }
    }

    /// Numbers as Jackson 2.19.2's `UntypedObjectDeserializer` keeps them.
    #[test]
    fn untyped_numbers_as_jackson_keeps_them() {
        let (read, names, members) = read_untyped_map(
            br#"{"s": -0, "b": 123456789012345678901234567890, "n": -1e400, "l": [1e309, -0.0, 1e-400, -0], "w": 2147483648, "d": {"a": 1, "a": null}, "s": "x"}"#,
        );
        assert_eq!(read, Read::Bound { trailing: false });
        assert_eq!(names, ["s", "b", "n", "l", "w", "d"]);
        let int = |s: &str| Untyped::Int(s.to_owned());
        assert_eq!(
            members,
            [
                ("s".to_owned(), Untyped::Str("x".into())),
                ("b".to_owned(), int("123456789012345678901234567890")),
                ("n".to_owned(), Untyped::Double(f64::NEG_INFINITY)),
                (
                    "l".to_owned(),
                    Untyped::Array(vec![
                        Untyped::Double(f64::INFINITY),
                        Untyped::Double(-0.0),
                        Untyped::Double(0.0),
                        int("0"),
                    ])
                ),
                ("w".to_owned(), int("2147483648")),
                (
                    "d".to_owned(),
                    Untyped::Object(vec![("a".to_owned(), Untyped::Null)])
                ),
            ]
        );
        assert_eq!(int("0").int_kind(), Some("int"));
        assert_eq!(int("2147483648").int_kind(), Some("long"));
        assert_eq!(int("-9223372036854775809").int_kind(), Some("BigInteger"));
        let Untyped::Array(items) = &members[3].1 else {
            panic!()
        };
        assert!(matches!(items[1], Untyped::Double(v) if v.is_sign_negative()));
    }
}
