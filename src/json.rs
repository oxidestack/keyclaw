//! Request bodies of `@Consumes(APPLICATION_JSON)` admin methods, read as RESTEasy Reactive's Jackson provider reads
//! them: properties bound one by one in document order, so the first unknown property, uncoercible value or syntax
//! error decides the answer; content after the root value is ignored.
//!
//! The parser keeps member order and raw number text (Jackson's `LinkedHashMap`s and `getText()` coercions), and the
//! location Jackson reports for an unknown property: the parser position after the value's first token (the whole
//! scalar for numbers and literals, the opening quote or bracket otherwise), as a 1-based line and byte column.

use serde_json::Value;

/// A `HashMap<String, Object>` of a token class, written in key order (Java's iteration order is not contract,
/// the collection-order rule).
pub type JMap = std::collections::BTreeMap<String, JValue>;

/// A JSON value as Keycloak's token classes hold it: plain JSON, a map, or a `List` (or a `Set`'s members) in the order
/// Jackson writes it.
#[derive(Debug, Clone, PartialEq)]
pub enum JValue {
    Json(Value),
    /// `HashMap<String, Object>`.
    Map(JMap),
    /// `List`, or a `Set`'s members.
    List(Vec<JValue>),
}

impl JValue {
    pub fn str(s: impl Into<String>) -> JValue {
        JValue::Json(Value::String(s.into()))
    }

    pub fn write(&self, out: &mut String) {
        match self {
            JValue::Json(v) => out.push_str(&v.to_string()),
            JValue::Map(m) => write_map(m, out),
            JValue::List(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
        }
    }
}

pub fn write_map(m: &JMap, out: &mut String) {
    out.push('{');
    for (i, (k, v)) in m.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_string(k));
        out.push(':');
        v.write(out);
    }
    out.push('}');
}

pub fn json_string(s: &str) -> String {
    Value::String(s.to_owned()).to_string()
}

/// An object written field by field in a fixed order, null fields left out (`NON_NULL`).
#[derive(Default)]
pub struct ObjectWriter {
    out: String,
}

impl ObjectWriter {
    pub fn new() -> Self {
        ObjectWriter { out: "{".into() }
    }

    fn key(&mut self, name: &str) {
        if self.out.len() > 1 {
            self.out.push(',');
        }
        self.out.push_str(&json_string(name));
        self.out.push(':');
    }

    pub fn raw(&mut self, name: &str, json: &str) -> &mut Self {
        self.key(name);
        self.out.push_str(json);
        self
    }

    pub fn str(&mut self, name: &str, value: Option<&str>) -> &mut Self {
        if let Some(v) = value {
            self.raw(name, &json_string(v));
        }
        self
    }

    pub fn num(&mut self, name: &str, value: Option<i64>) -> &mut Self {
        if let Some(v) = value {
            self.raw(name, &v.to_string());
        }
        self
    }

    pub fn value(&mut self, name: &str, value: Option<&JValue>) -> &mut Self {
        if let Some(v) = value {
            self.key(name);
            v.write(&mut self.out);
        }
        self
    }

    /// The entries of an `@JsonAnyGetter` map, after the declared properties.
    pub fn any(&mut self, map: &JMap) -> &mut Self {
        for (k, v) in map.iter() {
            self.key(k);
            v.write(&mut self.out);
        }
        self
    }

    pub fn finish(&mut self) -> String {
        self.out.push('}');
        std::mem::take(&mut self.out)
    }
}

/// A JSON value with object members in document order and numbers as written.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    /// The `serde_json` value (member order is lost in its map).
    pub fn value(&self) -> Value {
        match self {
            Json::Null => Value::Null,
            Json::Bool(b) => Value::Bool(*b),
            Json::Number(n) => serde_json::from_str(n).unwrap_or(Value::Null),
            Json::String(s) => Value::String(s.clone()),
            Json::Array(items) => Value::Array(items.iter().map(Json::value).collect()),
            Json::Object(members) => Value::Object(
                members
                    .iter()
                    .map(|(k, v)| (k.clone(), v.value()))
                    .collect(),
            ),
        }
    }

    pub fn members(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Compact JSON text.
    pub fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Number(n) => out.push_str(n),
            Json::String(s) => out.push_str(&json_string(s)),
            Json::Array(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Json::Object(members) => {
                out.push('{');
                for (i, (k, v)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_string(k));
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    pub fn to_text(&self) -> String {
        let mut s = String::new();
        self.write(&mut s);
        s
    }
}

/// Why a body does not bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    /// `UnrecognizedPropertyException`: 400 through `KcUnrecognizedPropertyExceptionHandler`.
    Unrecognized {
        field: String,
        line: usize,
        column: usize,
    },
    /// Any other `JsonMappingException` (wrong root type, uncoercible value): 400 `unknown_error`.
    Mapping,
    /// A number outside its Java type's range (`InputCoercionException`: `int`/`long` overflow, a float past the
    /// type's bounds): 400 `HTTP 400 Bad Request` through `KeycloakErrorHandler`.
    Overflow,
    /// `JsonParseException` (malformed JSON): 400 `invalid_request`.
    Syntax,
    /// No content or a JSON `null`: the method gets a null representation.
    Null,
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn string(&mut self) -> Result<String, BindError> {
        // At the opening quote.
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or(BindError::Syntax)?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).map_err(|_| BindError::Syntax),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or(BindError::Syntax)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xD800..0xDC00).contains(&code)
                                && self.b.get(self.i) == Some(&b'\\')
                                && self.b.get(self.i + 1) == Some(&b'u')
                            {
                                self.i += 2;
                                let low = self.hex4()?;
                                code = 0x10000
                                    + ((code - 0xD800) << 10)
                                    + (low.wrapping_sub(0xDC00) & 0x3FF);
                            }
                            let ch = char::from_u32(code).unwrap_or('\u{FFFD}');
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err(BindError::Syntax),
                    }
                }
                c if c < 0x20 => return Err(BindError::Syntax),
                c => out.push(c),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, BindError> {
        let s = self.b.get(self.i..self.i + 4).ok_or(BindError::Syntax)?;
        self.i += 4;
        u32::from_str_radix(std::str::from_utf8(s).map_err(|_| BindError::Syntax)?, 16)
            .map_err(|_| BindError::Syntax)
    }

    fn number(&mut self) -> Result<String, BindError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        let digits = |p: &mut Self| {
            let s = p.i;
            while p.peek().is_some_and(|c| c.is_ascii_digit()) {
                p.i += 1;
            }
            p.i - s
        };
        if digits(self) == 0 {
            return Err(BindError::Syntax);
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if digits(self) == 0 {
                return Err(BindError::Syntax);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if digits(self) == 0 {
                return Err(BindError::Syntax);
            }
        }
        // A number must end at a separator (Jackson: "unexpected character" otherwise).
        if self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'.')
        {
            return Err(BindError::Syntax);
        }
        Ok(String::from_utf8_lossy(&self.b[start..self.i]).into_owned())
    }

    fn literal(&mut self, word: &[u8], v: Json) -> Result<Json, BindError> {
        if self.b.get(self.i..self.i + word.len()) == Some(word)
            && !self
                .b
                .get(self.i + word.len())
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            self.i += word.len();
            Ok(v)
        } else {
            Err(BindError::Syntax)
        }
    }

    /// Reads the first token of a value: scalars whole, containers up to their opening bracket. Returns the scalar,
    /// or `None` for a container (the caller then reads its content with [`Parser::rest`]).
    fn first_token(&mut self) -> Result<Option<Json>, BindError> {
        match self.peek().ok_or(BindError::Syntax)? {
            b'{' | b'[' => {
                self.i += 1;
                Ok(None)
            }
            b'"' => {
                // Jackson defers the string's content: the position is right after the opening quote.
                Ok(None)
            }
            b't' => self.literal(b"true", Json::Bool(true)).map(Some),
            b'f' => self.literal(b"false", Json::Bool(false)).map(Some),
            b'n' => self.literal(b"null", Json::Null).map(Some),
            b'-' | b'0'..=b'9' => self.number().map(|n| Some(Json::Number(n))),
            _ => Err(BindError::Syntax),
        }
    }

    /// The rest of a value whose first token [`Parser::first_token`] read as a container or string start.
    fn rest(&mut self, start: u8) -> Result<Json, BindError> {
        match start {
            b'"' => self.string().map(Json::String),
            b'{' => {
                let mut members = Vec::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(Json::Object(members));
                }
                loop {
                    self.ws();
                    if self.peek() != Some(b'"') {
                        return Err(BindError::Syntax);
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.peek() != Some(b':') {
                        return Err(BindError::Syntax);
                    }
                    self.i += 1;
                    self.ws();
                    let v = self.value()?;
                    members.push((key, v));
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Object(members));
                        }
                        _ => return Err(BindError::Syntax),
                    }
                }
            }
            b'[' => {
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    self.ws();
                    items.push(self.value()?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err(BindError::Syntax),
                    }
                }
            }
            _ => Err(BindError::Syntax),
        }
    }

    fn value(&mut self) -> Result<Json, BindError> {
        let start = self.peek().ok_or(BindError::Syntax)?;
        match self.first_token()? {
            Some(v) => Ok(v),
            None => self.rest(start),
        }
    }

    /// Jackson's `JsonLocation` for the current position: 1-based line, 1-based byte column.
    fn location(&self) -> (usize, usize) {
        let mut line = 1;
        let mut line_start = 0;
        let mut k = 0;
        while k < self.i {
            match self.b[k] {
                b'\n' => {
                    line += 1;
                    line_start = k + 1;
                }
                b'\r' => {
                    if self.b.get(k + 1) == Some(&b'\n') {
                        k += 1;
                    }
                    line += 1;
                    line_start = k + 1;
                }
                _ => {}
            }
            k += 1;
        }
        (line, self.i - line_start + 1)
    }
}

/// Reads a JSON object body property by property: `check(name, value)` returns `Some(false)` for a value the
/// property's type cannot take, `None` for an unknown property. Returns the members in document order.
pub fn bind_object(
    body: &[u8],
    check: impl Fn(&str, &Json) -> Option<bool>,
) -> Result<Vec<(String, Json)>, BindError> {
    let mut p = Parser { b: body, i: 0 };
    if p.b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        p.i = 3;
    }
    p.ws();
    let Some(first) = p.peek() else {
        return Err(BindError::Null);
    };
    match first {
        b'{' => {}
        b'n' => {
            p.literal(b"null", Json::Null)?;
            return Err(BindError::Null);
        }
        // Another root value: Jackson reads its token, then fails to map it.
        _ => {
            p.value()?;
            return Err(BindError::Mapping);
        }
    }
    p.i += 1;
    let mut members = Vec::new();
    p.ws();
    if p.peek() == Some(b'}') {
        return Ok(members);
    }
    loop {
        p.ws();
        if p.peek() != Some(b'"') {
            return Err(BindError::Syntax);
        }
        let key = p.string()?;
        p.ws();
        if p.peek() != Some(b':') {
            return Err(BindError::Syntax);
        }
        p.i += 1;
        p.ws();
        let start = p.peek().ok_or(BindError::Syntax)?;
        let scalar = p.first_token()?;
        if start == b'"' {
            // The location of a string value is after its opening quote.
            p.i += 1;
        }
        let known = check(&key, &Json::Null).is_some();
        if !known {
            let (line, column) = p.location();
            return Err(BindError::Unrecognized {
                field: key,
                line,
                column,
            });
        }
        if start == b'"' {
            p.i -= 1;
        }
        let value = match scalar {
            Some(v) => v,
            None => p.rest(start)?,
        };
        if check(&key, &value) == Some(false) {
            return Err(BindError::Mapping);
        }
        members.push((key, value));
        p.ws();
        match p.peek() {
            Some(b',') => p.i += 1,
            Some(b'}') => return Ok(members),
            _ => return Err(BindError::Syntax),
        }
    }
}

/// A whole JSON document in document order (`JsonSerialization.readValue` of a stored text); `None` when malformed.
pub fn parse(text: &str) -> Option<Json> {
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value().ok()?;
    p.ws();
    (p.i == p.b.len()).then_some(v)
}

/// The Java type a property binds to, for [`bind`]: Jackson's coercions of scalars, lists and maps of a type, and
/// nested bean classes whose unknown properties fail as the root's do.
#[derive(Clone, Copy)]
pub enum Shape {
    /// `Object` / `JsonNode` / a custom deserializer over the tree: anything.
    Any,
    Str,
    /// `boolean` / `Boolean`.
    Bool,
    /// `int` / `Integer`.
    Int,
    /// `long` / `Long`.
    Long,
    /// `List<T>` / `Set<T>`: an array (a single value is not accepted).
    List(&'static Shape),
    /// `Map<String, T>`.
    Map(&'static Shape),
    Class(&'static Class),
    /// A class with `@JsonIgnoreProperties(ignoreUnknown = true)`: unknown properties are skipped (and not kept).
    Lenient(&'static Class),
    /// A Java enum: its constants by name, or a JSON integer (or a string of digits) as the constant's index
    /// (`ALLOW_COERCION_OF_SCALARS`); `""`, floats and any other string fail.
    Enum(&'static [&'static str]),
    /// A class with a public single-`String` constructor (a delegating creator): a JSON string binds as that
    /// constructor's argument, which sets the named property; an object binds as the class.
    Creator(&'static Class, &'static str),
}

/// A bean class: its simple name (for the unknown-property message) and the properties Jackson knows.
pub struct Class {
    pub name: &'static str,
    pub properties: &'static [(&'static str, Shape)],
}

impl Class {
    pub fn shape(&self, property: &str) -> Option<Shape> {
        self.properties
            .iter()
            .find(|(n, _)| *n == property)
            .map(|(_, s)| *s)
    }
}

/// How a scalar binds to its property type.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Binds,
    /// `MismatchedInputException` / `InvalidFormatException`.
    Mismatch,
    /// `InputCoercionException`: the number is out of range.
    Overflow,
}

/// A JSON number literal's value in `int` / `long` range checks: an integer literal exactly (`BigInteger`), a float as
/// the `double` `getIntValue` / `getLongValue` compare (`NumberInput`/`ParserBase.convertNumberToInt`).
fn number_in_range(text: &str, long: bool) -> bool {
    if !text.contains(['.', 'e', 'E']) {
        let digits = text.trim_start_matches('-');
        let digits = digits.trim_start_matches('0');
        if digits.len() > 19 {
            return false;
        }
        return match text.parse::<i128>() {
            Ok(n) if long => i128::from(i64::MIN) <= n && n <= i128::from(i64::MAX),
            Ok(n) => i128::from(i32::MIN) <= n && n <= i128::from(i32::MAX),
            Err(_) => false,
        };
    }
    let f: f64 = text.parse().unwrap_or(f64::INFINITY);
    if long {
        f >= i64::MIN as f64 && f <= i64::MAX as f64
    } else {
        f >= f64::from(i32::MIN) && f <= f64::from(i32::MAX)
    }
}

/// Jackson's coercion of a scalar into a property type (`ALLOW_COERCION_OF_SCALARS`, `ACCEPT_FLOAT_AS_INT`, empty
/// strings as null for wrappers).
fn scalar_verdict(shape: Shape, v: &Json) -> Verdict {
    use Verdict::*;
    let ok = |b: bool| if b { Binds } else { Mismatch };
    match (shape, v) {
        (_, Json::Null) | (Shape::Any, _) => Binds,
        (Shape::Str, v) => ok(!matches!(v, Json::Array(_) | Json::Object(_))),
        (Shape::Bool, Json::Bool(_)) => Binds,
        (Shape::Bool, Json::Number(n)) => ok(!n.contains(['.', 'e', 'E'])),
        (Shape::Bool, Json::String(s)) => ok(matches!(
            s.trim(),
            "" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
        )),
        (Shape::Int | Shape::Long, Json::Number(n)) => {
            if number_in_range(n, matches!(shape, Shape::Long)) {
                Binds
            } else {
                Overflow
            }
        }
        (Shape::Int, Json::String(s)) => ok(s.trim().is_empty() || s.trim().parse::<i32>().is_ok()),
        (Shape::Long, Json::String(s)) => {
            ok(s.trim().is_empty() || s.trim().parse::<i64>().is_ok())
        }
        (Shape::Enum(names), Json::String(s)) => ok(names.contains(&s.as_str())
            || (!s.is_empty()
                && s.bytes().all(|b| b.is_ascii_digit())
                && s.parse::<usize>().is_ok_and(|i| i < names.len()))),
        (Shape::Enum(names), Json::Number(n)) => {
            ok(!n.contains(['.', 'e', 'E', '-'])
                && n.parse::<usize>().is_ok_and(|i| i < names.len()))
        }
        _ => Mismatch,
    }
}

impl Parser<'_> {
    /// One value of `shape`, at its first byte; errors in document order.
    fn bind_value(&mut self, shape: Shape, rejected: &mut &'static str) -> Result<Json, BindError> {
        let start = self.peek().ok_or(BindError::Syntax)?;
        match (shape, start) {
            (Shape::Any, _) | (_, b'n') => self.value(),
            (Shape::List(item), b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    self.ws();
                    items.push(self.bind_value(*item, rejected)?);
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err(BindError::Syntax),
                    }
                }
            }
            (Shape::Creator(_, _), b'"') => self.value(),
            (Shape::Map(_) | Shape::Class(_) | Shape::Lenient(_) | Shape::Creator(..), b'{') => {
                self.i += 1;
                let mut members = Vec::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(Json::Object(members));
                }
                loop {
                    self.ws();
                    if self.peek() != Some(b'"') {
                        return Err(BindError::Syntax);
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.peek() != Some(b':') {
                        return Err(BindError::Syntax);
                    }
                    self.i += 1;
                    self.ws();
                    let member = match shape {
                        Shape::Map(value) => *value,
                        Shape::Class(class) | Shape::Lenient(class) | Shape::Creator(class, _) => {
                            match class.shape(&key) {
                                Some(s) => s,
                                None if matches!(shape, Shape::Lenient(_)) => {
                                    // Skipped as `ignoreUnknown` skips it (`skipChildren`); it does not bind.
                                    self.value()?;
                                    self.ws();
                                    match self.peek() {
                                        Some(b',') => {
                                            self.i += 1;
                                            continue;
                                        }
                                        Some(b'}') => {
                                            self.i += 1;
                                            return Ok(Json::Object(members));
                                        }
                                        _ => return Err(BindError::Syntax),
                                    }
                                }
                                None => {
                                    // Located after the value's first token, as for the root object.
                                    let vstart = self.peek().ok_or(BindError::Syntax)?;
                                    self.first_token()?;
                                    if vstart == b'"' {
                                        self.i += 1;
                                    }
                                    let (line, column) = self.location();
                                    *rejected = class.name;
                                    return Err(BindError::Unrecognized {
                                        field: key,
                                        line,
                                        column,
                                    });
                                }
                            }
                        }
                        _ => unreachable!(),
                    };
                    let v = self.bind_value(member, rejected)?;
                    members.push((key, v));
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Json::Object(members));
                        }
                        _ => return Err(BindError::Syntax),
                    }
                }
            }
            (
                Shape::List(_)
                | Shape::Map(_)
                | Shape::Class(_)
                | Shape::Lenient(_)
                | Shape::Creator(..),
                _,
            ) => {
                self.value()?;
                Err(BindError::Mapping)
            }
            (scalar, _) => {
                let v = self.value()?;
                match scalar_verdict(scalar, &v) {
                    Verdict::Binds => Ok(v),
                    Verdict::Mismatch => Err(BindError::Mapping),
                    Verdict::Overflow => Err(BindError::Overflow),
                }
            }
        }
    }
}

/// Reads a body of bean `class` as Jackson binds it: nested beans' unknown properties are reported with their own
/// class name (the second element of the error); the first failure in document order decides. Returns the root object.
pub fn bind(body: &[u8], class: &'static Class) -> Result<Json, (BindError, &'static str)> {
    let mut p = Parser { b: body, i: 0 };
    if p.b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        p.i = 3;
    }
    p.ws();
    let mut rejected = class.name;
    match p.peek() {
        None => Err((BindError::Null, class.name)),
        Some(b'n') => {
            p.literal(b"null", Json::Null)
                .map_err(|e| (e, class.name))?;
            Err((BindError::Null, class.name))
        }
        Some(_) => p
            .bind_value(Shape::Class(class), &mut rejected)
            .map_err(|e| (e, rejected)),
    }
}

/// [`bind`] for a root of any shape (a `List<Bean>` body): `name` is the root type's name in the messages.
pub fn bind_shape(
    body: &[u8],
    shape: Shape,
    name: &'static str,
) -> Result<Json, (BindError, &'static str)> {
    let mut p = Parser { b: body, i: 0 };
    if p.b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        p.i = 3;
    }
    p.ws();
    let mut rejected = name;
    match p.peek() {
        None => Err((BindError::Null, name)),
        Some(b'n') => {
            p.literal(b"null", Json::Null).map_err(|e| (e, name))?;
            Err((BindError::Null, name))
        }
        Some(_) => p
            .bind_value(shape, &mut rejected)
            .map_err(|e| (e, rejected)),
    }
}

/// Jackson's failure text for a body that does not bind: the `Caused by:` chain a `JsonSerialization.readValue`
/// IOException prints in a log record, built by walking the body as Jackson's `UTF8StreamJsonParser` and the bean,
/// collection and map deserializers do, over a table of the Java classes (probed on the oracle).
pub mod jackson {
    /// How a bean class treats a property it does not know.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Mode {
        /// No `@JsonIgnoreProperties`: an unknown property is an `UnrecognizedPropertyException`.
        Strict,
        /// `ignoreUnknown`: unknown properties are skipped.
        Lenient,
        /// `ignoreUnknown`, with the skipped value read through the property loop's `try`: a failure inside an unknown
        /// property's value (a string's content, a container's body) names the property in its reference chain.
        Ignore,
        /// A class whose properties are not modelled: anything inside it ends the diagnosis.
        Opaque,
        /// A `@JsonCreator` class read property-based: the bean is built once every creator parameter has been read (or at the
        /// end of the object), unknown properties met before that are buffered and reported when it is built, later ones at
        /// once. `non_null` names a parameter whose null (or absence) makes the constructor throw (`""`: none).
        Creator {
            params: &'static [&'static str],
            non_null: &'static str,
        },
    }

    /// A bean class: its fully qualified name and its properties in Jackson's "known properties" order with their Java types
    /// as the oracle prints them.
    pub struct Class {
        pub fq: &'static str,
        pub mode: Mode,
        /// A public constructor taking one `String`: a JSON string is a valid value of the class.
        pub from_string: bool,
        pub props: &'static [(&'static str, &'static str)],
    }

    /// The classes reachable from a root class and the enums among them.
    pub struct Model {
        pub root: &'static str,
        pub classes: &'static [Class],
        pub enums: &'static [(&'static str, &'static [&'static str])],
    }

    const MAPPING: &str = "com.fasterxml.jackson.databind.JsonMappingException";
    const MISMATCH: &str = "com.fasterxml.jackson.databind.exc.MismatchedInputException";
    const INVALID_FORMAT: &str = "com.fasterxml.jackson.databind.exc.InvalidFormatException";
    const PARSE: &str = "com.fasterxml.jackson.core.JsonParseException";
    const EOF: &str = "com.fasterxml.jackson.core.io.JsonEOFException";

    #[derive(Clone, Copy, Debug)]
    struct Loc {
        line: usize,
        col: usize,
    }

    impl Loc {
        fn text(self) -> String {
            let column = if self.col == 0 {
                String::new()
            } else {
                format!(", column: {}", self.col)
            };
            format!(
                "[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: {}{column}]",
                self.line
            )
        }
    }

    /// A failure on its way up: a low-level parse error (`parse`) or a databind one, with the reference path the enclosing
    /// deserializers add and the cause that `JsonMappingException.wrapWithPath` keeps of a parse error.
    #[derive(Debug)]
    struct Ex {
        class: String,
        msg: String,
        loc: Option<Loc>,
        path: Vec<String>,
        cause: Option<(String, String, Option<Loc>)>,
        parse: bool,
        /// Not modelled: no text is produced.
        bail: bool,
    }

    const RESOURCE_TYPE: &str = "org.keycloak.representations.idm.authorization.ResourceType";
    const AUTHORIZATION_SCHEMA: &str =
        "org.keycloak.representations.idm.authorization.AuthorizationSchema";

    impl Ex {
        fn parse(class: &str, msg: String, loc: Loc) -> Ex {
            Ex {
                class: class.to_owned(),
                msg,
                loc: Some(loc),
                path: Vec::new(),
                cause: None,
                parse: true,
                bail: false,
            }
        }

        fn mapping(class: &str, msg: String, loc: Loc) -> Ex {
            Ex {
                parse: false,
                ..Ex::parse(class, msg, loc)
            }
        }

        fn bail() -> Ex {
            Ex {
                bail: true,
                ..Ex::parse("", String::new(), Loc { line: 0, col: 0 })
            }
        }

        /// `JsonMappingException.wrapWithPath(e, reference)`.
        fn wrapped(mut self, reference: String) -> Ex {
            if self.bail {
                return self;
            }
            if self.parse {
                self.parse = false;
                self.cause = Some((self.class.clone(), self.msg.clone(), self.loc));
                self.class = MAPPING.to_owned();
            }
            self.path.insert(0, reference);
            self
        }

        /// `Throwable.toString()`: the class, then the message with its location and reference chain.
        fn to_text(&self) -> String {
            let at = |l: Option<Loc>| l.map_or(String::new(), |l| format!("\n at {}", l.text()));
            let chain = if self.path.is_empty() {
                String::new()
            } else {
                format!(" (through reference chain: {})", self.path.join("->"))
            };
            format!("{}: {}{}{}", self.class, self.msg, at(self.loc), chain)
        }

        fn lines(&self) -> String {
            let at = |l: Option<Loc>| l.map_or(String::new(), |l| format!("\n at {}", l.text()));
            let mut out = format!("Caused by: {}", self.to_text());
            if let Some((class, msg, loc)) = &self.cause {
                let msg = if msg.is_empty() {
                    String::new()
                } else {
                    format!(": {msg}")
                };
                out.push_str(&format!("\nCaused by: {class}{msg}{}", at(*loc)));
            }
            out
        }
    }

    type R<T> = Result<T, Ex>;

    /// `StreamReadConstraints` defaults: nesting depth and the length of a number's text.
    const MAX_NESTING_DEPTH: usize = 1000;
    const MAX_NUMBER_LENGTH: usize = 1000;

    /// A `StreamConstraintsException`: a parse-level failure without a location (it is thrown by the constraint check,
    /// not by the parser's `_constructError`).
    fn constraint(msg: String) -> Ex {
        Ex {
            class: "com.fasterxml.jackson.core.exc.StreamConstraintsException".to_owned(),
            msg,
            loc: None,
            path: Vec::new(),
            cause: None,
            parse: true,
            bail: false,
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // The parser
    // -----------------------------------------------------------------------------------------------------------

    #[derive(Clone, Debug, PartialEq)]
    enum Tok {
        StartObj,
        EndObj,
        StartArr,
        EndArr,
        Name(String),
        /// The string value's text is read by [`Lexer::text`] (Jackson reads it lazily).
        Str,
        Int(String),
        Float(String),
        True,
        False,
        Null,
    }

    struct Open {
        array: bool,
        at: usize,
        entries: usize,
    }

    struct Lexer<'a> {
        b: &'a [u8],
        i: usize,
        stack: Vec<Open>,
        /// A string value whose content is not read yet: the index of its first content byte.
        pending: Option<usize>,
        /// The value token read ahead with a field name.
        ahead: Option<(Tok, usize)>,
        /// Where the current token starts.
        start: usize,
        /// After a field name: the next token is its value.
        after_name: bool,
        /// `_currToken`'s name: what an end-of-input inside a char decode reports (`in START_ARRAY`).
        cur: std::cell::Cell<&'static str>,
        /// The source is characters (a `String`, or UTF-16/32 decoded by the bootstrapper): `ReaderBasedJsonParser`, whose
        /// columns count UTF-16 units and whose end-of-input messages differ from `UTF8StreamJsonParser`'s.
        chars: bool,
    }

    /// `Object.toString()` of a `ResourceType`: the class name and an identity hash (a random 31-bit value, as the JVM's).
    fn identity() -> String {
        use std::hash::{BuildHasher, Hasher};
        let h = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        format!("{RESOURCE_TYPE}@{:x}", (h & 0x7fff_ffff) as u32)
    }

    /// `JsonToken.name()`.
    fn token_name(t: &Tok) -> &'static str {
        match t {
            Tok::StartObj => "START_OBJECT",
            Tok::EndObj => "END_OBJECT",
            Tok::StartArr => "START_ARRAY",
            Tok::EndArr => "END_ARRAY",
            Tok::Name(_) => "FIELD_NAME",
            Tok::Str => "VALUE_STRING",
            Tok::Int(_) => "VALUE_NUMBER_INT",
            Tok::Float(_) => "VALUE_NUMBER_FLOAT",
            Tok::True => "VALUE_TRUE",
            Tok::False => "VALUE_FALSE",
            Tok::Null => "VALUE_NULL",
        }
    }

    /// `Character.isJavaIdentifierStart` for a char of Latin-1 (the first byte of a token Jackson cannot read).
    fn java_ident_start(c: char) -> bool {
        c.is_alphabetic() || c == '_' || c == '$' || ('\u{a2}'..='\u{a5}').contains(&c)
    }

    /// `Character.isJavaIdentifierPart`, as far as the letters, digits and currency symbols of common scripts go.
    fn java_ident_part(c: char) -> bool {
        if c.is_ascii() {
            return c.is_ascii_alphanumeric() || c == '_' || c == '$';
        }
        c.is_alphabetic()
            || (c.is_numeric()
                && !matches!(c, '\u{b2}' | '\u{b3}' | '\u{b9}' | '\u{bc}'..='\u{be}'))
            || ('\u{a2}'..='\u{a5}').contains(&c)
            || ('\u{20a0}'..='\u{20cf}').contains(&c)
            || ('\u{80}'..='\u{9f}').contains(&c)
    }

    impl<'a> Lexer<'a> {
        fn new(b: &'a [u8]) -> Self {
            Lexer {
                b,
                i: 0,
                stack: Vec::new(),
                pending: None,
                ahead: None,
                start: 0,
                after_name: false,
                cur: std::cell::Cell::new("null"),
                chars: false,
            }
        }

        /// The 1-based line and byte column of byte index `at` (a column in UTF-16 units for a character source).
        fn loc_at(&self, at: usize) -> Loc {
            let mut line = 1;
            let mut row = 0;
            let mut k = 0;
            while k < at.min(self.b.len()) {
                match self.b[k] {
                    b'\n' => {
                        line += 1;
                        row = k + 1;
                    }
                    b'\r' if self.b.get(k + 1) != Some(&b'\n') => {
                        line += 1;
                        row = k + 1;
                    }
                    _ => {}
                }
                k += 1;
            }
            let col = if self.chars {
                let end = at.min(self.b.len());
                String::from_utf8_lossy(&self.b[row..end])
                    .encode_utf16()
                    .count()
                    + 1
            } else {
                at - row + 1
            };
            Loc { line, col }
        }

        /// The parser's current location: the next unread byte.
        fn here(&self) -> Loc {
            self.loc_at(self.i)
        }

        fn ctx_desc(&self) -> &'static str {
            match self.stack.last() {
                None => "root",
                Some(o) if o.array => "Array",
                Some(_) => "Object",
            }
        }

        fn eof(&self, what: &str) -> Ex {
            Ex::parse(EOF, format!("Unexpected end-of-input{what}"), self.here())
        }

        fn char_desc(c: u8) -> String {
            if c < 0x20 || (0x7f..=0x9f).contains(&c) {
                format!("(CTRL-CHAR, code {c})")
            } else {
                format!("'{}' (code {c})", c as char)
            }
        }

        /// `_getCharDesc` of a char Jackson decoded from UTF-8 (the code point cut to 16 bits, as `(char)` does).
        fn char_desc16(cp: u32) -> String {
            let c = cp & 0xFFFF;
            if c < 0x20 || (0x7f..=0x9f).contains(&c) {
                format!("(CTRL-CHAR, code {c})")
            } else if c > 255 {
                format!(
                    "'{}' (code {c} / 0x{c:x})",
                    char::from_u32(c).unwrap_or('\u{FFFD}')
                )
            } else {
                format!("'{}' (code {c})", char::from_u32(c).unwrap_or('?'))
            }
        }

        /// `_decodeCharForError`: the char that starts at byte `at` (its code point and its length in bytes), or the
        /// parse failure of an invalid sequence, located after the byte that broke it.
        fn decode_for_error(&self, at: usize) -> Result<(u32, usize), Ex> {
            let b = self.b[at];
            if b < 0x80 {
                return Ok((b as u32, 1));
            }
            let (mut cp, need) = if b & 0xE0 == 0xC0 {
                ((b & 0x1F) as u32, 1)
            } else if b & 0xF0 == 0xE0 {
                ((b & 0x0F) as u32, 2)
            } else if b & 0xF8 == 0xF0 {
                ((b & 0x07) as u32, 3)
            } else {
                return Err(Ex::parse(
                    PARSE,
                    format!("Invalid UTF-8 start byte 0x{b:x}"),
                    self.loc_at(at + 1),
                ));
            };
            for k in 1..=need {
                let Some(&d) = self.b.get(at + k) else {
                    // `nextByte()` at the end of the body: `_reportInvalidEOF()` names the current token.
                    return Err(Ex::parse(
                        EOF,
                        format!("Unexpected end-of-input in {}", self.cur.get()),
                        self.loc_at(self.b.len()),
                    ));
                };
                if d & 0xC0 != 0x80 {
                    return Err(Ex::parse(
                        PARSE,
                        format!("Invalid UTF-8 middle byte 0x{d:x}"),
                        self.loc_at(at + k + 1),
                    ));
                }
                cp = (cp << 6) | (d & 0x3F) as u32;
            }
            Ok((cp, need + 1))
        }

        /// `_reportUnexpectedChar`: located at the offending byte.
        fn unexpected(&self, at: usize, comment: &str) -> Ex {
            let c = self.b[at];
            if self.chars && c >= 0x80 {
                if let Ok((cp, _)) = self.decode_for_error(at) {
                    return Ex::parse(
                        PARSE,
                        format!(
                            "Unexpected character ({}): {comment}",
                            Self::char_desc16(cp)
                        ),
                        self.loc_at(at),
                    );
                }
            }
            Ex::parse(
                PARSE,
                format!("Unexpected character ({}): {comment}", Self::char_desc(c)),
                self.loc_at(at),
            )
        }

        /// `_reportUnexpectedNumberChar`.
        fn unexpected_in_number(&self, at: usize, comment: &str) -> Ex {
            let c = self.b[at];
            Ex::parse(
                PARSE,
                format!(
                    "Unexpected character ({}) in numeric value: {comment}",
                    Self::char_desc(c)
                ),
                self.loc_at(at),
            )
        }

        /// `_skipWSOrEnd`: the next non-blank byte's index, `None` at the end (an error inside a container).
        fn skip_ws_or_end(&mut self) -> R<Option<usize>> {
            loop {
                match self.b.get(self.i) {
                    None => {
                        return match self.stack.last() {
                            None => Ok(None),
                            Some(o) => {
                                let what = if o.array { "Array" } else { "Object" };
                                let start = self.loc_at(o.at).text();
                                Err(self.eof(&format!(
                                    ": expected close marker for {what} (start marker at {start})"
                                )))
                            }
                        };
                    }
                    Some(b' ' | b'\t' | b'\n' | b'\r') => self.i += 1,
                    Some(b'/') => return Err(self.comment(self.i)),
                    Some(&c) if c < 0x20 => return Err(self.space(self.i)),
                    Some(_) => return Ok(Some(self.i)),
                }
            }
        }

        /// `_skipComment` with `ALLOW_COMMENTS` off.
        fn comment(&self, at: usize) -> Ex {
            self.unexpected(
                at,
                "maybe a (non-standard) comment? (not recognized as one since Feature 'ALLOW_COMMENTS' not enabled for parser)",
            )
        }

        fn space(&self, at: usize) -> Ex {
            Ex::parse(
                PARSE,
                format!(
                    "Illegal character ({}): only regular white space (\\r, \\n, \\t) is allowed between tokens",
                    Self::char_desc(self.b[at])
                ),
                self.loc_at(at + 1),
            )
        }

        /// `_skipWS`: the next non-blank byte's index; the end is a failure.
        fn skip_ws(&mut self) -> R<usize> {
            loop {
                match self.b.get(self.i) {
                    None => {
                        return Err(Ex::parse(
                            PARSE,
                            format!(
                                "Unexpected end-of-input within/between {} entries",
                                self.ctx_desc()
                            ),
                            self.here(),
                        ));
                    }
                    Some(b' ' | b'\t' | b'\n' | b'\r') => self.i += 1,
                    Some(b'/') => return Err(self.comment(self.i)),
                    Some(&c) if c < 0x20 => return Err(self.space(self.i)),
                    Some(_) => return Ok(self.i),
                }
            }
        }

        /// Reads the content of the string whose first content byte is at `self.i`, through its closing quote.
        fn string_body(&mut self, name: bool) -> R<String> {
            let mut out: Vec<u8> = Vec::new();
            let first = self.i;
            loop {
                let Some(&c) = self.b.get(self.i) else {
                    return Err(if name {
                        if self.i == first && !self.chars {
                            self.eof(": was expecting closing '\"' for name")
                        } else {
                            self.eof(" in field name")
                        }
                    } else if self.chars {
                        self.eof(": was expecting closing quote for a string value")
                    } else {
                        self.eof(" in VALUE_STRING")
                    });
                };
                self.i += 1;
                match c {
                    b'"' => {
                        if name {
                            self.add_name(&out)?;
                        }
                        return Ok(String::from_utf8_lossy(&out).into_owned());
                    }
                    b'\\' => {
                        let Some(&e) = self.b.get(self.i) else {
                            return Err(self.eof(if name {
                                " in field name"
                            } else {
                                " in VALUE_STRING"
                            }));
                        };
                        self.i += 1;
                        match e {
                            b'"' | b'\\' | b'/' => out.push(e),
                            b'b' => out.push(8),
                            b'f' => out.push(12),
                            b'n' => out.push(b'\n'),
                            b'r' => out.push(b'\r'),
                            b't' => out.push(b'\t'),
                            b'u' => {
                                let mut code = 0u32;
                                for _ in 0..4 {
                                    let Some(&h) = self.b.get(self.i) else {
                                        return Err(self.eof(if name {
                                            " in field name"
                                        } else {
                                            " in VALUE_STRING"
                                        }));
                                    };
                                    let Some(d) = (h as char).to_digit(16) else {
                                        return Err(Ex::parse(
                                            PARSE,
                                            format!(
                                                "Unexpected character ({}): expected a hex-digit for character escape sequence",
                                                Self::char_desc(h)
                                            ),
                                            self.loc_at(self.i),
                                        ));
                                    };
                                    code = code * 16 + d;
                                    self.i += 1;
                                }
                                // A surrogate pair is one char; a lone surrogate is written as `?` by the log's encoder.
                                let mut ch = char::from_u32(code).unwrap_or('?');
                                if (0xD800..0xDC00).contains(&code)
                                    && self.b.get(self.i) == Some(&b'\\')
                                    && self.b.get(self.i + 1) == Some(&b'u')
                                {
                                    let low = self
                                        .b
                                        .get(self.i + 2..self.i + 6)
                                        .and_then(|h| std::str::from_utf8(h).ok())
                                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                                        .filter(|l| (0xDC00..0xE000).contains(l));
                                    if let Some(low) = low {
                                        ch = char::from_u32(
                                            0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00),
                                        )
                                        .unwrap_or('?');
                                        self.i += 6;
                                    }
                                }
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                            _ => {
                                return Err(Ex::parse(
                                    PARSE,
                                    format!("Unrecognized character escape {}", Self::char_desc(e)),
                                    self.loc_at(self.i - 1),
                                ));
                            }
                        }
                    }
                    c if c < 0x20 => {
                        return Err(Ex::parse(
                            PARSE,
                            format!(
                                "Illegal unquoted character ({}): has to be escaped using backslash to be included in {}",
                                Self::char_desc(c),
                                if name { "name" } else { "string value" }
                            ),
                            self.loc_at(self.i - 1),
                        ));
                    }
                    c if c >= 0x80 && name => {
                        // A name's bytes are plain until the closing quote; `addName` decodes them.
                        out.push(c);
                    }
                    c if c >= 0x80 => {
                        // `_finishString2`: a multi-byte char whose continuation bytes are checked (not its shortest form).
                        let need = if c & 0xE0 == 0xC0 {
                            1
                        } else if c & 0xF0 == 0xE0 {
                            2
                        } else if c & 0xF8 == 0xF0 {
                            3
                        } else {
                            return Err(Ex::parse(
                                PARSE,
                                format!("Invalid UTF-8 start byte 0x{c:x}"),
                                self.loc_at(self.i),
                            ));
                        };
                        out.push(c);
                        for _ in 0..need {
                            let Some(&d) = self.b.get(self.i) else {
                                return Err(self.eof(if name {
                                    " in field name"
                                } else {
                                    " in VALUE_STRING"
                                }));
                            };
                            self.i += 1;
                            if d & 0xC0 != 0x80 {
                                return Err(Ex::parse(
                                    PARSE,
                                    format!("Invalid UTF-8 middle byte 0x{d:x}"),
                                    self.loc_at(self.i),
                                ));
                            }
                            out.push(d);
                        }
                    }
                    c => out.push(c),
                }
            }
        }

        /// `addName`: the name's bytes are packed into big-endian quads (the last one zero-padded) and decoded from
        /// them, so a bad continuation byte is reported as `quad >> shift` (sign-extended, not masked, but for the
        /// third byte of a 4-byte char). Located after the closing quote.
        fn add_name(&self, bytes: &[u8]) -> R<()> {
            let quads: Vec<i32> = bytes
                .chunks(4)
                .map(|c| {
                    let mut q = [0u8; 4];
                    q[..c.len()].copy_from_slice(c);
                    i32::from_be_bytes(q)
                })
                .collect();
            let len = bytes.len();
            let at = |ix: usize| quads[ix >> 2] >> ((3 - (ix & 3)) << 3);
            let mut ix = 0;
            while ix < len {
                let ch = bytes[ix] as u32;
                ix += 1;
                if ch <= 127 {
                    continue;
                }
                let needed = if ch & 0xE0 == 0xC0 {
                    1
                } else if ch & 0xF0 == 0xE0 {
                    2
                } else if ch & 0xF8 == 0xF0 {
                    3
                } else {
                    return Err(Ex::parse(
                        PARSE,
                        format!("Invalid UTF-8 start byte 0x{ch:x}"),
                        self.here(),
                    ));
                };
                if ix + needed > len {
                    return Err(self.eof(" in field name"));
                }
                for k in 1..=needed {
                    let mut ch2 = at(ix);
                    ix += 1;
                    if k == 3 {
                        ch2 &= 0xFF;
                    }
                    if ch2 & 0xC0 != 0x80 {
                        return Err(Ex::parse(
                            PARSE,
                            format!("Invalid UTF-8 middle byte 0x{:x}", ch2 as u32),
                            self.here(),
                        ));
                    }
                }
            }
            Ok(())
        }

        /// The text of the current string value token (`getText`).
        fn text(&mut self) -> R<String> {
            match self.pending.take() {
                Some(at) => {
                    self.i = at;
                    self.string_body(false)
                }
                None => Ok(String::new()),
            }
        }

        /// `_reportInvalidToken`: `matched` and the identifier characters that follow it (decoded from UTF-8).
        /// `UTF8StreamJsonParser` says "expected a value" for a delimiter where a value belongs, `ReaderBasedJsonParser` the
        /// general list.
        fn missing_value(&self) -> &'static str {
            if self.chars {
                "expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')"
            } else {
                "expected a value"
            }
        }

        /// `_matchToken` of `NaN` / `Infinity` with `ALLOW_NON_NUMERIC_NUMBERS` off: the whole word, not followed by an
        /// identifier character.
        fn is_non_numeric(&self, at: usize, word: &str) -> bool {
            let rest = &self.b[at..];
            rest.starts_with(word.as_bytes())
                && !rest
                    .get(word.len())
                    .is_some_and(|c| java_ident_part(char::from(*c)))
        }

        /// The word is "non-standard", located after it.
        fn non_numeric(&mut self, at: usize, word: &str) -> Ex {
            self.i = at + word.len();
            Ex::parse(
                PARSE,
                format!(
                    "Non-standard token '{word}': enable `JsonReadFeature.ALLOW_NON_NUMERIC_NUMBERS` to allow"
                ),
                self.loc_at(self.i),
            )
        }

        fn invalid_token(&mut self, matched: &str) -> Ex {
            let mut token = matched.to_owned();
            let mut loc = None;
            while self.i < self.b.len() {
                let (cp, n) = match self.decode_for_error(self.i) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ch = char::from_u32(cp & 0xFFFF);
                if !ch.is_some_and(java_ident_part) {
                    // The char that ends the token is consumed with it, a line break without starting a line.
                    let at = self.loc_at(self.i);
                    loc = Some(Loc {
                        line: at.line,
                        // A character source does not count the char that ended the token.
                        col: at.col + if self.chars { 0 } else { n },
                    });
                    self.i += n;
                    break;
                }
                self.i += n;
                token.push(ch.unwrap_or('?'));
                if token.chars().count() >= 256 {
                    token.push_str("...");
                    break;
                }
            }
            Ex::parse(
                PARSE,
                format!(
                    "Unrecognized token '{token}': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')"
                ),
                loc.unwrap_or_else(|| self.here()),
            )
        }

        fn literal(&mut self, word: &str, tok: Tok) -> R<Tok> {
            // `self.i` is at the first byte of the word.
            let w = word.as_bytes();
            let mut k = 1;
            self.i += 1;
            while k < w.len() {
                if self.b.get(self.i) != Some(&w[k]) {
                    return Err(self.invalid_token(&word[..k]));
                }
                self.i += 1;
                k += 1;
            }
            if let Some(&c) = self.b.get(self.i) {
                let part = if c < 0x80 {
                    java_ident_part(c as char)
                } else {
                    match self.decode_for_error(self.i) {
                        Ok((cp, _)) => char::from_u32(cp & 0xFFFF).is_some_and(java_ident_part),
                        Err(e) => return Err(e),
                    }
                };
                if part {
                    return Err(self.invalid_token(word));
                }
            }
            Ok(tok)
        }

        fn number(&mut self) -> R<Tok> {
            let start = self.i;
            let mut float = false;
            if self.b[self.i] == b'-' {
                self.i += 1;
                match self.b.get(self.i) {
                    Some(c) if c.is_ascii_digit() => {}
                    Some(_) => {
                        return Err(self.unexpected_in_number(
                            self.i,
                            "expected digit (0-9) to follow minus sign, for valid numeric value",
                        ));
                    }
                    None => {
                        return Err(self.eof(if self.chars {
                            "No digit following sign"
                        } else {
                            " in a number"
                        }));
                    }
                }
            }
            let int_start = self.i;
            while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                self.i += 1;
            }
            if self.i - int_start > 1 && self.b[int_start] == b'0' {
                return Err(Ex::parse(
                    PARSE,
                    "Invalid numeric value: Leading zeroes not allowed".to_owned(),
                    self.loc_at(int_start + 1),
                ));
            }
            if self.b.get(self.i) == Some(&b'.') {
                float = true;
                self.i += 1;
                let s = self.i;
                while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1;
                }
                if self.i == s {
                    return match self.b.get(self.i) {
                        Some(_) => {
                            let mut e = self.unexpected_in_number(
                                self.i,
                                "Decimal point not followed by a digit",
                            );
                            if self.chars {
                                // A character source locates it at the point.
                                e.loc = Some(self.loc_at(self.i - 1));
                            }
                            Err(e)
                        }
                        // A character source reports the point itself.
                        None if self.chars => Err(self.unexpected_in_number(
                            self.i - 1,
                            "Decimal point not followed by a digit",
                        )),
                        None => Err(self.eof(" in a number")),
                    };
                }
            }
            if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
                float = true;
                self.i += 1;
                if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                    self.i += 1;
                }
                let s = self.i;
                while self.b.get(self.i).is_some_and(u8::is_ascii_digit) {
                    self.i += 1;
                }
                if self.i == s {
                    return match self.b.get(self.i) {
                        Some(_) => Err(self.unexpected_in_number(
                            self.i,
                            "Exponent indicator not followed by a digit",
                        )),
                        None if self.chars => Err(self.eof("expected a digit for number exponent")),
                        None => Err(self.eof(" in a number")),
                    };
                }
            }
            let text = String::from_utf8_lossy(&self.b[start..self.i]).into_owned();
            // `StreamReadConstraints.validateIntegerLength` / `validateFPLength`: the digits, not the sign.
            let digits = text.len() - usize::from(text.starts_with('-'));
            if digits > MAX_NUMBER_LENGTH {
                return Err(constraint(format!(
                    "Number value length ({digits}) exceeds the maximum allowed ({MAX_NUMBER_LENGTH}, from `StreamReadConstraints.getMaxNumberLength()`)"
                )));
            }
            if self.stack.is_empty()
                && let Some(&c) = self.b.get(self.i)
                && !matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}')
            {
                return Err(self.unexpected(self.i, "Expected space separating root-level values"));
            }
            Ok(if float {
                Tok::Float(text)
            } else {
                Tok::Int(text)
            })
        }

        /// A value's first token at byte index `at` (`_nextTokenNotInObject` and the read-ahead after a field name).
        fn value_token(&mut self, at: usize) -> R<Tok> {
            self.start = at;
            self.i = at;
            match self.b[at] {
                b'"' => {
                    self.i += 1;
                    self.pending = Some(self.i);
                    Ok(Tok::Str)
                }
                b'[' => {
                    self.i += 1;
                    Ok(Tok::StartArr)
                }
                b'{' => {
                    self.i += 1;
                    Ok(Tok::StartObj)
                }
                b't' => self.literal("true", Tok::True),
                b'f' => self.literal("false", Tok::False),
                b'n' => self.literal("null", Tok::Null),
                b'-' | b'0'..=b'9' => self.number(),
                b'N' | b'I' if self.is_non_numeric(at, if self.b[at] == b'N' { "NaN" } else { "Infinity" }) => {
                    Err(self.non_numeric(at, if self.b[at] == b'N' { "NaN" } else { "Infinity" }))
                }
                b'+' => {
                    self.i += 1;
                    Err(Ex::parse(
                        PARSE,
                        "Unexpected character ('+' (code 43)) in numeric value: JSON spec does not allow numbers to have plus signs: enable `JsonReadFeature.ALLOW_LEADING_PLUS_SIGN_FOR_NUMBERS` to allow".to_owned(),
                        self.loc_at(self.i),
                    ))
                }
                c if self.chars && c >= 0x80 => {
                    // A character source: the whole char decides, not its first byte.
                    let (cp, n) = self.decode_for_error(at)?;
                    let ch = char::from_u32(cp).unwrap_or('?');
                    if java_ident_start(ch) {
                        self.i = at + n;
                        Err(self.invalid_token(&ch.to_string()))
                    } else {
                        Err(self.unexpected(
                            at,
                            "expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')",
                        ))
                    }
                }
                c if c.is_ascii() && (c.is_ascii_alphabetic() || c == b'_' || c == b'$') => {
                    self.i += 1;
                    Err(self.invalid_token(&(c as char).to_string()))
                }
                c if c >= 0x80 && java_ident_start(c as char) => {
                    self.i += 1;
                    Err(self.invalid_token(&(c as char).to_string()))
                }
                c if c >= 0x80 => Err(self.unexpected(
                    at,
                    "expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')",
                )),
                b',' | b'}' => Err(self.unexpected(at, self.missing_value())),
                b']' if self.stack.last().is_some_and(|o| o.array) => {
                    Err(self.unexpected(at, self.missing_value()))
                }
                _ => Err(self.unexpected(
                    at,
                    "expected a valid value (JSON String, Number, Array, Object or token 'null', 'true' or 'false')",
                )),
            }
        }

        /// `nextToken()` (with `nextFieldName()`'s field-name read-ahead).
        fn next(&mut self) -> R<Option<Tok>> {
            let t = self.next_token()?;
            if let Some(t) = &t {
                self.cur.set(token_name(t));
            }
            Ok(t)
        }

        fn next_token(&mut self) -> R<Option<Tok>> {
            if self.after_name {
                self.after_name = false;
                let (tok, start) = self.ahead.take().expect("value read ahead");
                self.start = start;
                self.open(&tok)?;
                return Ok(Some(tok));
            }
            if let Some(at) = self.pending.take() {
                // `_skipString`: an unread string is skipped, its errors are the next token's.
                self.i = at;
                self.string_body(false)?;
            }
            let Some(at) = self.skip_ws_or_end()? else {
                return Ok(None);
            };
            let c = self.b[at];
            if c == b']' || c == b'}' {
                return self.close(at).map(Some);
            }
            let mut at = at;
            if let Some(top) = self.stack.last_mut() {
                let comma = top.entries > 0;
                top.entries += 1;
                if comma {
                    if c != b',' {
                        let what = format!(
                            "was expecting comma to separate {} entries",
                            self.ctx_desc()
                        );
                        return Err(self.unexpected(at, &what));
                    }
                    self.i = at + 1;
                    at = self.skip_ws()?;
                }
            }
            let in_object = self.stack.last().is_some_and(|o| !o.array);
            if !in_object {
                let tok = self.value_token(at)?;
                self.open(&tok)?;
                return Ok(Some(tok));
            }
            if self.b[at] != b'"' {
                if self.b[at] >= 0x80 {
                    // `_handleOddName` decodes the char for its message.
                    return Err(match self.decode_for_error(at) {
                        Ok((cp, n)) => Ex::parse(
                            PARSE,
                            format!(
                                "Unexpected character ({}): was expecting double-quote to start field name",
                                Self::char_desc16(cp)
                            ),
                            self.loc_at(at + n - 1),
                        ),
                        Err(e) => e,
                    });
                }
                return Err(self.unexpected(at, "was expecting double-quote to start field name"));
            }
            self.i = at + 1;
            let name = self.string_body(true)?;
            // `_skipColon`.
            let mut got_colon = false;
            let value_at = loop {
                let Some(&c) = self.b.get(self.i) else {
                    let what = format!(" within/between {} entries", self.ctx_desc());
                    return Err(self.eof(&what));
                };
                match c {
                    b' ' | b'\t' | b'\n' | b'\r' => self.i += 1,
                    c if c < 0x20 => return Err(self.space(self.i)),
                    b':' if !got_colon => {
                        got_colon = true;
                        self.i += 1;
                    }
                    _ if got_colon => break self.i,
                    _ => {
                        return Err(self.unexpected(
                            self.i,
                            "was expecting a colon to separate field name and value",
                        ));
                    }
                }
            };
            let name_start = at;
            self.cur.set("FIELD_NAME");
            let tok = self.value_token(value_at)?;
            let value_start = self.start;
            // The read-ahead moved the position past the value's first token; the bean's own position is
            // after the name until the value is taken.
            self.ahead = Some((tok, value_start));
            self.after_name = true;
            self.start = name_start;
            Ok(Some(Tok::Name(name)))
        }

        /// A container's start: `StreamReadConstraints.validateNestingDepth` (at most 1000 levels).
        fn open(&mut self, tok: &Tok) -> R<()> {
            let array = match tok {
                Tok::StartObj => false,
                Tok::StartArr => true,
                _ => return Ok(()),
            };
            if self.stack.len() + 1 > MAX_NESTING_DEPTH {
                return Err(constraint(format!(
                    "Document nesting depth ({}) exceeds the maximum allowed ({MAX_NESTING_DEPTH}, from `StreamReadConstraints.getMaxNestingDepth()`)",
                    self.stack.len() + 1
                )));
            }
            self.stack.push(Open {
                array,
                at: self.start,
                entries: 0,
            });
            Ok(())
        }

        /// `_closeScope`.
        fn close(&mut self, at: usize) -> R<Tok> {
            let c = self.b[at];
            let want_array = c == b']';
            match self.stack.last() {
                None => {
                    return Err(Ex::parse(
                        PARSE,
                        format!(
                            "Unexpected close marker '{}': no open {} to close",
                            c as char,
                            if want_array { "Array" } else { "Object" }
                        ),
                        self.loc_at(at),
                    ));
                }
                Some(o) if o.array != want_array => {
                    let (expected, desc) = if o.array {
                        (']', "Array")
                    } else {
                        ('}', "Object")
                    };
                    let start = self.loc_at(o.at).text();
                    return Err(Ex::parse(
                        PARSE,
                        format!(
                            "Unexpected close marker '{}': expected '{expected}' (for {desc} starting at {start})",
                            c as char
                        ),
                        self.loc_at(at),
                    ));
                }
                Some(_) => {}
            }
            self.stack.pop();
            self.start = at;
            self.i = at + 1;
            Ok(if want_array { Tok::EndArr } else { Tok::EndObj })
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // The deserializers
    // -----------------------------------------------------------------------------------------------------------

    /// A declared Java type.
    enum Ty<'m> {
        Str,
        Bool(&'m str),
        Int(&'m str),
        Long(&'m str),
        Any,
        /// A collection: the type as printed, its raw implementation class and the element type.
        List(std::borrow::Cow<'m, str>, &'m str, &'m str),
        /// A map: the type as printed, its raw class and the value type.
        Map(std::borrow::Cow<'m, str>, &'m str, &'m str),
        Array(&'m str, &'m str),
        Bean(&'m Class),
        Enum(&'m str, &'m [&'m str]),
    }

    fn split_generic(t: &str) -> Option<(&str, Vec<&str>)> {
        let open = t.find('<')?;
        let inner = t[open + 1..].strip_suffix('>')?;
        let mut depth = 0;
        let mut parts = Vec::new();
        let mut from = 0;
        for (k, c) in inner.char_indices() {
            match c {
                '<' => depth += 1,
                '>' => depth -= 1,
                ',' if depth == 0 => {
                    parts.push(&inner[from..k]);
                    from = k + 1;
                }
                _ => {}
            }
        }
        parts.push(&inner[from..]);
        Some((&t[..open], parts))
    }

    /// The implementation class Jackson instantiates for a declared collection or map type.
    fn raw_class(declared: &str) -> &str {
        match declared {
            "java.util.List" | "java.util.Collection" => "java.util.ArrayList",
            "java.util.Set" => "java.util.HashSet",
            "java.util.Map" => "java.util.LinkedHashMap",
            other => other,
        }
    }

    impl Model {
        fn class(&self, fq: &str) -> Option<&Class> {
            self.classes.iter().find(|c| c.fq == fq)
        }

        fn ty<'m>(&'m self, t: &'m str) -> Ty<'m> {
            match t {
                "java.lang.String" => return Ty::Str,
                "java.lang.Boolean" | "boolean" => return Ty::Bool(t),
                "java.lang.Integer" | "int" => return Ty::Int(t),
                "java.lang.Long" | "long" => return Ty::Long(t),
                "java.lang.Object" => return Ty::Any,
                _ => {}
            }
            if let Some(elem) = t.strip_suffix("[]") {
                return Ty::Array(t, elem);
            }
            if let Some((base, args)) = split_generic(t) {
                let simple = base.rsplit('.').next().unwrap_or(base);
                // An interface type is described by the class Jackson instantiates for it.
                let name: std::borrow::Cow<'m, str> = if raw_class(base) == base {
                    t.into()
                } else {
                    format!("{}<{}>", raw_class(base), args.join(",")).into()
                };
                return if simple.contains("Map") && args.len() == 2 {
                    Ty::Map(name, raw_class(base), args[1])
                } else if args.len() == 1 {
                    Ty::List(name, raw_class(base), args[0])
                } else {
                    Ty::Any
                };
            }
            if let Some((_, values)) = self.enums.iter().find(|(n, _)| *n == t) {
                return Ty::Enum(t, values);
            }
            match self.class(t) {
                Some(c) => Ty::Bean(c),
                None => Ty::Any,
            }
        }
    }

    /// What Jackson calls the token in "Cannot deserialize value of type ... from <this>".
    fn value_desc(tok: &Tok) -> &'static str {
        match tok {
            Tok::StartArr => "Array value (token `JsonToken.START_ARRAY`)",
            Tok::StartObj => "Object value (token `JsonToken.START_OBJECT`)",
            Tok::Int(_) => "Integer value (token `JsonToken.VALUE_NUMBER_INT`)",
            Tok::Float(_) => "Floating-point value (token `JsonToken.VALUE_NUMBER_FLOAT`)",
            Tok::Str => "String value (token `JsonToken.VALUE_STRING`)",
            Tok::True => "Boolean value (token `JsonToken.VALUE_TRUE`)",
            Tok::False => "Boolean value (token `JsonToken.VALUE_FALSE`)",
            _ => "",
        }
    }

    /// `DeserializationContext._truncate`: a text over 500 characters is cut to its first and last 500.
    fn trunc(text: &str) -> String {
        let n = text.chars().count();
        if n <= 500 {
            return text.to_owned();
        }
        let head: String = text.chars().take(500).collect();
        let tail: String = text.chars().skip(n - 500).collect();
        format!("{head}]...[{tail}")
    }

    /// `PropertyBindingException.getMessageSuffix`: the known property ids, cut after 1000 characters.
    fn known_properties(class: &Class) -> String {
        let n = class.props.len();
        let mut sb = String::from(" (");
        if n == 1 {
            sb.push_str(&format!("one known property: \"{}\"", class.props[0].0));
        } else {
            sb.push_str(&format!("{n} known properties: "));
            for (k, (id, _)) in class.props.iter().enumerate() {
                sb.push_str(&format!("\"{id}\""));
                if sb.len() > 1000 {
                    sb.push_str(" [truncated]");
                    break;
                }
                if k + 1 < n {
                    sb.push_str(", ");
                }
            }
        }
        sb.push_str("])");
        sb
    }

    struct Run<'a> {
        lx: Lexer<'a>,
        m: &'static Model,
        /// `AuthorizationSchema.resourceTypes` (array form): a `null` element was read, and the `type` of each element.
        /// The first `null` element of the array form: how many types were read before it.
        rt_null: Option<usize>,
        rt_types: Vec<Option<String>>,
    }

    impl Run<'_> {
        fn tok_loc(&self) -> Loc {
            self.lx.loc_at(self.lx.start)
        }

        fn cannot_deserialize(&self, ty: &str, tok: &Tok) -> Ex {
            Ex::mapping(
                MISMATCH,
                format!(
                    "Cannot deserialize value of type `{ty}` from {}",
                    value_desc(tok)
                ),
                self.tok_loc(),
            )
        }

        fn no_factory(&self, ty: &str, tok: &Tok, text: &str) -> Ex {
            let (arg, from) = match tok {
                Tok::Str => ("String-argument", format!("String value ('{text}')")),
                Tok::Int(n) => (
                    if n.parse::<i32>().is_ok() {
                        "int/Int-argument"
                    } else if n.parse::<i64>().is_ok() {
                        "long/Long-argument"
                    } else {
                        "BigInteger-argument"
                    },
                    format!("Number value ({n})"),
                ),
                Tok::Float(n) => ("double/Double-argument", format!("Number value ({n})")),
                Tok::True => (
                    "boolean/Boolean-argument",
                    "boolean value (true)".to_owned(),
                ),
                _ => (
                    "boolean/Boolean-argument",
                    "boolean value (false)".to_owned(),
                ),
            };
            Ex::mapping(
                MISMATCH,
                format!(
                    "Cannot construct instance of `{ty}` (although at least one Creator exists): no {arg} constructor/factory method to deserialize from {from}"
                ),
                self.tok_loc(),
            )
        }

        fn empty_string(&self, what: &str) -> Ex {
            Ex::mapping(
                INVALID_FORMAT,
                format!(
                    "Cannot coerce empty String (\"\") to {what} (but could if coercion was enabled using `CoercionConfig`)"
                ),
                self.tok_loc(),
            )
        }

        /// Skips the rest of a value whose first token is `tok`, with no failure to model.
        fn skip(&mut self, tok: &Tok) -> R<()> {
            let mut depth = match tok {
                Tok::StartObj | Tok::StartArr => 1,
                _ => return Ok(()),
            };
            while depth > 0 {
                match self.lx.next()? {
                    Some(Tok::StartObj | Tok::StartArr) => depth += 1,
                    Some(Tok::EndObj | Tok::EndArr) => depth -= 1,
                    Some(_) => {}
                    None => return Err(Ex::bail()),
                }
            }
            Ok(())
        }

        /// `Object`-typed values (a custom deserializer reading a tree): anything binds, and a parse failure inside gets no
        /// reference of its own.
        fn any(&mut self, tok: &Tok) -> R<()> {
            if matches!(tok, Tok::Str) {
                return self.lx.text().map(|_| ());
            }
            self.skip(tok)
        }

        fn value(&mut self, ty: Ty<'static>, tok: Tok) -> R<()> {
            match ty {
                Ty::Any => self.any(&tok),
                Ty::Str => match tok {
                    Tok::Str => self.lx.text().map(|_| ()),
                    Tok::StartObj | Tok::StartArr => {
                        Err(self.cannot_deserialize("java.lang.String", &tok))
                    }
                    _ => Ok(()),
                },
                Ty::Bool(name) => match &tok {
                    Tok::Str => {
                        let text = self.lx.text()?;
                        match text.trim() {
                            "" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
                            | "null" => Ok(()),
                            _ => Err(Ex::mapping(
                                INVALID_FORMAT,
                                format!(
                                    "Cannot deserialize value of type `{name}` from String \"{}\": only {} recognized",
                                    trunc(&text),
                                    // The primitive's coercion check lists the capitalised spellings as well.
                                    if name == "boolean" {
                                        "\"true\"/\"True\"/\"TRUE\" or \"false\"/\"False\"/\"FALSE\""
                                    } else {
                                        "\"true\" or \"false\""
                                    }
                                ),
                                self.tok_loc(),
                            )),
                        }
                    }
                    Tok::StartObj | Tok::StartArr | Tok::Float(_) => {
                        Err(self.cannot_deserialize(name, &tok))
                    }
                    _ => Ok(()),
                },
                Ty::Int(name) | Ty::Long(name) => self.number_value(name, tok),
                Ty::Enum(name, values) => match &tok {
                    Tok::Str => {
                        let text = self.lx.text()?;
                        if text.is_empty() {
                            return Err(self.empty_string(&format!("`{name}` value")));
                        }
                        if values.contains(&text.as_str()) {
                            Ok(())
                        } else {
                            Err(Ex::mapping(
                                INVALID_FORMAT,
                                format!(
                                    "Cannot deserialize value of type `{name}` from String \"{}\": not one of the values accepted for Enum class: [{}]",
                                    trunc(&text),
                                    values.join(", ")
                                ),
                                self.tok_loc(),
                            ))
                        }
                    }
                    Tok::Int(n) if n.parse::<i32>().is_err() => Err(Ex::parse(
                        "com.fasterxml.jackson.core.exc.InputCoercionException",
                        format!(
                            "Numeric value ({n}) out of range of int ({} - {})",
                            i32::MIN,
                            i32::MAX
                        ),
                        self.lx.here(),
                    )),
                    Tok::Int(n) => match n.parse::<i64>() {
                        Ok(k) if (0..values.len() as i64).contains(&k) => Ok(()),
                        _ => Err(Ex::mapping(
                            INVALID_FORMAT,
                            format!(
                                "Cannot deserialize value of type `{name}` from number {n}: index value outside legal index range [0..{}]",
                                values.len() - 1
                            ),
                            self.tok_loc(),
                        )),
                    },
                    Tok::Null => Ok(()),
                    _ => Err(self.cannot_deserialize(name, &tok)),
                },
                Ty::Bean(class) => self.bean(class, tok),
                Ty::List(name, raw, elem) => self.list(&name, raw, elem, tok),
                Ty::Array(name, elem) => self.list(name, name, elem, tok),
                Ty::Map(name, raw, value) => self.map(&name, raw, value, tok),
            }
        }

        /// `NumberDeserializers`: integers and longs with Jackson's coercions and range checks.
        fn number_value(&mut self, name: &str, tok: Tok) -> R<()> {
            let long = name == "long" || name == "java.lang.Long";
            let (min, max, label) = if long {
                (i64::MIN as i128, i64::MAX as i128, "long")
            } else {
                (i32::MIN as i128, i32::MAX as i128, "int")
            };
            let range = |text: &str, at: Loc| {
                Ex::parse(
                    "com.fasterxml.jackson.core.exc.InputCoercionException",
                    format!("Numeric value ({text}) out of range of {label} ({min} - {max})"),
                    at,
                )
            };
            match &tok {
                Tok::Int(n) => {
                    if n.parse::<i128>().is_ok_and(|v| v >= min && v <= max) {
                        Ok(())
                    } else {
                        Err(range(n, self.lx.here()))
                    }
                }
                Tok::Float(n) => {
                    let f: f64 = n.parse().unwrap_or(f64::INFINITY);
                    if f.trunc() >= min as f64 && f.trunc() <= max as f64 {
                        Ok(())
                    } else {
                        Err(range(n, self.lx.here()))
                    }
                }
                Tok::Str => {
                    let text = self.lx.text()?;
                    let t = text.trim();
                    if t.is_empty() || t.parse::<i128>().is_ok_and(|v| v >= min && v <= max) {
                        Ok(())
                    } else {
                        Err(Ex::mapping(
                            INVALID_FORMAT,
                            format!(
                                "Cannot deserialize value of type `{name}` from String \"{}\": not a valid `{name}` value",
                                trunc(&text)
                            ),
                            self.tok_loc(),
                        ))
                    }
                }
                Tok::StartObj | Tok::StartArr | Tok::True | Tok::False => {
                    Err(self.cannot_deserialize(name, &tok))
                }
                _ => Ok(()),
            }
        }

        fn bean(&mut self, class: &'static Class, tok: Tok) -> R<()> {
            let name = class.fq;
            match tok {
                Tok::StartObj => {}
                Tok::Null => {
                    if name == RESOURCE_TYPE {
                        self.rt_null.get_or_insert(self.rt_types.len());
                    }
                    return Ok(());
                }
                Tok::StartArr => return Err(self.cannot_deserialize(name, &tok)),
                Tok::Str if class.from_string => return self.lx.text().map(|_| ()),
                Tok::Str => {
                    let text = self.lx.text()?;
                    let text = text.trim_matches(|c: char| c <= ' ');
                    return Err(if text.is_empty() {
                        self.empty_string(&format!("`{name}` value"))
                    } else {
                        self.no_factory(name, &tok, text)
                    });
                }
                Tok::Int(_) | Tok::Float(_) | Tok::True | Tok::False => {
                    return Err(self.no_factory(name, &tok, ""));
                }
                _ => return Err(Ex::bail()),
            }
            let creator = match class.mode {
                Mode::Creator { params, non_null } => Some((params, non_null)),
                _ => None,
            };
            if name == RESOURCE_TYPE {
                self.rt_types.push(None);
            }
            // Property-based creator state: the parameters read, whether the non-null one was, the bean built, the first
            // unknown property buffered before that.
            let mut seen: Vec<&str> = Vec::new();
            let mut non_null_ok = false;
            let mut built = creator.is_none();
            let mut buffered: Option<String> = None;
            let mut t = self.lx.next()?;
            loop {
                match t.take() {
                    Some(Tok::EndObj) => {
                        if !built {
                            self.build(class, non_null_ok)?;
                            if let Some(prop) = buffered {
                                return Err(self.unrecognized(class, &prop));
                            }
                        }
                        return Ok(());
                    }
                    Some(Tok::Name(prop)) => {
                        let vt = self.lx.next()?.expect("value after a name");
                        let mut next_read = false;
                        match class.props.iter().find(|(n, _)| *n == prop) {
                            Some((_, declared)) => {
                                let reference = format!("{name}[\"{prop}\"]");
                                let is_null = vt == Tok::Null;
                                if class.fq == self.m.root && prop == "ifResourceExists" {
                                    self.policy(vt).map_err(|e| e.wrapped(reference))?;
                                } else if name == AUTHORIZATION_SCHEMA && prop == "resourceTypes" {
                                    self.resource_types(vt).map_err(|e| e.wrapped(reference))?;
                                } else if name == RESOURCE_TYPE && prop == "type" {
                                    self.resource_type_type(vt)
                                        .map_err(|e| e.wrapped(reference))?;
                                } else {
                                    self.value(self.m.ty(declared), vt)
                                        .map_err(|e| e.wrapped(reference))?;
                                }
                                if let Some((params, non_null)) = creator {
                                    if let Some(k) = params.iter().find(|p| **p == prop) {
                                        if !seen.contains(k) {
                                            seen.push(k);
                                        }
                                        if *k == non_null && !is_null {
                                            non_null_ok = true;
                                        }
                                        if !built && seen.len() == params.len() {
                                            // `_deserializeUsingPropertyBased` moves to the following token before it builds.
                                            t = self.lx.next()?;
                                            next_read = true;
                                            self.build(class, non_null_ok)?;
                                            built = true;
                                            if let Some(prop) = buffered.take() {
                                                return Err(self.unrecognized(class, &prop));
                                            }
                                        }
                                    }
                                }
                            }
                            None => match class.mode {
                                Mode::Strict => return Err(self.unrecognized(class, &prop)),
                                Mode::Lenient => {
                                    self.skip(&vt)?;
                                }
                                Mode::Ignore => {
                                    let reference = format!("{name}[\"{prop}\"]");
                                    match vt {
                                        Tok::Str => self.lx.text().map(|_| ()),
                                        _ => self.skip(&vt),
                                    }
                                    .map_err(|e| e.wrapped(reference))?;
                                }
                                Mode::Opaque => return Err(Ex::bail()),
                                Mode::Creator { .. } => {
                                    if built {
                                        return Err(self.unrecognized(class, &prop));
                                    }
                                    self.skip(&vt)?;
                                    buffered.get_or_insert(prop);
                                }
                            },
                        }
                        if !next_read {
                            t = self.lx.next()?;
                        }
                    }
                    _ => return Err(Ex::bail()),
                }
            }
        }

        fn unrecognized(&self, class: &'static Class, prop: &str) -> Ex {
            let name = class.fq;
            let mut ex = Ex::mapping(
                "com.fasterxml.jackson.databind.exc.UnrecognizedPropertyException",
                format!(
                    "Unrecognized field \"{prop}\" (class {name}), not marked as ignorable{}",
                    known_properties(class)
                ),
                self.lx.here(),
            );
            ex.path.push(format!("{name}[\"{prop}\"]"));
            ex
        }

        /// The creator call of a property-based bean: `ResourceType`'s constructor wraps `scopes` in
        /// `Collections.unmodifiableSet`, which throws on null.
        fn build(&self, class: &'static Class, non_null_ok: bool) -> R<()> {
            let Mode::Creator { non_null, .. } = class.mode else {
                return Ok(());
            };
            if non_null.is_empty() || non_null_ok {
                return Ok(());
            }
            let npe = "Cannot invoke \"java.util.Set.getClass()\" because \"s\" is null".to_owned();
            let mut ex = Ex::mapping(
                "com.fasterxml.jackson.databind.exc.ValueInstantiationException",
                format!(
                    "Cannot construct instance of `{}`, problem: {npe}",
                    class.fq
                ),
                self.tok_loc(),
            );
            ex.cause = Some(("java.lang.NullPointerException".to_owned(), npe, None));
            Err(ex)
        }

        /// `AuthorizationSchema.ResourceTypeDeserializer`: an array of `ResourceType` collected into a map by `type`, or a map.
        fn resource_types(&mut self, tok: Tok) -> R<()> {
            match tok {
                Tok::Null => Ok(()),
                Tok::StartArr => {
                    self.rt_null = None;
                    self.rt_types.clear();
                    self.value(
                        self.m.ty(
                            "java.util.ArrayList<org.keycloak.representations.idm.authorization.ResourceType>",
                        ),
                        tok,
                    )?;
                    // `Collectors.toMap` over the list, in order: a null element throws a message-less NullPointerException; a
                    // repeated type throws an IllegalStateException that prints the two elements' identity hashes (random
                    // on the oracle, so a scenario masks them).
                    let dup = (1..self.rt_types.len())
                        .find(|&j| self.rt_types[..j].contains(&self.rt_types[j]));
                    if let Some(j) = dup.filter(|&j| self.rt_null.is_none_or(|n| j < n)) {
                        let key = self.rt_types[j].as_deref().unwrap_or("null");
                        let msg = format!(
                            "Duplicate key {key} (attempted merging values {} and {})",
                            identity(),
                            identity()
                        );
                        let mut ex = Ex::mapping(MAPPING, msg.clone(), Loc { line: 0, col: 0 });
                        ex.loc = None;
                        ex.cause = Some(("java.lang.IllegalStateException".to_owned(), msg, None));
                        return Err(ex);
                    }
                    if self.rt_null.is_some() {
                        let mut ex = Ex::mapping(
                            MAPPING,
                            "(was java.lang.NullPointerException)".to_owned(),
                            Loc { line: 0, col: 0 },
                        );
                        ex.loc = None;
                        ex.cause = Some((
                            "java.lang.NullPointerException".to_owned(),
                            String::new(),
                            None,
                        ));
                        return Err(ex);
                    }
                    Ok(())
                }
                Tok::StartObj => self.value(
                    self.m.ty(
                        "java.util.LinkedHashMap<java.lang.String,org.keycloak.representations.idm.authorization.ResourceType>",
                    ),
                    tok,
                ),
                _ => Err(Ex::mapping(
                    MAPPING,
                    "Expected an array or object for resourceTypes".to_owned(),
                    self.tok_loc(),
                )),
            }
        }

        /// `ResourceType.type`: a `String` whose value the array form keys the map by.
        fn resource_type_type(&mut self, tok: Tok) -> R<()> {
            let text = match &tok {
                Tok::Str => Some(self.lx.text()?),
                Tok::Int(n) | Tok::Float(n) => Some(n.clone()),
                Tok::True => Some("true".to_owned()),
                Tok::False => Some("false".to_owned()),
                Tok::Null => None,
                _ => return self.value(Ty::Str, tok),
            };
            if let Some(last) = self.rt_types.last_mut() {
                *last = text;
            }
            Ok(())
        }

        /// `PartialImportRepresentation.setIfResourceExists`: a `String` that `Policy.valueOf` must accept.
        fn policy(&mut self, tok: Tok) -> R<()> {
            let text = match &tok {
                Tok::Str => self.lx.text()?,
                Tok::Int(n) | Tok::Float(n) => n.clone(),
                Tok::True => "true".to_owned(),
                Tok::False => "false".to_owned(),
                Tok::Null => return Ok(()),
                _ => return self.value(Ty::Str, tok),
            };
            if matches!(text.as_str(), "SKIP" | "OVERWRITE" | "FAIL") {
                return Ok(());
            }
            let msg = format!(
                "No enum constant org.keycloak.representations.idm.PartialImportRepresentation.Policy.{text}"
            );
            let mut ex = Ex::mapping(MAPPING, msg.clone(), self.tok_loc());
            ex.cause = Some(("java.lang.IllegalArgumentException".to_owned(), msg, None));
            Err(ex)
        }

        fn list(&mut self, name: &str, raw: &str, elem: &'static str, tok: Tok) -> R<()> {
            match tok {
                Tok::StartArr => {}
                Tok::Null => return Ok(()),
                Tok::Str => {
                    let text = self.lx.text()?;
                    let text = text.trim_matches(|c: char| c <= ' ');
                    let string_elems = elem == "java.lang.String";
                    return Err(if text.is_empty() {
                        self.empty_string(&format!("element of `{raw}`"))
                    } else if string_elems || name.ends_with("[]") {
                        if name.ends_with("[]") {
                            Ex::mapping(
                                "com.fasterxml.jackson.databind.exc.InvalidDefinitionException",
                                format!(
                                    "Cannot construct instance of `{raw}`: no String-argument constructor/factory method to deserialize from String value ('{text}')"
                                ),
                                self.tok_loc(),
                            )
                        } else {
                            self.no_factory(raw, &Tok::Str, text)
                        }
                    } else {
                        self.cannot_deserialize(name, &Tok::Str)
                    });
                }
                _ => return Err(self.cannot_deserialize(name, &tok)),
            }
            let mut index = 0;
            // The element reference of an array is the `Object[]` its deserializer collects into.
            let raw = if name.ends_with("[]") {
                "java.lang.Object[]"
            } else {
                raw
            };
            // `StringCollectionDeserializer` (and the String[] one) keep the token reads in the `try` that adds the index.
            let string_elems = elem == "java.lang.String";
            loop {
                let next = self.lx.next();
                let t = match next {
                    Ok(Some(t)) => t,
                    Ok(None) => return Err(Ex::bail()),
                    Err(e) if string_elems || name.ends_with("[]") => {
                        return Err(e.wrapped(format!("{raw}[{index}]")));
                    }
                    Err(e) => return Err(e),
                };
                if t == Tok::EndArr {
                    return Ok(());
                }
                self.value(self.m.ty(elem), t)
                    .map_err(|e| e.wrapped(format!("{raw}[{index}]")))?;
                index += 1;
            }
        }

        fn map(&mut self, name: &str, raw: &str, value: &'static str, tok: Tok) -> R<()> {
            match tok {
                Tok::StartObj => {}
                Tok::Null => return Ok(()),
                Tok::Str => {
                    let text = self.lx.text()?;
                    let text = text.trim_matches(|c: char| c <= ' ');
                    return Err(if text.is_empty() {
                        self.empty_string(&format!("element of `{raw}`"))
                    } else {
                        self.no_factory(raw, &Tok::Str, text)
                    });
                }
                _ => return Err(self.cannot_deserialize(name, &tok)),
            }
            loop {
                match self.lx.next()? {
                    Some(Tok::EndObj) => return Ok(()),
                    Some(Tok::Name(key)) => {
                        let vt = self.lx.next()?.expect("value after a name");
                        // `MapDeserializer` leaves a low-level parse failure without the key.
                        self.value(self.m.ty(value), vt).map_err(|e| {
                            if e.parse {
                                e
                            } else {
                                e.wrapped(format!("{raw}[\"{key}\"]"))
                            }
                        })?;
                    }
                    _ => return Err(Ex::bail()),
                }
            }
        }
    }

    /// Why a body does not bind: the `Caused by:` lines and whether the failure is a low-level parse error that no
    /// deserializer wrapped (the one the admin API answers as `invalid_request`).
    pub struct Failure {
        pub text: String,
        pub syntax: bool,
    }

    /// The `Caused by:` lines Jackson's failure to read `body` as the model's root class prints, `None` when the body
    /// binds or the failure is outside what is modelled.
    pub fn failure(body: &[u8], model: &'static Model) -> Option<Failure> {
        let ex = read(body, model)?;
        Some(Failure {
            text: ex.lines(),
            syntax: ex.parse,
        })
    }

    /// `toString()` of the exception Jackson's `readValue(body, <the model's root class>)` throws (the class, the message
    /// with its `\n at [Source: ...]` location and `(through reference chain: ...)`), `None` when the body binds or the
    /// failure is outside what is modelled.
    pub fn exception(body: &[u8], model: &'static Model) -> Option<String> {
        read(body, model).map(|ex| ex.to_text())
    }

    /// `ByteSourceJsonBootstrapper.detectEncoding`: the encoding of a byte body from its first bytes, the bytes of a byte
    /// order mark to skip, and whether the source is read as characters (UTF-16/32).
    enum Encoding {
        Utf8(usize),
        Utf16 { big: bool, skip: usize },
        Utf32 { big: bool, skip: usize },
    }

    fn detect(b: &[u8]) -> Option<Encoding> {
        if b.len() >= 4 {
            let quad = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            match quad {
                0x0000_FEFF => return Some(Encoding::Utf32 { big: true, skip: 4 }),
                0xFFFE_0000 => {
                    return Some(Encoding::Utf32 {
                        big: false,
                        skip: 4,
                    });
                }
                // "Unsupported UCS-4 endianness": not modelled.
                0x0000_FFFE | 0xFEFF_0000 => return None,
                _ => {}
            }
            match quad >> 16 {
                0xFEFF => return Some(Encoding::Utf16 { big: true, skip: 2 }),
                0xFFFE => {
                    return Some(Encoding::Utf16 {
                        big: false,
                        skip: 2,
                    });
                }
                _ => {}
            }
            if quad >> 8 == 0x00EF_BBBF {
                return Some(Encoding::Utf8(3));
            }
            if quad >> 8 == 0 {
                return Some(Encoding::Utf32 { big: true, skip: 0 });
            }
            if quad & 0x00FF_FFFF == 0 {
                return Some(Encoding::Utf32 {
                    big: false,
                    skip: 0,
                });
            }
            if quad & !0x00FF_0000 == 0 || quad & !0x0000_FF00 == 0 {
                return None;
            }
        }
        if b.len() >= 2 {
            let i16 = u16::from_be_bytes([b[0], b[1]]);
            if i16 & 0xFF00 == 0 {
                return Some(Encoding::Utf16 { big: true, skip: 0 });
            }
            if i16 & 0x00FF == 0 {
                return Some(Encoding::Utf16 {
                    big: false,
                    skip: 0,
                });
            }
        }
        Some(Encoding::Utf8(0))
    }

    fn decode_wide(b: &[u8], enc: &Encoding) -> String {
        match *enc {
            Encoding::Utf16 { big, skip } => {
                let units: Vec<u16> = b[skip..]
                    .chunks(2)
                    .map(|c| {
                        let (x, y) = (c[0], *c.get(1).unwrap_or(&0));
                        if big {
                            u16::from_be_bytes([x, y])
                        } else {
                            u16::from_le_bytes([x, y])
                        }
                    })
                    .collect();
                String::from_utf16_lossy(&units)
            }
            Encoding::Utf32 { big, skip } => b[skip..]
                .chunks(4)
                .map(|c| {
                    let mut w = [0u8; 4];
                    w[..c.len()].copy_from_slice(c);
                    char::from_u32(if big {
                        u32::from_be_bytes(w)
                    } else {
                        u32::from_le_bytes(w)
                    })
                    .unwrap_or('\u{FFFD}')
                })
                .collect(),
            Encoding::Utf8(_) => String::new(),
        }
    }

    fn read(body: &[u8], model: &'static Model) -> Option<Ex> {
        match detect(body)? {
            Encoding::Utf8(skip) => {
                // The skipped byte order mark still counts in the columns.
                let mut lexer = Lexer::new(body);
                lexer.i = skip;
                run(lexer, model)
            }
            wide => {
                let text = decode_wide(body, &wide);
                let mut lexer = Lexer::new(text.as_bytes());
                lexer.chars = true;
                run(lexer, model)
            }
        }
    }

    /// The text of a body Jackson decodes before parsing: UTF-16/32, or UTF-8 behind a byte order mark. `None` for plain
    /// UTF-8 (and for the endiannesses Jackson refuses).
    pub fn decoded(body: &[u8]) -> Option<String> {
        match detect(body)? {
            Encoding::Utf8(0) => None,
            Encoding::Utf8(skip) => Some(String::from_utf8_lossy(&body[skip..]).into_owned()),
            wide => Some(decode_wide(body, &wide)),
        }
    }

    /// The root object's members with scalars as values and containers as far as `serde_json` reads them (`null` where it
    /// does not: a nesting deeper than its recursion limit): for a body the engine accepted and `serde_json` cannot hold.
    pub fn shallow(text: &str) -> Option<serde_json::Value> {
        let mut lx = Lexer::new(text.as_bytes());
        lx.chars = true;
        if lx.next().ok()?? != Tok::StartObj {
            return None;
        }
        let mut map = serde_json::Map::new();
        loop {
            match lx.next().ok()?? {
                Tok::EndObj => return Some(serde_json::Value::Object(map)),
                Tok::Name(key) => {
                    let tok = lx.next().ok()??;
                    let start = lx.start;
                    let value = match tok {
                        Tok::Str => serde_json::Value::String(lx.text().ok()?),
                        Tok::Int(n) | Tok::Float(n) => {
                            serde_json::from_str(&n).unwrap_or(serde_json::Value::Null)
                        }
                        Tok::True => serde_json::Value::Bool(true),
                        Tok::False => serde_json::Value::Bool(false),
                        Tok::Null => serde_json::Value::Null,
                        Tok::StartObj | Tok::StartArr => {
                            let mut depth = 1;
                            while depth > 0 {
                                match lx.next().ok()?? {
                                    Tok::StartObj | Tok::StartArr => depth += 1,
                                    Tok::EndObj | Tok::EndArr => depth -= 1,
                                    _ => {}
                                }
                            }
                            serde_json::from_str(text.get(start..lx.i)?)
                                .unwrap_or(serde_json::Value::Null)
                        }
                        _ => return None,
                    };
                    map.insert(key, value);
                }
                _ => return None,
            }
        }
    }

    /// The members of the root object of a body the engine accepted as a bean of string properties, each with the text
    /// Jackson reads it as (`getText()`: a number or a literal as written; `None` for `null`), in order; `None` for a root
    /// `null` or a body that is not such an object.
    pub fn string_members(text: &str) -> Option<Vec<(String, Option<String>)>> {
        let mut lx = Lexer::new(text.as_bytes());
        lx.chars = true;
        if lx.next().ok()?? != Tok::StartObj {
            return None;
        }
        let mut members = Vec::new();
        loop {
            match lx.next().ok()?? {
                Tok::EndObj => return Some(members),
                Tok::Name(key) => {
                    let value = match lx.next().ok()?? {
                        Tok::Str => Some(lx.text().ok()?),
                        Tok::Int(n) | Tok::Float(n) => Some(n),
                        Tok::True => Some("true".to_owned()),
                        Tok::False => Some("false".to_owned()),
                        Tok::Null => None,
                        _ => return None,
                    };
                    members.push((key, value));
                }
                _ => return None,
            }
        }
    }

    /// [`exception`] over a `String` source (`ReaderBasedJsonParser`).
    pub fn exception_of_text(text: &str, model: &'static Model) -> Option<String> {
        let mut lexer = Lexer::new(text.as_bytes());
        lexer.chars = true;
        run(lexer, model).map(|ex| ex.to_text())
    }

    fn run(lexer: Lexer<'_>, model: &'static Model) -> Option<Ex> {
        let mut run = Run {
            lx: lexer,
            m: model,
            rt_null: None,
            rt_types: Vec::new(),
        };
        let root = model.class(model.root)?;
        let result = (|| -> R<()> {
            let Some(tok) = run.lx.next()? else {
                return Err(Ex::mapping(
                    MISMATCH,
                    "No content to map due to end-of-input".to_owned(),
                    Loc { line: 1, col: 0 },
                ));
            };
            run.bean(root, tok)
        })();
        match result {
            Err(ex) if !ex.bail => Some(ex),
            _ => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const SRC: &str = "[Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1, column";
        const ROOT: &str = "org.keycloak.representations.idm.PartialImportRepresentation";
        const CLIENT: &str = "org.keycloak.representations.idm.ClientRepresentation";

        static MODEL: Model = Model {
            root: ROOT,
            classes: &[
                Class {
                    fq: ROOT,
                    mode: Mode::Lenient,
                    from_string: false,
                    props: &[
                        ("ifResourceExists", "java.lang.String"),
                        (
                            "clients",
                            "java.util.ArrayList<org.keycloak.representations.idm.ClientRepresentation>",
                        ),
                    ],
                },
                Class {
                    fq: CLIENT,
                    mode: Mode::Strict,
                    from_string: false,
                    props: &[
                        ("clientId", "java.lang.String"),
                        ("enabled", "java.lang.Boolean"),
                    ],
                },
            ],
            enums: &[],
        };

        fn failure(body: &str) -> Option<String> {
            super::failure(body.as_bytes(), &MODEL).map(|f| f.text)
        }

        /// Records of the oracle (26.5.3) for the same bodies.
        #[test]
        fn chains_are_the_oracles() {
            assert_eq!(
                failure(r#"{"ifResourceExists":"BAD"}"#).unwrap(),
                format!(
                    "Caused by: com.fasterxml.jackson.databind.JsonMappingException: No enum constant {ROOT}.Policy.BAD\n at {SRC}: 21] (through reference chain: {ROOT}[\"ifResourceExists\"])\nCaused by: java.lang.IllegalArgumentException: No enum constant {ROOT}.Policy.BAD"
                )
            );
            assert_eq!(
                failure(r#"{"ifResourceExists":"SKIP",}"#).unwrap(),
                format!(
                    "Caused by: com.fasterxml.jackson.core.JsonParseException: Unexpected character ('}}' (code 125)): was expecting double-quote to start field name\n at {SRC}: 28]"
                )
            );
            assert_eq!(
                failure("[]").unwrap(),
                format!(
                    "Caused by: com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize value of type `{ROOT}` from Array value (token `JsonToken.START_ARRAY`)\n at {SRC}: 1]"
                )
            );
            assert_eq!(
                failure(r#"{"ifResourceExists":"SKIP","clients":5}"#).unwrap(),
                format!(
                    "Caused by: com.fasterxml.jackson.databind.exc.MismatchedInputException: Cannot deserialize value of type `java.util.ArrayList<{CLIENT}>` from Integer value (token `JsonToken.VALUE_NUMBER_INT`)\n at {SRC}: 38] (through reference chain: {ROOT}[\"clients\"])"
                )
            );
            assert_eq!(
                failure(r#"{"ifResourceExists":"SKIP","clients":[{"enabled":"maybe"}]}"#).unwrap(),
                format!(
                    "Caused by: com.fasterxml.jackson.databind.exc.InvalidFormatException: Cannot deserialize value of type `java.lang.Boolean` from String \"maybe\": only \"true\" or \"false\" recognized\n at {SRC}: 50] (through reference chain: {ROOT}[\"clients\"]->java.util.ArrayList[0]->{CLIENT}[\"enabled\"])"
                )
            );
            assert_eq!(
                failure("").unwrap(),
                "Caused by: com.fasterxml.jackson.databind.exc.MismatchedInputException: No content to map due to end-of-input\n at [Source: REDACTED (`StreamReadFeature.INCLUDE_SOURCE_IN_LOCATION` disabled); line: 1]"
            );
        }

        /// A parse error inside a nested value is wrapped by the deserializers above it, which keep it as the cause.
        #[test]
        fn nested_parse_errors_are_wrapped_with_the_original_as_cause() {
            assert_eq!(
                failure(r#"{"ifResourceExists":"SKIP","clients":[{"clientId":"a","enabled":t"#)
                    .unwrap(),
                format!(
                    "Caused by: com.fasterxml.jackson.databind.JsonMappingException: Unrecognized token 't': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at {SRC}: 66] (through reference chain: {ROOT}[\"clients\"]->java.util.ArrayList[0])\nCaused by: com.fasterxml.jackson.core.JsonParseException: Unrecognized token 't': was expecting (JSON String, Number, Array, Object or token 'null', 'true' or 'false')\n at {SRC}: 66]"
                )
            );
            assert_eq!(
                failure(r#"{"ifResourceExists":"SKIP","clients":[{"#).unwrap(),
                format!(
                    "Caused by: com.fasterxml.jackson.databind.JsonMappingException: Unexpected end-of-input: expected close marker for Object (start marker at {SRC}: 39])\n at {SRC}: 40] (through reference chain: {ROOT}[\"clients\"]->java.util.ArrayList[0])\nCaused by: com.fasterxml.jackson.core.io.JsonEOFException: Unexpected end-of-input: expected close marker for Object (start marker at {SRC}: 39])\n at {SRC}: 40]"
                )
            );
        }

        #[test]
        fn a_body_that_binds_has_no_failure() {
            assert!(failure(r#"{"ifResourceExists":"SKIP","clients":[{"clientId":"a","enabled":true}]} trailing"#).is_none());
            assert!(failure("null").is_none());
        }

        /// The answer follows the first exception: only an unwrapped parse error is `invalid_request`.
        #[test]
        fn only_an_unwrapped_parse_error_is_a_syntax_failure() {
            let syntax = |b: &str| super::failure(b.as_bytes(), &MODEL).unwrap().syntax;
            assert!(syntax(r#"{"ifResourceExists":"SKIP",}"#));
            assert!(syntax(r#"{"ifResourceExists":"#));
            assert!(!syntax("[]"));
            assert!(!syntax(r#"{"ifResourceExists":"SKIP","clients":[{"#));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(name: &str, v: &Json) -> Option<bool> {
        match name {
            "realm" => Some(!matches!(v, Json::Object(_) | Json::Array(_))),
            "enabled" => Some(matches!(v, Json::Null | Json::Bool(_))),
            "attributes" => Some(matches!(v, Json::Null | Json::Object(_))),
            _ => None,
        }
    }

    fn unknown_at(body: &str) -> (usize, usize) {
        match bind_object(body.as_bytes(), known) {
            Err(BindError::Unrecognized { line, column, .. }) => (line, column),
            other => panic!("{other:?}"),
        }
    }

    /// Locations the oracle reported for `PUT /admin/realms/{realm}` bodies.
    #[test]
    fn unknown_properties_are_located_as_jackson_does() {
        assert_eq!(unknown_at(r#"{"nope":1}"#), (1, 10));
        assert_eq!(unknown_at(r#"{"nope": 1}"#), (1, 11));
        assert_eq!(unknown_at(r#"{"nope":12345}"#), (1, 14));
        assert_eq!(unknown_at(r#"{"nope":"abc"}"#), (1, 10));
        assert_eq!(unknown_at(r#"{"nope":{"a":1}}"#), (1, 10));
        assert_eq!(unknown_at(r#"{"nope":[1,2]}"#), (1, 10));
        assert_eq!(unknown_at(r#"{"nope":true}"#), (1, 13));
        assert_eq!(unknown_at(r#"{"nope":null}"#), (1, 13));
        assert_eq!(unknown_at(r#"{ "nope" : 1 }"#), (1, 13));
        assert_eq!(unknown_at("{\"realm\":\"r1\",\n  \"nope\":1}"), (2, 11));
        assert_eq!(unknown_at(r#"{"enabled":true,"nope":1}"#), (1, 25));
        assert_eq!(unknown_at(r#"{"nope":1,"also":2}"#), (1, 10));
    }

    #[test]
    fn other_failures_follow_document_order() {
        let bind = |b: &str| bind_object(b.as_bytes(), known);
        assert_eq!(
            bind(r#"{"enabled":"yes","nope":1}"#),
            Err(BindError::Mapping)
        );
        assert!(matches!(
            bind(r#"{"nope":1,"enabled":"yes"}"#),
            Err(BindError::Unrecognized { .. })
        ));
        assert_eq!(bind("[]"), Err(BindError::Mapping));
        assert_eq!(bind(""), Err(BindError::Null));
        assert_eq!(bind(" null"), Err(BindError::Null));
        assert_eq!(bind(r#"{"realm":"r1""#), Err(BindError::Syntax));
        assert_eq!(bind(r#"{"realm":tru}"#), Err(BindError::Syntax));
        assert!(matches!(
            bind(r#"{"nope":{"a":tru}}"#),
            Err(BindError::Unrecognized { .. })
        ));
        let ok = bind(r#"{"realm":"r1","attributes":{"b":"2","a":1.50}} trailing"#).unwrap();
        assert_eq!(ok[1].1.to_text(), r#"{"b":"2","a":1.50}"#);
        assert_eq!(ok[0].1.value(), Value::String("r1".into()));
    }
    static LENIENT: Class = Class {
        name: "Lenient",
        properties: &[("n", Shape::Int), ("e", Shape::Enum(&["A", "B"]))],
    };
    static STRICT: Class = Class {
        name: "Strict",
        properties: &[
            ("n", Shape::Int),
            ("l", Shape::Long),
            ("e", Shape::Enum(&["A", "B"])),
            ("inner", Shape::Lenient(&LENIENT)),
        ],
    };

    fn bound(body: &str) -> Result<Json, (BindError, &'static str)> {
        bind(body.as_bytes(), &STRICT)
    }

    #[test]
    fn numbers_out_of_range_overflow_instead_of_mismatching() {
        // `int` accepts the type's bounds exactly; a float is compared as a double (`getIntValue`).
        assert!(bound(r#"{"n":2147483647,"l":9223372036854775807}"#).is_ok());
        assert!(bound(r#"{"n":-2147483648,"l":-9223372036854775808}"#).is_ok());
        assert!(bound(r#"{"n":5e2,"l":1e3,"e":0}"#).is_ok());
        for body in [
            r#"{"n":2147483648}"#,
            r#"{"n":-2147483649}"#,
            r#"{"n":2147483647.9}"#,
            r#"{"n":1e10}"#,
            r#"{"n":99999999999999999999999}"#,
            r#"{"l":9223372036854775808}"#,
            r#"{"l":1e19}"#,
        ] {
            assert_eq!(bound(body).unwrap_err().0, BindError::Overflow, "{body}");
        }
        // A string that is not an `int` is a plain mismatch.
        assert_eq!(
            bound(r#"{"n":"2147483648"}"#).unwrap_err().0,
            BindError::Mapping
        );
        assert_eq!(bound(r#"{"n":"7.5"}"#).unwrap_err().0, BindError::Mapping);
    }

    #[test]
    fn an_enum_binds_by_name_or_index() {
        for ok in [r#""A""#, r#""B""#, "0", "1", r#""1""#] {
            assert!(bound(&format!(r#"{{"e":{ok}}}"#)).is_ok(), "{ok}");
        }
        for bad in [r#""a""#, r#""""#, "2", "-1", "1.0", "true", "[]", r#""C""#] {
            assert_eq!(
                bound(&format!(r#"{{"e":{bad}}}"#)).unwrap_err().0,
                BindError::Mapping,
                "{bad}"
            );
        }
    }

    #[test]
    fn a_lenient_class_skips_unknown_properties_but_binds_the_rest() {
        let root = bound(r#"{"inner":{"zz":{"a":[1]},"n":"3","yy":1},"n":1}"#).unwrap();
        assert_eq!(root.to_text(), r#"{"inner":{"n":"3"},"n":1}"#);
        assert_eq!(
            bound(r#"{"inner":{"zz":1,"n":"x"}}"#).unwrap_err().0,
            BindError::Mapping
        );
        assert!(matches!(
            bound(r#"{"inner":{"zz":1},"nope":1}"#),
            Err((BindError::Unrecognized { .. }, "Strict"))
        ));
    }

    #[test]
    fn a_creator_class_binds_from_a_string_or_an_object() {
        static OWNER: Class = Class {
            name: "Owner",
            properties: &[("id", Shape::Str)],
        };
        static HOLDER: Class = Class {
            name: "Holder",
            properties: &[("owner", Shape::Creator(&OWNER, "id"))],
        };
        assert!(bind(br#"{"owner":"u1"}"#, &HOLDER).is_ok());
        assert!(bind(br#"{"owner":{"id":"u1"}}"#, &HOLDER).is_ok());
        assert_eq!(
            bind(br#"{"owner":1}"#, &HOLDER).unwrap_err().0,
            BindError::Mapping
        );
        assert!(matches!(
            bind(br#"{"owner":{"x":1}}"#, &HOLDER),
            Err((BindError::Unrecognized { .. }, "Owner"))
        ));
    }
}

/// The names a class accepts through a setter of another name and never writes: Jackson reads them, `uris` and `scopes`
/// are what it writes back.
pub fn setter_only(class: &str, name: &str) -> bool {
    class == "ResourceRepresentation" && matches!(name, "uri" | "resource_scopes")
}
