//! Java Object Serialization (`java.io.ObjectInputStream` / `ObjectOutputStream`, stream version 5), as far as the
//! run-on-server provider needs it: reading a serialized lambda (`java.lang.invoke.SerializedLambda`) into a value
//! tree without loading any class, and writing the serialized exceptions the provider answers with.

/// A value read from a stream.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Str(String),
    Bool(bool),
    Int(i64),
    Float(f64),
    Char(u16),
    /// An object: its class and its serializable fields, superclass fields first; data a class's `writeObject` wrote
    /// after its fields is in `annotations`.
    Object {
        class: String,
        fields: Vec<(String, Value)>,
        annotations: Vec<Value>,
    },
    Array {
        class: String,
        items: Vec<Value>,
    },
    /// A `java.lang.Class`.
    Class(String),
    Enum {
        class: String,
        name: String,
    },
    /// Raw block data.
    Block(Vec<u8>),
    /// A back reference to an object still being read (a cycle).
    Pending(String),
}

impl Value {
    pub fn field(&self, name: &str) -> Option<&Value> {
        match self {
            Value::Object { fields, .. } => fields.iter().find(|(n, _)| n == name).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// Why a stream cannot be read, in `ObjectInputStream`'s terms.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadError {
    /// `EOFException`: the stream ended early.
    Eof,
    /// `StreamCorruptedException("invalid stream header: %04X%04X")`.
    InvalidHeader(u16, u16),
    /// Any other malformed content (`StreamCorruptedException` and friends).
    Corrupted(String),
}

const SC_WRITE_METHOD: u8 = 0x01;
const SC_SERIALIZABLE: u8 = 0x02;
const SC_EXTERNALIZABLE: u8 = 0x04;
const SC_BLOCK_DATA: u8 = 0x08;

#[derive(Debug, Clone)]
struct ClassDesc {
    name: String,
    flags: u8,
    /// Type code and name of each serializable field, in stream order.
    fields: Vec<(u8, String)>,
    superclass: Option<Box<ClassDesc>>,
}

#[derive(Debug, Clone)]
enum Handle {
    Desc(ClassDesc),
    Value(Value),
}

/// A parsed stream: its top-level contents, and every class descriptor name in the order the stream declares them
/// (the order `ObjectInputStream` resolves classes in).
#[derive(Debug, Clone)]
pub struct Stream {
    pub contents: Vec<Value>,
    pub classes: Vec<String>,
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
    handles: Vec<Handle>,
    classes: Vec<String>,
}

const BASE_HANDLE: u32 = 0x7e_0000;

impl Reader<'_> {
    fn bytes(&mut self, n: usize) -> Result<&[u8], ReadError> {
        let end = self
            .i
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or(ReadError::Eof)?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, ReadError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ReadError> {
        Ok(u16::from_be_bytes(
            self.bytes(2)?.try_into().expect("2 bytes"),
        ))
    }

    fn u32(&mut self) -> Result<u32, ReadError> {
        Ok(u32::from_be_bytes(
            self.bytes(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64, ReadError> {
        Ok(u64::from_be_bytes(
            self.bytes(8)?.try_into().expect("8 bytes"),
        ))
    }

    fn utf(&mut self, long: bool) -> Result<String, ReadError> {
        let len = if long {
            usize::try_from(self.u64()?).map_err(|_| ReadError::Eof)?
        } else {
            usize::from(self.u16()?)
        };
        decode_modified_utf8(self.bytes(len)?)
            .ok_or_else(|| ReadError::Corrupted("malformed UTF".into()))
    }

    fn peek(&self) -> Result<u8, ReadError> {
        self.b.get(self.i).copied().ok_or(ReadError::Eof)
    }

    fn new_handle(&mut self, h: Handle) -> usize {
        self.handles.push(h);
        self.handles.len() - 1
    }

    fn handle(&mut self) -> Result<&Handle, ReadError> {
        let h = self.u32()?;
        h.checked_sub(BASE_HANDLE)
            .and_then(|i| self.handles.get(i as usize))
            .ok_or_else(|| ReadError::Corrupted(format!("invalid handle value: {h:08X}")))
    }

    /// `readClassDesc`: a descriptor, a reference to one, or null.
    fn class_desc(&mut self) -> Result<Option<ClassDesc>, ReadError> {
        match self.u8()? {
            0x70 => Ok(None),
            0x71 => match self.handle()? {
                Handle::Desc(d) => Ok(Some(d.clone())),
                Handle::Value(_) => {
                    Err(ReadError::Corrupted("reference to a non-descriptor".into()))
                }
            },
            0x72 => {
                let name = self.utf(false)?;
                let _suid = self.u64()?;
                self.classes.push(name.clone());
                let at = self.new_handle(Handle::Desc(ClassDesc {
                    name: name.clone(),
                    flags: 0,
                    fields: Vec::new(),
                    superclass: None,
                }));
                let flags = self.u8()?;
                let count = self.u16()?;
                let mut fields = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    let code = self.u8()?;
                    let field = self.utf(false)?;
                    if code == b'L' || code == b'[' {
                        // The field's type name, a string (or a reference to one).
                        self.content()?;
                    }
                    fields.push((code, field));
                }
                self.annotations()?;
                let superclass = self.class_desc()?.map(Box::new);
                let desc = ClassDesc {
                    name,
                    flags,
                    fields,
                    superclass,
                };
                self.handles[at] = Handle::Desc(desc.clone());
                Ok(Some(desc))
            }
            0x7d => {
                // A proxy class: its interfaces.
                let at = self.new_handle(Handle::Desc(ClassDesc {
                    name: "$Proxy".into(),
                    flags: SC_SERIALIZABLE,
                    fields: Vec::new(),
                    superclass: None,
                }));
                let count = self.u32()?;
                for _ in 0..count {
                    let interface = self.utf(false)?;
                    self.classes.push(interface);
                }
                self.annotations()?;
                let superclass = self.class_desc()?.map(Box::new);
                let desc = ClassDesc {
                    name: "$Proxy".into(),
                    flags: SC_SERIALIZABLE,
                    fields: Vec::new(),
                    superclass,
                };
                self.handles[at] = Handle::Desc(desc.clone());
                Ok(Some(desc))
            }
            tc => Err(ReadError::Corrupted(format!("invalid type code: {tc:02X}"))),
        }
    }

    /// Contents up to `TC_ENDBLOCKDATA` (class and object annotations).
    fn annotations(&mut self) -> Result<Vec<Value>, ReadError> {
        let mut out = Vec::new();
        loop {
            if self.peek()? == 0x78 {
                self.i += 1;
                return Ok(out);
            }
            out.push(self.content()?);
        }
    }

    fn primitive(&mut self, code: u8) -> Result<Value, ReadError> {
        Ok(match code {
            b'B' => Value::Int(i64::from(self.u8()? as i8)),
            b'C' => Value::Char(self.u16()?),
            b'D' => Value::Float(f64::from_bits(self.u64()?)),
            b'F' => Value::Float(f64::from(f32::from_bits(self.u32()?))),
            b'I' => Value::Int(i64::from(self.u32()? as i32)),
            b'J' => Value::Int(self.u64()? as i64),
            b'S' => Value::Int(i64::from(self.u16()? as i16)),
            b'Z' => Value::Bool(self.u8()? != 0),
            b'L' | b'[' => self.content()?,
            c => {
                return Err(ReadError::Corrupted(format!(
                    "invalid field type code: {c:02X}"
                )));
            }
        })
    }

    /// One content element: an object or block data.
    fn content(&mut self) -> Result<Value, ReadError> {
        match self.peek()? {
            0x70 => {
                self.i += 1;
                Ok(Value::Null)
            }
            0x71 => {
                self.i += 1;
                match self.handle()? {
                    Handle::Value(v) => Ok(v.clone()),
                    Handle::Desc(d) => Ok(Value::Class(d.name.clone())),
                }
            }
            0x72 | 0x7d => {
                let d = self.class_desc()?;
                Ok(d.map_or(Value::Null, |d| Value::Class(d.name)))
            }
            0x73 => {
                self.i += 1;
                let desc = self
                    .class_desc()?
                    .ok_or_else(|| ReadError::Corrupted("object of null class".into()))?;
                let at = self.new_handle(Handle::Value(Value::Pending(desc.name.clone())));
                let mut chain = Vec::new();
                let mut d = Some(&desc);
                while let Some(c) = d {
                    chain.push(c);
                    d = c.superclass.as_deref();
                }
                let mut fields = Vec::new();
                let mut annotations = Vec::new();
                for c in chain.iter().rev() {
                    if c.flags & SC_EXTERNALIZABLE != 0 {
                        if c.flags & SC_BLOCK_DATA == 0 {
                            return Err(ReadError::Corrupted(format!(
                                "externalizable {} without block data",
                                c.name
                            )));
                        }
                        annotations.extend(self.annotations()?);
                        continue;
                    }
                    if c.flags & SC_SERIALIZABLE == 0 {
                        continue;
                    }
                    for (code, name) in &c.fields {
                        let v = self.primitive(*code)?;
                        fields.push((name.clone(), v));
                    }
                    if c.flags & SC_WRITE_METHOD != 0 {
                        annotations.extend(self.annotations()?);
                    }
                }
                let v = Value::Object {
                    class: desc.name,
                    fields,
                    annotations,
                };
                self.handles[at] = Handle::Value(v.clone());
                Ok(v)
            }
            0x74 | 0x7c => {
                let long = self.u8()? == 0x7c;
                let s = Value::Str(self.utf(long)?);
                self.new_handle(Handle::Value(s.clone()));
                Ok(s)
            }
            0x75 => {
                self.i += 1;
                let desc = self
                    .class_desc()?
                    .ok_or_else(|| ReadError::Corrupted("array of null class".into()))?;
                let at = self.new_handle(Handle::Value(Value::Pending(desc.name.clone())));
                let size = self.u32()? as i32;
                let size = usize::try_from(size)
                    .map_err(|_| ReadError::Corrupted(format!("Array length is negative")))?;
                let code = desc.name.as_bytes().get(1).copied().unwrap_or(b'L');
                let mut items = Vec::with_capacity(size.min(4096));
                for _ in 0..size {
                    items.push(self.primitive(code)?);
                }
                let v = Value::Array {
                    class: desc.name,
                    items,
                };
                self.handles[at] = Handle::Value(v.clone());
                Ok(v)
            }
            0x76 => {
                self.i += 1;
                let desc = self.class_desc()?;
                let v = desc.map_or(Value::Null, |d| Value::Class(d.name));
                self.new_handle(Handle::Value(v.clone()));
                Ok(v)
            }
            0x7e => {
                self.i += 1;
                let desc = self
                    .class_desc()?
                    .ok_or_else(|| ReadError::Corrupted("enum of null class".into()))?;
                let at = self.new_handle(Handle::Value(Value::Pending(desc.name.clone())));
                let name = match self.content()? {
                    Value::Str(s) => s,
                    _ => return Err(ReadError::Corrupted("enum constant name".into())),
                };
                let v = Value::Enum {
                    class: desc.name,
                    name,
                };
                self.handles[at] = Handle::Value(v.clone());
                Ok(v)
            }
            0x77 => {
                self.i += 1;
                let n = usize::from(self.u8()?);
                Ok(Value::Block(self.bytes(n)?.to_vec()))
            }
            0x7a => {
                self.i += 1;
                let n = self.u32()? as usize;
                Ok(Value::Block(self.bytes(n)?.to_vec()))
            }
            0x79 => {
                self.i += 1;
                self.handles.clear();
                self.content()
            }
            tc => Err(ReadError::Corrupted(format!("invalid type code: {tc:02X}"))),
        }
    }
}

/// Java's modified UTF-8 (`DataInput.readUTF`).
fn decode_modified_utf8(b: &[u8]) -> Option<String> {
    let mut units = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let (unit, len) = if c < 0x80 {
            (u16::from(c), 1)
        } else if c & 0xE0 == 0xC0 {
            let c2 = *b.get(i + 1)?;
            ((u16::from(c & 0x1F) << 6) | u16::from(c2 & 0x3F), 2)
        } else if c & 0xF0 == 0xE0 {
            let (c2, c3) = (*b.get(i + 1)?, *b.get(i + 2)?);
            (
                (u16::from(c & 0x0F) << 12) | (u16::from(c2 & 0x3F) << 6) | u16::from(c3 & 0x3F),
                3,
            )
        } else {
            return None;
        };
        units.push(unit);
        i += len;
    }
    Some(String::from_utf16_lossy(&units))
}

/// Java's modified UTF-8 (`DataOutput.writeUTF`): NUL as two bytes, supplementary characters as surrogate pairs.
pub fn encode_modified_utf8(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for unit in s.encode_utf16() {
        match unit {
            0x0001..=0x007F => out.push(unit as u8),
            0x0000 | 0x0080..=0x07FF => {
                out.push(0xC0 | (unit >> 6) as u8);
                out.push(0x80 | (unit & 0x3F) as u8);
            }
            _ => {
                out.push(0xE0 | (unit >> 12) as u8);
                out.push(0x80 | ((unit >> 6) & 0x3F) as u8);
                out.push(0x80 | (unit & 0x3F) as u8);
            }
        }
    }
    out
}

/// `ObjectInputStream.readObject` over `bytes`, without resolving any class: the whole stream's top-level contents.
pub fn read(bytes: &[u8]) -> Result<Stream, ReadError> {
    if bytes.len() < 4 {
        return Err(ReadError::Eof);
    }
    let magic = u16::from_be_bytes([bytes[0], bytes[1]]);
    let version = u16::from_be_bytes([bytes[2], bytes[3]]);
    if magic != 0xACED || version != 5 {
        return Err(ReadError::InvalidHeader(magic, version));
    }
    let mut r = Reader {
        b: bytes,
        i: 4,
        handles: Vec::new(),
        classes: Vec::new(),
    };
    let mut contents = vec![r.content()?];
    while r.i < r.b.len() {
        contents.push(r.content()?);
    }
    Ok(Stream {
        contents,
        classes: r.classes,
    })
}

/// A serialized object produced by `ObjectOutputStream` with `@@0@@` where a string value goes: [`fill`] writes the
/// stream with each string that contains the placeholder re-encoded around the given text.
pub fn fill(template: &[u8], text: &str) -> Vec<u8> {
    fill_all(template, &[text])
}

/// [`fill`] for a stream with several placeholders (a lambda capturing several strings): `@@0@@` takes
/// `texts[0]`, `@@1@@` takes `texts[1]`, and so on, wherever they sit inside a string (one string may hold several).
/// A placeholder with no text is left as it is.
pub fn fill_all(template: &[u8], texts: &[&str]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(template.len() + texts.iter().map(|t| t.len() * 2).sum::<usize>());
    let mut i = 0;
    while i < template.len() {
        // A TC_STRING (short form) whose content holds a placeholder.
        if template[i] == 0x74
            && i + 3 <= template.len()
            && let len = usize::from(u16::from_be_bytes([template[i + 1], template[i + 2]]))
            && let Some(content) = template.get(i + 3..i + 3 + len)
            && let Some(s) = substitute(content, texts)
        {
            if let Ok(short) = u16::try_from(s.len()) {
                out.push(0x74);
                out.extend_from_slice(&short.to_be_bytes());
            } else {
                out.push(0x7c);
                out.extend_from_slice(&(s.len() as u64).to_be_bytes());
            }
            out.extend_from_slice(&s);
            i += 3 + len;
            continue;
        }
        out.push(template[i]);
        i += 1;
    }
    out
}

/// `content` with every `@@<n>@@` (n a decimal index into `texts`) replaced by that text in modified UTF-8; `None`
/// when it holds none.
fn substitute(content: &[u8], texts: &[&str]) -> Option<Vec<u8>> {
    let mut s = Vec::with_capacity(content.len());
    let mut hit = false;
    let mut i = 0;
    while i < content.len() {
        if content[i..].starts_with(b"@@") {
            let digits = content[i + 2..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let end = i + 2 + digits;
            if digits > 0
                && content[end..].starts_with(b"@@")
                && let Some(text) = std::str::from_utf8(&content[i + 2..end])
                    .ok()
                    .and_then(|n| n.parse::<usize>().ok())
                    .and_then(|n| texts.get(n))
            {
                s.extend_from_slice(&encode_modified_utf8(text));
                hit = true;
                i = end + 2;
                continue;
            }
        }
        s.push(content[i]);
        i += 1;
    }
    hit.then_some(s)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine;

    /// `SerializationUtil.encode(RunHelpers.internalComponent("abc-123").getRunOnServer())`, written by a JVM (Temurin
    /// 21) with keycloak-tests-utils 26.5.3.
    pub(crate) const INTERNAL_COMPONENT: &str = "rO0ABXNyACFqYXZhLmxhbmcuaW52b2tlLlNlcmlhbGl6ZWRMYW1iZGFvYdCULCk2hQIACkkADmltcGxNZXRob2RLaW5kWwAMY2FwdHVyZWRBcmdzdAATW0xqYXZhL2xhbmcvT2JqZWN0O0wADmNhcHR1cmluZ0NsYXNzdAARTGphdmEvbGFuZy9DbGFzcztMABhmdW5jdGlvbmFsSW50ZXJmYWNlQ2xhc3N0ABJMamF2YS9sYW5nL1N0cmluZztMAB1mdW5jdGlvbmFsSW50ZXJmYWNlTWV0aG9kTmFtZXEAfgADTAAiZnVuY3Rpb25hbEludGVyZmFjZU1ldGhvZFNpZ25hdHVyZXEAfgADTAAJaW1wbENsYXNzcQB+AANMAA5pbXBsTWV0aG9kTmFtZXEAfgADTAATaW1wbE1ldGhvZFNpZ25hdHVyZXEAfgADTAAWaW5zdGFudGlhdGVkTWV0aG9kVHlwZXEAfgADeHAAAAAGdXIAE1tMamF2YS5sYW5nLk9iamVjdDuQzlifEHMpbAIAAHhwAAAAAXQAB2FiYy0xMjN2cgAxb3JnLmtleWNsb2FrLnRlc3RzLnV0aWxzLnJ1bm9uc2VydmVyLlJ1bkhlbHBlcnMkMgAAAAAAAAAAAAAAeHB0AEVvcmcva2V5Y2xvYWsvdGVzdGZyYW1ld29yay9yZW1vdGUvcHJvdmlkZXJzL3J1bm9uc2VydmVyL0ZldGNoT25TZXJ2ZXJ0AANydW50ADkoTG9yZy9rZXljbG9hay9tb2RlbHMvS2V5Y2xvYWtTZXNzaW9uOylMamF2YS9sYW5nL09iamVjdDt0ADFvcmcva2V5Y2xvYWsvdGVzdHMvdXRpbHMvcnVub25zZXJ2ZXIvUnVuSGVscGVycyQydAAfbGFtYmRhJGdldFJ1bk9uU2VydmVyJDFkODIyMTgkMXQASyhMamF2YS9sYW5nL1N0cmluZztMb3JnL2tleWNsb2FrL21vZGVscy9LZXljbG9ha1Nlc3Npb247KUxqYXZhL2xhbmcvT2JqZWN0O3EAfgAM";

    #[test]
    fn reads_a_serialized_lambda() {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(INTERNAL_COMPONENT)
            .unwrap();
        let stream = read(&bytes).expect("stream");
        assert_eq!(
            stream.classes,
            [
                "java.lang.invoke.SerializedLambda",
                "[Ljava.lang.Object;",
                "org.keycloak.tests.utils.runonserver.RunHelpers$2"
            ]
        );
        let lambda = &stream.contents[0];
        assert_eq!(lambda.field("implMethodKind"), Some(&Value::Int(6)));
        assert_eq!(
            lambda.field("capturingClass"),
            Some(&Value::Class(
                "org.keycloak.tests.utils.runonserver.RunHelpers$2".into()
            ))
        );
        assert_eq!(
            lambda.field("implMethodName").and_then(Value::as_str),
            Some("lambda$getRunOnServer$1d82218$1")
        );
        // The last field is a back reference to the functional interface method signature string.
        assert_eq!(
            lambda
                .field("instantiatedMethodType")
                .and_then(Value::as_str),
            Some("(Lorg/keycloak/models/KeycloakSession;)Ljava/lang/Object;")
        );
        assert_eq!(
            lambda.field("capturedArgs"),
            Some(&Value::Array {
                class: "[Ljava.lang.Object;".into(),
                items: vec![Value::Str("abc-123".into())]
            })
        );
    }

    #[test]
    fn header_and_truncation_errors_are_the_jvms() {
        assert_eq!(read(&[0, 0, 0]).unwrap_err(), ReadError::Eof);
        assert_eq!(
            read(&[0x09, 0xA9, 0xE7, 0xA2, 0]).unwrap_err(),
            ReadError::InvalidHeader(0x09A9, 0xE7A2)
        );
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(INTERNAL_COMPONENT)
            .unwrap();
        assert_eq!(read(&bytes[..100]).unwrap_err(), ReadError::Eof);
    }

    #[test]
    fn fill_reencodes_placeholder_strings() {
        // TC_STRING "x@@0@@y", then a byte that must stay.
        let template = [0x74, 0, 7, b'x', b'@', b'@', b'0', b'@', b'@', b'y', 0x78];
        assert_eq!(
            fill(&template, "\0é"),
            [0x74, 0, 6, b'x', 0xC0, 0x80, 0xC3, 0xA9, b'y', 0x78]
        );
        assert_eq!(
            decode_modified_utf8(&[0xC0, 0x80, 0xC3, 0xA9]).as_deref(),
            Some("\0é")
        );
        assert_eq!(
            encode_modified_utf8("😀"),
            [0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80]
        );
    }

    #[test]
    fn fill_all_fills_each_placeholder_in_order() {
        // Two TC_STRINGs ("@@0@@", "@@1@@"), one holding both ("a@@1@@b@@0@@"), one unknown index kept.
        let mut t = vec![0x74, 0, 5];
        t.extend_from_slice(b"@@0@@");
        t.extend_from_slice(&[0x74, 0, 5]);
        t.extend_from_slice(b"@@1@@");
        t.extend_from_slice(&[0x74, 0, 12]);
        t.extend_from_slice(b"a@@1@@b@@0@@");
        t.extend_from_slice(&[0x74, 0, 5]);
        t.extend_from_slice(b"@@2@@");
        let mut want = vec![0x74, 0, 2];
        want.extend_from_slice(b"u5");
        want.extend_from_slice(&[0x74, 0, 3]);
        want.extend_from_slice(b"u77");
        want.extend_from_slice(&[0x74, 0, 7]);
        want.extend_from_slice(b"au77bu5");
        want.extend_from_slice(&[0x74, 0, 5]);
        want.extend_from_slice(b"@@2@@");
        assert_eq!(fill_all(&t, &["u5", "u77"]), want);
    }
}
