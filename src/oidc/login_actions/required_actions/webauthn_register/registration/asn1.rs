//! `com.webauthn4j.verifier.internal.asn1`: the small BER reader `KeyDescriptionVerifier` reads the Android attestation
//! extension with. It keeps that reader's behaviour: a length is read with no bound check against the data left (a read
//! beyond the buffer is a `BufferUnderflowException`, message `null`), a structure's children are read until their
//! lengths add up (an end-of-contents marker stops it), and the tag number is read in the long form.

const UNDERFLOW: &str = "null";

#[derive(Debug)]
pub(super) enum Value {
    Primitive(Vec<u8>),
    Structure(Vec<Node>),
}

#[derive(Debug)]
pub(super) struct Node {
    /// 0 universal, 1 application, 2 context-specific, 3 private.
    pub class: u8,
    pub constructed: bool,
    pub number: u32,
    pub value: Value,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self.bytes.get(self.at).ok_or(UNDERFLOW)?;
        self.at += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let end = self
            .at
            .checked_add(n)
            .filter(|e| *e <= self.bytes.len())
            .ok_or(UNDERFLOW)?;
        let slice = &self.bytes[self.at..end];
        self.at = end;
        Ok(slice)
    }
    /// `ASN1Tag.parse`: class, constructed bit and number.
    fn tag(&mut self) -> Result<(u8, bool, u32), String> {
        let b = self.byte()?;
        let class = b >> 6;
        let constructed = b & 0x20 != 0;
        let number = if b & 0x1f != 0x1f {
            u32::from(b & 0x1f)
        } else {
            let mut number: u32 = 0;
            loop {
                let octet = self.byte()?;
                number = number
                    .wrapping_mul(128)
                    .wrapping_add(u32::from(octet & 0x7f));
                if octet & 0x80 == 0 {
                    break;
                }
            }
            number
        };
        Ok((class, constructed, number))
    }
    /// `ASN1Length.parse`: the value length (an int that wraps as Java's does).
    fn length(&mut self) -> Result<i32, String> {
        let first = self.byte()?;
        if first & 0x80 == 0 {
            return Ok(i32::from(first & 0x7f));
        }
        let octets = first & 0x7f;
        let mut length: i32 = 0;
        for _ in 0..octets {
            length = length
                .wrapping_mul(256)
                .wrapping_add(i32::from(self.byte()?));
        }
        Ok(length)
    }
    fn value(&mut self, constructed: bool, length: i32) -> Result<Value, String> {
        if constructed {
            let mut children = Vec::new();
            let mut read: i64 = 0;
            while read < i64::from(length) {
                let before = self.at;
                let node = self.node()?;
                read += (self.at - before) as i64;
                // An end-of-contents marker (universal primitive 0 of length 0) ends the list unrecorded.
                if node.class == 0
                    && !node.constructed
                    && node.number == 0
                    && matches!(&node.value, Value::Primitive(v) if v.is_empty())
                {
                    break;
                }
                children.push(node);
            }
            Ok(Value::Structure(children))
        } else {
            let n = usize::try_from(length).map_err(|_| length.to_string())?;
            Ok(Value::Primitive(self.take(n)?.to_vec()))
        }
    }
    fn node(&mut self) -> Result<Node, String> {
        let (class, constructed, number) = self.tag()?;
        let length = self.length()?;
        let value = self.value(constructed, length)?;
        Ok(Node {
            class,
            constructed,
            number,
            value,
        })
    }
}

impl Node {
    /// `ASN1Structure.parse`: a constructed value is required.
    pub fn parse_structure(bytes: &[u8]) -> Result<Node, String> {
        let mut reader = Reader { bytes, at: 0 };
        let (class, constructed, number) = reader.tag()?;
        let length = reader.length()?;
        if !constructed {
            return Err("primitive data is provided".into());
        }
        let value = reader.value(true, length)?;
        Ok(Node {
            class,
            constructed,
            number,
            value,
        })
    }
}

/// The `ClassCastException` message of the two casts between `ASN1Primitive` and `ASN1Structure` (the identity hash
/// of the class loader is the one the oracle's JVM printed).
fn cast(from: &str, to: &str) -> String {
    let package = "com.webauthn4j.verifier.internal.asn1";
    format!(
        "class {package}.{from} cannot be cast to class {package}.{to} ({package}.{from} and {package}.{to} are in unnamed module of loader io.quarkus.bootstrap.runner.RunnerClassLoader @1698c449)"
    )
}

impl Node {
    /// `(ASN1Structure) node`'s children.
    fn children(&self) -> Result<&[Node], String> {
        match &self.value {
            Value::Structure(children) => Ok(children),
            Value::Primitive(_) => Err(cast("ASN1Primitive", "ASN1Structure")),
        }
    }

    /// `((ASN1Structure) node).get(index)`.
    pub fn child(&self, index: usize) -> Result<&Node, String> {
        let children = self.children()?;
        children
            .get(index)
            .ok_or_else(|| format!("Index {index} out of bounds for length {}", children.len()))
    }

    /// `((ASN1Primitive) node).getValue()`.
    pub fn primitive(&self) -> Result<&[u8], String> {
        match &self.value {
            Value::Primitive(bytes) => Ok(bytes),
            Value::Structure(_) => Err(cast("ASN1Structure", "ASN1Primitive")),
        }
    }

    /// `(ASN1Structure) node`.
    pub fn structure(&self) -> Result<&Node, String> {
        self.children().map(|_| self)
    }

    /// `findAuthorizationListEntry`: the first child of the first entry whose tag number is `tag`.
    pub fn entry(&self, tag: u32) -> Result<Option<&Node>, String> {
        for item in self.children()? {
            let entry = item.children()?;
            if item.number == tag {
                return entry
                    .first()
                    .map(Some)
                    .ok_or_else(|| "Index 0 out of bounds for length 0".to_owned());
            }
        }
        Ok(None)
    }

    /// `getIntegerFromAsn1`: a primitive with the INTEGER tag number, as the `BigInteger` it holds (only the values
    /// 0 and 2 are told apart; anything else is `Some(i128::MAX)`). `None` is what the caller catches as a failure.
    pub fn integer(&self) -> Option<i128> {
        let Value::Primitive(bytes) = &self.value else {
            return None;
        };
        if self.number != 2 || bytes.is_empty() {
            return None;
        }
        if bytes[0] & 0x80 != 0 {
            return Some(i128::MAX);
        }
        let digits = &bytes[bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len())..];
        if digits.len() > 16 {
            return Some(i128::MAX);
        }
        Some(
            digits
                .iter()
                .fold(0i128, |n, b| (n << 8) | i128::from(*b))
                .min(i128::MAX - 1),
        )
    }

    /// The items of a structure, `None` for a primitive (the cast the caller catches).
    pub fn items(&self) -> Option<&[Node]> {
        match &self.value {
            Value::Structure(children) => Some(children),
            Value::Primitive(_) => None,
        }
    }
}
