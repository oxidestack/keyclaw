//! A BER reader for key stores: BouncyCastle writes PKCS#12 with indefinite lengths and chunked (constructed) OCTET
//! STRINGs, so the DER-only [`crate::crypto::der::Reader`] does not do here.

/// One TLV.
#[derive(Debug, Clone, Copy)]
pub struct Node<'a> {
    /// The identifier octet (single-byte tags only, which is all these formats use).
    pub tag: u8,
    /// The whole encoding, header included.
    pub raw: &'a [u8],
    /// The contents (for an indefinite length, up to and excluding the end-of-contents octets).
    pub body: &'a [u8],
}

pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;

/// Reads one TLV off the front of `bytes`: the node and what follows it.
pub fn read(bytes: &[u8]) -> Option<(Node<'_>, &[u8])> {
    let tag = *bytes.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *bytes.get(1)?;
    if first == 0x80 {
        // Indefinite: nested TLVs up to the end-of-contents octets (constructed encodings only).
        if tag & 0x20 == 0 {
            return None;
        }
        let mut rest = &bytes[2..];
        loop {
            if rest.starts_with(&[0, 0]) {
                let body_len = bytes.len() - 2 - rest.len();
                let total = 2 + body_len + 2;
                return Some((
                    Node {
                        tag,
                        raw: &bytes[..total],
                        body: &bytes[2..2 + body_len],
                    },
                    &bytes[total..],
                ));
            }
            rest = read(rest)?.1;
        }
    }
    let (len, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in bytes.get(2..2 + n)? {
            len = (len << 8) | usize::from(*b);
        }
        (len, 2 + n)
    };
    let raw = bytes.get(..head + len)?;
    Some((
        Node {
            tag,
            raw,
            body: &raw[head..],
        },
        &bytes[head + len..],
    ))
}

/// Reads exactly one TLV from `bytes` (trailing bytes are ignored, as `ASN1InputStream.readObject` does).
pub fn parse(bytes: &[u8]) -> Option<Node<'_>> {
    read(bytes).map(|(n, _)| n)
}

impl<'a> Node<'a> {
    /// The nodes inside a constructed encoding.
    pub fn children(&self) -> Option<Vec<Node<'a>>> {
        let mut out = Vec::new();
        let mut rest = self.body;
        while !rest.is_empty() {
            let (n, r) = read(rest)?;
            out.push(n);
            rest = r;
        }
        Some(out)
    }

    /// The children when this is a SEQUENCE (or SET).
    pub fn sequence(&self) -> Option<Vec<Node<'a>>> {
        matches!(self.tag, SEQUENCE | SET).then(|| self.children())?
    }

    /// The contents of a primitive or constructed string of `tag`'s universal type (`tag | 0x20` for chunks), or
    /// of a context tag used IMPLICIT over one.
    pub fn octets_as(&self, tag: u8) -> Option<Vec<u8>> {
        if self.tag == tag {
            return Some(self.body.to_vec());
        }
        if self.tag == tag | 0x20 {
            let mut out = Vec::new();
            for c in self.children()? {
                out.extend(c.octets_as(c.tag & !0x20)?);
            }
            return Some(out);
        }
        None
    }

    /// An OCTET STRING's contents, primitive or chunked.
    pub fn octets(&self) -> Option<Vec<u8>> {
        if self.tag & !0x20 != OCTET_STRING {
            return None;
        }
        self.octets_as(OCTET_STRING)
    }

    /// The single node inside an EXPLICIT context tag `[n]`.
    pub fn explicit(&self, n: u8) -> Option<Node<'a>> {
        if self.tag != 0xa0 | n {
            return None;
        }
        self.children()?.into_iter().next()
    }

    /// An OBJECT IDENTIFIER's contents.
    pub fn oid(&self) -> Option<&'a [u8]> {
        (self.tag == OID).then_some(self.body)
    }

    /// A non-negative INTEGER that fits in a `u64`.
    pub fn uint(&self) -> Option<u64> {
        if self.tag != INTEGER || self.body.is_empty() || self.body[0] & 0x80 != 0 {
            return None;
        }
        let digits: Vec<u8> = self.body.iter().copied().skip_while(|b| *b == 0).collect();
        if digits.len() > 8 {
            return None;
        }
        Some(
            digits
                .iter()
                .fold(0u64, |acc, b| (acc << 8) | u64::from(*b)),
        )
    }
}

/// The dotted form of an OBJECT IDENTIFIER's contents.
pub fn oid_string(body: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut value = 0u64;
    for (i, b) in body.iter().enumerate() {
        value = (value << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if parts.is_empty() && i < body.len() {
                let first = (value / 40).min(2);
                parts.push(first);
                parts.push(value - first * 40);
            } else {
                parts.push(value);
            }
            value = 0;
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_indefinite_lengths_and_chunked_octet_strings() {
        // SEQUENCE (indefinite) { [0] (indefinite) { OCTET STRING (constructed, indefinite) { "ab", "c" } } }
        let bytes = [
            0x30, 0x80, 0xa0, 0x80, 0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0, 0, 0,
            0, 0, 0, 0xff,
        ];
        let (seq, rest) = read(&bytes).unwrap();
        assert_eq!(rest, &[0xff]);
        let inner = seq.sequence().unwrap()[0].explicit(0).unwrap();
        assert_eq!(inner.octets().unwrap(), b"abc");
    }

    #[test]
    fn oid_strings() {
        assert_eq!(
            oid_string(&[
                0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x02
            ]),
            "1.2.840.113549.1.12.10.1.2"
        );
        assert_eq!(oid_string(&[0x2b, 0x65, 0x70]), "1.3.101.112");
    }
}
