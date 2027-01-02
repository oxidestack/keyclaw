//! The little DER Keycloak's certificates need: definite-length TLVs written as BouncyCastle writes them, and a
//! reader that walks a certificate to its SubjectPublicKeyInfo.

/// 1.2.840.113549.1.1.11
pub const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
/// 2.5.4.3
pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

pub fn sequence(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &items.concat())
}

pub fn set(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &items.concat())
}

pub fn oid(body: &[u8]) -> Vec<u8> {
    tlv(0x06, body)
}

pub fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

pub fn utf8_string(s: &str) -> Vec<u8> {
    tlv(0x0c, s.as_bytes())
}

/// A non-negative INTEGER from big-endian magnitude bytes: minimal, with a leading zero when the high bit is set.
pub fn integer_unsigned(magnitude: &[u8]) -> Vec<u8> {
    let mut body: Vec<u8> = magnitude.iter().copied().skip_while(|b| *b == 0).collect();
    if body.is_empty() || body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    tlv(0x02, &body)
}

pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8];
    body.extend_from_slice(bytes);
    tlv(0x03, &body)
}

/// A cursor over consecutive TLVs.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { rest: bytes }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next TLV: `(tag, whole encoding, content)`.
    pub fn read(&mut self) -> Option<(u8, &'a [u8], &'a [u8])> {
        let bytes = self.rest;
        let tag = *bytes.first()?;
        let first = *bytes.get(1)?;
        let (len, head) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            let mut len = 0usize;
            for b in bytes.get(2..2 + n)? {
                len = (len << 8) | usize::from(*b);
            }
            (len, 2 + n)
        };
        let whole = bytes.get(..head + len)?;
        self.rest = &bytes[head + len..];
        Some((tag, whole, &whole[head..]))
    }

    /// The content of the next TLV when it is a SEQUENCE.
    pub fn sequence(&mut self) -> Option<&'a [u8]> {
        match self.read()? {
            (0x30, _, content) => Some(content),
            _ => None,
        }
    }
}

/// The validity's `notBefore` and `notAfter` of an X.509 certificate, v1 or v3, as `(tag, content)` time values.
pub fn certificate_validity(cert: &[u8]) -> Option<((u8, Vec<u8>), (u8, Vec<u8>))> {
    let certificate = Reader::new(cert).sequence()?;
    let tbs = Reader::new(certificate).sequence()?;
    let mut fields = Reader::new(tbs);
    let (tag, _, _) = fields.read()?;
    if tag == 0xa0 {
        fields.read()?;
    }
    fields.read()?; // signature algorithm
    fields.read()?; // issuer
    let validity = fields.sequence()?;
    let mut times = Reader::new(validity);
    let (t1, _, from) = times.read()?;
    let (t2, _, to) = times.read()?;
    Some(((t1, from.to_vec()), (t2, to.to_vec())))
}

/// The SubjectPublicKeyInfo (whole encoding) of an X.509 certificate, v1 or v3.
pub fn certificate_spki(cert: &[u8]) -> Option<Vec<u8>> {
    let certificate = Reader::new(cert).sequence()?;
    let tbs = Reader::new(certificate).sequence()?;
    let mut fields = Reader::new(tbs);
    let (tag, _, _) = fields.read()?;
    if tag == 0xa0 {
        fields.read()?; // the serial after an explicit version
    }
    fields.read()?; // signature algorithm
    fields.read()?; // issuer
    fields.read()?; // validity
    fields.read()?; // subject
    let (tag, spki, _) = fields.read()?;
    (tag == 0x30).then(|| spki.to_vec())
}
