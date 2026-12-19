//! BouncyCastle 1.82's `ASN1InputStream.readObject` as a check: the `IOException` (or `IllegalArgumentException`)
//! message it fails with on a malformed encoding, which BouncyCastle's `PKCS12KeyStoreSpi` and `BcFKSKeyStoreSpi`
//! rethrow as `new IOException(e.getMessage())` (oracle).
//!
//! BouncyCastle reads a stream lazily: a definite-length object is a `DefiniteLengthInputStream` over its parent, so a
//! file cut short fails in whichever stream reads past the end, with that stream's declared length
//! (`DEF length 97 object truncated by 87`), and a constructed object's contents are read element by element before
//! anything about them is checked. That order is what this module replays, byte by byte.
//!
//! Only what the oracle was asked about is modelled; anything else (inside an indefinite-length encoding, time strings,
//! `EXTERNAL`, constructed strings) stops the check without a verdict, and the caller's own parser takes over.

/// Why the check stopped.
enum Stop {
    /// BouncyCastle's exception message.
    Fail(String),
    /// Not modelled from here on: no verdict.
    Unknown,
}

type Step<T> = Result<T, Stop>;

fn fail<T>(message: impl Into<String>) -> Step<T> {
    Err(Stop::Fail(message.into()))
}

/// The message `readObject` fails with on `bytes`, if it fails in what is modelled.
pub fn failure(bytes: &[u8]) -> Option<String> {
    let mut reader = Reader {
        bytes,
        at: 0,
        frames: Vec::new(),
    };
    // `StreamUtil.findLimit` of a `BufferedInputStream`: `Integer.MAX_VALUE` on the oracle (a 2147483647 length is out
    // of bounds, a 1073741824 one is not).
    match reader.object(0, i32::MAX as usize) {
        Err(Stop::Fail(message)) => Some(message),
        _ => None,
    }
}

enum Frame {
    /// `DefiniteLengthInputStream`.
    Definite { original: usize, remaining: usize },
    /// `IndefiniteLengthInputStream` (passes bytes through; its end is found by the reader).
    Indefinite,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    /// The nested streams; level `n` reads through `frames[..n]`.
    frames: Vec<Frame>,
}

/// `BERTags` universal tag numbers `createPrimitiveDERObject` builds.
const PRIMITIVES: &[u32] = &[
    1, 2, 3, 4, 5, 6, 7, 10, 12, 13, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30,
];
/// The ones it names "unsupported" (TIME, DATE, TIME_OF_DAY, DATE_TIME, DURATION, OID_IRI, RELATIVE_OID_IRI).
const UNSUPPORTED: &[u32] = &[14, 31, 32, 33, 34, 35, 36];

impl Reader<'_> {
    /// `read()` on the stream at `level` (0 is the file itself): `None` at its end.
    fn read(&mut self, level: usize) -> Step<Option<u8>> {
        if level == 0 {
            let b = self.bytes.get(self.at).copied();
            if b.is_some() {
                self.at += 1;
            }
            return Ok(b);
        }
        if let Frame::Definite { remaining: 0, .. } = self.frames[level - 1] {
            return Ok(None);
        }
        let b = self.read(level - 1)?;
        match (&mut self.frames[level - 1], b) {
            (
                Frame::Definite {
                    original,
                    remaining,
                },
                None,
            ) => fail(format!(
                "DEF length {original} object truncated by {remaining}"
            )),
            (Frame::Definite { remaining, .. }, Some(b)) => {
                *remaining -= 1;
                Ok(Some(b))
            }
            // A bare `EOFException` in BouncyCastle: no message to give.
            (Frame::Indefinite, None) => Err(Stop::Unknown),
            (Frame::Indefinite, Some(b)) => Ok(Some(b)),
        }
    }

    /// `readObject()` on the stream at `level` with its `limit`: `false` at the stream's end.
    fn object(&mut self, level: usize, limit: usize) -> Step<bool> {
        let Some(tag) = self.read(level)? else {
            return Ok(false);
        };
        if tag == 0 {
            return fail("unexpected end-of-contents marker");
        }
        self.object_after_tag(level, limit, tag)?;
        Ok(true)
    }

    fn object_after_tag(&mut self, level: usize, limit: usize, tag: u8) -> Step<()> {
        let tag_no = self.tag_number(level, tag)?;
        let constructed = tag & 0x20 != 0;
        let universal = tag & 0xc0 == 0;
        let Some(length) = self.length(level, limit)? else {
            if !constructed {
                return fail("indefinite-length primitive encoding encountered");
            }
            if universal && !matches!(tag_no, 16 | 17) {
                return Err(Stop::Unknown);
            }
            // `ASN1StreamParser` over an `IndefiniteLengthInputStream`: its failures are not modelled.
            self.frames.push(Frame::Indefinite);
            let inner = self.frames.len();
            let result = self.indefinite_elements(inner, limit);
            self.frames.pop();
            return result.map_err(|_| Stop::Unknown);
        };
        if universal {
            if constructed && !matches!(tag_no, 3 | 4 | 8 | 16 | 17) {
                return fail(format!("unknown tag {tag_no} encountered"));
            }
            if !constructed && UNSUPPORTED.contains(&tag_no) {
                return fail(format!("unsupported tag {tag_no} encountered"));
            }
            if !constructed && !PRIMITIVES.contains(&tag_no) {
                return fail(format!("unknown tag {tag_no} encountered"));
            }
        }
        self.frames.push(Frame::Definite {
            original: length,
            remaining: length,
        });
        let inner = self.frames.len();
        let result = if constructed {
            self.elements(inner, length).and_then(|()| {
                // Constructed strings and EXTERNAL check their elements' types: not modelled.
                if universal && matches!(tag_no, 3 | 4 | 8) {
                    Err(Stop::Unknown)
                } else {
                    Ok(())
                }
            })
        } else {
            self.contents(inner, limit).and_then(|c| {
                if universal {
                    primitive(tag_no, &c)
                } else {
                    Ok(())
                }
            })
        };
        self.frames.pop();
        result
    }

    /// `ASN1InputStream.readTagNumber`.
    fn tag_number(&mut self, level: usize, tag: u8) -> Step<u32> {
        let mut tag_no = u32::from(tag & 0x1f);
        if tag_no != 0x1f {
            return Ok(tag_no);
        }
        let eof = "EOF found inside tag value.";
        let Some(mut b) = self.read(level)? else {
            return fail(eof);
        };
        if b < 31 {
            return fail("corrupted stream - high tag number < 31 found");
        }
        tag_no = u32::from(b & 0x7f);
        if tag_no == 0 {
            return fail("corrupted stream - invalid high tag number found");
        }
        while b & 0x80 != 0 {
            if tag_no >> 24 != 0 {
                return fail("Tag number more than 31 bits");
            }
            tag_no <<= 7;
            let Some(next) = self.read(level)? else {
                return fail(eof);
            };
            b = next;
            tag_no |= u32::from(b & 0x7f);
        }
        Ok(tag_no)
    }

    /// `ASN1InputStream.readLength(s, limit, false)`: `None` for an indefinite length.
    fn length(&mut self, level: usize, limit: usize) -> Step<Option<usize>> {
        let Some(first) = self.read(level)? else {
            return fail("EOF found when length expected");
        };
        if first < 0x80 {
            return Ok(Some(usize::from(first)));
        }
        if first == 0x80 {
            return Ok(None);
        }
        if first == 0xff {
            return fail("invalid long form definite-length 0xFF");
        }
        let mut length: u32 = 0;
        for _ in 0..(first & 0x7f) {
            let Some(octet) = self.read(level)? else {
                return fail("EOF found reading length");
            };
            if length >> 23 != 0 {
                return fail("long form definite-length more than 31 bits");
            }
            length = (length << 8) + u32::from(octet);
        }
        let length = length as usize;
        if length >= limit {
            return fail(format!(
                "corrupted stream - out of bounds length found: {length} >= {limit}"
            ));
        }
        Ok(Some(length))
    }

    /// `readVector(defIn)`: the elements of a definite-length constructed object, whose own length is their limit.
    fn elements(&mut self, level: usize, length: usize) -> Step<()> {
        while self.object(level, length)? {}
        Ok(())
    }

    /// The elements of an indefinite-length object, up to its end-of-contents octets.
    fn indefinite_elements(&mut self, level: usize, limit: usize) -> Step<()> {
        loop {
            let Some(tag) = self.read(level)? else {
                return Err(Stop::Unknown);
            };
            if tag == 0 {
                return match self.read(level)? {
                    Some(0) => Ok(()),
                    _ => Err(Stop::Unknown),
                };
            }
            self.object_after_tag(level, limit, tag)?;
        }
    }

    /// `DefiniteLengthInputStream.toByteArray`: the bounds check against the reading stream's limit, then the bytes.
    fn contents(&mut self, level: usize, limit: usize) -> Step<Vec<u8>> {
        let Some(Frame::Definite { remaining, .. }) = self.frames.get(level - 1) else {
            return Err(Stop::Unknown);
        };
        let length = *remaining;
        if length == 0 {
            return Ok(Vec::new());
        }
        if length >= limit {
            return fail(format!(
                "corrupted stream - out of bounds length found: {length} >= {limit}"
            ));
        }
        let mut out = Vec::with_capacity(length.min(self.bytes.len()));
        while let Some(b) = self.read(level)? {
            out.push(b);
        }
        Ok(out)
    }
}

/// `ASN1Integer.isMalformed`: empty, or a redundant leading sign octet.
fn malformed_integer(c: &[u8]) -> bool {
    match c {
        [] => true,
        [_] => false,
        [a, b, ..] => *a == ((*b as i8) >> 7) as u8,
    }
}

/// `ASN1ObjectIdentifier.isValidContents` (and the relative one's): every sub-identifier minimal, the last one ended.
fn valid_oid(c: &[u8]) -> bool {
    let mut start = true;
    for b in c {
        if start && *b == 0x80 {
            return false;
        }
        start = b & 0x80 == 0;
    }
    !c.is_empty() && start
}

/// The `createPrimitive` checks of the universal types.
fn primitive(tag_no: u32, c: &[u8]) -> Step<()> {
    match tag_no {
        1 if c.len() != 1 => fail("BOOLEAN value should have 1 byte in it"),
        2 if malformed_integer(c) => fail("malformed integer"),
        3 if c.is_empty() => fail("truncated BIT STRING detected"),
        3 if c[0] > 0 && (c[0] > 7 || c.len() < 2) => fail("invalid pad bits detected"),
        5 if !c.is_empty() => fail("malformed NULL encoding encountered"),
        6 | 13 if c.len() > 4096 => Err(Stop::Unknown),
        6 if !valid_oid(c) => fail("invalid OID contents"),
        13 if !valid_oid(c) => fail("invalid relative OID contents"),
        10 if malformed_integer(c) => fail("malformed enumerated"),
        10 if c[0] & 0x80 != 0 => fail("enumerated must be non-negative"),
        30 if c.len() % 2 != 0 => fail("malformed BMPString encoding encountered"),
        // UTCTime and GeneralizedTime check their text: not modelled.
        23 | 24 => Err(Stop::Unknown),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Oracle answers (`Error loading keystore: java.io.IOException: <message>`) to PKCS12 and BCFKS uploads of these
    /// files (text files and hex).
    #[test]
    fn failures_are_bouncy_castles() {
        let cases: &[(&[u8], &str)] = &[
            (b"0abcdefghijk", "DEF length 97 object truncated by 87"),
            (b"abc", "DEF length 98 object truncated by 97"),
            (b"garbage", "DEF length 97 object truncated by 92"),
            (b"garbage!", "DEF length 97 object truncated by 91"),
            (
                b"not a keystore at all, just text",
                "unknown tag 0 encountered",
            ),
            (
                b"\xfe\xed\xfe\xed\x00\x00\x00\x02",
                "long form definite-length more than 31 bits",
            ),
            (
                &hex("3005041041414141"),
                "corrupted stream - out of bounds length found: 16 >= 5",
            ),
            (
                &hex("30847fffffff"),
                "corrupted stream - out of bounds length found: 2147483647 >= 2147483647",
            ),
            (
                &hex("308440000000"),
                "DEF length 1073741824 object truncated by 1073741824",
            ),
            (&hex("3002020000000000"), "malformed integer"),
            (&hex("3004020200010000"), "malformed integer"),
            (
                &hex("30040102ffff0000"),
                "BOOLEAN value should have 1 byte in it",
            ),
            (
                &hex("3002000000000000"),
                "unexpected end-of-contents marker",
            ),
            (
                &hex("30021f05"),
                "corrupted stream - high tag number < 31 found",
            ),
            (
                &hex("30031f8001"),
                "corrupted stream - invalid high tag number found",
            ),
            (&hex("308105040341"), "DEF length 5 object truncated by 2"),
            (&hex("3003048200000000"), "EOF found reading length"),
            (&hex("3003050100"), "malformed NULL encoding encountered"),
            (&hex("30020e0000000000"), "unsupported tag 14 encountered"),
            (&hex("30030e0541000000"), "unsupported tag 14 encountered"),
            (
                &hex("30063084000000103030"),
                "corrupted stream - out of bounds length found: 16 >= 6",
            ),
            (&hex("3003060180000000"), "invalid OID contents"),
            (&hex("30"), "EOF found when length expected"),
            (&hex("3081"), "EOF found reading length"),
            (
                &hex("3002048000000000"),
                "indefinite-length primitive encoding encountered",
            ),
            (
                &hex("3004a00202010000"),
                "DEF length 1 object truncated by 1",
            ),
            (
                &hex("300a3080020101000000"),
                "unexpected end-of-contents marker",
            ),
            (&hex("30030500ff000000"), "EOF found inside tag value."),
            (&hex("3002290000000000"), "unknown tag 9 encountered"),
            (&hex("3002090000000000"), "unknown tag 9 encountered"),
            (&hex("3002080000000000"), "unknown tag 8 encountered"),
            (&hex("3002030000000000"), "truncated BIT STRING detected"),
            (&hex("3003030101000000"), "invalid pad bits detected"),
            (&hex("3004030208000000"), "invalid pad bits detected"),
            (&hex("30030a0180000000"), "enumerated must be non-negative"),
            (&hex("30040a0200010000"), "malformed enumerated"),
            (
                &hex("30031e0141000000"),
                "malformed BMPString encoding encountered",
            ),
            (&hex("30030d0180000000"), "invalid relative OID contents"),
            (
                &hex("3006300404054141414100"),
                "corrupted stream - out of bounds length found: 5 >= 4",
            ),
            (&hex("3004240202000000"), "malformed integer"),
        ];
        for (bytes, expected) in cases {
            assert_eq!(failure(bytes).as_deref(), Some(*expected), "{bytes:02x?}");
        }
    }

    /// Encodings that read (the oracle fails on them later, outside `readObject`) or are not modelled.
    #[test]
    fn no_verdict() {
        for h in [
            "3080020101000000", // indefinite, well formed: `wrong version for PFX PDU` comes later
            "3080040141414141", // truncated inside an indefinite length: a bare IOException
            "30031c0141000000", // UniversalString of a bad length reads
            "30030c01ff000000", // bad UTF-8 reads
            "3002170000000000", // UTCTime: not modelled
            "3004410241414141", // application-tagged primitive
            "",
        ] {
            assert_eq!(failure(&hex(h)), None, "{h}");
        }
        for f in [
            "pkcs12-rsa.p12",
            "pkcs12-sun-rsa-keypw.p12",
            "bcfks-rsa.bcfks",
            "bcfks-client-download.bcfks",
        ] {
            assert_eq!(failure(&super::super::fixtures::bytes(f)), None, "{f}");
        }
    }
}
