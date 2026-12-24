//! The MIT keytab file format, version 2 (`0x0502`), as `Krb5LoginModule` reads it with `useKeyTab`.

use super::{Error, err};

/// One key of a keytab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeytabEntry {
    /// The principal name without its realm: the components joined by `/` (`HTTP/localhost`).
    pub name: String,
    pub realm: String,
    pub kvno: u32,
    pub etype: i32,
    pub key: Vec<u8>,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return err("truncated keytab");
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn i32(&mut self) -> Result<i32, Error> {
        let b = self.take(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn string(&mut self) -> Result<String, Error> {
        let n = usize::from(self.u16()?);
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
}

/// The entries of a keytab file (holes, the entries a deletion left, are skipped).
pub fn parse_keytab(bytes: &[u8]) -> Result<Vec<KeytabEntry>, Error> {
    let mut r = Reader(bytes);
    if r.u8()? != 5 {
        return err("not a keytab file");
    }
    if r.u8()? != 2 {
        return err("unsupported keytab version");
    }
    let mut out = Vec::new();
    while !r.0.is_empty() {
        let size = r.i32()?;
        if size < 0 {
            r.take(size.unsigned_abs() as usize)?;
            continue;
        }
        let mut e = Reader(r.take(size as usize)?);
        let components = e.u16()?;
        let realm = e.string()?;
        let mut parts = Vec::with_capacity(usize::from(components));
        for _ in 0..components {
            parts.push(e.string()?);
        }
        e.i32()?; // name type
        e.i32()?; // timestamp
        let kvno8 = u32::from(e.u8()?);
        let etype = i32::from(e.u16()?);
        let n = usize::from(e.u16()?);
        let key = e.take(n)?.to_vec();
        // A 32-bit key version number follows the key when the entry has room for it.
        let kvno = match e.take(4) {
            Ok(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            Err(_) => kvno8,
        };
        out.push(KeytabEntry {
            name: parts.join("/"),
            realm,
            kvno,
            etype,
            key,
        });
    }
    Ok(out)
}
