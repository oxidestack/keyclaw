//! SUN's `JKS` key store (`sun.security.provider.JavaKeyStore`) and its private-key protection
//! (`sun.security.provider.KeyProtector`, OID 1.3.6.1.4.1.42.2.17.1.1).

use super::{Entry, Error, ber, private_key};
use sha1::{Digest, Sha1};

pub const MAGIC: [u8; 4] = [0xfe, 0xed, 0xfe, 0xed];
const KEY_PROTECTOR_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x2a, 0x02, 0x11, 0x01, 0x01];

enum Stored {
    /// The protected key (`EncryptedPrivateKeyInfo` DER) and the chain.
    Key {
        protected: Vec<u8>,
        chain: Vec<Vec<u8>>,
    },
    Certificate(Vec<u8>),
}

pub struct Store {
    /// Aliases as stored (JKS lower-cases them on write and on lookup).
    entries: Vec<(String, Stored)>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let out = self
            .bytes
            .get(self.at..self.at + n)
            .ok_or_else(|| Error::Io("EOF".into()))?;
        self.at += n;
        Ok(out)
    }

    fn u16(&mut self) -> Result<usize, Error> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `DataInputStream.readUTF` (modified UTF-8; ASCII and the BMP read alike).
    fn utf(&mut self) -> Result<String, Error> {
        let n = self.u16()?;
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }

    fn blob(&mut self) -> Result<Vec<u8>, Error> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }
}

/// The password as `KeyProtector` and the integrity check use it: each `char` as two big-endian bytes.
fn password_bytes(password: &str) -> Vec<u8> {
    super::utf16(password)
        .iter()
        .flat_map(|c| c.to_be_bytes())
        .collect()
}

/// `JavaKeyStore.engineLoad(stream, password)`.
pub fn load(bytes: &[u8], password: &str) -> Result<Store, Error> {
    load_with(bytes, Some(password))
}

/// `JavaKeyStore.engineLoad(stream, null)`: the keyed digest after the entries is neither read nor checked.
pub fn load_unprotected(bytes: &[u8]) -> Result<Store, Error> {
    load_with(bytes, None)
}

fn load_with(bytes: &[u8], password: Option<&str>) -> Result<Store, Error> {
    let mut c = Cursor { bytes, at: 0 };
    // `readInt()` twice, then the check: a file of under eight bytes is an `EOFException` whatever it starts with.
    let magic = c.take(4)?;
    let version = c.u32()?;
    if magic != MAGIC || (version != 1 && version != 2) {
        return Err(Error::Io("Invalid keystore format".into()));
    }
    let count = c.u32()?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let tag = c.u32()?;
        let alias = c.utf()?;
        c.take(8)?; // date
        let stored = match tag {
            1 => {
                let protected = c.blob()?;
                let n = c.u32()?;
                let mut chain = Vec::new();
                for _ in 0..n {
                    if version == 2 {
                        c.utf()?; // certificate type
                    }
                    chain.push(c.blob()?);
                }
                Stored::Key { protected, chain }
            }
            2 => {
                if version == 2 {
                    c.utf()?;
                }
                Stored::Certificate(c.blob()?)
            }
            _ => {
                return Err(Error::Io(
                    "Unrecognized keystore entry: ".to_owned() + &tag.to_string(),
                ));
            }
        };
        entries.push((alias, stored));
    }
    let Some(password) = password else {
        return Ok(Store { entries });
    };
    let end = c.at;
    let digest = c.take(20)?;
    let mut sha = Sha1::new();
    sha.update(password_bytes(password));
    sha.update(b"Mighty Aphrodite");
    sha.update(&bytes[..end]);
    if sha.finalize().as_slice() != digest {
        return Err(Error::Io(
            "Keystore was tampered with, or password was incorrect".into(),
        ));
    }
    Ok(Store { entries })
}

/// BouncyCastle's `JKSKeyStoreSpi.engineLoad` (the JKS side of its `PKCS12` store): the checksum over the whole file
/// first, then the entries, of which it reads certificates only.
pub fn load_bouncy(bytes: &[u8], password: &str) -> Result<Store, Error> {
    let tampered = || Error::Io("password incorrect or store tampered with".into());
    // `System.arraycopy` of the stored digest, the last 20 bytes, out of a shorter file (oracle, 0808).
    let Some(end) = bytes.len().checked_sub(20) else {
        return Err(Error::Runtime {
            class: "java.lang.ArrayIndexOutOfBoundsException",
            message: format!(
                "arraycopy: source index {} out of bounds for byte[{}]",
                bytes.len() as i64 - 20,
                bytes.len()
            ),
        });
    };
    let mut sha = Sha1::new();
    sha.update(password_bytes(password));
    sha.update(b"Mighty Aphrodite");
    sha.update(&bytes[..end]);
    if sha.finalize().as_slice() != &bytes[end..] {
        return Err(tampered());
    }
    let store = load(bytes, password)?;
    if store
        .entries
        .iter()
        .any(|(_, s)| matches!(s, Stored::Key { .. }))
    {
        return Err(Error::Io(
            "BC JKS store is read-only and only supports certificate entries".into(),
        ));
    }
    Ok(store)
}

impl Store {
    /// `engineGetCertificate(alias)`: chains are stored in the clear.
    pub fn certificate(&self, alias: &str) -> Option<Vec<u8>> {
        let alias = alias.to_lowercase();
        match &self
            .entries
            .iter()
            .find(|(a, _)| a.to_lowercase() == alias)?
            .1
        {
            Stored::Certificate(c) => Some(c.clone()),
            Stored::Key { chain, .. } => chain.first().cloned(),
        }
    }

    pub fn aliases(&self) -> Vec<String> {
        self.entries.iter().map(|(a, _)| a.clone()).collect()
    }

    pub fn entry(&self, alias: &str, password: &str) -> Result<Option<Entry>, Error> {
        let alias = alias.to_lowercase();
        let Some((_, stored)) = self.entries.iter().find(|(a, _)| a.to_lowercase() == alias) else {
            return Ok(None);
        };
        Ok(Some(match stored {
            Stored::Certificate(c) => Entry::TrustedCertificate(c.clone()),
            Stored::Key { protected, chain } => {
                let pkcs8 = recover(protected, password)?;
                let key = private_key(pkcs8, false).ok_or_else(|| {
                    Error::UnrecoverableKey("Recovered key is not a valid PKCS#8 key".into())
                })?;
                Entry::PrivateKey {
                    key,
                    chain: chain.clone(),
                }
            }
        }))
    }
}

/// `KeyProtector.recover`: the PKCS#8 key inside a protected key.
fn recover(protected: &[u8], password: &str) -> Result<Vec<u8>, Error> {
    let unsupported = || Error::UnrecoverableKey("Unsupported key protection algorithm".into());
    let info = ber::parse(protected)
        .and_then(|n| n.sequence())
        .ok_or_else(unsupported)?;
    let oid = info
        .first()
        .and_then(|a| a.sequence())
        .and_then(|a| a.first().and_then(|o| o.oid()))
        .ok_or_else(unsupported)?;
    if oid != KEY_PROTECTOR_OID {
        return Err(unsupported());
    }
    let data = info
        .get(1)
        .and_then(|d| d.octets())
        .ok_or_else(unsupported)?;
    if data.len() < 40 {
        return Err(Error::UnrecoverableKey("Cannot recover key".into()));
    }
    let (salt, rest) = data.split_at(20);
    let (encrypted, check) = rest.split_at(rest.len() - 20);
    let passwd = password_bytes(password);
    let mut xor_key = Vec::with_capacity(encrypted.len() + 20);
    let mut digest = salt.to_vec();
    while xor_key.len() < encrypted.len() {
        let mut sha = Sha1::new();
        sha.update(&passwd);
        sha.update(&digest);
        digest = sha.finalize().to_vec();
        xor_key.extend_from_slice(&digest);
    }
    let plain: Vec<u8> = encrypted.iter().zip(&xor_key).map(|(a, b)| a ^ b).collect();
    let mut sha = Sha1::new();
    sha.update(&passwd);
    sha.update(&plain);
    if sha.finalize().as_slice() != check {
        return Err(Error::UnrecoverableKey("Cannot recover key".into()));
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::super::fixtures;
    use super::*;

    #[test]
    fn wrong_passwords_fail_as_on_the_jdk() {
        let bytes = fixtures::bytes("jks-rsa-keypw.jks");
        assert_eq!(
            load(&bytes, "nope").err(),
            Some(Error::Io(
                "Keystore was tampered with, or password was incorrect".into()
            ))
        );
        let store = load(&bytes, "password").unwrap();
        assert_eq!(
            store.entry("keyalias", "password").err(),
            Some(Error::UnrecoverableKey("Cannot recover key".into()))
        );
    }
}
