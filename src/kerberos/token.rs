//! The acceptor: a SPNEGO or raw Kerberos GSS token to the authenticated client principal.

use picky_asn1::wrapper::IntegerAsn1;
use picky_asn1_der::from_bytes;
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{Authenticator, EncTicketPart, EncryptedData, PrincipalName};
use picky_krb::messages::ApReq;

use super::{Error, KeytabEntry, err};

/// `GSSContext.getSrcName()` once the context is established, and whether the client asked to delegate.
#[derive(Debug, PartialEq, Eq)]
pub struct Accepted {
    /// `name@REALM` (`GSSName.toString()` of a Kerberos name).
    pub principal: String,
    /// The authenticator's GSS checksum carries `GSS_C_DELEG_FLAG`.
    pub delegated: bool,
}

/// The clock skew the JDK allows (`clockskew` of `krb5.conf`, 300 s).
const SKEW: i64 = 300;
pub(super) const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
pub(super) const KRB5_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
const KRB5_MS_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];
const ETYPE_AES128: i32 = 17;
const ETYPE_AES256: i32 = 18;
/// The checksum type of a GSS authenticator (RFC 4121 4.1.1).
const GSS_CHECKSUM: i64 = 0x8003;
const DELEG_FLAG: u32 = 1;

/// One DER element: `(tag, content, rest)`.
pub(super) fn tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    let [tag, first, rest @ ..] = data else {
        return err("truncated token");
    };
    let (len, rest) = if first & 0x80 == 0 {
        (usize::from(*first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return err("bad token length");
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |a, b| (a << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return err("truncated token");
    }
    Ok((*tag, &rest[..len], &rest[len..]))
}

/// The Kerberos AP-REQ inside `token`: a SPNEGO `NegTokenInit`'s mechanism token, or a raw Kerberos token.
fn ap_req(token: &[u8]) -> Result<&[u8], Error> {
    let (tag, body, _) = tlv(token)?;
    if tag != 0x60 {
        return err("not a GSS-API token");
    }
    let (tag, oid, rest) = tlv(body)?;
    if tag != 0x06 {
        return err("no mechanism in the GSS-API token");
    }
    if oid == SPNEGO_OID {
        // [0] NegTokenInit ::= SEQUENCE { [0] mechTypes, [1] reqFlags, [2] mechToken, [3] mechListMIC }
        let (tag, init, _) = tlv(rest)?;
        if tag != 0xa0 {
            return err("not a NegTokenInit");
        }
        let (tag, mut fields, _) = tlv(init)?;
        if tag != 0x30 {
            return err("bad NegTokenInit");
        }
        while !fields.is_empty() {
            let (tag, content, next) = tlv(fields)?;
            fields = next;
            if tag == 0xa2 {
                let (tag, mech, _) = tlv(content)?;
                if tag != 0x04 {
                    return err("bad mechToken");
                }
                return ap_req(mech);
            }
        }
        return err("no mechToken");
    }
    if oid != KRB5_OID && oid != KRB5_MS_OID {
        return err("unsupported mechanism");
    }
    // The two-byte token id: 01 00 is an AP-REQ.
    match rest {
        [1, 0, req @ ..] => Ok(req),
        _ => err("not an AP-REQ token"),
    }
}

fn int(i: &IntegerAsn1) -> i64 {
    i.as_unsigned_bytes_be()
        .iter()
        .fold(0i64, |a, b| (a << 8) | i64::from(*b))
}

fn principal(name: &PrincipalName) -> String {
    name.name_string
        .0
        .0
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join("/")
}

fn decrypt(
    etype: i32,
    key: &[u8],
    usage: std::num::NonZeroU32,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    let suite = match etype {
        ETYPE_AES128 => CipherSuite::Aes128CtsHmacSha196,
        ETYPE_AES256 => CipherSuite::Aes256CtsHmacSha196,
        _ => return err(format!("unsupported encryption type {etype}")),
    };
    suite
        .decryptor(key, usage)
        .and_then(|d| d.decrypt(data))
        .map_err(|e| Error(e.to_string()))
}

/// A `KerberosTime` as Unix seconds.
fn unix(t: &picky_krb::data_types::KerberosTime) -> i64 {
    let (y, m, d) = (
        i64::from(t.year()),
        i64::from(t.month()),
        i64::from(t.day()),
    );
    // Days from civil (Howard Hinnant).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + i64::from(t.hour()) * 3600 + i64::from(t.minute()) * 60 + i64::from(t.second())
}

fn enc_data(e: &EncryptedData) -> (i32, Option<u32>, &[u8]) {
    let kvno = e.kvno.0.as_ref().map(|k| int(&k.0) as u32);
    (int(&e.etype.0) as i32, kvno, &e.cipher.0.0)
}

/// `acceptSecContext` of `token` against the keytab `keys`, at `now` Unix seconds.
pub fn accept(token: &[u8], keys: &[KeytabEntry], now: i64) -> Result<Accepted, Error> {
    let req: ApReq = from_bytes(ap_req(token)?).map_err(|e| Error(format!("bad AP-REQ: {e:?}")))?;
    let req = &req.0;
    let ticket = &req.ticket.0.0;
    let server = principal(&ticket.sname.0);
    let realm = ticket.realm.0.to_string();
    let (etype, kvno, cipher) = enc_data(&ticket.enc_part.0);
    let mut candidates: Vec<&KeytabEntry> = keys
        .iter()
        .filter(|k| k.etype == etype && k.name == server && k.realm == realm)
        .collect();
    if candidates.is_empty() {
        return err(format!("no key for {server}@{realm}"));
    }
    // The key version the ticket names first, then the newest.
    candidates.sort_by_key(|k| (Some(k.kvno) != kvno, std::cmp::Reverse(k.kvno)));
    let plain = candidates
        .iter()
        .find_map(|k| decrypt(etype, &k.key, TICKET_USAGE, cipher).ok())
        .ok_or_else(|| Error("cannot decrypt the ticket".into()))?;
    let part: EncTicketPart =
        from_bytes(&plain).map_err(|e| Error(format!("bad ticket: {e:?}")))?;
    let part = &part.0;
    let session = &part.key.0;
    let skey = int(&session.key_type.0) as i32;
    let skey_bytes = &session.key_value.0.0;

    let auth_plain = {
        let (aetype, _, acipher) = enc_data(&req.authenticator.0);
        if aetype != skey {
            return err("authenticator encryption type differs from the session key's");
        }
        decrypt(aetype, skey_bytes, AUTHENTICATOR_USAGE, acipher)?
    };
    let auth: Authenticator =
        from_bytes(&auth_plain).map_err(|e| Error(format!("bad authenticator: {e:?}")))?;
    let auth = &auth.0;
    let cname = principal(&part.cname.0);
    let crealm = part.crealm.0.to_string();
    if principal(&auth.cname.0) != cname || auth.crealm.0.to_string() != crealm {
        return err("client name differs between ticket and authenticator");
    }
    if (unix(&auth.ctime.0) - now).abs() > SKEW {
        return err("clock skew too great");
    }
    let start = part
        .starttime
        .0
        .as_ref()
        .map_or_else(|| unix(&part.auth_time.0), |s| unix(&s.0));
    if start - now > SKEW {
        return err("ticket not yet valid");
    }
    if unix(&part.endtime.0) + SKEW < now {
        return err("ticket expired");
    }
    let delegated = auth.cksum.0.as_ref().is_some_and(|c| {
        int(&c.0.cksumtype.0) == GSS_CHECKSUM && {
            let b = &c.0.checksum.0.0;
            b.len() >= 24 && u32::from_le_bytes([b[20], b[21], b[22], b[23]]) & DELEG_FLAG != 0
        }
    });
    Ok(Accepted {
        principal: format!("{cname}@{crealm}"),
        delegated,
    })
}

const TICKET_USAGE: std::num::NonZeroU32 = std::num::NonZeroU32::new(2).unwrap();
const AUTHENTICATOR_USAGE: std::num::NonZeroU32 = std::num::NonZeroU32::new(11).unwrap();
