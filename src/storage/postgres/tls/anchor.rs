//! Which trust anchors may issue. The JDK's `PKIXValidator.verifyTrustAnchor` refuses a version 3 anchor that is no
//! CA, which webpki does not look at. Such a certificate stays in the trust store: a server certificate that is itself
//! in it is trusted. An anchor that cannot be read issues nothing.

use rustls::pki_types::CertificateDer;
use x509_cert::der::{Decode, Encode, Header, Reader, SliceReader, Tag};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

const BASIC_CONSTRAINTS: x509_cert::der::asn1::ObjectIdentifier =
    x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: x509_cert::der::asn1::ObjectIdentifier =
    x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.29.15");

/// The fields of `cert`, also when its serial number is longer than the 20 bytes `x509-cert` takes and the JDK does
/// not stop at. Only for reading fields: signatures are checked over the certificate as it came.
pub(super) fn read(cert: &[u8]) -> Option<x509_cert::Certificate> {
    x509_cert::Certificate::from_der(cert)
        .ok()
        .or_else(|| x509_cert::Certificate::from_der(&with_serial_one(cert)?).ok())
}

/// `cert` with 1 for its serial number.
fn with_serial_one(cert: &[u8]) -> Option<Vec<u8>> {
    let (outer, rest) = fields(cert)?.split_first().map(|(t, r)| (*t, r.concat()))?;
    let mut tbs = fields(outer)?;
    // The version, tagged [0], comes before the serial number and is left out of a version 1 certificate.
    let serial = usize::from(tbs.first()?.first() == Some(&0xa0));
    *tbs.get_mut(serial)? = &[0x02, 0x01, 0x01];
    sequence(&[sequence(&tbs.concat())?, rest].concat())
}

/// The encoded values inside the SEQUENCE `der`.
fn fields(der: &[u8]) -> Option<Vec<&[u8]>> {
    let mut reader = SliceReader::new(der).ok()?;
    let header = Header::decode(&mut reader).ok()?;
    let mut reader = SliceReader::new(reader.read_slice(header.length).ok()?).ok()?;
    let mut fields = Vec::new();
    while !reader.is_finished() {
        fields.push(reader.tlv_bytes().ok()?);
    }
    Some(fields)
}

fn sequence(content: &[u8]) -> Option<Vec<u8>> {
    let header = Header::new(Tag::Sequence, content.len()).ok()?;
    Some([header.to_der().ok()?.as_slice(), content].concat())
}

/// Why the JDK does not load `cert` at all: a critical basic constraints or key usage extension that does not decode.
/// One that is not critical it keeps unread.
pub(super) fn unloadable(cert: &CertificateDer<'_>) -> Option<&'static str> {
    let tbs = read(cert)?.tbs_certificate;
    tbs.extensions
        .iter()
        .flatten()
        .filter(|e| e.critical)
        .find_map(|e| {
            let value = e.extn_value.as_bytes();
            if e.extn_id == BASIC_CONSTRAINTS && BasicConstraints::from_der(value).is_err() {
                Some("Invalid encoding of BasicConstraints")
            } else if e.extn_id == KEY_USAGE && KeyUsage::from_der(value).is_err() {
                Some("Too short")
            } else {
                None
            }
        })
}

/// The JDK's lines for a path that ends at `anchor`, when `anchor` may not issue. Version 1 and 2 anchors may.
pub(super) fn refusal(anchor: &CertificateDer<'_>) -> Option<Vec<String>> {
    let Some(cert) = read(anchor) else {
        return Some(lines("TrustAnchor cannot be read".into()));
    };
    let tbs = &cert.tbs_certificate;
    if tbs.version != x509_cert::Version::V3 {
        return None;
    }
    let is_ca = matches!(tbs.get::<BasicConstraints>(), Ok(Some((_, c))) if c.ca);
    let reason = if !is_ca {
        "is not a CA certificate"
    } else if matches!(tbs.get::<KeyUsage>(), Ok(Some((_, usage))) if !usage.key_cert_sign()) {
        "does not have keyCertSign bit set in KeyUsage extension"
    } else {
        return None;
    };
    Some(lines(format!(
        "TrustAnchor with subject \"{}\" {reason}",
        super::names::principal(&tbs.subject)
    )))
}

fn lines(detail: String) -> Vec<String> {
    let failed = "PKIX path validation failed: sun.security.validator.ValidatorException: ";
    vec![
        format!("SSL error: (certificate_unknown) {failed}{detail}"),
        format!("(certificate_unknown) {failed}{detail}"),
        format!("{failed}{detail}"),
        detail,
    ]
}
