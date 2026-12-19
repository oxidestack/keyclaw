//! `CertificateFactory.generateCertificate` of the JDK as webauthn4j's certificate converters call it: the first
//! certificate of the input, which is DER or PEM text (a `-----BEGIN CERTIFICATE-----` block).

use base64::Engine;
use x509_cert::{Certificate, der::Decode};

/// What the JDK says of an input that is neither (`Could not parse certificate: java.io.IOException: Empty input`).
pub(super) const EMPTY_INPUT: &str =
    "Could not parse certificate: java.io.IOException: Empty input";

/// The first certificate of `bytes` as DER, or the `CertificateException`'s message.
pub(super) fn first_der(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.first() == Some(&0x30) {
        let der = first_element(bytes).ok_or_else(|| "Could not parse certificate".to_owned())?;
        Certificate::from_der(der).map_err(|_| "Could not parse certificate".to_owned())?;
        return Ok(der.to_vec());
    }
    let text = String::from_utf8_lossy(bytes);
    let Some(start) = text.find("-----BEGIN") else {
        return Err(EMPTY_INPUT.into());
    };
    let body: String = text[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .map(str::trim)
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| "Could not parse certificate".to_owned())?;
    let der = first_element(&der).ok_or_else(|| "Could not parse certificate".to_owned())?;
    Certificate::from_der(der).map_err(|_| "Could not parse certificate".to_owned())?;
    Ok(der.to_vec())
}

/// The first DER element of `bytes` (a SEQUENCE with a definite length).
fn first_element(bytes: &[u8]) -> Option<&[u8]> {
    let first = *bytes.get(1)?;
    let (header, length) = if first & 0x80 == 0 {
        (2, usize::from(first))
    } else {
        let octets = usize::from(first & 0x7f);
        if octets == 0 || octets > 4 {
            return None;
        }
        let mut length = 0usize;
        for b in bytes.get(2..2 + octets)? {
            length = length << 8 | usize::from(*b);
        }
        (2 + octets, length)
    };
    bytes.get(..header.checked_add(length)?)
}
