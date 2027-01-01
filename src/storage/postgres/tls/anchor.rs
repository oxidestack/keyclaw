//! Which trust anchors may issue. The JDK's `PKIXValidator.verifyTrustAnchor` refuses a version 3 anchor that is no
//! CA, which webpki does not look at. Such a certificate stays in the trust store: a server certificate that is itself
//! in it is trusted.

use rustls::pki_types::CertificateDer;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

/// The JDK's lines for a path that ends at `anchor`, when `anchor` may not issue. Version 1 and 2 anchors may.
pub(super) fn refusal(anchor: &CertificateDer<'_>) -> Option<Vec<String>> {
    let cert = x509_cert::Certificate::from_der(anchor.as_ref()).ok()?;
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
    let failed = "PKIX path validation failed: sun.security.validator.ValidatorException: ";
    let detail = format!(
        "TrustAnchor with subject \"{}\" {reason}",
        super::names::principal(&tbs.subject)
    );
    Some(vec![
        format!("SSL error: (certificate_unknown) {failed}{detail}"),
        format!("(certificate_unknown) {failed}{detail}"),
        format!("{failed}{detail}"),
        detail,
    ])
}
