//! Which trusted certificates may issue certificates, as the JDK decides it for every TLS connection Keycloak opens or
//! accepts.
//!
//! `PKIXValidator.verifyTrustAnchor` takes a version 3 certificate as a trust anchor only when it is a CA (`CA:TRUE`)
//! and its key usage, if it names one, has `keyCertSign`; versions 1 and 2 have no extensions to ask. An intermediate
//! must be such a CA too. webpki asks a trust anchor for neither. A trusted certificate that may not issue still vouches for itself: a peer that presents
//! it, byte for byte, is trusted (`PKIXValidator.engineValidate`), whatever its validity and extended key usage.

use std::sync::{Arc, OnceLock};

use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::{CertificateError, Error, RootCertStore};
use x509_cert::der::Decode;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use crate::crypto::der::Reader;
use crate::x509_v1::Version1;

/// 2.5.29.15
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// 2.5.29.19
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// Whether `cert`, a trusted certificate, may issue certificates. One that cannot be read may not.
pub(crate) fn may_issue(cert: &[u8]) -> bool {
    Fields::read(cert).is_some_and(|fields| fields.may_issue())
}

/// Whether `cert`, an intermediate, is a CA: what [`may_issue`] asks, and version 3.
pub(crate) fn is_ca(cert: &[u8]) -> bool {
    Fields::read(cert).is_some_and(|fields| fields.version_3 && fields.may_issue())
}

/// The certificates a peer sent behind its own that a path may run through. webpki asks an intermediate for `CA:TRUE`,
/// not for its key usage.
pub(crate) fn authorities<'a>(sent: &'a [CertificateDer<'_>]) -> Vec<CertificateDer<'a>> {
    sent.iter()
        .filter(|cert| is_ca(cert))
        .map(|cert| CertificateDer::from(cert.as_ref()))
        .collect()
}

/// The parts of a certificate asked here. Only the frame is read: a serial number or a name the JDK takes and a
/// stricter parser does not must not cost a root its place.
struct Fields<'a> {
    version_3: bool,
    /// The content of the `Extensions` sequence.
    extensions: Option<&'a [u8]>,
}

impl<'a> Fields<'a> {
    fn read(cert: &'a [u8]) -> Option<Fields<'a>> {
        let tbs = Reader::new(Reader::new(cert).sequence()?).sequence()?;
        let mut fields = Reader::new(tbs);
        let (tag, _, content) = fields.read()?;
        // `v3(2)`; version 1 leaves the field out.
        let version_3 = tag == 0xa0 && Reader::new(content).read()?.2 == [2];
        if tag == 0xa0 {
            fields.read()?; // the serial number after an explicit version
        }
        fields.sequence()?; // signature algorithm
        fields.sequence()?; // issuer
        fields.sequence()?; // validity
        fields.sequence()?; // subject
        fields.sequence()?; // public key
        let mut extensions = None;
        while !fields.is_empty() {
            let (tag, _, content) = fields.read()?;
            if tag == 0xa3 {
                extensions = Some(Reader::new(content).sequence()?);
            }
        }
        Some(Fields {
            version_3,
            extensions,
        })
    }

    fn may_issue(&self) -> bool {
        if !self.version_3 {
            return self.extensions.is_none();
        }
        let mut extensions = Reader::new(self.extensions.unwrap_or_default());
        let (mut ca, mut signs) = (None, None);
        while !extensions.is_empty() {
            let Some(extension) = extensions.sequence() else {
                return false;
            };
            let mut parts = Reader::new(extension);
            let Some((_, _, id)) = parts.read() else {
                return false;
            };
            if id != BASIC_CONSTRAINTS && id != KEY_USAGE {
                continue;
            }
            // `critical` is left out when it is false.
            let value = match parts.read() {
                Some((0x01, _, _)) => parts.read(),
                value => value,
            };
            let Some((0x04, _, value)) = value else {
                return false;
            };
            let (seen, holds) = if id == BASIC_CONSTRAINTS {
                let constraints = BasicConstraints::from_der(value);
                (&mut ca, constraints.is_ok_and(|c| c.ca))
            } else {
                let usage = KeyUsage::from_der(value);
                (&mut signs, usage.is_ok_and(|u| u.key_cert_sign()))
            };
            if seen.replace(holds).is_some() {
                return false; // an extension given twice
            }
        }
        ca == Some(true) && signs != Some(false)
    }
}

/// The trusted certificates of a TLS client or listener.
#[derive(Debug)]
pub(crate) struct TrustAnchors {
    pub(crate) trusted: Box<[CertificateDer<'static>]>,
    /// Those of `trusted` that may issue.
    issuing: Arc<RootCertStore>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl TrustAnchors {
    pub(crate) fn new(trusted: Vec<CertificateDer<'static>>) -> TrustAnchors {
        let mut issuing = RootCertStore::empty();
        // One webpki cannot read issues nothing.
        issuing.add_parsable_certificates(trusted.iter().filter(|c| may_issue(c)).cloned());
        TrustAnchors {
            trusted: trusted.into(),
            issuing: Arc::new(issuing),
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }

    /// The system's trust roots, read once.
    pub(crate) fn system() -> &'static Arc<TrustAnchors> {
        static SYSTEM: OnceLock<Arc<TrustAnchors>> = OnceLock::new();
        SYSTEM.get_or_init(|| {
            Arc::new(TrustAnchors::new(
                rustls_native_certs::load_native_certs().certs,
            ))
        })
    }

    /// The anchors a path may end at.
    pub(crate) fn issuing(&self) -> &Arc<RootCertStore> {
        &self.issuing
    }

    /// Whether `peer` is itself one of the trusted certificates.
    pub(crate) fn contains(&self, peer: &CertificateDer<'_>) -> bool {
        self.trusted.iter().any(|t| t.as_ref() == peer.as_ref())
    }

    /// The check of a version 1 end entity, which webpki does not read: it is trusted itself, or a trusted certificate
    /// that may issue signed it and `now` is within its validity. A path through an intermediate is not built. The
    /// signer is found before the validity is looked at, as the JDK builds the path first.
    pub(crate) fn check_version_1(&self, cert: &Version1<'_>, now: UnixTime) -> Result<(), Error> {
        if self.contains(&CertificateDer::from(cert.der())) {
            return Ok(());
        }
        let mut anchors = self.issuing.roots.iter();
        if !anchors.any(|anchor| cert.signed_by(anchor, &self.algorithms)) {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        cert.validity(now)
    }

    /// The check of a server's certificate but for its name: it is trusted itself, or a path through `intermediates`
    /// ends at a trusted certificate that may issue.
    pub(crate) fn check_server(
        &self,
        server: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        if self.contains(server) {
            return Ok(());
        }
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &rustls::server::ParsedCertificate::try_from(server)?,
            &self.issuing,
            &authorities(intermediates),
            now,
            self.algorithms.all,
        )
    }
}

#[cfg(test)]
pub(crate) mod tests;
