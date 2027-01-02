//! X.509 version 1 certificates as an end entity: the JDK reads them, rustls-webpki reads them as trust anchors only.
//! What `openssl x509 -req` writes before OpenSSL 3.2 when no extension is given. Here is how one is read and how its
//! signatures are checked; whether it is trusted is [`crate::trust_anchors`]'s to say, for the TLS clients that use the
//! outgoing trust store and for the listeners' client certificate check.
//!
//! A version 1 certificate has no extensions, so what there is to check in one is its signature, its validity and its
//! names. A path through an intermediate CA would have to be built here (basic constraints, path length, key usage,
//! name constraints), which is not done (docs/divergences.md).

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer, TrustAnchor, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error};
use x509_cert::der::asn1::BitString;
use x509_cert::der::{Decode, Encode, Header, Reader, SliceReader};
use x509_cert::spki::AlgorithmIdentifierOwned;

/// A certificate that is version 1 and nothing more: one that claims version 1 and carries extensions or unique
/// identifiers is not one.
pub(crate) struct Version1<'a> {
    der: &'a [u8],
    cert: x509_cert::Certificate,
}

impl<'a> Version1<'a> {
    pub(crate) fn parse(der: &'a CertificateDer<'_>) -> Option<Version1<'a>> {
        // The version is looked at before anything is decoded: every certificate of a handshake passes here.
        if !starts_without_a_version(der) {
            return None;
        }
        let cert = x509_cert::Certificate::from_der(der).ok()?;
        let tbs = &cert.tbs_certificate;
        let plain = tbs.version == x509_cert::Version::V1
            && tbs.extensions.is_none()
            && tbs.issuer_unique_id.is_none()
            && tbs.subject_unique_id.is_none()
            && tbs.signature == cert.signature_algorithm;
        plain.then_some(Version1 {
            der: der.as_ref(),
            cert,
        })
    }

    pub(crate) fn der(&self) -> &'a [u8] {
        self.der
    }

    /// Whether `anchor`'s subject is this certificate's issuer and its key made this certificate's signature. Which
    /// certificates are anchors that may issue is [`crate::trust_anchors`]'s to say.
    pub(crate) fn signed_by(
        &self,
        anchor: &TrustAnchor<'_>,
        algorithms: &WebPkiSupportedAlgorithms,
    ) -> bool {
        // A `TrustAnchor` holds the contents of the subject's and of the key's `SEQUENCE`.
        if contents(&self.cert.tbs_certificate.issuer).as_deref() != Some(anchor.subject.as_ref()) {
            return false;
        }
        let Some((key_algorithm, key)) = key_of(&anchor.subject_public_key_info) else {
            return false;
        };
        let (Some(tbs), Some(signature), Some(signature_algorithm)) = (
            signed_part(self.der),
            self.cert.signature.as_bytes(),
            contents(&self.cert.signature_algorithm),
        ) else {
            return false;
        };
        algorithms.all.iter().any(|algorithm| {
            algorithm.signature_alg_id().as_ref() == signature_algorithm.as_slice()
                && algorithm.public_key_alg_id().as_ref() == key_algorithm.as_slice()
                && algorithm
                    .verify_signature(key.raw_bytes(), tbs, signature)
                    .is_ok()
        })
    }

    pub(crate) fn validity(&self, now: UnixTime) -> Result<(), Error> {
        let validity = &self.cert.tbs_certificate.validity;
        let at = |t: &x509_cert::time::Time| UnixTime::since_unix_epoch(t.to_unix_duration());
        let (not_before, not_after) = (at(&validity.not_before), at(&validity.not_after));
        let error = if now.as_secs() < not_before.as_secs() {
            CertificateError::NotValidYetContext {
                time: now,
                not_before,
            }
        } else if now.as_secs() > not_after.as_secs() {
            CertificateError::ExpiredContext {
                time: now,
                not_after,
            }
        } else {
            return Ok(());
        };
        Err(Error::InvalidCertificate(error))
    }
}

/// Whether the `TBSCertificate` starts with its serial number: a version 1 certificate leaves the version, tagged
/// `[0]`, out.
fn starts_without_a_version(der: &[u8]) -> bool {
    let first = || {
        let mut reader = SliceReader::new(der).ok()?;
        Header::decode(&mut reader).ok()?;
        Header::decode(&mut reader).ok()?;
        reader.peek_byte()
    };
    first() == Some(0x02)
}

/// The bytes of a certificate its signature covers: the `TBSCertificate` as the file encodes it.
fn signed_part(der: &[u8]) -> Option<&[u8]> {
    let mut reader = SliceReader::new(der).ok()?;
    Header::decode(&mut reader).ok()?;
    reader.tlv_bytes().ok()
}

/// The algorithm, as rustls names it, and the key of the contents of a `SubjectPublicKeyInfo`.
fn key_of(spki: &[u8]) -> Option<(Vec<u8>, BitString)> {
    let mut reader = SliceReader::new(spki).ok()?;
    let algorithm = AlgorithmIdentifierOwned::decode(&mut reader).ok()?;
    let key = BitString::decode(&mut reader).ok()?;
    Some((contents(&algorithm)?, key))
}

/// What is inside a value's `SEQUENCE`, the form rustls names algorithms and trust anchors hold names in.
fn contents(value: &impl Encode) -> Option<Vec<u8>> {
    let der = value.to_der().ok()?;
    let mut reader = SliceReader::new(&der).ok()?;
    let header = Header::decode(&mut reader).ok()?;
    Some(reader.read_slice(header.length).ok()?.to_vec())
}

/// `rustls::crypto::verify_tls12_signature`, also for a version 1 certificate.
pub(crate) fn verify_tls12_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    algorithms: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, Error> {
    let Some(v1) = Version1::parse(cert) else {
        return rustls::crypto::verify_tls12_signature(message, cert, dss, algorithms);
    };
    let spki = &v1.cert.tbs_certificate.subject_public_key_info;
    let (Some(key), Some(key_algorithm)) = (
        spki.subject_public_key.as_bytes(),
        contents(&spki.algorithm),
    ) else {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    };
    let verified = algorithms
        .mapping
        .iter()
        .filter(|(scheme, _)| *scheme == dss.scheme)
        .flat_map(|(_, candidates)| candidates.iter())
        .filter(|algorithm| algorithm.public_key_alg_id().as_ref() == key_algorithm.as_slice())
        .any(|algorithm| {
            algorithm
                .verify_signature(key, message, dss.signature())
                .is_ok()
        });
    if verified {
        Ok(HandshakeSignatureValid::assertion())
    } else {
        Err(Error::InvalidCertificate(CertificateError::BadSignature))
    }
}

/// `rustls::crypto::verify_tls13_signature`, also for a version 1 certificate.
pub(crate) fn verify_tls13_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    algorithms: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, Error> {
    let Some(v1) = Version1::parse(cert) else {
        return rustls::crypto::verify_tls13_signature(message, cert, dss, algorithms);
    };
    let Ok(key) = v1.cert.tbs_certificate.subject_public_key_info.to_der() else {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    };
    rustls::crypto::verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(key),
        dss,
        algorithms,
    )
}

#[cfg(test)]
pub(crate) mod tests;
