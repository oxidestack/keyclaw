//! X.509 version 1 certificates, which the JDK reads and rustls-webpki refuses as anything but a trust anchor. What
//! `openssl x509 -req` writes before OpenSSL 3.2 when no extension is given.
//!
//! A version 1 certificate has no extensions, so what there is to check in one is its signature, its validity (the
//! caller's) and its names. Signatures are checked with the crypto provider's own algorithms. A version 1 server
//! certificate is trusted only when a trust anchor signed it itself: through an intermediate CA the path would have to
//! be built here (basic constraints, path length, key usage, name constraints), which this does not do
//! (docs/divergences.md). A version 1 certificate never issues anything unless it is a trust anchor.

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use rustls::{CertificateError, DigitallySignedStruct, Error};
use x509_cert::der::oid::db::rfc4519::CN;
use x509_cert::der::{Decode, Encode, Header, Reader, SliceReader};

/// A certificate that is version 1 and nothing more: one that claims version 1 and carries extensions or unique
/// identifiers is not one.
pub(super) struct Version1<'a> {
    der: &'a [u8],
    cert: x509_cert::Certificate,
}

impl<'a> Version1<'a> {
    pub(super) fn parse(der: &'a CertificateDer<'_>) -> Option<Version1<'a>> {
        let cert = x509_cert::Certificate::from_der(der.as_ref()).ok()?;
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

    /// Whether `issuer`'s subject is this certificate's issuer.
    pub(super) fn names(&self, issuer: &CertificateDer<'_>) -> bool {
        x509_cert::Certificate::from_der(issuer.as_ref())
            .is_ok_and(|issuer| issuer.tbs_certificate.subject == self.cert.tbs_certificate.issuer)
    }

    /// Whether `issuer`'s subject is this certificate's issuer and its key made this certificate's signature.
    pub(super) fn issued_by(
        &self,
        issuer: &CertificateDer<'_>,
        algorithms: &WebPkiSupportedAlgorithms,
    ) -> bool {
        let Ok(issuer) = x509_cert::Certificate::from_der(issuer.as_ref()) else {
            return false;
        };
        let issuer = issuer.tbs_certificate;
        if issuer.subject != self.cert.tbs_certificate.issuer {
            return false;
        }
        let (Some(tbs), Some(signature), Some(signature_algorithm), Some(key_algorithm), Some(key)) = (
            signed_part(self.der),
            self.cert.signature.as_bytes(),
            contents(&self.cert.signature_algorithm),
            contents(&issuer.subject_public_key_info.algorithm),
            issuer.subject_public_key_info.subject_public_key.as_bytes(),
        ) else {
            return false;
        };
        algorithms.all.iter().any(|algorithm| {
            algorithm.signature_alg_id().as_ref() == signature_algorithm.as_slice()
                && algorithm.public_key_alg_id().as_ref() == key_algorithm.as_slice()
                && algorithm.verify_signature(key, tbs, signature).is_ok()
        })
    }

    /// Whether the most specific common name of the subject is `host`, as `PGjdbcHostnameVerifier` matches one: the
    /// names of a certificate without subject alternative names. `*.` stands for one label.
    pub(super) fn common_name_matches(&self, host: &str) -> bool {
        let name = self
            .cert
            .tbs_certificate
            .subject
            .0
            .iter()
            .flat_map(|rdn| rdn.0.iter())
            .filter(|attribute| attribute.oid == CN)
            .last()
            .and_then(|attribute| std::str::from_utf8(attribute.value.value()).ok());
        name.is_some_and(|pattern| name_matches(host, pattern))
    }

    fn public_key(&self) -> Option<Vec<u8>> {
        self.cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .ok()
    }
}

/// `PGjdbcHostnameVerifier.verifyHostName`.
fn name_matches(host: &str, pattern: &str) -> bool {
    let Some(suffix) = pattern.strip_prefix('*') else {
        return !pattern.contains('*') && host.eq_ignore_ascii_case(pattern);
    };
    if suffix.contains('*') || !suffix.contains('.') {
        return false;
    }
    let Some(at) = host.len().checked_sub(suffix.len()) else {
        return false;
    };
    host.as_bytes()[at..].eq_ignore_ascii_case(suffix.as_bytes())
        && !host.as_bytes()[..at].contains(&b'.')
}

/// The bytes of a certificate its signature covers: the `TBSCertificate` as the file encodes it.
fn signed_part(der: &[u8]) -> Option<&[u8]> {
    let mut reader = SliceReader::new(der).ok()?;
    Header::decode(&mut reader).ok()?;
    reader.tlv_bytes().ok()
}

/// What is inside an `AlgorithmIdentifier`'s SEQUENCE, the form rustls names algorithms in.
fn contents(algorithm: &x509_cert::spki::AlgorithmIdentifierOwned) -> Option<Vec<u8>> {
    let der = algorithm.to_der().ok()?;
    let mut reader = SliceReader::new(&der).ok()?;
    let header = Header::decode(&mut reader).ok()?;
    Some(reader.read_slice(header.length).ok()?.to_vec())
}

/// The TLS 1.2 handshake signature of a version 1 server certificate.
pub(super) fn verify_tls12_signature(
    cert: &Version1<'_>,
    message: &[u8],
    dss: &DigitallySignedStruct,
    algorithms: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, Error> {
    let key = cert
        .cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes();
    let key_algorithm = contents(&cert.cert.tbs_certificate.subject_public_key_info.algorithm);
    let (Some(key), Some(key_algorithm)) = (key, key_algorithm) else {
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

/// The TLS 1.3 handshake signature of a version 1 server certificate.
pub(super) fn verify_tls13_signature(
    cert: &Version1<'_>,
    message: &[u8],
    dss: &DigitallySignedStruct,
    algorithms: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, Error> {
    let Some(key) = cert.public_key() else {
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
mod tests {
    use super::name_matches;

    #[test]
    fn common_names_match_as_pgjdbc_matches_them() {
        for (host, pattern, matches) in [
            ("db.example.com", "db.example.com", true),
            ("DB.example.com", "db.Example.com", true),
            ("db.example.com", "*.example.com", true),
            ("a.db.example.com", "*.example.com", false),
            ("example.com", "*.example.com", false),
            ("db", "*", false),
            ("db.example.com", "db.*.com", false),
            ("db.example.com", "d*.example.com", false),
            ("other.invalid", "db.example.com", false),
        ] {
            assert_eq!(name_matches(host, pattern), matches, "{host} {pattern}");
        }
    }
}
