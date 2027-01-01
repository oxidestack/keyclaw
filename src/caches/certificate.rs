//! The certificate the nodes of a cluster share (`JGroupsCertificate`): the `crt_jgroups` value of `SERVER_CONFIG`,
//! and how one is made (`Utils.generateSelfSignedCertificate`). The value holds the cluster's private key: nothing here
//! can be formatted for a log, and no error says anything of what it was given.

use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jgroups::transport::tcp::tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use x509_cert::der::asn1::{Any, BitString, GeneralizedTime, Null, ObjectIdentifier, UtcTime};
use x509_cert::der::{DateTime, Decode, Encode};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};

use crate::crypto::{RsaKey, b64, b64_decode};

/// `sha256WithRSAEncryption`.
const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

const KEY_BITS: usize = 2048;

/// BouncyCastle's start of a generated certificate: this long before it is made.
const BACKDATED: Duration = Duration::from_secs(100);

const NOT_READABLE: &str = "SERVER_CONFIG 'crt_jgroups' does not hold a JGroups certificate";

/// The stored JSON's members, in Keycloak's order.
const MEMBERS: [&str; 5] = ["prvKey", "pubKey", "crt", "alias", "generatedMillis"];

/// The stored JSON. Deliberately neither `Debug` nor `Display`.
struct Stored {
    private_key: String,
    public_key: String,
    certificate: String,
    alias: String,
    generated_millis: i64,
}

impl Stored {
    /// An object with the five members, each of its type, and no other. No error quotes the value: it holds a key,
    /// which serde_json's own message of a wrong type would repeat.
    fn parse(value: &str) -> Result<Stored, String> {
        let mut object = match serde_json::from_str::<serde_json::Value>(value) {
            Ok(serde_json::Value::Object(object)) => object,
            Ok(_) => return Err(NOT_READABLE.to_owned()),
            Err(e) => {
                return Err(format!(
                    "{NOT_READABLE} (line {}, column {})",
                    e.line(),
                    e.column()
                ));
            }
        };
        if !object.keys().all(|key| MEMBERS.contains(&key.as_str())) {
            return Err(format!("{NOT_READABLE}: it has an unrecognized member"));
        }
        let mut text = |member: &str| match object.remove(member) {
            Some(serde_json::Value::String(text)) => Ok(text),
            _ => Err(format!("{NOT_READABLE}: '{member}'")),
        };
        let (private_key, public_key, certificate, alias) = (
            text("prvKey")?,
            text("pubKey")?,
            text("crt")?,
            text("alias")?,
        );
        let generated_millis = object
            .get("generatedMillis")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| format!("{NOT_READABLE}: 'generatedMillis'"))?;
        Ok(Stored {
            private_key,
            public_key,
            certificate,
            alias,
            generated_millis,
        })
    }

    /// Jackson's compact form, its members in Keycloak's order.
    fn write(&self) -> String {
        let text = |value: &str| serde_json::Value::from(value).to_string();
        format!(
            "{{\"prvKey\":{},\"pubKey\":{},\"crt\":{},\"alias\":{},\"generatedMillis\":{}}}",
            text(&self.private_key),
            text(&self.public_key),
            text(&self.certificate),
            text(&self.alias),
            self.generated_millis
        )
    }
}

/// A stored certificate, read. Deliberately neither `Debug` nor `Display`.
pub(super) struct Material {
    /// What tells one certificate from the next.
    pub alias: String,
    pub generated: SystemTime,
    pub not_after: SystemTime,
    pub certificate: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

/// The base64 inside PEM armour, if there is any: Keycloak stores none and reads either.
fn der(pem: &str) -> Option<Vec<u8>> {
    if !pem.starts_with("-----") && !pem.contains(char::is_whitespace) {
        return b64_decode(pem);
    }
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
        .collect();
    b64_decode(&body)
}

/// Reads the value of the row. Whether the key fits the certificate is seen where the two are put to use.
pub(super) fn read(value: &str) -> Result<Material, String> {
    let stored = Stored::parse(value)?;
    let certificate = der(&stored.certificate).ok_or_else(|| format!("{NOT_READABLE}: 'crt'"))?;
    let not_after = Certificate::from_der(&certificate)
        .map_err(|_| format!("{NOT_READABLE}: 'crt'"))?
        .tbs_certificate
        .validity
        .not_after
        .to_system_time();
    let key = der(&stored.private_key)
        .and_then(|key| PrivateKeyDer::try_from(key).ok())
        .ok_or_else(|| format!("{NOT_READABLE}: 'prvKey'"))?;
    let generated = Duration::from_millis(u64::try_from(stored.generated_millis).unwrap_or(0));
    Ok(Material {
        alias: stored.alias,
        generated: UNIX_EPOCH + generated,
        not_after,
        certificate: CertificateDer::from(certificate),
        key,
    })
}

/// A new certificate that holds for `validity`, as the value of the row: RSA 2048, X.509 version 1, `CN=jgroups`, its
/// serial number the time in milliseconds.
pub(super) fn generate(validity: Duration) -> Result<String, String> {
    let key = RsaKey::generate(KEY_BITS)?;
    let now = SystemTime::now();
    let millis = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is before 1970")?
        .as_millis();
    let millis = u64::try_from(millis).map_err(|_| "the clock is out of range")?;
    let end = now
        .checked_add(validity)
        .ok_or("the certificate's validity is out of range")?;
    let certificate = certificate(&key, millis, now - BACKDATED, end)?;
    let stored = Stored {
        private_key: key.stored_private_key(),
        public_key: b64(&key.spki_der()),
        certificate: b64(&certificate),
        alias: crate::crypto::secure_uuid(),
        generated_millis: i64::try_from(millis).map_err(|_| "the clock is out of range")?,
    };
    Ok(stored.write())
}

/// `CertificateUtils.generateV1SelfSignedCertificate`: subject and issuer `CN=jgroups`, no extensions, signed with its
/// own key.
fn certificate(
    key: &RsaKey,
    serial: u64,
    not_before: SystemTime,
    not_after: SystemTime,
) -> Result<Vec<u8>, String> {
    let failed = |e: x509_cert::der::Error| format!("cannot make the cluster's certificate: {e}");
    let algorithm = AlgorithmIdentifierOwned {
        oid: SHA256_WITH_RSA,
        parameters: Some(Any::from(Null)),
    };
    let name = Name::from_str("CN=jgroups").map_err(failed)?;
    let tbs = TbsCertificate {
        version: Version::V1,
        serial_number: SerialNumber::new(&serial.to_be_bytes()).map_err(failed)?,
        signature: algorithm.clone(),
        issuer: name.clone(),
        validity: Validity {
            not_before: time(not_before).map_err(failed)?,
            not_after: time(not_after).map_err(failed)?,
        },
        subject: name,
        subject_public_key_info: SubjectPublicKeyInfoOwned::from_der(&key.spki_der())
            .map_err(failed)?,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let signature = key.sign_sha256(&tbs.to_der().map_err(failed)?);
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(&signature).map_err(failed)?,
    }
    .to_der()
    .map_err(failed)
}

/// RFC 5280's time: `UTCTime` through 2049, `GeneralizedTime` from 2050; whole seconds.
fn time(at: SystemTime) -> Result<Time, x509_cert::der::Error> {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let date = DateTime::from_unix_duration(Duration::from_secs(since.as_secs()))?;
    Ok(if date.year() < 2050 {
        Time::UtcTime(UtcTime::from_date_time(date)?)
    } else {
        Time::GeneralTime(GeneralizedTime::from_date_time(date))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_secs(86_400);

    /// The shape the oracle writes: the members and their order, a version 1 certificate for `CN=jgroups` that signs
    /// itself, the key in PKCS #1.
    #[test]
    fn a_generated_certificate_has_keycloaks_shape() {
        let value = generate(DAY * 60).unwrap();
        let members: Vec<usize> = ["prvKey", "pubKey", "crt", "alias", "generatedMillis"]
            .iter()
            .map(|m| value.find(&format!("\"{m}\":")).unwrap())
            .collect();
        assert!(members.is_sorted());

        let material = read(&value).unwrap();
        let certificate = Certificate::from_der(&material.certificate).unwrap();
        let tbs = &certificate.tbs_certificate;
        assert_eq!(tbs.version, Version::V1);
        assert_eq!(tbs.subject.to_string(), "CN=jgroups");
        assert_eq!(tbs.issuer, tbs.subject);
        assert!(tbs.extensions.is_none());
        assert_eq!(certificate.signature_algorithm.oid, SHA256_WITH_RSA);
        let validity = material
            .not_after
            .duration_since(tbs.validity.not_before.to_system_time())
            .unwrap();
        assert!((DAY * 60..DAY * 60 + Duration::from_secs(102)).contains(&validity));
        assert!(matches!(material.key, PrivateKeyDer::Pkcs1(_)));
        // The signature is the certificate's own key's.
        let key = RsaKey::from_stored(&b64(material.key.secret_der())).unwrap();
        assert_eq!(
            certificate.signature.raw_bytes(),
            key.sign_sha256(&tbs.to_der().unwrap())
        );
        // jgroups takes the two together, and would refuse a key that does not fit.
        jgroups::transport::tcp::tls::TlsConfig::pinned(
            material.certificate.clone(),
            material.key.clone_key(),
            vec![material.certificate.clone()],
        )
        .unwrap();
    }

    /// No error repeats what the row holds.
    #[test]
    fn an_unreadable_row_is_refused_without_its_content() {
        let good = generate(DAY).unwrap();
        let secret = "SECRETSECRET";
        for bad in [
            format!("garbage {secret}"),
            "{}".to_owned(),
            format!("\"{secret}\""),
            format!("{{\"prvKey\":1,\"{secret}\":2}}"),
            good.replace(
                "\"generatedMillis\":",
                &format!("\"generatedMillis\":\"{secret}\",\"x\":"),
            ),
            good.replace("\"crt\":\"", &format!("\"crt\":\"{secret}")),
            good.replace("\"prvKey\":\"", &format!("\"prvKey\":\"{secret}")),
        ] {
            let error = read(&bad).err().expect("refused");
            assert!(
                !error.contains("SECRET") && !error.contains("MII"),
                "{error}"
            );
        }
        assert!(read(&good).is_ok());
    }

    #[test]
    fn pem_armour_is_read_too() {
        assert_eq!(
            der("AAAA"),
            der("-----BEGIN X-----\nAA\r\nAA\n-----END X-----\n")
        );
    }

    #[test]
    fn times_follow_rfc_5280() {
        let at = |secs| time(UNIX_EPOCH + Duration::from_secs(secs)).unwrap();
        assert!(matches!(at(1_800_000_000), Time::UtcTime(_)));
        assert!(matches!(at(2_600_000_000), Time::GeneralTime(_)));
    }
}
