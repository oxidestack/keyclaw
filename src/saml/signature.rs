//! The SP's signature on its request, as `SamlService.BindingProtocol.handleSamlRequest` checks it for a client that
//! requires one (`SamlClient.requiresClientSignature`, `saml.client.signature`):
//!
//! - the redirect binding: `SamlProtocolUtils.verifyRedirectSignature` over the query as received (`SAMLRequest`,
//!   `RelayState` when present, `SigAlg`), `RedirectBindingSignatureUtil.validateRedirectBindingSignature`: the key
//!   the request's `MessageSigningKeyId` extension names when the locator has it, else every key; each of those
//!   parameters is present once, and the message and relay state that are processed are the signed ones (Keycloak
//!   26.8.4);
//! - the POST binding: `SamlProtocolUtils.verifyDocumentSignature`, `SAML2Signature.validate` and
//!   `XMLSignatureUtil.validate`: every `ds:Signature` of the document validates (its `SignedInfo` canonicalized and
//!   verified, each `Reference` dereferenced by `ID`, transformed and digested) and the document element is among the
//!   signed nodes, or else every assertion is. `validateSingleNode` tries the key the signature's `KeyInfo` names
//!   (`KeyName`, the first `X509Certificate`, a `KeyValue`) when the locator has it, and only it; else every key.
//!
//! The keys come from `createKeyLocatorForClient` ([`client_locator`]): the client's metadata descriptor
//! (`saml.useMetadataDescriptorUrl` with a `saml.metadataDescriptorUrl`; [`super::metadata_keys`]) or its
//! `saml.signing.certificate` (a `HardcodedKeyLocator`; `PemUtils.decodeCertificate` and `checkValidity`). Keys are
//! RSA, EC (P-256, P-384) and DSA. Every failure is the same `VerificationException` upstream, so the answer here is a
//! plain `Result<(), String>` whose message only explains.
//!
//! Canonicalization is bergshamra-c14n over the `uppsala` DOM. Not ported: XPath and XSLT transforms, references
//! outside the document, a `KeyValue` that is not an RSA, DSA or EC key.

use std::ops::Range;

use bergshamra_c14n::C14nMode;
use bergshamra_xml::NodeSet;
use bergshamra_xml::uppsala::{self, Document, NodeId, NodeKind};

use super::metadata_keys::{self, Use};
use super::url_decode;
use super::xml::{ASSERTION_NS, PROTOCOL_NS};
use crate::realm::model::Client;

const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const DSIG11_NS: &str = "http://www.w3.org/2009/xmldsig11#";
const EXC_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
/// `KeycloakKeySamlExtensionGenerator.NS_URI`.
const KCKEY_NS: &str = "urn:keycloak:ext:key:1.0";

/// A verification key.
#[derive(Clone)]
pub enum PublicKey {
    Rsa(rsa::PublicKey),
    /// An EC key: its curve's named OID and the uncompressed point.
    Ec(&'static str, Vec<u8>),
    Dsa(Box<dsa::VerifyingKey>),
}

/// An X.509 certificate's public key and validity.
#[derive(Clone)]
pub struct Certificate {
    pub key: PublicKey,
    /// The `SubjectPublicKeyInfo` DER (`Key.getEncoded()`).
    pub encoded: Vec<u8>,
    der: Vec<u8>,
    not_before: std::time::Duration,
    not_after: std::time::Duration,
}

impl Certificate {
    /// `PemUtils.decodeCertificate`: the PEM armour removed, base64; `Err` for anything the certificate factory or the
    /// key factory refuses.
    pub fn from_base64(pem: &str) -> Result<Self, String> {
        use x509_cert::der::{Decode, Encode};
        let body: String = pem
            .replace("-----BEGIN CERTIFICATE-----", "")
            .replace("-----END CERTIFICATE-----", "")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = crate::crypto::b64_decode(&body).ok_or("Could not decode cert")?;
        let cert = x509_cert::Certificate::from_der(&der).map_err(|_| "Could not decode cert")?;
        let validity = &cert.tbs_certificate.validity;
        let spki = &cert.tbs_certificate.subject_public_key_info;
        let encoded = spki.to_der().map_err(|e| e.to_string())?;
        let oid = spki.algorithm.oid.to_string();
        let key = match oid.as_str() {
            "1.2.840.113549.1.1.1" => crate::crypto::rsa_public_from_spki(&encoded)
                .map(PublicKey::Rsa)
                .ok_or("the RSA public key could not be decoded")?,
            "1.2.840.10045.2.1" => {
                let curve = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok())
                    .map(|o| o.to_string());
                let curve = match curve.as_deref() {
                    Some("1.2.840.10045.3.1.7") => "P-256",
                    Some("1.3.132.0.34") => "P-384",
                    _ => return Err("unsupported EC curve".into()),
                };
                PublicKey::Ec(curve, spki.subject_public_key.raw_bytes().to_vec())
            }
            "1.2.840.10040.4.1" => {
                use dsa::pkcs8::DecodePublicKey;
                dsa::VerifyingKey::from_public_key_der(&encoded)
                    .map(|k| PublicKey::Dsa(Box::new(k)))
                    .map_err(|e| e.to_string())?
            }
            other => return Err(format!("unsupported key algorithm {other}")),
        };
        Ok(Certificate {
            key,
            encoded,
            not_before: validity.not_before.to_unix_duration(),
            not_after: validity.not_after.to_unix_duration(),
            der,
        })
    }

    /// `X509Certificate.checkValidity(new Date(now_millis))`.
    pub fn valid_at(&self, now_millis: i64) -> bool {
        let now = std::time::Duration::from_millis(u64::try_from(now_millis).unwrap_or(0));
        now >= self.not_before && now <= self.not_after
    }

    /// `getSubjectDN().getName()` (RDNs joined by `,`), for log lines.
    pub fn subject_name(&self) -> String {
        crate::realm::saml_metadata::subject_dn(&self.der)
            .map(|dn| dn.replace(", ", ","))
            .unwrap_or_default()
    }

    /// `getSubjectX500Principal().getName()`: `X500Name.getRFC2253Name`, the RDNs last first joined by `,`, each
    /// `AVA.toRFC2253String`: a keyword for the RFC 2253 ones (CN, C, L, ST, O, OU, STREET, DC, UID), else the dotted
    /// OID; the value as `#` and the hex of its DER when the type is OID-named or not a string type, else the string
    /// with `,+<>;"\#=` escaped, a leading or trailing space escaped.
    pub fn subject_rfc2253(&self) -> String {
        use x509_cert::der::{Decode, Encode, Tagged};
        let Ok(cert) = x509_cert::Certificate::from_der(&self.der) else {
            return String::new();
        };
        let mut rdns: Vec<String> = cert
            .tbs_certificate
            .subject
            .0
            .iter()
            .map(|rdn| {
                rdn.0
                    .iter()
                    .map(|ava| {
                        let oid = ava.oid.to_string();
                        let keyword = match oid.as_str() {
                            "2.5.4.3" => Some("CN"),
                            "2.5.4.6" => Some("C"),
                            "2.5.4.7" => Some("L"),
                            "2.5.4.8" => Some("ST"),
                            "2.5.4.10" => Some("O"),
                            "2.5.4.11" => Some("OU"),
                            "2.5.4.9" => Some("STREET"),
                            "0.9.2342.19200300.100.1.25" => Some("DC"),
                            "0.9.2342.19200300.100.1.1" => Some("UID"),
                            _ => None,
                        };
                        // PrintableString, T61String, IA5String, GeneralString, BMPString, UTF8String.
                        let is_string = matches!(
                            ava.value.tag().octet(),
                            0x13 | 0x14 | 0x16 | 0x1b | 0x1e | 0x0c
                        );
                        match keyword {
                            Some(k) if is_string => {
                                let value = String::from_utf8_lossy(ava.value.value());
                                format!("{k}={}", escape_rfc2253(&value))
                            }
                            _ => {
                                let der = ava.value.to_der().unwrap_or_default();
                                let hex: String = der.iter().map(|b| format!("{b:02x}")).collect();
                                format!("{}=#{hex}", keyword.unwrap_or(&oid))
                            }
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("+")
            })
            .collect();
        rdns.reverse();
        rdns.join(",")
    }
}

/// `AVA.toRFC2253String`'s escaping of a string value.
fn escape_rfc2253(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            // `#` and `=` too, wherever they stand (recorded from the oracle).
            ',' | '+' | '<' | '>' | ';' | '"' | '\\' | '#' | '=' => {
                out.push('\\');
                out.push(c);
            }
            '\u{0}' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    let chars: Vec<char> = out.chars().collect();
    let blank = |c: &char| *c == ' ' || *c == '\r';
    let lead = chars.iter().position(|c| !blank(c)).unwrap_or(chars.len());
    let trail = chars.iter().rposition(|c| !blank(c));
    let mut escaped = String::new();
    for (i, c) in chars.iter().enumerate() {
        if i < lead || trail.is_none_or(|t| i > t) {
            escaped.push('\\');
        }
        escaped.push(*c);
    }
    escaped
}

/// `SamlProtocolUtils.getPublicKey(samlClient.getClientSigningCertificate())`.
pub fn client_key(client: &Client) -> Result<PublicKey, String> {
    let Some(pem) = client.attribute("saml.signing.certificate") else {
        return Err("Client does not have a public key.".into());
    };
    certificate_key(pem, crate::clock::current_time_millis())
}

/// `PemUtils.decodeCertificate` (the PEM armour removed, base64) and `X509Certificate.checkValidity` at `now_millis`.
pub(crate) fn certificate_key(pem: &str, now_millis: i64) -> Result<PublicKey, String> {
    let certificate = Certificate::from_base64(pem)?;
    if !certificate.valid_at(now_millis) {
        return Err("Certificate is not valid.".into());
    }
    Ok(certificate.key)
}

/// A `KeyLocator` for a client's signature keys.
pub enum Locator {
    /// `HardcodedKeyLocator` of one key: every lookup answers it.
    Hardcoded(PublicKey),
    /// `SamlMetadataKeyLocator` over the public key storage.
    Metadata {
        model: String,
        url: String,
        for_idp: bool,
    },
    /// `HardcodedKeyLocator(Collection<Key>)`: the keys by their `SubjectPublicKeyInfo` DER (duplicates dropped), no
    /// names; one key answers every lookup, several only a lookup by an equal key (a SAML identity
    /// provider's `signingCertificate` list).
    Keys(Vec<(PublicKey, Vec<u8>)>),
}

/// `createKeyLocatorForClient(session, client, KeyUse.SIG)`.
pub fn client_locator(realm_id: &str, client: &Client) -> Result<Locator, String> {
    let url = client
        .attribute("saml.metadataDescriptorUrl")
        .filter(|u| !u.trim().is_empty());
    let use_url = client
        .attribute("saml.useMetadataDescriptorUrl")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if let (Some(url), true) = (url, use_url) {
        return Ok(Locator::Metadata {
            model: metadata_keys::model_key(realm_id, &client.client_id),
            url: url.to_owned(),
            for_idp: false,
        });
    }
    client_key(client).map(Locator::Hardcoded)
}

/// `SAMLEndpoint.getIDPKeyLocator` of a provider without a metadata descriptor: the certificates of its comma-separated
/// `signingCertificate`, whitespace removed. One that is not valid now is left out (`checkValidity`, "Ignoring invalid
/// certificate", the JDK's text of the certificate); one that cannot be read is the `RuntimeException` (`Err`).
pub fn certificates_locator(
    certificates: Option<&str>,
    now_millis: i64,
) -> Result<Locator, String> {
    let mut keys: Vec<(PublicKey, Vec<u8>)> = Vec::new();
    for pem in certificates
        .filter(|c| !c.is_empty())
        .map(|c| c.split(',').collect::<Vec<_>>())
        .unwrap_or_default()
    {
        let compact: String = pem.chars().filter(|c| !c.is_whitespace()).collect();
        let certificate = Certificate::from_base64(&compact)
            .map_err(|e| format!("org.keycloak.saml.common.exceptions.ProcessingException: {e}"))?;
        if !certificate.valid_at(now_millis) {
            // `SAMLEndpoint`'s `logger.warnf("Ignoring invalid certificate: %s", cert)`.
            crate::logging::request_record(
                crate::logging::Level::Warn,
                "org.keycloak.broker.saml.SAMLEndpoint",
                &format!(
                    "Ignoring invalid certificate: {}",
                    super::certificate_text::jdk_text(&certificate.der)
                ),
            );
            continue;
        }
        if !keys
            .iter()
            .any(|(_, encoded)| *encoded == certificate.encoded)
        {
            keys.push((certificate.key, certificate.encoded));
        }
    }
    Ok(Locator::Keys(keys))
}

/// A failure the locator cannot answer: the `RuntimeException` of a key load that failed.
pub type LoadError = String;

impl Locator {
    fn first(
        model: &str,
        url: &str,
        for_idp: bool,
        predicate: &dyn Fn(&metadata_keys::MetadataKey) -> bool,
    ) -> Result<Option<PublicKey>, LoadError> {
        let loader = || metadata_keys::load(url, for_idp);
        Ok(metadata_keys::first_key(model, predicate, &loader)?.map(|k| k.key().clone()))
    }

    /// `getKey(String kid)`.
    pub fn by_kid(&self, kid: Option<&str>) -> Result<Option<PublicKey>, LoadError> {
        match self {
            Locator::Hardcoded(key) => Ok(Some(key.clone())),
            Locator::Keys(keys) => Ok(match keys.as_slice() {
                [(key, _)] => Some(key.clone()),
                _ => None,
            }),
            Locator::Metadata {
                model,
                url,
                for_idp,
            } => {
                let Some(kid) = kid else { return Ok(None) };
                let now = crate::clock::current_time_millis();
                Self::first(model, url, *for_idp, &|k| {
                    k.kid == kid && k.usable(Use::Sig, now)
                })
            }
        }
    }

    /// `getKey(Key key)`, the key as its `SubjectPublicKeyInfo` DER.
    pub fn by_key(&self, encoded: &[u8]) -> Result<Option<PublicKey>, LoadError> {
        match self {
            Locator::Hardcoded(key) => Ok(Some(key.clone())),
            Locator::Keys(keys) => Ok(match keys.as_slice() {
                [(key, _)] => Some(key.clone()),
                _ => keys
                    .iter()
                    .find(|(_, e)| e.as_slice() == encoded)
                    .map(|(k, _)| k.clone()),
            }),
            Locator::Metadata {
                model,
                url,
                for_idp,
            } => {
                let now = crate::clock::current_time_millis();
                Self::first(model, url, *for_idp, &|k| {
                    k.certificate.encoded == encoded && k.usable(Use::Sig, now)
                })
            }
        }
    }

    /// `iterator()`.
    pub fn all(&self) -> Result<Vec<PublicKey>, LoadError> {
        self.all_for(Use::Sig)
    }

    /// `iterator()` of the locator of `createKeyLocatorForClient(.., use)`: the metadata keys usable for `wanted`.
    pub fn all_for(&self, wanted: Use) -> Result<Vec<PublicKey>, LoadError> {
        match self {
            Locator::Hardcoded(key) => Ok(vec![key.clone()]),
            Locator::Keys(keys) => Ok(keys.iter().map(|(k, _)| k.clone()).collect()),
            Locator::Metadata {
                model,
                url,
                for_idp,
            } => {
                let loader = || metadata_keys::load(url, *for_idp);
                let now = crate::clock::current_time_millis();
                Ok(metadata_keys::keys(model, &loader)?
                    .into_iter()
                    .filter(|k| k.usable(wanted, now))
                    .map(|k| k.key().clone())
                    .collect())
            }
        }
    }
}

/// Why a signature does not verify.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// A `VerificationException`: the request is refused as an invalid signature.
    Invalid(String),
    /// The key load's `RuntimeException`, which escapes `handleSamlRequest`.
    Load(LoadError),
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Failure::Invalid(message)
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Failure::Invalid(message.to_owned())
    }
}

#[derive(Clone, Copy)]
enum Hash {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

fn digest(hash: Hash, data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    match hash {
        Hash::Sha1 => crate::crypto::sha1(data),
        Hash::Sha224 => sha2::Sha224::digest(data).to_vec(),
        Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
        Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
        Hash::Sha512 => sha2::Sha512::digest(data).to_vec(),
    }
}

/// How a signature value is checked.
#[derive(Clone, Copy)]
enum Scheme {
    Pkcs1(Hash),
    Pss(Hash),
    /// ECDSA; `der` for a Java `SHA*withECDSA` value, else XML DSig's `r || s`.
    Ecdsa(Hash, bool),
    /// DSA; `der` for a Java `SHA*withDSA` value, else XML DSig's `r || s`.
    Dsa(Hash, bool),
}

/// The XML signature methods (`SignatureMethod`) Santuario validates with an RSA, EC or DSA key. SHA-1 is not among
/// them: the JDK's secure validation policy (`jdk.xml.dsig.secureValidationPolicy`, `disallowAlg ...#rsa-sha1`,
/// `...#dsa-sha1` and `...#sha1`) refuses it, and the oracle answers an `rsa-sha1` or `dsa-sha1` POST request as an
/// invalid signature.
fn xml_scheme(uri: &str) -> Option<Scheme> {
    Some(match uri {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224" => Scheme::Pkcs1(Hash::Sha224),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => Scheme::Pkcs1(Hash::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => Scheme::Pkcs1(Hash::Sha384),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => Scheme::Pkcs1(Hash::Sha512),
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1" => Scheme::Pss(Hash::Sha256),
        "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1" => Scheme::Pss(Hash::Sha384),
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1" => Scheme::Pss(Hash::Sha512),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => Scheme::Ecdsa(Hash::Sha256, false),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => Scheme::Ecdsa(Hash::Sha384, false),
        "http://www.w3.org/2009/xmldsig11#dsa-sha256" => Scheme::Dsa(Hash::Sha256, false),
        _ => return None,
    })
}

/// `SignatureAlgorithm.getFromXmlMethod` for the redirect binding's `SigAlg`.
fn redirect_scheme(uri: &str) -> Option<Scheme> {
    Some(match uri {
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1" => Scheme::Pkcs1(Hash::Sha1),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => Scheme::Pkcs1(Hash::Sha256),
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1" => Scheme::Pss(Hash::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => Scheme::Pkcs1(Hash::Sha512),
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1" => Scheme::Pss(Hash::Sha512),
        "http://www.w3.org/2000/09/xmldsig#dsa-sha1" => Scheme::Dsa(Hash::Sha1, true),
        _ => return None,
    })
}

/// The DigestInfo prefix of a PKCS #1 v1.5 signature (RFC 8017 9.2, note 1).
fn pkcs1(hash: Hash) -> rsa::Pkcs1v15Sign {
    let (prefix, len): (&[u8], usize) = match hash {
        Hash::Sha1 => (
            &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            20,
        ),
        Hash::Sha224 => return rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha224>(),
        Hash::Sha256 => return rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
        Hash::Sha384 => return rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha384>(),
        Hash::Sha512 => return rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha512>(),
    };
    rsa::Pkcs1v15Sign {
        hash_len: Some(len),
        prefix: prefix.into(),
    }
}

/// A DSA signature value: DER `SEQUENCE { r, s }` (`der`), else `r || s` in two halves.
fn dsa_signature(value: &[u8], der: bool) -> Option<dsa::Signature> {
    if der {
        return dsa::Signature::try_from(value).ok();
    }
    if value.is_empty() || value.len() % 2 != 0 {
        return None;
    }
    let (r, s) = value.split_at(value.len() / 2);
    dsa::Signature::from_components(
        dsa::BoxedUint::from_be_slice_vartime(r),
        dsa::BoxedUint::from_be_slice_vartime(s),
    )
}

/// `Signature.initVerify` then `verify`: `None` when the key cannot verify the scheme (`InvalidKeyException`: another
/// key type), else whether the value verifies. A value the scheme cannot read is `Some(false)`.
fn verify_value(key: &PublicKey, scheme: Scheme, data: &[u8], signature: &[u8]) -> Option<bool> {
    Some(match (key, scheme) {
        (PublicKey::Rsa(k), Scheme::Pkcs1(h)) => {
            k.verify(pkcs1(h), &digest(h, data), signature).is_ok()
        }
        (PublicKey::Rsa(k), Scheme::Pss(h)) => {
            let digest = digest(h, data);
            match h {
                Hash::Sha256 => k.verify(rsa::Pss::<rsa::sha2::Sha256>::new(), &digest, signature),
                Hash::Sha384 => k.verify(rsa::Pss::<rsa::sha2::Sha384>::new(), &digest, signature),
                Hash::Sha512 => k.verify(rsa::Pss::<rsa::sha2::Sha512>::new(), &digest, signature),
                _ => return None,
            }
            .is_ok()
        }
        (PublicKey::Ec(curve, point), Scheme::Ecdsa(h, der)) => {
            use ring::signature as s;
            let alg: &dyn s::VerificationAlgorithm = match (*curve, h, der) {
                ("P-256", Hash::Sha256, false) => &s::ECDSA_P256_SHA256_FIXED,
                ("P-384", Hash::Sha384, false) => &s::ECDSA_P384_SHA384_FIXED,
                ("P-256", Hash::Sha256, true) => &s::ECDSA_P256_SHA256_ASN1,
                ("P-384", Hash::Sha384, true) => &s::ECDSA_P384_SHA384_ASN1,
                _ => return None,
            };
            s::UnparsedPublicKey::new(alg, point)
                .verify(data, signature)
                .is_ok()
        }
        (PublicKey::Dsa(k), Scheme::Dsa(h, der)) => {
            // The digest is cut to `q`'s length (FIPS 186-4 4.6); the JDK takes SHA-1 with a 2048/256 key too.
            use dsa::signature::hazmat::PrehashVerifier;
            dsa_signature(signature, der)
                .is_some_and(|sig| k.verify_prehash(&digest(h, data), &sig).is_ok())
        }
        _ => return None,
    })
}

/// `Base64.decode` (Keycloak's iharder copy): whitespace skipped, anything else outside the alphabet refused.
fn base64_lenient(text: &str) -> Option<Vec<u8>> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    crate::crypto::b64_decode(&compact)
}

/// `getMessageSigningKeyId`: the `MessageSigningKeyId` of the first Keycloak `KeyInfo` extension of the request.
fn message_signing_key_id(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let root = doc.root_element();
    let extensions = root.children().find(|c| {
        c.is_element()
            && c.tag_name().name() == "Extensions"
            && c.tag_name().namespace() == Some("urn:oasis:names:tc:SAML:2.0:protocol")
    })?;
    extensions
        .children()
        .filter(roxmltree::Node::is_element)
        .find_map(|e| {
            (e.tag_name().namespace() == Some(KCKEY_NS) && e.tag_name().name() == "KeyInfo")
                .then(|| e.attribute("MessageSigningKeyId").map(str::to_owned))
                .flatten()
        })
}

/// `SamlProtocolUtils.REDIRECT_SIGNATURE_PARAMETERS`: what the redirect binding's signature covers, and the signature.
const REDIRECT_SIGNATURE_PARAMETERS: [&str; 5] = [
    "SAMLRequest",
    "SAMLResponse",
    "RelayState",
    "SigAlg",
    "Signature",
];

/// `SamlProtocolUtils.rejectRepeatedRedirectParameters` of Keycloak 26.8.4: the parameter of the redirect binding that
/// a query holds more than once, from its decoded parameter names.
pub fn repeated_redirect_parameter(
    names: impl Iterator<Item = impl AsRef<str>>,
) -> Option<&'static str> {
    let mut seen = [false; REDIRECT_SIGNATURE_PARAMETERS.len()];
    for name in names {
        if let Some(i) = REDIRECT_SIGNATURE_PARAMETERS
            .iter()
            .position(|p| *p == name.as_ref())
            && std::mem::replace(&mut seen[i], true)
        {
            return Some(REDIRECT_SIGNATURE_PARAMETERS[i]);
        }
    }
    None
}

/// The redirect binding's message as it is processed, for [`verify_redirect`] to compare with what was signed.
pub struct Redirect<'a> {
    /// `SAMLRequest` or `SAMLResponse`.
    pub param: &'static str,
    /// The decoded value of `param`.
    pub message: &'a str,
    /// The decoded `RelayState`.
    pub relay_state: Option<&'a str>,
    /// The document of `message` (for its `MessageSigningKeyId`).
    pub xml: Option<&'a str>,
}

/// `SamlProtocolUtils.verifyRedirectSignature(documentHolder, locator, encodedParams, paramKey, processedMessage,
/// processedRelayState)` of Keycloak 26.8.4: the signature over the message, `RelayState` when present and `SigAlg`, as
/// received in `query` (decoded names, values as received). Each parameter is there once, and the signed message and
/// relay state are the ones `processed`.
pub fn verify_redirect<'q>(
    query: impl Iterator<Item = (String, &'q str)>,
    processed: &Redirect<'_>,
    locator: &Locator,
) -> Result<(), Failure> {
    let query: Vec<(String, &str)> = query.collect();
    if let Some(name) = repeated_redirect_parameter(query.iter().map(|(k, _)| k)) {
        return Err(format!("Query parameter {name} is present more than once").into());
    }
    let first = |name: &str| query.iter().find(|(k, _)| k == name).map(|(_, v)| *v);
    let param = processed.param;
    for (name, value) in [
        (param, Some(processed.message)),
        ("RelayState", processed.relay_state),
    ] {
        if first(name).map(url_decode).as_deref() != value {
            return Err(
                format!("Query parameter {name} being processed is not the signed one").into(),
            );
        }
    }
    let request = first(param).ok_or("SAM was null")?;
    let algorithm = first("SigAlg").ok_or("SigAlg was null")?;
    let signature = first("Signature").ok_or("Signature was null")?;
    let key_id = processed.xml.and_then(message_signing_key_id);
    let mut signed = format!("{param}={request}");
    if let Some(relay) = first("RelayState") {
        signed.push_str("&RelayState=");
        signed.push_str(relay);
    }
    signed.push_str("&SigAlg=");
    signed.push_str(algorithm);
    let value = base64_lenient(&url_decode(signature)).ok_or("bad Signature encoding")?;
    let scheme = redirect_scheme(&url_decode(algorithm)).ok_or("unknown SigAlg")?;
    let invalid = || Err(Failure::Invalid("Invalid query param signature".into()));
    // `validateRedirectBindingSignature`: the key of the key id alone when the locator has one (an unusable key is
    // `false`), else every key.
    if let Some(key) = locator.by_kid(key_id.as_deref()).map_err(Failure::Load)? {
        return match verify_value(&key, scheme, signed.as_bytes(), &value) {
            Some(true) => Ok(()),
            _ => invalid(),
        };
    }
    for key in locator.all().map_err(Failure::Load)? {
        if verify_value(&key, scheme, signed.as_bytes(), &value) == Some(true) {
            return Ok(());
        }
    }
    invalid()
}

/// What the valid signatures of a document cover ([`verify_document`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Covers {
    /// The whole message: its document element is signed (`AssertionUtil.isSignedElement(documentElement)`).
    Message,
    /// Each assertion of a response, and nothing else of it.
    Assertions,
    /// The one `Response` or `LogoutResponse` an `ArtifactResponse` carries, and nothing of the `ArtifactResponse`.
    Payload,
}

/// `verifyDocumentSignature(session, client, document)` of the POST binding's decoded document. A signature covers the
/// element it references (SAML 2.0 core 5.4.2), so a message is verified by the signature of its document element; only a
/// response may instead carry assertions that are each signed (core 5.4.1), as Web Browser SSO allows (profiles 4.1.3.5),
/// and the caller then uses those alone. An `ArtifactResponse` may instead carry one message that is signed (Keycloak
/// 26.8.4, `ARTIFACT_SIGNED_ELEMENTS`).
pub fn verify_document(xml: &str, locator: &Locator) -> Result<Covers, Failure> {
    let doc = uppsala::parse(xml).map_err(|e| e.to_string())?;
    let signatures = elements(&doc, DSIG_NS, "Signature");
    if signatures.is_empty() {
        return Err("Invalid signature on document".into());
    }
    let mut signed = Vec::new();
    for signature in signatures {
        // `SAML2Signature.validate` answers `false` for a value that does not verify: "Invalid signature on document".
        validate_single(&doc, signature, locator, &mut signed).map_err(|e| match e {
            Failure::Invalid(m) if m == "signature value does not verify" => {
                Failure::Invalid("Invalid signature on document".into())
            }
            other => other,
        })?;
    }
    let root = doc.document_element().ok_or("no document element")?;
    if signed.contains(&root) {
        return Ok(Covers::Message);
    }
    if is(&doc, root, PROTOCOL_NS, "ArtifactResponse") {
        let payloads: Vec<NodeId> = child_elements(&doc, root)
            .into_iter()
            .filter(|&c| {
                is(&doc, c, PROTOCOL_NS, "Response") || is(&doc, c, PROTOCOL_NS, "LogoutResponse")
            })
            .collect();
        match payloads[..] {
            // One payload only, so the one that is read is the one that was verified.
            [payload] if signed.contains(&payload) => return Ok(Covers::Payload),
            [] | [_] => {}
            _ => return Err("Invalid signature on document".into()),
        }
    }
    if has_response_assertion(&doc, root)
        && elements(&doc, ASSERTION_NS, "Assertion")
            .iter()
            .all(|a| signed.contains(a))
    {
        return Ok(Covers::Assertions);
    }
    Err("Invalid signature on document".into())
}

/// Whether the message is a `Response` with an assertion of its own, or the `ArtifactResponse` that carries one.
fn has_response_assertion(doc: &Document, root: NodeId) -> bool {
    let response = if is(doc, root, PROTOCOL_NS, "ArtifactResponse") {
        child_elements(doc, root)
            .into_iter()
            .find(|&c| is(doc, c, PROTOCOL_NS, "Response"))
    } else {
        Some(root).filter(|&r| is(doc, r, PROTOCOL_NS, "Response"))
    };
    response.is_some_and(|r| {
        child_elements(doc, r)
            .into_iter()
            .any(|c| is(doc, c, ASSERTION_NS, "Assertion"))
    })
}

/// The assertion the caller read from the same text, named by the bytes it takes there: the element whose signature is
/// checked is the element that is used.
fn assertion_at(doc: &Document, at: &Range<usize>) -> Option<NodeId> {
    elements(doc, ASSERTION_NS, "Assertion")
        .into_iter()
        .find(|&a| doc.node_range(a).as_ref() == Some(at))
}

/// `AssertionUtil.isSignedElement` of the assertion at `at` in `xml`.
pub fn assertion_signed(xml: &str, at: &Range<usize>) -> bool {
    uppsala::parse(xml).ok().is_some_and(|doc| {
        assertion_at(&doc, at).is_some_and(|assertion| signature_of(&doc, assertion).is_some())
    })
}

/// `AssertionUtil.isSignatureValid(assertionElement, locator)` of the assertion at `at` in `xml`: the signature that
/// signs it validates with the locator's keys (`validateSingleNode`); every exception, a failed key load's too, is
/// `false`.
pub fn assertion_signature_valid(xml: &str, at: &Range<usize>, locator: &Locator) -> bool {
    let Ok(doc) = uppsala::parse(xml) else {
        return false;
    };
    let Some(assertion) = assertion_at(&doc, at) else {
        return false;
    };
    let Some(signature) = signature_of(&doc, assertion) else {
        return false;
    };
    let mut signed = Vec::new();
    validate_single(&doc, signature, locator, &mut signed).is_ok() && signed.contains(&assertion)
}

/// `XMLSignatureUtil.getSignature(element)`: the first `ds:Signature` of the document whose `Reference` (`#ID`) names
/// `element`.
fn signature_of(doc: &Document, element: NodeId) -> Option<NodeId> {
    let id = id_of(doc, element)?;
    elements(doc, DSIG_NS, "Signature")
        .into_iter()
        .find(|&signature| {
            child(doc, signature, "SignedInfo").is_some_and(|info| {
                child_elements(doc, info).into_iter().any(|r| {
                    is(doc, r, DSIG_NS, "Reference")
                        && doc
                            .get_attribute(r, "URI")
                            .and_then(|u| u.strip_prefix('#'))
                            == Some(id)
                })
            })
        })
}

/// The `ID` attribute of a SAML element, which has no namespace (`getAttributeNode("ID")`).
fn id_of<'a>(doc: &'a Document, node: NodeId) -> Option<&'a str> {
    doc.element(node)?
        .attributes
        .iter()
        .find(|a| a.name.prefix.is_none() && a.name.local_name == "ID")
        .map(|a| a.value.as_ref())
}

fn is(doc: &Document, id: NodeId, ns: &str, name: &str) -> bool {
    doc.element(id)
        .is_some_and(|e| e.name.local_name == name && e.name.namespace_uri.as_deref() == Some(ns))
}

/// The elements `ns:name` in document order (`getElementsByTagNameNS`).
fn elements(doc: &Document, ns: &str, name: &str) -> Vec<NodeId> {
    doc.descendants(doc.root())
        .into_iter()
        .filter(|&id| is(doc, id, ns, name))
        .collect()
}

fn child_elements(doc: &Document, id: NodeId) -> Vec<NodeId> {
    doc.children(id)
        .into_iter()
        .filter(|&c| matches!(doc.node_kind(c), Some(NodeKind::Element(_))))
        .collect()
}

fn child(doc: &Document, id: NodeId, name: &str) -> Option<NodeId> {
    child_elements(doc, id)
        .into_iter()
        .find(|&c| is(doc, c, DSIG_NS, name))
}

fn text(doc: &Document, id: NodeId) -> String {
    doc.text_content_deep(id)
}

/// The `InclusiveNamespaces PrefixList` of a canonicalization element.
fn prefix_list(doc: &Document, id: NodeId) -> Vec<String> {
    child_elements(doc, id)
        .into_iter()
        .find(|&c| is(doc, c, EXC_NS, "InclusiveNamespaces"))
        .and_then(|c| doc.get_attribute(c, "PrefixList").map(str::to_owned))
        .map(|l| l.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// The subtree of `id` as a node set, without comments.
fn subtree(doc: &Document, id: NodeId) -> NodeSet {
    NodeSet::tree_without_comments(id, doc)
}

/// `KeySelectorUtilizingKeyNameHint.select`, `KeyLocator.getKey(KeyInfo)`: the first `KeyName` or (first)
/// `X509Certificate` of the signature's `KeyInfo` the locator has.
fn key_info_key(
    doc: &Document,
    signature: NodeId,
    locator: &Locator,
) -> Result<Option<PublicKey>, Failure> {
    let Some(info) = child(doc, signature, "KeyInfo") else {
        return Ok(None);
    };
    for xs in child_elements(doc, info) {
        let key = if is(doc, xs, DSIG_NS, "KeyName") {
            locator
                .by_kid(Some(&text(doc, xs)))
                .map_err(Failure::Load)?
        } else if is(doc, xs, DSIG_NS, "X509Data") {
            let Some(cert) = child(doc, xs, "X509Certificate") else {
                continue;
            };
            // A certificate that cannot be read fails the unmarshalling of the signature; one whose key type is not
            // ported here is a key the locator does not have.
            let cert = match Certificate::from_base64(&text(doc, cert)) {
                Ok(c) => c,
                Err(e) if e.starts_with("unsupported") => continue,
                Err(e) => return Err(Failure::Invalid(e)),
            };
            let key = locator.by_key(&cert.encoded).map_err(Failure::Load)?;
            if key.is_some() {
                return Ok(key);
            }
            None
        } else if is(doc, xs, DSIG_NS, "KeyValue") {
            // `KeyValue.getPublicKey` then `getKey(Key)`; a value the JDK cannot turn into a key is a
            // `KeyException`, which fails the selection and leaves the key unlocated.
            match key_value_spki(doc, xs) {
                Some(encoded) => locator.by_key(&encoded).map_err(Failure::Load)?,
                None => None,
            }
        } else {
            None
        };
        if key.is_some() {
            return Ok(key);
        }
    }
    Ok(None)
}

/// One DER element.
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}

/// A positive INTEGER from its big-endian magnitude.
fn der_integer(magnitude: &[u8]) -> Vec<u8> {
    let start = magnitude
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(magnitude.len().saturating_sub(1));
    let mut bytes = magnitude[start..].to_vec();
    if bytes.first().is_none_or(|b| b & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    der_tlv(0x02, &bytes)
}

/// The `SubjectPublicKeyInfo` DER (`Key.getEncoded()`) of the key a `ds:KeyValue` holds: `RSAKeyValue`, `DSAKeyValue`
/// or `ECKeyValue` (`DOMKeyValue.RSA`, `.DSA`, `.EC`).
fn key_value_spki(doc: &Document, key_value: NodeId) -> Option<Vec<u8>> {
    use rsa::pkcs8::EncodePublicKey;
    let value = child_elements(doc, key_value).into_iter().next()?;
    let part = |name: &str| -> Option<Vec<u8>> {
        let el = child(doc, value, name)?;
        base64_lenient(&text(doc, el))
    };
    if is(doc, value, DSIG_NS, "RSAKeyValue") {
        let key = crate::crypto::rsa_public_key(&part("Modulus")?, &part("Exponent")?)?;
        return Some(key.to_public_key_der().ok()?.as_bytes().to_vec());
    }
    if is(doc, value, DSIG_NS, "DSAKeyValue") {
        // `X509EncodedKeySpec` of a DSA key: `id-dsa` with `Dss-Parms` (p, q, g) and the INTEGER y in the bit string.
        let int = |name: &str| part(name).map(|b| der_integer(&b));
        let params = der_tlv(0x30, &[int("P")?, int("Q")?, int("G")?].concat());
        let algorithm = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01]),
                params,
            ]
            .concat(),
        );
        let mut bits = vec![0];
        bits.extend(int("Y")?);
        return Some(der_tlv(0x30, &[algorithm, der_tlv(0x03, &bits)].concat()));
    }
    if is(doc, value, DSIG11_NS, "ECKeyValue") {
        use x509_cert::der::Encode;
        let curve = child_elements(doc, value)
            .into_iter()
            .find(|&c| is(doc, c, DSIG11_NS, "NamedCurve"))
            .and_then(|c| doc.get_attribute(c, "URI").map(str::to_owned))?;
        let oid = curve.strip_prefix("urn:oid:")?;
        if !matches!(oid, "1.2.840.10045.3.1.7" | "1.3.132.0.34" | "1.3.132.0.35") {
            return None;
        }
        let point = base64_lenient(&text(
            doc,
            child_elements(doc, value)
                .into_iter()
                .find(|&c| is(doc, c, DSIG11_NS, "PublicKey"))?,
        ))?;
        let curve = x509_cert::der::asn1::ObjectIdentifier::new(oid).ok()?;
        let info = x509_cert::spki::SubjectPublicKeyInfoOwned {
            algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
                oid: "1.2.840.10045.2.1".parse().ok()?,
                parameters: Some(x509_cert::der::Any::encode_from(&curve).ok()?),
            },
            subject_public_key: x509_cert::der::asn1::BitString::from_bytes(&point).ok()?,
        };
        return info.to_der().ok();
    }
    None
}

/// `validateSingleNode`: the `SignedInfo`'s signature value with the `KeyInfo`'s key when the locator has it (and only
/// that key, unless it cannot verify the method), else with every key; then every reference.
fn validate_single(
    doc: &Document,
    signature: NodeId,
    locator: &Locator,
    signed: &mut Vec<NodeId>,
) -> Result<(), Failure> {
    let signed_info = child(doc, signature, "SignedInfo").ok_or("no SignedInfo")?;
    let value = child(doc, signature, "SignatureValue").ok_or("no SignatureValue")?;
    let c14n =
        child(doc, signed_info, "CanonicalizationMethod").ok_or("no CanonicalizationMethod")?;
    let c14n_uri = doc.get_attribute(c14n, "Algorithm").ok_or("no Algorithm")?;
    let mode = C14nMode::from_uri(c14n_uri).ok_or("unknown CanonicalizationMethod")?;
    let method = child(doc, signed_info, "SignatureMethod").ok_or("no SignatureMethod")?;
    let scheme = doc
        .get_attribute(method, "Algorithm")
        .and_then(xml_scheme)
        .ok_or("unknown SignatureMethod")?;
    let prefixes = if mode.is_exclusive() {
        prefix_list(doc, c14n)
    } else {
        Vec::new()
    };
    let info_set = subtree(doc, signed_info);
    let canonical = bergshamra_c14n::canonicalize_doc(doc, mode, Some(&info_set), &prefixes)
        .map_err(|e| e.to_string())?;
    let value = base64_lenient(&text(doc, value)).ok_or("bad SignatureValue")?;
    let verified = match key_info_key(doc, signature, locator)? {
        Some(key) => match verify_value(&key, scheme, &canonical, &value) {
            Some(ok) => ok,
            // `XMLSignatureException` (the key cannot verify the method): every key is tried.
            None => any_key(locator, scheme, &canonical, &value)?,
        },
        None => any_key(locator, scheme, &canonical, &value)?,
    };
    if !verified {
        return Err("signature value does not verify".into());
    }
    let references: Vec<NodeId> = child_elements(doc, signed_info)
        .into_iter()
        .filter(|&c| is(doc, c, DSIG_NS, "Reference"))
        .collect();
    if references.is_empty() {
        return Err("no Reference".into());
    }
    let mut firsts = Vec::new();
    for reference in references {
        firsts.push(validate_reference(doc, signature, reference)?);
    }
    signed.extend(firsts);
    Ok(())
}

/// "Trying hard to validate XML signature using all available keys."
fn any_key(locator: &Locator, scheme: Scheme, data: &[u8], value: &[u8]) -> Result<bool, Failure> {
    Ok(locator
        .all()
        .map_err(Failure::Load)?
        .iter()
        .any(|key| verify_value(key, scheme, data, value) == Some(true)))
}

/// `Reference.validate`: dereference `URI` (`""` the document, `#id` the element with that `ID`), apply the
/// transforms, digest. The first node of the dereferenced set is returned (the signed node).
fn validate_reference(
    doc: &Document,
    signature: NodeId,
    reference: NodeId,
) -> Result<NodeId, String> {
    let uri = doc
        .get_attribute(reference, "URI")
        .ok_or("Reference without URI")?;
    let first = if uri.is_empty() {
        // The whole document: its first node, the document element, counts as signed (the oracle accepts it).
        doc.document_element().ok_or("no document element")?
    } else {
        let id = uri.strip_prefix('#').ok_or("unsupported Reference URI")?;
        let matches: Vec<NodeId> = doc
            .descendants(doc.root())
            .into_iter()
            .filter(|&n| id_of(doc, n) == Some(id))
            .collect();
        match matches.as_slice() {
            [one] => *one,
            [] => return Err(format!("Cannot resolve element with ID {id}")),
            _ => return Err(format!("Multiple Elements with the same ID {id}")),
        }
    };
    let mut set = subtree(doc, first);
    let mut octets: Option<Vec<u8>> = None;
    if let Some(transforms) = child(doc, reference, "Transforms") {
        for transform in child_elements(doc, transforms) {
            if !is(doc, transform, DSIG_NS, "Transform") || octets.is_some() {
                return Err("unsupported Transforms".into());
            }
            let algorithm = doc
                .get_attribute(transform, "Algorithm")
                .ok_or("no Algorithm")?;
            if algorithm == ENVELOPED {
                set = set.subtract(&NodeSet::tree_with_comments(signature, doc));
            } else if let Some(mode) = C14nMode::from_uri(algorithm) {
                let prefixes = if mode.is_exclusive() {
                    prefix_list(doc, transform)
                } else {
                    Vec::new()
                };
                octets = Some(
                    bergshamra_c14n::canonicalize_doc(doc, mode, Some(&set), &prefixes)
                        .map_err(|e| e.to_string())?,
                );
            } else {
                return Err(format!("unsupported Transform {algorithm}"));
            }
        }
    }
    let octets = match octets {
        Some(o) => o,
        // A node set left at the end is canonicalized with Canonical XML 1.0.
        None => {
            bergshamra_c14n::canonicalize_doc::<&str>(doc, C14nMode::Inclusive, Some(&set), &[])
                .map_err(|e| e.to_string())?
        }
    };
    let method = child(doc, reference, "DigestMethod").ok_or("no DigestMethod")?;
    let hash = match doc.get_attribute(method, "Algorithm").unwrap_or("") {
        "http://www.w3.org/2001/04/xmldsig-more#sha224" => Hash::Sha224,
        "http://www.w3.org/2001/04/xmlenc#sha256" => Hash::Sha256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Hash::Sha384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => Hash::Sha512,
        other => return Err(format!("unsupported DigestMethod {other}")),
    };
    let expected = child(doc, reference, "DigestValue")
        .and_then(|v| base64_lenient(&text(doc, v)))
        .ok_or("bad DigestValue")?;
    if digest(hash, &octets) != expected {
        return Err("digest does not match".into());
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml::xml;

    fn certificate_of(base64: &str) -> Certificate {
        Certificate::from_base64(base64).expect("a certificate")
    }

    #[test]
    fn a_subject_reads_as_the_jdks_rfc2253_name() {
        for (cert, name) in [
            (
                "MIIDeDCCAmCgAwIBAgIDVNiKMA0GCSqGSIb3DQEBCwUAMFMxCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJDQTELMAkGA1UEBwwCU0YxDDAKBgNVBAoMA09yZzENMAsGA1UECwwEVW5pdDENMAsGA1UEAwwEZnVsbDAgFw0yNjEyMjQwNDIyMDZaGA8yMTI2MTEzMDA0MjIwNlowUzELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkNBMQswCQYDVQQHDAJTRjEMMAoGA1UECgwDT3JnMQ0wCwYDVQQLDARVbml0MQ0wCwYDVQQDDARmdWxsMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9XzjXgH/g7IGrxmhhJAJVSHG6BZxGQ2yIyzsllhhRghBQD2/t3cxJZj+z2hJesBqNJ4T9006uXCUxhEqfo0iN5PFHYNURsP8OFJ9BplVxNSBS0cu7HOJhavvNs/ZhfrJ/h/oI9g2xR+PVAZVrCjc25swxouCOXBZvMN75EBUE5Vy20qVH7U0iGrZdi4CpZK58uhnIWmRGB8/nKKdoKR3ekp3oXTnuE6izbHBhqAS88pMJoZSN52IUpLdZauMdTTayrTLTn4YwoeGJCEEOGhkmYDBu83feBKtV2nginmsRKr1OOAyNDtLJRH94ymrUhfLYGtE7Xk9/lf5lSJoXD+oywIDAQABo1MwUTAdBgNVHQ4EFgQUA3uuXcuhV3D6ICHRkwUqyCrCLlgwHwYDVR0jBBgwFoAUA3uuXcuhV3D6ICHRkwUqyCrCLlgwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAiTsvg2+zOKvdUH2M+c0bhHXpSkpUd29cF2QSEvBSGgrRo8N64saZl4OlRBMG/SW5Sz9kDQulMK6VWmY9DSe1bDE+c1O829kgJmuhRcwxsmpIlyMuIUyQ4cPLrf7hIb1J1kJ3rW4NV/G3XK9eKpzhFF5m58iK60B0vC1V+Gsf6/1xX0a/DxGJvF4g/G0OUlLRa93hxAebpR9eQ8rskeuiyUtQtQhGw3zSCVkro9P+v0IEdM2Y+kl5hnfJLSn54OciJ03ldo5FFz2SpC2UPGJcGaUt24zUIQ+L0A1EaRo2raMQJ8/iqzmd46+mTkjb1eXMO/YMBQj0krkRA7PkdkMUCg==",
                "CN=full,OU=Unit,O=Org,L=SF,ST=CA,C=US",
            ),
            (
                "MIIDIjCCAgqgAwIBAgIDVNiKMA0GCSqGSIb3DQEBCwUAMCgxDzANBgNVBAoMBkE7QjxDPjEVMBMGA1UEAwwMRG9lLCBKb2huK0pyMCAXDTI2MTIyNDA0MjIwNloYDzIxMjYxMTMwMDQyMjA2WjAoMQ8wDQYDVQQKDAZBO0I8Qz4xFTATBgNVBAMMDERvZSwgSm9obitKcjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAPV8414B/4OyBq8ZoYSQCVUhxugWcRkNsiMs7JZYYUYIQUA9v7d3MSWY/s9oSXrAajSeE/dNOrlwlMYRKn6NIjeTxR2DVEbD/DhSfQaZVcTUgUtHLuxziYWr7zbP2YX6yf4f6CPYNsUfj1QGVawo3NubMMaLgjlwWbzDe+RAVBOVcttKlR+1NIhq2XYuAqWSufLoZyFpkRgfP5yinaCkd3pKd6F057hOos2xwYagEvPKTCaGUjediFKS3WWrjHU02sq0y05+GMKHhiQhBDhoZJmAwbvN33gSrVdp4Ip5rESq9TjgMjQ7SyUR/eMpq1IXy2BrRO15Pf5X+ZUiaFw/qMsCAwEAAaNTMFEwHQYDVR0OBBYEFAN7rl3LoVdw+iAh0ZMFKsgqwi5YMB8GA1UdIwQYMBaAFAN7rl3LoVdw+iAh0ZMFKsgqwi5YMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAL1a+uDqaagTxfaeoUuKetr1mEhvAjeXjQpKbztbLf2gHRRsKJH1c6Mah2XgAy1W/J5QCKns7RYEU4jzkPYPdTt8rjE9qcwrPzpCkTwd0rOjKQyaFxzcmZZ09Gkb+tbs6+/Iwp64MbQAjXfcCC3iGyFMbGZ/KzHElT/XPcMuRuvu9kk1ccH3GSio+qlo/rLFnTcPbWJTJf+OLLMwIp4gdmbVUwcwC3uTDg2seOlLO7ng2p8JNlqwAIekj/N/ACwh8dCGIsPmT9W3DzjotiNcVyzxkqkFq2TcGHv08Flt+Fk3NF99z3hBwI0c967tLxYThpUJ8VFFoWfMUcTNayyN+5Q=",
                r"CN=Doe\, John\+Jr,O=A\;B\<C\>",
            ),
            (
                "MIIDHDCCAgSgAwIBAgIDVNiKMA0GCSqGSIb3DQEBCwUAMCUxFDASBgkqhkiG9w0BCQEWBWFAYi5jMQ0wCwYDVQQDDARtYWlsMCAXDTI2MTIyNDA0MjIwNloYDzIxMjYxMTMwMDQyMjA2WjAlMRQwEgYJKoZIhvcNAQkBFgVhQGIuYzENMAsGA1UEAwwEbWFpbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAPV8414B/4OyBq8ZoYSQCVUhxugWcRkNsiMs7JZYYUYIQUA9v7d3MSWY/s9oSXrAajSeE/dNOrlwlMYRKn6NIjeTxR2DVEbD/DhSfQaZVcTUgUtHLuxziYWr7zbP2YX6yf4f6CPYNsUfj1QGVawo3NubMMaLgjlwWbzDe+RAVBOVcttKlR+1NIhq2XYuAqWSufLoZyFpkRgfP5yinaCkd3pKd6F057hOos2xwYagEvPKTCaGUjediFKS3WWrjHU02sq0y05+GMKHhiQhBDhoZJmAwbvN33gSrVdp4Ip5rESq9TjgMjQ7SyUR/eMpq1IXy2BrRO15Pf5X+ZUiaFw/qMsCAwEAAaNTMFEwHQYDVR0OBBYEFAN7rl3LoVdw+iAh0ZMFKsgqwi5YMB8GA1UdIwQYMBaAFAN7rl3LoVdw+iAh0ZMFKsgqwi5YMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAAQsZhdCOEonAe9S1mX0gCnpYcsgMx2uKDUieuWpFJqWs7EzV7DsQBxAlUKqG2Gpi+p13/y0bi0RsFihGdjprUoKgwGI64utnksHxC71vVzJUN6y0+nPit971P+0ZVU9QJi4N1t8JSLyXJYcST6rFwe594wP3YszrVsbE+UPKLwVq5bUgIfxhV/TvY6cQHd2TFLiUTkGaTt/xyyIrQo/cD+98c+/9yogpNZKMuNHGo7fxZtEAN8Q+m0UcEC/AsdhpJ1m2ayw0f1v0qG4GuoVQBrhiiwWb/5qb49aJe89RktVgnyvnojbpKkG+Vztz4dUymIX9T+oqE0q/rEWMTme54E=",
                "CN=mail,1.2.840.113549.1.9.1=#16056140622e63",
            ),
            (
                "MIIC8zCCAdugAwIBAgIEEp55IjANBgkqhkiG9w0BAQsFADAQMQ4wDAYDVQQDDAUjaGFzaDAgFw0yNjEyMjQwNDU0MjRaGA8yMTI2MTEzMDA0NTQyNFowEDEOMAwGA1UEAwwFI2hhc2gwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQD1fONeAf+DsgavGaGEkAlVIcboFnEZDbIjLOyWWGFGCEFAPb+3dzElmP7PaEl6wGo0nhP3TTq5cJTGESp+jSI3k8Udg1RGw/w4Un0GmVXE1IFLRy7sc4mFq+82z9mF+sn+H+gj2DbFH49UBlWsKNzbmzDGi4I5cFm8w3vkQFQTlXLbSpUftTSIatl2LgKlkrny6GchaZEYHz+cop2gpHd6SnehdOe4TqLNscGGoBLzykwmhlI3nYhSkt1lq4x1NNrKtMtOfhjCh4YkIQQ4aGSZgMG7zd94Eq1XaeCKeaxEqvU44DI0O0slEf3jKatSF8tga0TteT3+V/mVImhcP6jLAgMBAAGjUzBRMB0GA1UdDgQWBBQDe65dy6FXcPogIdGTBSrIKsIuWDAfBgNVHSMEGDAWgBQDe65dy6FXcPogIdGTBSrIKsIuWDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQDicBiTPw6OeCb5P7fhUZwNGZN5yzR+1GWUhNJqr9jyzI6TnHzKIoAj+0Q8/z2tBjoxypAG/VY1sT6cnbVtDTtCbZYq6NIGTZbOOCQIOiz1P6xOappuOdJ/a1F/36ltpejAYQ1mbVH8eZZy+XDFybJvgoPe6/mXEE1WqKwl+/OyBXU6ue4ZEW42/lVa3K/Y3HgLQQPIEh7IgsBwPF/9UZz8YeXLCYa+BWW4e4iBFxUnvtkksf3TfMY4lF/YpOEjgNlO2fLRBx/Zm1QagkpPbkFn1KzAtxdslcZINx4A5uAZRO85hDv0tabX/FOu6IwRKniBDKHiD9saAMEccw2uhgWY",
                r"CN=\#hash",
            ),
            (
                "MIIC/TCCAeWgAwIBAgIEEp55IjANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQDDApiYWNrXHNsYXNoMCAXDTI2MTIyNDA0NTQyNFoYDzIxMjYxMTMwMDQ1NDI0WjAVMRMwEQYDVQQDDApiYWNrXHNsYXNoMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9XzjXgH/g7IGrxmhhJAJVSHG6BZxGQ2yIyzsllhhRghBQD2/t3cxJZj+z2hJesBqNJ4T9006uXCUxhEqfo0iN5PFHYNURsP8OFJ9BplVxNSBS0cu7HOJhavvNs/ZhfrJ/h/oI9g2xR+PVAZVrCjc25swxouCOXBZvMN75EBUE5Vy20qVH7U0iGrZdi4CpZK58uhnIWmRGB8/nKKdoKR3ekp3oXTnuE6izbHBhqAS88pMJoZSN52IUpLdZauMdTTayrTLTn4YwoeGJCEEOGhkmYDBu83feBKtV2nginmsRKr1OOAyNDtLJRH94ymrUhfLYGtE7Xk9/lf5lSJoXD+oywIDAQABo1MwUTAdBgNVHQ4EFgQUA3uuXcuhV3D6ICHRkwUqyCrCLlgwHwYDVR0jBBgwFoAUA3uuXcuhV3D6ICHRkwUqyCrCLlgwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEA3HQ6RxOx8S0NBq9eZmfLvM51AcA8S2+9Ue3Lg7X4s8TIh4yqaagzuWaG1v7qRBPS/sJFu0N+YZHQKa5lzJ4O3lfeeg3HCOLVrqBFIsW3iKm8eRlQGDT/5mIMsM/GuaQGEtLxRDTdo9RqsrY8vL1WGZZophVlSNCPwd4REIkkleU2FwuOKDWtqme6v4Z6juF/yUi+F5Tz0OHHginoaspszm2bFkf/PombX+HIkEgtCdWAmWINPnhFlNdNJnTgeklnkk/qK+cxZEb8G6VOXl3gy1qdOsA9TgKlb9UV7dihTLkU57mU0RUieUN5ubOjBejcmuyvTz5MjkYIc1tfQUHnyA==",
                r"CN=back\\slash",
            ),
            (
                "MIIDFDCCAfygAwIBAgIDVNiKMA0GCSqGSIb3DQEBCwUAMCExDzANBgNVBAsMBnRyYWlsIDEOMAwGA1UEAwwFIGxlYWQwIBcNMjYxMjI0MDQyMjA2WhgPMjEyNjExMzAwNDIyMDZaMCExDzANBgNVBAsMBnRyYWlsIDEOMAwGA1UEAwwFIGxlYWQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQD1fONeAf+DsgavGaGEkAlVIcboFnEZDbIjLOyWWGFGCEFAPb+3dzElmP7PaEl6wGo0nhP3TTq5cJTGESp+jSI3k8Udg1RGw/w4Un0GmVXE1IFLRy7sc4mFq+82z9mF+sn+H+gj2DbFH49UBlWsKNzbmzDGi4I5cFm8w3vkQFQTlXLbSpUftTSIatl2LgKlkrny6GchaZEYHz+cop2gpHd6SnehdOe4TqLNscGGoBLzykwmhlI3nYhSkt1lq4x1NNrKtMtOfhjCh4YkIQQ4aGSZgMG7zd94Eq1XaeCKeaxEqvU44DI0O0slEf3jKatSF8tga0TteT3+V/mVImhcP6jLAgMBAAGjUzBRMB0GA1UdDgQWBBQDe65dy6FXcPogIdGTBSrIKsIuWDAfBgNVHSMEGDAWgBQDe65dy6FXcPogIdGTBSrIKsIuWDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBE5z59mvra2J4aduKcVjO/IwYnLd/0MZVR4eT1NCVPFszh2Y3X9HwsA0LXfLB9YHjQ4/uNVViRBIXIy/JcmTC89oCoSDCDocMOkPK7jT6+pSuW4Gsx6ZCZbKOdIiuiUBswrT1Lp9H+r5kPM/pw9ohHgmAi5QqIjcOoOQ87wwFLsENYVADfBXPDcBOexvcsxrElsIUdM3NjwxCjaZ/Yw4eq9TFxHUGeNaQFqMEI0FrNbx1eowyVqvB1oCoZpPgNRv8eTOYQcyU1jfaBTvk5gQObQ3f6bpkImxjgQ+A6v8uo+bEY5zV2RsTV9QN2MWVtb1Td/95U2dBJ3acOhPVRE17D",
                r"CN=\ lead,OU=trail\ ",
            ),
        ] {
            assert_eq!(certificate_of(cert).subject_rfc2253(), name);
        }
    }

    #[test]
    fn a_key_value_is_the_certificates_subject_public_key_info() {
        let xml = r#"<ds:KeyValue xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:RSAKeyValue><ds:Modulus>9XzjXgH/g7IGrxmhhJAJVSHG6BZxGQ2yIyzsllhhRghBQD2/t3cxJZj+z2hJesBqNJ4T9006uXCUxhEqfo0iN5PFHYNURsP8OFJ9BplVxNSBS0cu7HOJhavvNs/ZhfrJ/h/oI9g2xR+PVAZVrCjc25swxouCOXBZvMN75EBUE5Vy20qVH7U0iGrZdi4CpZK58uhnIWmRGB8/nKKdoKR3ekp3oXTnuE6izbHBhqAS88pMJoZSN52IUpLdZauMdTTayrTLTn4YwoeGJCEEOGhkmYDBu83feBKtV2nginmsRKr1OOAyNDtLJRH94ymrUhfLYGtE7Xk9/lf5lSJoXD+oyw==</ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>"#;
        let doc = uppsala::parse(xml).expect("xml");
        let value = doc.document_element().expect("element");
        assert_eq!(
            key_value_spki(&doc, value),
            Some(certificate_of("MIIC8DCCAdigAwIBAgIDVNiKMA0GCSqGSIb3DQEBCwUAMA8xDTALBgNVBAMMBGt2LWEwIBcNMjYxMjI0MDQyMjA2WhgPMjEyNjExMzAwNDIyMDZaMA8xDTALBgNVBAMMBGt2LWEwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQD1fONeAf+DsgavGaGEkAlVIcboFnEZDbIjLOyWWGFGCEFAPb+3dzElmP7PaEl6wGo0nhP3TTq5cJTGESp+jSI3k8Udg1RGw/w4Un0GmVXE1IFLRy7sc4mFq+82z9mF+sn+H+gj2DbFH49UBlWsKNzbmzDGi4I5cFm8w3vkQFQTlXLbSpUftTSIatl2LgKlkrny6GchaZEYHz+cop2gpHd6SnehdOe4TqLNscGGoBLzykwmhlI3nYhSkt1lq4x1NNrKtMtOfhjCh4YkIQQ4aGSZgMG7zd94Eq1XaeCKeaxEqvU44DI0O0slEf3jKatSF8tga0TteT3+V/mVImhcP6jLAgMBAAGjUzBRMB0GA1UdDgQWBBQDe65dy6FXcPogIdGTBSrIKsIuWDAfBgNVHSMEGDAWgBQDe65dy6FXcPogIdGTBSrIKsIuWDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCPUm0xI0/977yWw4nreBWVMcnNKF9mZSX9tobA7zMJn9HJnIFZvJl935qvl8IqY8GnTDHJUYGW2gFEe3ICesBWRfrvlleMoWs6thNG/EDjEd3W0wcfhGr/MDv+rIjKXAX8raIoze24RDRhMGmBqSs35++hmvSvKbljFqFqixBgKNo1QZAGvXLWI2L7DCNHZteKi4+5WCbxczG7cwNZIApJspYnbuFa5hoxMdoxAHZH/FLMT1Nvk+fZRHjSAZMpPArW/zESuIoZkXDdZBw5BK1ozHdBPkvLaEjxN6B8QAMD73pyig0ZcbLtkOVQi+GYI31tjhXpuwzd424/eiSZH1v5").encoded)
        );
        let bare = uppsala::parse(r#"<ds:KeyValue xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Other/></ds:KeyValue>"#).expect("xml");
        assert_eq!(
            key_value_spki(&bare, bare.document_element().expect("element")),
            None
        );
    }

    #[test]
    fn a_certificate_list_drops_expired_ones_and_refuses_unreadable_ones() {
        assert!(certificates_locator(Some("not-a-certificate"), 0).is_err());
        let Ok(Locator::Keys(keys)) = certificates_locator(None, 0) else {
            panic!("no certificate is an empty locator");
        };
        assert!(keys.is_empty());
        assert!(matches!(certificates_locator(Some(""), 0), Ok(Locator::Keys(k)) if k.is_empty()));
    }

    #[test]
    fn an_assertion_is_signed_by_a_signature_that_names_it() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a"/></samlp:Response>"#;
        let signed = |xml: &str| {
            let doc = roxmltree::Document::parse(xml).unwrap();
            let assertion = doc.root_element().first_element_child().unwrap().range();
            assertion_signed(xml, &assertion)
        };
        assert!(!signed(xml));
        // a signature in the assertion that names another element does not sign it
        let other = xml.replace(
            "ID=\"a\"/>",
            "ID=\"a\"><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:Reference URI=\"#r\"/></ds:SignedInfo></ds:Signature></saml:Assertion>",
        );
        assert!(!signed(&other));
        let own = other.replace("URI=\"#r\"", "URI=\"#a\"");
        assert!(signed(&own));
        let at = own.find("<saml:Assertion").unwrap()..own.find("</samlp:Response>").unwrap();
        assert!(assertion_signed(&own, &at));
        assert!(!assertion_signature_valid(
            &own,
            &at,
            &Locator::Keys(Vec::new())
        ));
        // a range that is not the assertion's names no assertion
        assert!(!assertion_signed(&own, &(at.start..at.end - 1)));
    }

    /// An assertion of `id` with its enveloped signature, as an identity provider signs it.
    fn signed_assertion(private: &rsa::PrivateKey, id: &str) -> String {
        xml::to_string(&signed_element(
            private,
            xml::el("saml", "Assertion")
                .declare("saml", ASSERTION_NS)
                .attr("ID", id),
        ))
    }

    fn signed_element(private: &rsa::PrivateKey, mut e: xml::El) -> xml::El {
        let hash = |data: &[u8]| digest(Hash::Sha256, data);
        let sign = |data: &[u8]| Some(rsa_sha256(private, data));
        let signer = xml::Signer {
            method: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            digest_method: "http://www.w3.org/2001/04/xmlenc#sha256",
            digest: &hash,
            sign: &sign,
            key_name: Some("k".into()),
            certificate: Vec::new(),
        };
        e.children.insert(0, xml::el("saml", "Issuer").text("idp"));
        xml::sign(&mut e, &signer).unwrap();
        // the empty certificate is no key information
        let info = e.children[1].children.last_mut().unwrap();
        info.children.truncate(1);
        e
    }

    fn message(name: &str, content: &str) -> String {
        format!(
            r#"<samlp:{name} xmlns:samlp="{}" ID="m">{content}</samlp:{name}>"#,
            xml::PROTOCOL_NS
        )
    }

    /// Each assertion is judged by the signature that names it, wherever another signed one stands.
    #[test]
    fn the_signature_that_counts_is_the_read_assertions_own() {
        let (private, locator) = rsa_key();
        let good = signed_assertion(&private, "good");
        let plain = format!(r#"<saml:Assertion xmlns:saml="{ASSERTION_NS}" ID="plain"/>"#);
        let extensions = format!("<samlp:Extensions>{good}</samlp:Extensions>");
        for (content, valid) in [
            (good.clone(), true),
            (format!("{good}{plain}"), true),
            (format!("{plain}{good}"), false),
            (format!("{extensions}{plain}"), false),
            (format!("{}{good}", good.replacen("good", "goo", 1)), false),
            // the identifier of a signed assertion on a second element
            (format!("{}{good}", plain.replace("plain", "good")), false),
            (good.replace(">idp<", ">other<"), false),
        ] {
            let text = message("Response", &content);
            let doc = roxmltree::Document::parse(&text).unwrap();
            let first = doc
                .root_element()
                .children()
                .find(|c| c.tag_name().name() == "Assertion")
                .unwrap();
            assert_eq!(
                assertion_signature_valid(&text, &first.range(), &locator),
                valid,
                "{content}"
            );
        }
    }

    #[test]
    fn a_document_tells_what_its_signatures_cover() {
        let (private, locator) = rsa_key();
        let good = signed_assertion(&private, "good");
        let covers = |text: &str| verify_document(text, &locator).ok();
        assert_eq!(
            covers(&message("Response", &good)),
            Some(Covers::Assertions)
        );
        let plain = format!(r#"<saml:Assertion xmlns:saml="{ASSERTION_NS}" ID="plain"/>"#);
        assert_eq!(
            covers(&message("Response", &format!("{good}{plain}"))),
            None
        );
        let whole = xml::to_string(&signed_element(
            &private,
            xml::el("samlp", "Response")
                .declare("samlp", xml::PROTOCOL_NS)
                .declare("saml", ASSERTION_NS)
                .attr("ID", "m"),
        ));
        assert_eq!(covers(&whole), Some(Covers::Message));
        assert_eq!(covers(&whole.replace(">idp<", ">other<")), None);

        // an artifact's response is a response; no other message is covered by an assertion it holds
        let carried = format!("<samlp:Response>{good}</samlp:Response>");
        assert_eq!(
            covers(&message("ArtifactResponse", &carried)),
            Some(Covers::Assertions)
        );
        assert_eq!(covers(&message("ArtifactResponse", &good)), None);
        for name in [
            "AuthnRequest",
            "LogoutRequest",
            "LogoutResponse",
            "ArtifactResolve",
        ] {
            assert_eq!(covers(&message(name, &good)), None, "{name}");
            let request = signed_element(
                &private,
                xml::el("samlp", name)
                    .declare("samlp", PROTOCOL_NS)
                    .declare("saml", ASSERTION_NS)
                    .attr("ID", "m"),
            );
            assert_eq!(
                covers(&xml::to_string(&request)),
                Some(Covers::Message),
                "{name}"
            );
        }
        // nothing signed at all
        let unsigned = format!("<samlp:Response>{plain}</samlp:Response>");
        for text in [
            message("Response", &plain),
            message("ArtifactResponse", &unsigned),
            message("ArtifactResponse", "<samlp:LogoutResponse/>"),
        ] {
            assert_eq!(covers(&text), None, "{text}");
        }
        // an assertion that is not the response's own
        let extensions = format!("<samlp:Extensions>{good}</samlp:Extensions>");
        assert_eq!(covers(&message("Response", &extensions)), None);
    }

    /// The cases of Keycloak 26.8.4's `SAML2SignatureTest` for an `ArtifactResponse`, and what its payload may be.
    #[test]
    fn an_artifact_response_may_carry_one_signed_message() {
        let (private, locator) = rsa_key();
        let covers =
            |content: &str| verify_document(&message("ArtifactResponse", content), &locator).ok();
        let signed = |name: &'static str, id: &str| {
            xml::to_string(&signed_element(
                &private,
                xml::el("samlp", name)
                    .declare("samlp", PROTOCOL_NS)
                    .declare("saml", ASSERTION_NS)
                    .attr("ID", id),
            ))
        };
        let response = signed("Response", "r");
        let logout = signed("LogoutResponse", "l");
        let assertion = signed_assertion(&private, "a");
        let carrier = format!(r#"<samlp:Response ID="c">{assertion}</samlp:Response>"#);
        for (what, content, expected) in [
            ("a response", response.clone(), Some(Covers::Payload)),
            ("a logout response", logout.clone(), Some(Covers::Payload)),
            (
                "a changed response",
                response.replace(">idp<", ">other<"),
                None,
            ),
            (
                "an unsigned response before a signed logout response",
                format!(r#"<samlp:Response ID="u"/>{logout}"#),
                None,
            ),
            (
                "an unsigned response after a signed one",
                format!(r#"{response}<samlp:Response ID="u"/>"#),
                None,
            ),
            ("two signed responses", format!("{response}{logout}"), None),
            (
                "a signed response that is not its own",
                format!("<samlp:Extensions>{response}</samlp:Extensions>"),
                None,
            ),
            (
                "a signed response inside an unsigned one",
                format!(r#"<samlp:Response ID="u">{response}</samlp:Response>"#),
                None,
            ),
            ("another message", signed("AuthnRequest", "q"), None),
            (
                "a response with a signed assertion",
                carrier.clone(),
                Some(Covers::Assertions),
            ),
            (
                "two responses with signed assertions",
                format!("{carrier}{}", r#"<samlp:Response ID="u"/>"#),
                None,
            ),
        ] {
            assert_eq!(covers(&content), expected, "{what}");
        }
        let whole = signed_element(
            &private,
            xml::el("samlp", "ArtifactResponse")
                .declare("samlp", PROTOCOL_NS)
                .declare("saml", ASSERTION_NS)
                .attr("ID", "m")
                .child(xml::el("samlp", "Response").attr("ID", "u")),
        );
        assert_eq!(
            verify_document(&xml::to_string(&whole), &locator).ok(),
            Some(Covers::Message)
        );
        // no other message may carry one
        assert_eq!(
            verify_document(&message("Response", &response), &locator).ok(),
            None
        );
    }

    /// The numbers of a `KeyValue` are read before its signature is checked.
    #[test]
    fn every_key_value_is_a_key_or_none() {
        use crate::crypto::damaged;
        let point = "BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=";
        let number = "9XzjXgH/g7IGrxmhhJAJVSHG6BZxGQ2yIyzsllhhRghBQD2/t3cxJZj+z2hJesBqNJ4T9006uXCUxhEqfo0iNw==";
        let value = |content: &str| {
            let xml = format!(
                r#"<ds:KeyValue xmlns:ds="{DSIG_NS}" xmlns:dsig11="{DSIG11_NS}">{content}</ds:KeyValue>"#
            );
            let doc = uppsala::parse(&xml).expect("xml");
            key_value_spki(&doc, doc.document_element().expect("element"))
        };
        for text in damaged::variants(number).into_iter().chain([String::new()]) {
            base64_lenient(&text);
            let rsa = |n: &str, e: &str| {
                value(&format!(
                    "<ds:RSAKeyValue><ds:Modulus>{n}</ds:Modulus><ds:Exponent>{e}</ds:Exponent></ds:RSAKeyValue>"
                ))
            };
            rsa(&text, "AQAB");
            rsa(number, &text);
            value(&format!(
                "<ds:DSAKeyValue><ds:P>{text}</ds:P><ds:Q>{text}</ds:Q><ds:G>{text}</ds:G><ds:Y>{text}</ds:Y></ds:DSAKeyValue>"
            ));
        }
        for text in damaged::variants(point) {
            value(&format!(
                r#"<dsig11:ECKeyValue><dsig11:NamedCurve URI="urn:oid:1.2.840.10045.3.1.7"/><dsig11:PublicKey>{text}</dsig11:PublicKey></dsig11:ECKeyValue>"#
            ));
        }
        for text in damaged::variants("urn:oid:1.2.840.10045.3.1.7") {
            value(&format!(
                r#"<dsig11:ECKeyValue><dsig11:NamedCurve URI="{text}"/><dsig11:PublicKey>{point}</dsig11:PublicKey></dsig11:ECKeyValue>"#
            ));
        }
    }

    #[test]
    fn an_unreadable_certificate_is_refused() {
        assert!(certificate_key("not-a-certificate", 0).is_err());
    }

    #[test]
    fn an_unsigned_document_is_refused() {
        let xml =
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="a"/>"#;
        let key = Locator::Hardcoded(PublicKey::Ec("P-256", Vec::new()));
        assert!(verify_document(xml, &key).is_err());
    }

    const REDIRECT_RSA_SHA256: &str =
        "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256";

    fn rsa_key() -> (rsa::PrivateKey, Locator) {
        let private = rsa::PrivateKey::new(&mut rand_0_10::rngs::SysRng, 2048).unwrap();
        let public = PublicKey::Rsa(rsa::PublicKey::from(&private));
        (private, Locator::Hardcoded(public))
    }

    fn rsa_sha256(key: &rsa::PrivateKey, data: &[u8]) -> Vec<u8> {
        key.sign(
            rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
            &digest(Hash::Sha256, data),
        )
        .unwrap()
    }

    /// The failure of `query` for the processed `message` and `relay_state`, `None` when it verifies.
    fn redirect_failure(
        query: &str,
        message: &str,
        relay_state: Option<&str>,
        locator: &Locator,
    ) -> Option<String> {
        let request = crate::http1::Request {
            method: "GET".into(),
            target: format!("/?{query}"),
            headers: Vec::new(),
            body: Vec::new(),
            peer: None,
            forwarded_for: None,
        };
        let processed = Redirect {
            param: "SAMLResponse",
            message,
            relay_state,
            xml: None,
        };
        match verify_redirect(super::super::encoded_query(&request), &processed, locator) {
            Ok(()) => None,
            Err(Failure::Invalid(m) | Failure::Load(m)) => Some(m),
        }
    }

    #[test]
    fn a_redirect_query_needs_its_algorithm_and_signature() {
        let key = Locator::Hardcoded(PublicKey::Ec("P-256", Vec::new()));
        for (query, failure) in [
            ("SAMLResponse=x", "SigAlg was null"),
            ("SAMLResponse=x&SigAlg=y", "Signature was null"),
        ] {
            assert_eq!(
                redirect_failure(query, "x", None, &key).as_deref(),
                Some(failure)
            );
        }
    }

    /// The cases of Keycloak 26.8.4's `SamlProtocolUtilsTest`: the signed message and relay state are the processed
    /// ones, and no parameter of the signature is repeated, whatever the spelling of its name.
    #[test]
    fn the_processed_redirect_parameters_are_the_signed_ones() {
        let (private, locator) = rsa_key();
        let signed = |query: &str| {
            let query = format!("{query}&SigAlg={REDIRECT_RSA_SHA256}");
            let signature = crate::crypto::b64(&rsa_sha256(&private, query.as_bytes()))
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D");
            format!("{query}&Signature={signature}")
        };
        let failure = |query: &str, message: &str, relay_state: Option<&str>| {
            redirect_failure(query, message, relay_state, &locator)
        };
        let plain = signed("SAMLResponse=sig%2Bned");
        let with_state = signed("SAMLResponse=sig%2Bned&RelayState=a%20b");
        assert_eq!(failure(&plain, "sig+ned", None), None);
        assert_eq!(failure(&with_state, "sig+ned", Some("a b")), None);
        // a name that is percent-encoded and present once
        let encoded = plain.replacen("SAMLResponse", "%53AMLResponse", 1);
        assert_eq!(failure(&encoded, "sig+ned", None), None);

        let other = |name: &str| {
            Some(format!(
                "Query parameter {name} being processed is not the signed one"
            ))
        };
        assert_eq!(failure(&plain, "other", None), other("SAMLResponse"));
        assert_eq!(failure(&plain, "sig+ned", Some("x")), other("RelayState"));
        assert_eq!(failure(&with_state, "sig+ned", None), other("RelayState"));
        assert_eq!(
            failure(&with_state, "sig+ned", Some("x")),
            other("RelayState")
        );

        for (query, name) in [
            (format!("SAMLResponse=other&{plain}"), "SAMLResponse"),
            (format!("%53AMLResponse=other&{plain}"), "SAMLResponse"),
            (format!("{plain}&SAMLResponse=sig%2Bned"), "SAMLResponse"),
            (format!("SAMLResponse=other;{plain}"), "SAMLResponse"),
            (format!("RelayState=x&{with_state}"), "RelayState"),
            (format!("%52elayState=x&{with_state}"), "RelayState"),
            (format!("SigAlg=x&{plain}"), "SigAlg"),
            (format!("{plain}&%53ignature=x"), "Signature"),
        ] {
            assert_eq!(
                failure(&query, "sig+ned", None),
                Some(format!("Query parameter {name} is present more than once")),
                "{query}"
            );
        }
        // the value that was signed, changed
        let changed = plain.replacen("sig%2Bned", "sig%2Bnet", 1);
        assert_eq!(
            failure(&changed, "sig+net", None).as_deref(),
            Some("Invalid query param signature")
        );
    }

    #[test]
    fn the_key_id_comes_from_the_keycloak_extension() {
        let xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><samlp:Extensions><kckey:KeyInfo xmlns:kckey="urn:keycloak:ext:key:1.0" MessageSigningKeyId="k1"/></samlp:Extensions></samlp:AuthnRequest>"#;
        assert_eq!(message_signing_key_id(xml).as_deref(), Some("k1"));
        assert_eq!(message_signing_key_id("<a/>"), None);
    }

    #[test]
    fn an_xml_dsa_value_is_two_halves() {
        assert!(dsa_signature(&[1, 2, 3], false).is_none());
        assert!(dsa_signature(&[0, 1, 0, 1], false).is_some());
    }
}
