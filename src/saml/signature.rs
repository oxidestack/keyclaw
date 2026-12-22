//! The SP's signature on its request, as `SamlService.BindingProtocol.handleSamlRequest` checks it for a client that
//! requires one (`SamlClient.requiresClientSignature`, `saml.client.signature`):
//!
//! - the redirect binding: `SamlProtocolUtils.verifyRedirectSignature` over the query as received (`SAMLRequest`,
//!   `RelayState` when present, `SigAlg`), `RedirectBindingSignatureUtil.validateRedirectBindingSignature`: the key
//!   the request's `MessageSigningKeyId` extension names when the locator has it, else every key;
//! - the POST binding: `SamlProtocolUtils.verifyDocumentSignature`, `SAML2Signature.validate` and
//!   `XMLSignatureUtil.validate`: every `ds:Signature` of the document validates (its `SignedInfo` canonicalized and
//!   verified, each `Reference` dereferenced by `ID`, transformed and digested) and the document element is among the
//!   signed nodes, or else every assertion is. `validateSingleNode` tries the key the signature's `KeyInfo` names
//!   (`KeyName`, the first `X509Certificate`) when the locator has it, and only it; else every key.
//!
//! The keys come from `createKeyLocatorForClient` ([`client_locator`]): the client's metadata descriptor
//! (`saml.useMetadataDescriptorUrl` with a `saml.metadataDescriptorUrl`; [`super::metadata_keys`]) or its
//! `saml.signing.certificate` (a `HardcodedKeyLocator`; `PemUtils.decodeCertificate` and `checkValidity`). Keys are
//! RSA, EC (P-256, P-384) and DSA. Every failure is the same `VerificationException` upstream, so the answer here is a
//! plain `Result<(), String>` whose message only explains.
//!
//! Canonicalization is bergshamra-c14n over the `uppsala` DOM. Not ported: XPath and XSLT transforms, references
//! outside the document, a `KeyValue` in `KeyInfo`.

use bergshamra_c14n::C14nMode;
use bergshamra_xml::NodeSet;
use bergshamra_xml::uppsala::{self, Document, NodeId, NodeKind};

use super::metadata_keys::{self, Use};
use crate::realm::model::Client;

const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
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

    /// `getSubjectX500Principal().getName()` (RDNs joined by `,`).
    pub fn subject_name(&self) -> String {
        crate::realm::saml_metadata::subject_dn(&self.der)
            .map(|dn| dn.replace(", ", ","))
            .unwrap_or_default()
    }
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
/// certificate"); one that cannot be read is the `RuntimeException` (`Err`).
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
            tracing::warn!(
                "Ignoring invalid certificate: {}",
                certificate.subject_name()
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

/// `URLDecoder.decode(value, UTF-8)`: `+` is a space, `%XX` a byte.
fn url_decode(value: &str) -> String {
    crate::realm::http::percent_decode(&value.replace('+', " "))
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

/// `verifyRedirectSignature(documentHolder, locator, uriInfo, "SAMLRequest")` over the request's raw query; `xml` is
/// the decoded request (for its `MessageSigningKeyId`).
pub fn verify_redirect(
    raw_query: &str,
    xml: Option<&str>,
    locator: &Locator,
) -> Result<(), Failure> {
    verify_redirect_param(raw_query, "SAMLRequest", xml, locator)
}

/// `verifyRedirectSignature(documentHolder, locator, uriInfo, paramKey)`: the signed message is `paramKey`'s value
/// (`SAMLRequest` or `SAMLResponse`), `RelayState` when present and `SigAlg`, as received.
pub fn verify_redirect_param(
    raw_query: &str,
    param: &str,
    xml: Option<&str>,
    locator: &Locator,
) -> Result<(), Failure> {
    // `UriInfo.getQueryParameters(false)`: the values as sent, the first of each name.
    let raw: Vec<(&str, &str)> = raw_query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .collect();
    let first = |name: &str| raw.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);
    let request = first(param).ok_or("SAM was null")?;
    let algorithm = first("SigAlg").ok_or("SigAlg was null")?;
    let signature = first("Signature").ok_or("Signature was null")?;
    let key_id = xml.and_then(message_signing_key_id);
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

/// `verifyDocumentSignature(session, client, document)` of the POST binding's decoded document.
pub fn verify_document(xml: &str, locator: &Locator) -> Result<(), Failure> {
    let doc = uppsala::parse(xml).map_err(|e| e.to_string())?;
    let signatures = elements(&doc, DSIG_NS, "Signature");
    if signatures.is_empty() {
        return Err("Invalid signature on document".into());
    }
    let mut signed = Vec::new();
    for signature in signatures {
        validate_single(&doc, signature, locator, &mut signed)?;
    }
    let root = doc.document_element().ok_or("no document element")?;
    if signed.contains(&root) {
        return Ok(());
    }
    let assertions = elements(&doc, super::xml::ASSERTION_NS, "Assertion");
    if !assertions.is_empty() && assertions.iter().all(|a| signed.contains(a)) {
        return Ok(());
    }
    Err("Invalid signature on document".into())
}

/// The document's assertion element (`DocumentUtil.getElement` of `Assertion`: the first element of that local name,
/// any namespace) and the signature that signs it ([`signature_of`]).
fn assertion_and_signature(doc: &Document) -> Option<NodeId> {
    let assertion = doc.descendants(doc.root()).into_iter().find(|&id| {
        doc.element(id)
            .is_some_and(|e| e.name.local_name == "Assertion")
    })?;
    signature_of(doc, assertion)
}

/// `AssertionUtil.isSignedElement` of the document's assertion element.
pub fn assertion_signed(xml: &str) -> bool {
    uppsala::parse(xml)
        .ok()
        .is_some_and(|doc| assertion_and_signature(&doc).is_some())
}

/// `AssertionUtil.isSignatureValid(assertionElement, locator)`: the signature that signs the assertion validates with
/// the locator's keys (`validateSingleNode`); every exception, a failed key load's too, is `false`.
pub fn assertion_signature_valid(xml: &str, locator: &Locator) -> bool {
    let Ok(doc) = uppsala::parse(xml) else {
        return false;
    };
    let Some(signature) = assertion_and_signature(&doc) else {
        return false;
    };
    validate_single(&doc, signature, locator, &mut Vec::new()).is_ok()
}

/// `XMLSignatureUtil.getSignature(element)`: the first `ds:Signature` of the document whose `Reference` (`#ID`) names
/// `element`.
fn signature_of(doc: &Document, element: NodeId) -> Option<NodeId> {
    let id = doc.get_attribute(element, "ID")?;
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
        } else {
            None
        };
        if key.is_some() {
            return Ok(key);
        }
    }
    Ok(None)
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
            .filter(|&n| doc.element(n).is_some() && doc.get_attribute(n, "ID") == Some(id))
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
        assert!(!assertion_signed(xml));
        // a signature in the assertion that names another element does not sign it
        let other = xml.replace(
            "ID=\"a\"/>",
            "ID=\"a\"><ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:Reference URI=\"#r\"/></ds:SignedInfo></ds:Signature></saml:Assertion>",
        );
        assert!(!assertion_signed(&other));
        let own = other.replace("URI=\"#r\"", "URI=\"#a\"");
        assert!(assertion_signed(&own));
        assert!(!assertion_signature_valid(&own, &Locator::Keys(Vec::new())));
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

    #[test]
    fn a_redirect_query_needs_its_algorithm_and_signature() {
        let key = Locator::Hardcoded(PublicKey::Ec("P-256", Vec::new()));
        assert_eq!(
            verify_redirect("SAMLRequest=x", None, &key).unwrap_err(),
            Failure::Invalid("SigAlg was null".into())
        );
        assert_eq!(
            verify_redirect("SAMLRequest=x&SigAlg=y", None, &key).unwrap_err(),
            Failure::Invalid("Signature was null".into())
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
