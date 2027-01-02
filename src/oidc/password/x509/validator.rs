//! `CertificateValidator`'s revocation and trust checks: `checkRevocationStatus` (CRL files under the
//! server's `conf` directory, over HTTP(S), `##` lists of them, CRL distribution points, OCSP up to the responder's
//! answer) and `validateTrust` (a certification path from the client's chain to a root of the `TruststoreProvider`),
//! with `CRLUtils.check` and the `InfinispanCrlStorageProvider` cache in front of the loaders.
//!
//! OCSP is `BCOCSPProvider`: a real `OCSPReq` (SHA-1 `CertificateID`, nonce) posted as
//! `application/ocsp-request`, the `OCSPResp` status, the `BasicOCSPResp` signer (the issuer, a delegated responder
//! with OCSPSigning, `ocsp-responder-certificate`), signature, nonce and validity interval, GOOD/REVOKED/UNKNOWN.
//!
//! Not ported (the flow answers "unsupported direct grant flow"): an LDAP entry without a CRL attribute (the oracle's
//! `NullPointerException`), a CRL whose issuer is in
//! neither the chain nor the truststore (the oracle's `NullPointerException`), a `BasicOCSPResp` that does not decode,
//! and an `ocsp-responder-certificate` that does not decode.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use x509_cert::der::{Decode, Encode};

use crate::crypto::der::Reader;
use crate::oidc::client_auth::x509 as dn;

const VALIDATOR: &str = "org.keycloak.authentication.authenticators.x509.CertificateValidator";
const CRL_STORAGE: &str = "org.keycloak.crl.infinispan.InfinispanCrlStorageProvider";

/// Why a check stopped: the `GeneralSecurityException` (or other exception) message the authenticator answers with,
/// or a configuration this port leaves out.
pub(super) enum Failure {
    Message(String),
    Unsupported,
}

impl From<String> for Failure {
    fn from(message: String) -> Failure {
        Failure::Message(message)
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Failure {
        Failure::Message(message.to_owned())
    }
}

/// A certificate read once for the checks: its DER, canonical subject and issuer (`X500Principal.equals`), the names
/// in display order, the serial's DER content and the SubjectPublicKeyInfo.
pub(super) struct Cert {
    der: Vec<u8>,
    subject: dn::Name,
    subject_canonical: String,
    issuer: dn::Name,
    issuer_canonical: String,
    serial: Vec<u8>,
    spki: Vec<u8>,
}

impl Cert {
    pub(super) fn parse(der: &[u8]) -> Option<Cert> {
        let subject = dn::subject(der)?;
        let issuer = dn::issuer(der)?;
        let cert = x509_cert::Certificate::from_der(der).ok()?;
        Some(Cert {
            subject_canonical: dn::canonical(&subject),
            issuer_canonical: dn::canonical(&issuer),
            subject,
            issuer,
            serial: cert.tbs_certificate.serial_number.as_bytes().to_vec(),
            spki: crate::crypto::der::certificate_spki(der)?,
            der: der.to_vec(),
        })
    }

    fn extension<T: for<'a> Decode<'a>>(&self, oid: &str) -> Option<T> {
        let cert = x509_cert::Certificate::from_der(&self.der).ok()?;
        let ext = cert
            .tbs_certificate
            .extensions
            .into_iter()
            .flatten()
            .find(|e| e.extn_id.to_string() == oid)?;
        T::from_der(ext.extn_value.as_bytes()).ok()
    }

    /// `X509Certificate.getNotBefore()` / `getNotAfter()` as epoch seconds.
    fn validity(&self) -> Option<(i64, i64)> {
        let cert = x509_cert::Certificate::from_der(&self.der).ok()?;
        let v = &cert.tbs_certificate.validity;
        let secs = |t: &x509_cert::time::Time| i64::try_from(t.to_unix_duration().as_secs()).ok();
        Some((secs(&v.not_before)?, secs(&v.not_after)?))
    }
}

/// Why a signature check failed, as the JDK tells them apart: `SignatureException` (the key does not verify it) or
/// `InvalidKeyException` (a key of another type).
#[derive(Debug, PartialEq)]
enum BadSignature {
    Signature,
    InvalidKey,
}

/// `X509CRL.verify(key)` / `X509Certificate.verify(key)`: the signature of a signed DER object (`SEQUENCE { tbs,
/// AlgorithmIdentifier, BIT STRING }`) checked with the public key in `spki`.
fn verify(signed: &[u8], spki: &[u8]) -> Result<(), BadSignature> {
    use ring::signature as sig;
    const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    let outer = Reader::new(signed)
        .sequence()
        .ok_or(BadSignature::Signature)?;
    let mut parts = Reader::new(outer);
    let (_, tbs, _) = parts.read().ok_or(BadSignature::Signature)?;
    let alg = parts.sequence().ok_or(BadSignature::Signature)?;
    let (_, _, alg_oid) = Reader::new(alg).read().ok_or(BadSignature::Signature)?;
    let (tag, _, bits) = parts.read().ok_or(BadSignature::Signature)?;
    if tag != 0x03 || bits.is_empty() {
        return Err(BadSignature::Signature);
    }
    let signature = &bits[1..];
    let key = Reader::new(spki)
        .sequence()
        .ok_or(BadSignature::InvalidKey)?;
    let mut key_parts = Reader::new(key);
    let key_alg = key_parts.sequence().ok_or(BadSignature::InvalidKey)?;
    let mut key_alg = Reader::new(key_alg);
    let (_, _, key_oid) = key_alg.read().ok_or(BadSignature::InvalidKey)?;
    let curve = key_alg.read().map(|(_, _, c)| c);
    let (_, _, key_bits) = key_parts.read().ok_or(BadSignature::InvalidKey)?;
    let public = key_bits.get(1..).ok_or(BadSignature::InvalidKey)?;
    // The signature algorithm's arc under pkcs-1 (RSA) or ecdsa-with-SHA2 (EC).
    let rsa_alg = alg_oid
        .strip_prefix(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01][..])
        .and_then(|a| a.first().copied());
    let ec_alg = alg_oid
        .strip_prefix(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03][..])
        .and_then(|a| a.first().copied());
    let algorithm: &dyn sig::VerificationAlgorithm = match (rsa_alg, ec_alg) {
        (Some(n), None) => {
            if key_oid != RSA {
                return Err(BadSignature::InvalidKey);
            }
            match n {
                0x05 => &sig::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                0x0b => &sig::RSA_PKCS1_2048_8192_SHA256,
                0x0c => &sig::RSA_PKCS1_2048_8192_SHA384,
                0x0d => &sig::RSA_PKCS1_2048_8192_SHA512,
                _ => return Err(BadSignature::Signature),
            }
        }
        (None, Some(n)) => {
            if key_oid != EC {
                return Err(BadSignature::InvalidKey);
            }
            match (curve, n) {
                (Some(P256), 0x02) => &sig::ECDSA_P256_SHA256_ASN1,
                (Some(P256), 0x03) => &sig::ECDSA_P256_SHA384_ASN1,
                (Some(P384), 0x02) => &sig::ECDSA_P384_SHA256_ASN1,
                (Some(P384), 0x03) => &sig::ECDSA_P384_SHA384_ASN1,
                _ => return Err(BadSignature::Signature),
            }
        }
        _ => return Err(BadSignature::Signature),
    };
    sig::UnparsedPublicKey::new(algorithm, public)
        .verify(tbs, signature)
        .map_err(|_| BadSignature::Signature)
}

/// The `TruststoreProvider`'s certificates (the server's trust material, `truststore-paths` included), parsed once and
/// split as `FileTruststoreProviderFactory` splits them: a certificate whose signature verifies with its own key is a
/// root, every other one an intermediate.
struct Truststore {
    roots: Vec<Cert>,
    intermediates: Vec<Cert>,
}

fn truststore() -> &'static Truststore {
    static STORE: OnceLock<Truststore> = OnceLock::new();
    STORE.get_or_init(|| {
        let mut roots = Vec::new();
        let mut intermediates = Vec::new();
        for der in &crate::outgoing::trust().certificates {
            let Some(cert) = Cert::parse(der.as_ref()) else {
                continue;
            };
            if verify(&cert.der, &cert.spki).is_ok() {
                roots.push(cert);
            } else {
                intermediates.push(cert);
            }
        }
        Truststore {
            roots,
            intermediates,
        }
    })
}

impl Truststore {
    /// `map.get(principal)`: the certificates of one subject, `None` when there is none.
    fn by_subject<'a>(list: &'a [Cert], canonical: &str) -> Option<Vec<&'a Cert>> {
        let found: Vec<&Cert> = list
            .iter()
            .filter(|c| c.subject_canonical == canonical)
            .collect();
        (!found.is_empty()).then_some(found)
    }
}

/// `jboss.server.config.dir`: the server home's `conf` (the home is the binary's `bin/..`, as `kc.home.dir`).
fn config_dir() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .unwrap_or_else(|_| std::path::PathBuf::from("/opt/keycloak/bin/kc.sh"));
        let bin = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        format!("{}/../conf", bin.display())
    })
}

/// An `X509CRL` as the checks read it.
pub(super) struct Crl {
    der: Vec<u8>,
    issuer: dn::Name,
    issuer_canonical: String,
    /// `getNextUpdate()` in epoch milliseconds.
    next_update: Option<i64>,
    /// The revoked serials (DER content). Entries naming another issuer (indirect CRLs) are not told apart.
    revoked: Vec<Vec<u8>>,
}

/// `CertificateFactory.generateCRL`: DER, or the Base64 (PEM) form. `Err` is the `CRLException`'s message.
fn parse_crl(bytes: &[u8]) -> Result<Crl, String> {
    let der: Vec<u8> = if bytes.first() == Some(&0x30) {
        bytes.to_vec()
    } else {
        let text = String::from_utf8_lossy(bytes);
        let begin = text.find("-----BEGIN X509 CRL-----");
        let end = text.find("-----END X509 CRL-----");
        let (Some(begin), Some(end)) = (begin, end) else {
            // `X509Factory.readOneBlock` finds no Base64 block (the oracle on a text file and on a 404 page).
            return Err("java.security.cert.CRLException: Empty input".to_owned());
        };
        let b64: String = text[begin + 24..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| crl_parse_error())?
    };
    let list = x509_cert::crl::CertificateList::from_der(&der).map_err(|_| crl_parse_error())?;
    let tbs = &list.tbs_cert_list;
    let issuer_der = tbs.issuer.to_der().map_err(|_| crl_parse_error())?;
    let issuer = dn::name(&issuer_der).ok_or_else(crl_parse_error)?;
    let next_update = tbs
        .next_update
        .as_ref()
        .and_then(|t| i64::try_from(t.to_unix_duration().as_millis()).ok());
    let revoked = tbs
        .revoked_certificates
        .iter()
        .flatten()
        .map(|r| r.serial_number.as_bytes().to_vec())
        .collect();
    Ok(Crl {
        issuer_canonical: dn::canonical(&issuer),
        issuer,
        next_update,
        revoked,
        der,
    })
}

/// The `CRLException` for DER that does not parse as a CRL (not asked of the oracle: its text may differ).
fn crl_parse_error() -> String {
    "java.security.cert.CRLException: Unable to parse CRL".to_owned()
}

/// How a load ended: a CRL, `null` (the loader logged why), or an exception.
enum Loaded {
    Crl(Arc<Crl>),
    Null,
    Exception(String),
    Unsupported,
}

/// `CRLFileLoader.loadCRL`: `http…` over the shared HTTP client, `ldap…` ([`load_from_ldap`]), anything else a file relative to
/// the configuration directory.
fn load(path: &str) -> Loaded {
    let parsed = |bytes: &[u8]| match parse_crl(bytes) {
        Ok(crl) => Loaded::Crl(Arc::new(crl)),
        Err(e) => Loaded::Exception(e),
    };
    if path.starts_with("http") {
        let headers = [
            ("Pragma", "no-cache"),
            ("Cache-Control", "no-cache, no-store"),
        ];
        return match crate::outgoing::blocking(|| crate::outgoing::get(path, &headers)) {
            Ok(answer) => parsed(&answer.body),
            Err(e) => {
                log(crate::logging::Level::Error, VALIDATOR, &e);
                Loaded::Null
            }
        };
    }
    if path.starts_with("ldap") {
        return load_from_ldap(path, parsed);
    }
    // `new File(configDir + File.separator + relativePath)`.
    let file = std::path::PathBuf::from(format!("{}/{path}", config_dir()));
    if !file.is_file() {
        return Loaded::Null;
    }
    match std::fs::read(&file) {
        Ok(bytes) => parsed(&bytes),
        Err(_) => {
            let message = format!(
                "Unable to read CRL from \"{}\"",
                std::path::absolute(&file).unwrap_or(file).display()
            );
            log(crate::logging::Level::Error, VALIDATOR, &message);
            Loaded::Null
        }
    }
}

/// `CRLFileLoader.loadCRLFromLDAP`: an anonymous bind to the URL's server, then the `certificateRevocationList;binary`
/// of the entry the URL's path names (`ctx.getAttributes("")` on a `ldap://host:port/<dn>` provider URL). A
/// `NamingException` is logged and the load is `null`; an entry without the attribute is a `NullPointerException`
/// (not ported); an empty value is the `CertificateException` of the failed download.
fn load_from_ldap(path: &str, parsed: impl Fn(&[u8]) -> Loaded) -> Loaded {
    use base64::Engine;
    const ATTRIBUTE: &str = "certificateRevocationList;binary";
    // `new URI(path)`: a malformed URL is logged and the load is `null`.
    let Some((scheme, rest)) = path.split_once("://") else {
        log(crate::logging::Level::Error, VALIDATOR, path);
        return Loaded::Null;
    };
    let (authority, dn) = rest.split_once('/').unwrap_or((rest, ""));
    let dn = percent_decode(dn);
    let settings = crate::ldap::directory::Settings {
        urls: vec![format!("{scheme}://{authority}")],
        bind: None,
        connect_timeout: None,
        read_timeout: None,
        start_tls: false,
        use_truststore_spi: None,
        binary: vec![ATTRIBUTE.to_owned()],
        // JNDI's default: referrals ignored.
        manage_dsa_it: true,
    };
    let read = async {
        let mut connection = crate::ldap::directory::connect(&settings).await?;
        let entries = connection
            .search(
                &dn,
                0,
                "(objectClass=*)",
                &[ATTRIBUTE.to_owned()],
                "lookupById".to_owned(),
            )
            .await;
        connection.close().await;
        entries
    };
    let entries = crate::outgoing::blocking(|| tokio::runtime::Handle::current().block_on(read));
    match entries {
        Err(e) => {
            log(crate::logging::Level::Error, VALIDATOR, e.message());
            Loaded::Null
        }
        Ok(entries) => {
            let value = entries
                .first()
                .and_then(|e| e.values(ATTRIBUTE))
                .and_then(|v| v.first());
            let Some(value) = value else {
                return Loaded::Unsupported;
            };
            let data = base64::engine::general_purpose::STANDARD
                .decode(value)
                .unwrap_or_default();
            if data.is_empty() {
                return Loaded::Exception(format!(
                    "java.security.cert.CertificateException: Failed to download CRL from \"{path}\""
                ));
            }
            parsed(&data)
        }
    }
}

/// `URI.getPath()`'s percent-decoding.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// An `X509CRLEntry` of the CRL cache: the CRL, when it was loaded, and when the entry expires (`None`: never).
struct Entry {
    crl: Arc<Crl>,
    last_request: i64,
    expires: Option<i64>,
}

/// `minTimeBetweenRequests`' default, 10 s.
const MIN_TIME_BETWEEN_REQUESTS: i64 = 10_000;

/// The CRL cache, shared by the checks and [`clear_cache`].
fn cache() -> &'static Mutex<HashMap<String, Entry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// `InfinispanCrlStorageProvider.refreshCache` (`clear-crl-cache`): every cached CRL is dropped.
pub(crate) fn clear_cache() {
    cache().lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// `InfinispanCrlStorageProvider.get(key, loader)` with the default `cacheTime` (-1: until the CRL's next update) and
/// `minTimeBetweenRequests` (10 s). `Err` is the `RuntimeException` the cache wraps a loader's exception in.
fn cached(path: &str) -> Result<Option<Arc<Crl>>, Failure> {
    let cache = cache();
    let now = crate::clock::current_time_millis();
    let existing = {
        let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
        if map
            .get(path)
            .is_some_and(|e| e.expires.is_some_and(|x| x <= now))
        {
            map.remove(path);
        }
        map.get(path).map(|e| (Arc::clone(&e.crl), e.last_request))
    };
    if let Some((crl, last_request)) = &existing {
        if crl.next_update.is_none_or(|n| n > now) {
            return Ok(Some(Arc::clone(crl)));
        }
        if now < last_request + MIN_TIME_BETWEEN_REQUESTS {
            return Ok(Some(Arc::clone(crl)));
        }
    }
    match load(path) {
        Loaded::Crl(crl) => {
            let lifespan = match crl.next_update {
                None => -1,
                Some(n) if n - now <= 0 => MIN_TIME_BETWEEN_REQUESTS,
                Some(n) => n - now,
            };
            let entry = Entry {
                crl: Arc::clone(&crl),
                last_request: now,
                expires: (lifespan > 0).then_some(now + lifespan),
            };
            cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(path.to_owned(), entry);
            Ok(Some(crl))
        }
        Loaded::Null => {
            log(
                crate::logging::Level::Warn,
                CRL_STORAGE,
                &format!("Loading crl with key '{path}' returned null."),
            );
            Ok(None)
        }
        Loaded::Exception(e) => Err(format!("Error when loading crl {path} : {e}").into()),
        Loaded::Unsupported => Err(Failure::Unsupported),
    }
}

/// `CRLFileLoader.getX509CRLs`.
fn file_crl(path: &str, abort_if_non_updated: bool) -> Result<Arc<Crl>, Failure> {
    let Some(crl) = cached(path)? else {
        return Err(format!("Unable to load CRL from \"{path}\"").into());
    };
    if let Some(next) = crl.next_update
        && next < crate::clock::current_time_millis()
    {
        let message = format!(
            "CRL from '{path}' is not refreshed. Next update is {}.",
            super::java_date(next.div_euclid(1000))
        );
        log(crate::logging::Level::Warn, VALIDATOR, &message);
        if abort_if_non_updated {
            return Err(message.into());
        }
    }
    Ok(crl)
}

/// `CRLUtils.check(certs, crl, session)`.
fn check_crl(chain: &[Cert], crl: &Crl) -> Result<(), Failure> {
    let signer = chain
        .iter()
        .find(|c| c.subject_canonical == crl.issuer_canonical);
    match signer {
        Some(signer) => {
            if let Err(e) = verify(&crl.der, &signer.spki) {
                return Err(match e {
                    BadSignature::Signature => "Signature does not match.".into(),
                    BadSignature::InvalidKey => Failure::Unsupported,
                });
            }
        }
        None => {
            // `findCRLSignatureCertificateInTruststore`.
            let store = truststore();
            let candidates = Truststore::by_subject(&store.intermediates, &crl.issuer_canonical)
                .or_else(|| Truststore::by_subject(&store.roots, &crl.issuer_canonical));
            let Some(candidates) = candidates else {
                // The oracle iterates a null list here.
                return Err(Failure::Unsupported);
            };
            if !candidates.iter().any(|c| verify(&crl.der, &c.spki).is_ok()) {
                return Err(format!(
                    "Not available certificate for CRL issuer '{}' in the truststore, nor in the CA chain",
                    dn::display(&crl.issuer)
                )
                .into());
            }
            // The trust anchor of the CRL issuer: among the chain's issuers, else the truststore (where it was
            // just found).
        }
    }
    let first = &chain[0];
    // `X509CRLImpl.isRevoked`: an entry by issuer and serial.
    if first.issuer_canonical == crl.issuer_canonical
        && crl.revoked.iter().any(|s| *s == first.serial)
    {
        return Err(format!(
            "Certificate has been revoked, certificate's subject: {}",
            dn::display(&first.subject)
        )
        .into());
    }
    Ok(())
}

/// The revocation and trust part of the authenticator's configuration.
pub(super) struct Settings<'a> {
    pub crl: bool,
    pub crldp: bool,
    pub crl_path: Option<&'a str>,
    pub abort_if_non_updated: bool,
    pub ocsp: bool,
    pub ocsp_fail_open: bool,
    pub ocsp_responder: Option<&'a str>,
    pub ocsp_responder_cert: Option<&'a str>,
    pub trust: bool,
}

/// `checkRevocationStatus()` then `validateTrust()`.
pub(super) fn check(settings: &Settings<'_>, chain: &[Cert]) -> Result<(), Failure> {
    if settings.crl {
        if settings.crldp {
            crl_distribution_points(chain, settings.abort_if_non_updated)?;
        } else {
            // `CRLListLoader` over the `##`-separated paths, or `CRLFileLoader("")` without a path.
            let paths = match settings.crl_path {
                Some(p) => super::split_cfg(p),
                None => vec![String::new()],
            };
            let mut crls = Vec::with_capacity(paths.len());
            for path in &paths {
                crls.push(file_crl(path, settings.abort_if_non_updated)?);
            }
            for crl in &crls {
                check_crl(chain, crl)?;
            }
        }
    }
    if settings.ocsp {
        ocsp(settings, chain)?;
    }
    if settings.trust {
        validate_trust(chain)?;
    }
    Ok(())
}

/// `checkRevocationStatusUsingCRLDistributionPoints`.
fn crl_distribution_points(chain: &[Cert], abort: bool) -> Result<(), Failure> {
    use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
    let points: Vec<String> = chain[0]
        .extension::<x509_cert::ext::pkix::CrlDistributionPoints>("2.5.29.31")
        .map(|dps| {
            dps.0
                .iter()
                .filter_map(|dp| match &dp.distribution_point {
                    Some(DistributionPointName::FullName(names)) => Some(names),
                    _ => None,
                })
                .flatten()
                .filter_map(|n| match n {
                    GeneralName::UniformResourceIdentifier(uri) => Some(uri.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    if points.is_empty() {
        return Err("Could not find any CRL distribution points in the certificate, unable to check the certificate revocation status using CRL/DP.".into());
    }
    for point in &points {
        let crl = file_crl(point, abort)?;
        check_crl(chain, &crl)?;
    }
    Ok(())
}

/// `checkRevocationUsingOCSP`: the issuer (the chain's second certificate, else the truststore's CA), the responder
/// (the configured URI with `ocsp-responder-certificate`, else the certificate's AIA without one, as
/// `BouncyCastleOCSPChecker` passes them), then `OCSPProvider.check` and the status it answers, fail-open applied.
fn ocsp(settings: &Settings<'_>, chain: &[Cert]) -> Result<(), Failure> {
    let cert = &chain[0];
    let issuer: &Cert = if chain.len() > 1 {
        &chain[1]
    } else {
        // `findCAInTruststore`: the issuer among the roots, else the intermediates, that verifies the certificate.
        let store = truststore();
        let cas = Truststore::by_subject(&store.roots, &cert.issuer_canonical)
            .or_else(|| Truststore::by_subject(&store.intermediates, &cert.issuer_canonical));
        match cas.and_then(|cas| {
            cas.into_iter()
                .find(|ca| verify(&cert.der, &ca.spki).is_ok())
        }) {
            Some(ca) => ca,
            None => {
                return Err(format!(
                    "No trusted CA in certificate found: {}. Add it to truststore SPI if valid.",
                    dn::display(&cert.issuer)
                )
                .into());
            }
        }
    };
    let fail_open = |message: &str, warning: &str| -> Result<(), Failure> {
        if settings.ocsp_fail_open {
            log(crate::logging::Level::Warn, VALIDATOR, warning);
            Ok(())
        } else {
            Err(message.into())
        }
    };
    const CONTINUING: &str = "Unable to check client revocation status using OCSP - continuing certificate authentication because of fail-open OCSP configuration setting";
    let (responder, responder_cert) = match settings.ocsp_responder.filter(|r| !r.trim().is_empty())
    {
        Some(r) => (
            r.to_owned(),
            responder_certificate(settings.ocsp_responder_cert)?,
        ),
        None => {
            // `getResponderURIs`: the AIA extension's OCSP access locations.
            use x509_cert::ext::pkix::name::GeneralName;
            const OCSP_METHOD: &str = "1.3.6.1.5.5.7.48.1";
            let uris: Vec<String> = cert
                .extension::<x509_cert::ext::pkix::AuthorityInfoAccessSyntax>("1.3.6.1.5.5.7.1.1")
                .map(|aia| {
                    aia.0
                        .iter()
                        .filter(|d| d.access_method.to_string() == OCSP_METHOD)
                        .filter_map(|d| match &d.access_location {
                            GeneralName::UniformResourceIdentifier(u) => Some(u.to_string()),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            match uris.into_iter().next() {
                Some(u) => (u, None),
                None => return fail_open("No OCSP Responder URI in certificate", CONTINUING),
            }
        }
    };
    match ocsp_status(cert, issuer, &responder, responder_cert.as_ref()) {
        Ok(OcspStatus::Good) => Ok(()),
        Ok(OcspStatus::Unknown) => fail_open(
            "Unable to determine certificate's revocation status.",
            "Unable to determine certificate's revocation status - continuing certificate authentication because of fail-open OCSP configuration setting",
        ),
        // `CRLReason.values()[n]` is an `ArrayIndexOutOfBoundsException`, not a `CertPathValidatorException`:
        // never failed open.
        Ok(OcspStatus::Revoked { reason: Err(n), .. }) => {
            Err(format!("Index {n} out of bounds for length {}", CRL_REASONS.len()).into())
        }
        Ok(OcspStatus::Revoked {
            reason: Ok(reason),
            time,
        }) => Err(format!(
            "Certificate's been revoked.\n{reason}\nRevoked on: {}",
            super::java_date(time)
        )
        .into()),
        // A `CertPathValidatorException`.
        Err(Failure::Message(message)) => fail_open(&message, CONTINUING),
        Err(Failure::Unsupported) => Err(Failure::Unsupported),
    }
}

/// What `PemUtils.decodeCertificate` throws for a configured value that is no certificate (oracle-recorded for text,
/// bare Base64 that is no DER and a PEM block around either; never failed open).
const UNDECODABLE_CERTIFICATE: &str = "org.bouncycastle.jcajce.provider.asymmetric.x509.CertificateFactory$ExCertificateException: parsing issue: malformed PEM data: no header found";

/// `oCSPResponseCertificate`: `PemUtils.decodeCertificate` of the configured value, dropped with a warning when it is
/// not valid now.
fn responder_certificate(value: Option<&str>) -> Result<Option<Cert>, Failure> {
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let b64: String = value
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    use base64::Engine;
    let cert = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .ok()
        .and_then(|der| Cert::parse(&der))
        .ok_or_else(|| Failure::Message(UNDECODABLE_CERTIFICATE.into()))?;
    let now = crate::clock::current_time_millis() / 1000;
    if cert
        .validity()
        .is_some_and(|(nb, na)| nb <= now && now <= na)
    {
        Ok(Some(cert))
    } else {
        log(
            crate::logging::Level::Warn,
            VALIDATOR,
            &format!(
                "Ignoring invalid certificate: {}",
                dn::display(&cert.subject)
            ),
        );
        Ok(None)
    }
}

/// `OCSPProvider.RevocationStatus` with the revoked status's reason (`java.security.cert.CRLReason` name) and time
/// (epoch seconds).
enum OcspStatus {
    Good,
    /// `reason` is the `CRLReason` name, or the out-of-range ordinal `CRLReason.values()[n]` fails on.
    Revoked {
        reason: Result<&'static str, u32>,
        time: i64,
    },
    Unknown,
}

/// `java.security.cert.CRLReason.values()`, indexed by the OCSP `CRLReason` value.
const CRL_REASONS: [&str; 11] = [
    "UNSPECIFIED",
    "KEY_COMPROMISE",
    "CA_COMPROMISE",
    "AFFILIATION_CHANGED",
    "SUPERSEDED",
    "CESSATION_OF_OPERATION",
    "CERTIFICATE_HOLD",
    "UNUSED",
    "REMOVE_FROM_CRL",
    "PRIVILEGE_WITHDRAWN",
    "AA_COMPROMISE",
];

/// `OCSPProvider.TIME_SKEW`: 15 minutes either side of now for an answer's validity interval.
const TIME_SKEW_MILLIS: i64 = 900_000;
const ID_SHA1: &str = "1.3.14.3.2.26";
const ID_PKIX_OCSP_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
const ID_PKIX_OCSP_NONCE: &str = "1.3.6.1.5.5.7.48.1.2";
const ID_KP_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
const OCSP: &str = "org.keycloak.crypto.def.BCOCSPProvider";

/// `BCOCSPProvider.check`: an `OCSPReq` for the certificate (a SHA-1 `CertificateID` of the issuer, a 16-byte nonce)
/// posted to the responder, and its answer read. `Err(Failure::Message)` is the `CertPathValidatorException`.
fn ocsp_status(
    cert: &Cert,
    issuer: &Cert,
    responder: &str,
    responder_cert: Option<&Cert>,
) -> Result<OcspStatus, Failure> {
    use sha1::{Digest, Sha1};
    use x509_cert::der::asn1::OctetString;
    let unsupported = |_| Failure::Unsupported;
    let issuer_x509 = x509_cert::Certificate::from_der(&issuer.der).map_err(unsupported)?;
    let issuer_name = issuer_x509
        .tbs_certificate
        .subject
        .to_der()
        .map_err(unsupported)?;
    let issuer_key = issuer_x509
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let name_hash = Sha1::digest(&issuer_name);
    let key_hash = Sha1::digest(issuer_key);
    let serial = x509_cert::Certificate::from_der(&cert.der)
        .map_err(unsupported)?
        .tbs_certificate
        .serial_number;
    // `new DEROctetString(new DEROctetString(secret))`: the extension's value is the encoded inner OCTET STRING.
    let nonce = OctetString::new(rand::random::<[u8; 16]>().to_vec())
        .and_then(|o| o.to_der())
        .map_err(unsupported)?;
    let request = x509_ocsp::OcspRequest {
        tbs_request: x509_ocsp::TbsRequest {
            version: x509_ocsp::Version::V1,
            requestor_name: None,
            request_list: vec![x509_ocsp::Request {
                req_cert: x509_ocsp::CertId {
                    hash_algorithm: x509_cert::spki::AlgorithmIdentifierOwned {
                        oid: x509_cert::spki::ObjectIdentifier::new_unwrap(ID_SHA1),
                        parameters: Some(x509_cert::der::asn1::Any::null()),
                    },
                    issuer_name_hash: OctetString::new(name_hash.to_vec()).map_err(unsupported)?,
                    issuer_key_hash: OctetString::new(key_hash.to_vec()).map_err(unsupported)?,
                    serial_number: serial.clone(),
                },
                single_request_extensions: None,
            }],
            request_extensions: Some(vec![x509_cert::ext::Extension {
                extn_id: x509_cert::spki::ObjectIdentifier::new_unwrap(ID_PKIX_OCSP_NONCE),
                critical: false,
                extn_value: OctetString::new(nonce.clone()).map_err(unsupported)?,
            }]),
        },
        optional_signature: None,
    }
    .to_der()
    .map_err(unsupported)?;
    log(
        crate::logging::Level::Info,
        OCSP,
        &format!("OCSP Responder {responder}"),
    );
    // `getEncodedOCSPResponse` and `new OCSPResp(data)`: an I/O failure, a status other than 200 or bytes that are no
    // `OCSPResponse` are an `IOException`.
    const FAILED: &str = "OCSP check failed";
    let answer = crate::outgoing::blocking(|| {
        crate::outgoing::post_bytes(responder, "application/ocsp-request", request)
    })
    .map_err(|_| Failure::from(FAILED))?;
    if answer.status != 200 {
        return Err(FAILED.into());
    }
    let (status, bytes) = ocsp_response(&answer.body).ok_or(Failure::from(FAILED))?;
    match status {
        0 => {}
        2 | 3 => {
            return Err(format!("Internal error/try later. OCSP response error: {status}").into());
        }
        5 => {
            return Err(
                format!("Invalid or missing signature. OCSP response error: {status}").into(),
            );
        }
        6 => return Err(format!("Unauthorized request. OCSP response error: {status}").into()),
        _ => {
            return Err(format!("OCSP request is malformed. OCSP response error: {status}").into());
        }
    }
    let Some(basic_der) = bytes else {
        return Err("OCSP responder returned an invalid or unknown OCSP response.".into());
    };
    let (basic, reasons) = decode_basic(basic_der)?;
    let single = basic.tbs_response_data.responses.iter().find(|r| {
        r.cert_id.issuer_key_hash.as_bytes() == key_hash.as_slice()
            && r.cert_id.issuer_name_hash.as_bytes() == name_hash.as_slice()
            && r.cert_id.serial_number == serial
    });
    let Some(single) = single else {
        return Err(
            "OCSP response does not include a response for a certificate supplied in the OCSP request".into(),
        );
    };
    verify_response(&basic, basic_der, issuer, responder_cert, &nonce)?;
    let index = basic
        .tbs_response_data
        .responses
        .iter()
        .position(|r| std::ptr::eq(r, single))
        .unwrap_or(0);
    Ok(match &single.cert_status {
        x509_ocsp::CertStatus::Good(_) => OcspStatus::Good,
        x509_ocsp::CertStatus::Revoked(info) => OcspStatus::Revoked {
            reason: match reasons.get(index).copied().flatten() {
                Some(n) => CRL_REASONS.get(n as usize).copied().ok_or(n),
                None => Ok(info
                    .revocation_reason
                    .map_or("UNSPECIFIED", |r| CRL_REASONS[r as usize])),
            },
            time: i64::try_from(info.revocation_time.0.to_unix_duration().as_secs())
                .unwrap_or(i64::MAX),
        },
        x509_ocsp::CertStatus::Unknown(_) => OcspStatus::Unknown,
    })
}

/// `new BasicOCSPResp(BasicOCSPResponse.getInstance(ASN1Primitive.fromByteArray(bytes)))`: the decoded response and, per
/// single response, a revocation reason `x509-ocsp`'s `CrlReason` cannot hold (7, `UNUSED`, or beyond 10), which is
/// replaced by 0 for the decoder (same length, so the signed bytes stay those of `basic_der`). A response that does not
/// decode is `OCSPException: problem decoding object: <cause>`; the causes below are the oracle's for the inputs
/// recorded (an end-of-contents tag, nothing at all, a definite length longer than the data, an empty sequence); any
/// other failure is not ported.
fn decode_basic(der: &[u8]) -> Result<(x509_ocsp::BasicOcspResponse, Vec<Option<u32>>), Failure> {
    let problem = |cause: &str| Failure::Message(format!("problem decoding object: {cause}"));
    let Some(&tag) = der.first() else {
        return Err(problem(
            "java.lang.NullPointerException: Cannot invoke \"org.bouncycastle.asn1.ocsp.BasicOCSPResponse.getTbsResponseData()\" because \"<parameter1>\" is null",
        ));
    };
    if tag == 0 {
        return Err(problem(
            "java.io.IOException: unexpected end-of-contents marker",
        ));
    }
    let mut copy = der.to_vec();
    let reasons = patch_reasons(&mut copy);
    if let Ok(basic) = x509_ocsp::BasicOcspResponse::from_der(&copy) {
        return Ok((basic, reasons));
    }
    if let Some((declared, missing)) = truncated(der) {
        let _ = declared;
        return Err(problem(&format!(
            "java.io.EOFException: DEF length {declared} object truncated by {missing}"
        )));
    }
    if let Some((0x30, _, [])) = Reader::new(der).read() {
        return Err(problem(
            "java.lang.ArrayIndexOutOfBoundsException: Index 0 out of bounds for length 0",
        ));
    }
    Err(Failure::Unsupported)
}

/// `(declared, missing)` when the first TLV's definite length is longer than the data after its header.
fn truncated(der: &[u8]) -> Option<(usize, usize)> {
    let first = *der.get(1)?;
    let (declared, head) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in der.get(2..2 + n)? {
            len = (len << 8) | usize::from(*b);
        }
        (len, 2 + n)
    };
    let available = der.len().checked_sub(head)?;
    (declared > available).then_some((declared, declared - available))
}

/// Replaces, in `der`, every revocation reason `x509-ocsp` cannot decode (a one-byte ENUMERATED above 6 except 8..=10)
/// by 0 and returns the originals per single response (`None` where there was none or it is decodable).
fn patch_reasons(der: &mut [u8]) -> Vec<Option<u32>> {
    let base = der.as_ptr() as usize;
    let mut found: Vec<Option<usize>> = Vec::new();
    let mut walk = || -> Option<()> {
        let basic = Reader::new(der).sequence()?;
        let tbs = Reader::new(basic).sequence()?;
        let mut fields = Reader::new(tbs);
        let mut responses = None;
        while let Some((tag, _, content)) = fields.read() {
            // The first SEQUENCE after the responder id and producedAt.
            if tag == 0x30 {
                responses = Some(content);
                break;
            }
        }
        let mut singles = Reader::new(responses?);
        while let Some((0x30, _, single)) = singles.read() {
            let mut parts = Reader::new(single);
            parts.read()?;
            let (status_tag, _, revoked) = parts.read()?;
            let mut at = None;
            if status_tag == 0xa1 {
                let mut info = Reader::new(revoked);
                info.read()?;
                if let Some((0xa0, _, explicit)) = info.read()
                    && let Some((0x0a, _, [n])) = Reader::new(explicit).read()
                    && !matches!(*n, 0..=6 | 8..=10)
                {
                    at = Some(n as *const u8 as usize - base);
                }
            }
            found.push(at);
        }
        Some(())
    };
    let _ = walk();
    found
        .into_iter()
        .map(|at| {
            at.map(|i| {
                let n = u32::from(der[i]);
                der[i] = 0;
                n
            })
        })
        .collect()
}

/// `OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0] EXPLICIT SEQUENCE { responseType OID,
/// response OCTET STRING } OPTIONAL }`: the status and, for a basic response, its bytes. `None` when the bytes are no
/// `OCSPResponse`.
fn ocsp_response(body: &[u8]) -> Option<(u32, Option<&[u8]>)> {
    let mut outer = Reader::new(body);
    let content = outer.sequence()?;
    let mut fields = Reader::new(content);
    let (tag, _, status) = fields.read()?;
    if tag != 0x0a || status.is_empty() || status.len() > 4 {
        return None;
    }
    let status = status.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b));
    let basic = match fields.read() {
        Some((0xa0, _, explicit)) => {
            let bytes = Reader::new(explicit).sequence()?;
            let mut bytes = Reader::new(bytes);
            let (oid_tag, _, oid) = bytes.read()?;
            let (octets_tag, _, octets) = bytes.read()?;
            if oid_tag != 0x06 || octets_tag != 0x04 {
                return None;
            }
            let basic_oid = x509_cert::spki::ObjectIdentifier::new_unwrap(ID_PKIX_OCSP_BASIC);
            (oid == basic_oid.as_bytes()).then_some(octets)
        }
        _ => None,
    };
    Some((status, basic))
}

/// `BCOCSPProvider.verifyResponse`: the signer named by the responder id among the answer's certificates, the issuer
/// and the configured responder certificate; a delegated signer must be issued by the issuer, carry OCSPSigning and be
/// valid; then the signature, the nonce and every single response's validity interval.
fn verify_response(
    basic: &x509_ocsp::BasicOcspResponse,
    basic_der: &[u8],
    issuer: &Cert,
    responder_cert: Option<&Cert>,
    nonce: &[u8],
) -> Result<(), Failure> {
    use sha1::{Digest, Sha1};
    // `basicOcspResponse.getCerts()`, then the issuer and the configured responder certificate.
    let included: Vec<Cert> = basic
        .certs
        .iter()
        .flatten()
        .filter_map(|c| c.to_der().ok().and_then(|der| Cert::parse(&der)))
        .collect();
    let certs: Vec<&Cert> = included
        .iter()
        .chain(std::iter::once(issuer))
        .chain(responder_cert)
        .collect();
    let signer: Option<&Cert> = match &basic.tbs_response_data.responder_id {
        x509_ocsp::ResponderId::ByName(name) => {
            let canonical = name
                .to_der()
                .ok()
                .and_then(|der| dn::name(&der))
                .map(|n| dn::canonical(&n));
            certs
                .iter()
                .find(|c| canonical.as_deref() == Some(c.subject_canonical.as_str()))
                .copied()
        }
        x509_ocsp::ResponderId::ByKey(key) => {
            let key = key.as_bytes();
            certs.iter().copied().find(|c| {
                let ski = c
                    .extension::<x509_cert::ext::pkix::SubjectKeyIdentifier>("2.5.29.14")
                    .is_some_and(|ski| ski.0.as_bytes() == key);
                ski || x509_cert::Certificate::from_der(&c.der).is_ok_and(|x| {
                    Sha1::digest(
                        x.tbs_certificate
                            .subject_public_key_info
                            .subject_public_key
                            .raw_bytes(),
                    )
                    .as_slice()
                        == key
                })
            })
        }
    };
    let signer = match signer {
        Some(s) if s.der == issuer.der => Some(s),
        Some(s) if responder_cert.is_some_and(|r| r.der == s.der) => Some(s),
        Some(s) => {
            // RFC 6960 4.2.2.2, authorized responders.
            if s.issuer_canonical != issuer.subject_canonical {
                return Err(
                    "Responder's certificate is not authorized to sign OCSP responses".into(),
                );
            }
            let ocsp_signing = s
                .extension::<x509_cert::ext::pkix::ExtendedKeyUsage>("2.5.29.37")
                .is_some_and(|eku| eku.0.iter().any(|p| p.to_string() == ID_KP_OCSP_SIGNING));
            if !ocsp_signing {
                return Err("Responder's certificate not valid for signing OCSP responses".into());
            }
            check_validity(s)?;
            verify(&s.der, &issuer.spki).is_ok().then_some(s)
        }
        None => None,
    };
    let Some(signer) = signer else {
        return Err("Unable to verify OCSP Response's signature".into());
    };
    if verify(basic_der, &signer.spki).is_err() {
        return Err("Error verifying OCSP Response's signature".into());
    }
    let response_nonce = basic
        .tbs_response_data
        .response_extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id.to_string() == ID_PKIX_OCSP_NONCE);
    if response_nonce.is_some_and(|e| e.extn_value.as_bytes() != nonce) {
        return Err("Nonces do not match.".into());
    }
    let now = crate::clock::current_time_millis();
    let millis = |t: &x509_ocsp::OcspGeneralizedTime| {
        i64::try_from(t.0.to_unix_duration().as_millis()).unwrap_or(i64::MAX)
    };
    let reliable = basic.tbs_response_data.responses.iter().all(|r| {
        let this_update = millis(&r.this_update);
        let last = r.next_update.as_ref().map_or(this_update, millis);
        this_update <= now + TIME_SKEW_MILLIS && last >= now - TIME_SKEW_MILLIS
    });
    if !reliable {
        return Err("Response is unreliable: its validity interval is out-of-date".into());
    }
    Ok(())
}

/// `X509Certificate.checkValidity()` of BouncyCastle's certificate object: its `CertificateExpiredException` /
/// `CertificateNotYetValidException` message, which `check` turns into the `CertPathValidatorException`'s.
fn check_validity(c: &Cert) -> Result<(), Failure> {
    let now = crate::clock::current_time_millis() / 1000;
    let Some((not_before, not_after)) = c.validity() else {
        return Err(Failure::Unsupported);
    };
    if now > not_after {
        return Err(format!("certificate expired on {}", bc_time(not_after)).into());
    }
    if now < not_before {
        return Err(format!("certificate not valid till {}", bc_time(not_before)).into());
    }
    Ok(())
}

/// BouncyCastle's `Time.getTime()`: `yyyyMMddHHmmssGMT+00:00`.
fn bc_time(epoch: i64) -> String {
    let t = u64::try_from(epoch).ok().and_then(|s| {
        x509_cert::der::DateTime::from_unix_duration(std::time::Duration::from_secs(s)).ok()
    });
    match t {
        Some(t) => format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}GMT+00:00",
            t.year(),
            t.month(),
            t.day(),
            t.hour(),
            t.minutes(),
            t.seconds()
        ),
        None => epoch.to_string(),
    }
}

/// `validateTrust` (`verifyCertificateTrust`): BouncyCastle's path builder, from the first certificate through the
/// presented chain and the truststore's intermediates to one of its roots, each link's signature verified (revocation
/// off). Unlike the JDK's trust manager it asks a root only for its name and its key; an intermediate must be a CA.
/// `Err` is the path builder's failure.
fn validate_trust(chain: &[Cert]) -> Result<(), Failure> {
    if crate::outgoing::truststore_disabled() {
        // `truststoreProvider == null`.
        return Err("Cannot validate client certificate trust: Truststore not available. Please make sure to correctly configure truststore provider in order to be able to revalidate certificate trust".into());
    }
    let store = truststore();
    let mut builder = PathBuilder {
        roots: &store.roots,
        intermediates: store.intermediates.iter().chain(chain.iter()).collect(),
        now: crate::clock::current_time_millis() / 1000,
        failure: "Unable to find certificate chain.",
    };
    if builder.reaches(&chain[0], &mut Vec::new()) {
        Ok(())
    } else {
        Err(builder.failure.into())
    }
}

/// `PKIXCertPathBuilderSpi`.
struct PathBuilder<'a> {
    roots: &'a [Cert],
    intermediates: Vec<&'a Cert>,
    /// Epoch seconds.
    now: i64,
    /// Why the last path that was tried failed.
    failure: &'static str,
}

impl<'a> PathBuilder<'a> {
    /// Whether a path from `cert` ends at a root; `below` is the path that leads to `cert`, the end entity first.
    fn reaches(&mut self, cert: &'a Cert, below: &mut Vec<&'a Cert>) -> bool {
        if below.len() > 10 || below.iter().any(|c| c.der == cert.der) {
            return false;
        }
        let issued_by = |issuer: &Cert| {
            issuer.subject_canonical == cert.issuer_canonical
                && verify(&cert.der, &issuer.spki).is_ok()
        };
        if self.roots.iter().any(issued_by) {
            let valid = |c: &Cert| {
                c.validity()
                    .is_some_and(|(from, to)| from <= self.now && self.now <= to)
            };
            let intermediates = below.iter().skip(1).copied().chain(
                // `cert` is an intermediate itself unless it is the end entity.
                (!below.is_empty()).then_some(cert),
            );
            if valid(cert)
                && below.iter().all(|c| valid(c))
                && intermediates
                    .into_iter()
                    .all(|c| crate::trust_anchors::is_ca(&c.der))
            {
                return true;
            }
            self.failure = "Certification path could not be validated.";
            return false;
        }
        let issuers: Vec<&Cert> = self
            .intermediates
            .iter()
            .copied()
            .filter(|i| issued_by(i))
            .collect();
        if issuers.is_empty() {
            self.failure = "No issuer certificate for certificate in certification path found.";
            return false;
        }
        below.push(cert);
        let found = issuers.into_iter().any(|i| self.reaches(i, below));
        below.pop();
        found
    }
}

fn log(level: crate::logging::Level, category: &str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 0,
        message,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bc_time_matches_the_oracle() {
        // The oracle's "certificate expired on..." for a responder whose notAfter is 2020-02-01.
        assert_eq!(bc_time(1_580_515_200), "20200201000000GMT+00:00");
    }

    #[test]
    fn ocsp_response_reads_status_and_basic_bytes() {
        assert_eq!(
            ocsp_response(&[0x30, 0x03, 0x0a, 0x01, 0x03]),
            Some((3, None))
        );
        // successful, a response type other than id-pkix-ocsp-basic.
        let other = [
            0x30, 0x15, 0x0a, 0x01, 0x00, 0xa0, 0x10, 0x30, 0x0e, 0x06, 0x09, 0x2b, 0x06, 0x01,
            0x05, 0x05, 0x07, 0x30, 0x01, 0x63, 0x04, 0x01, 0x00,
        ];
        assert_eq!(ocsp_response(&other), Some((0, None)));
        assert_eq!(ocsp_response(b"not an OCSP response\n"), None);
    }
}
