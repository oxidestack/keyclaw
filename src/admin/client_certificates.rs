//! `ClientAttributeCertificateResource`'s key store methods: `download` and `generate-and-download` (a JKS or PKCS12
//! key store of the client's key pair, or of a new one, and the realm's RSA certificate), and `upload` /
//! `upload-certificate` (`CertificateInfoHelper.getCertificateFromRequest`: a PEM certificate, a PEM public key or a
//! key store's key and certificate, stored by `updateClientModelCertificateInfo`; a JSON Web Key Set's signing key, kept
//! as the client's `jwks.string` by `updateClientModelJwksString`), and `GET` of a client whose `jwks.string` is in use.
//!
//! Key stores are written with the `jks` crate (SUN's JKS format and `KeyProtector`), by [`write_pkcs12`] (PKCS #12
//! on the `pkcs12` crate's key derivation) and by [`crate::crypto::keystore::write_bcfks`], and read with
//! [`crate::crypto::keystore`]. Their bytes differ from the oracle's run to run by design (salts, entry timestamps):
//! what is compared is their parsed content.

use super::auth::AdminAuth;
use super::clients::{
    certificate_rep, client_rows, commit, event, key_pair_certificate, relative_path,
};
use super::events::Operation;
use super::users::server_error;
use super::{SERVER_ERROR, error};
use crate::crypto::jwk::{KeyError, KeySetError};
use crate::http1::{Request, Response};
use crate::json::json_string;
use crate::json::{self, BindError, Class, Json, Shape};
use crate::realm::import::clients as model_clients;
use crate::realm::model::Client;
use crate::realm::rows::Staging;
use crate::realm::{Material, Realm};

/// `KeyStoreConfig`, in field order.
static KEY_STORE_CONFIG: Class = Class {
    name: "KeyStoreConfig",
    properties: &[
        ("realmCertificate", Shape::Bool),
        ("storePassword", Shape::Str),
        ("keyPassword", Shape::Str),
        ("keyAlias", Shape::Str),
        ("realmAlias", Shape::Str),
        ("format", Shape::Str),
        ("keySize", Shape::Int),
        ("validity", Shape::Int),
    ],
};

/// `CryptoIntegration.getProvider().getSupportedKeyStoreTypes()` of the default provider, as its `Set` prints.
const SUPPORTED: &str = "[JKS, PKCS12, BCFKS]";

/// `KeycloakModelUtils.DEFAULT_RSA_KEY_SIZE`, `DEFAULT_CERTIFICATE_VALIDITY_YEARS`.
const DEFAULT_KEY_SIZE: i64 = 4096;
const DEFAULT_VALIDITY_YEARS: i64 = 3;

/// A bound `KeyStoreConfig`.
#[derive(Debug, Default)]
struct Config {
    realm_certificate: Option<bool>,
    store_password: Option<String>,
    key_password: Option<String>,
    key_alias: Option<String>,
    realm_alias: Option<String>,
    format: Option<String>,
    key_size: Option<i64>,
    validity: Option<i64>,
}

fn config(request: &Request) -> Result<Option<Config>, Response> {
    let root = match json::bind(&request.body, &KEY_STORE_CONFIG) {
        Ok(root) => root,
        Err((BindError::Null, _)) => return Ok(None),
        Err((e, class)) => return Err(e.response(class)),
    };
    let members = root.members().map(<[_]>::to_vec).unwrap_or_default();
    let text = |name: &str| match super::clients::member(&members, name) {
        Some(Json::String(s) | Json::Number(s)) => Some(s.clone()),
        Some(Json::Bool(b)) => Some(b.to_string()),
        _ => None,
    };
    let int = |name: &str| text(name).and_then(|t| t.parse::<i64>().ok());
    Ok(Some(Config {
        realm_certificate: match super::clients::member(&members, "realmCertificate") {
            Some(Json::Bool(b)) => Some(*b),
            Some(Json::String(s)) => Some(s.eq_ignore_ascii_case("true")),
            _ => None,
        },
        store_password: text("storePassword"),
        key_password: text("keyPassword"),
        key_alias: text("keyAlias"),
        realm_alias: text("realmAlias"),
        format: text("format"),
        key_size: int("keySize"),
        validity: int("validity"),
    }))
}

/// `KeystoreUtil.KeystoreFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Jks,
    Pkcs12,
    Bcfks,
}

/// `KeystoreFormat.valueOf(name)`: the exact constant name.
fn value_of(name: &str) -> Option<Format> {
    match name {
        "JKS" => Some(Format::Jks),
        "PKCS12" => Some(Format::Pkcs12),
        "BCFKS" => Some(Format::Bcfks),
        _ => None,
    }
}

/// `checkKeystoreFormat`: a format that is not a constant name once upper-cased is `NotAcceptableException`.
fn check_format(target: &Realm, config: &Config) -> Result<(), Response> {
    match &config.format {
        Some(f) if value_of(&f.to_uppercase()).is_none() => {
            let mut r = error(
                Some(target),
                406,
                format!(
                    r#"{{"error":{}}}"#,
                    json_string(&format!(
                        "Not supported keystore format. Supported keystore formats: {SUPPORTED}"
                    ))
                ),
            );
            r.reason = Some("Not Acceptable".into());
            Err(r)
        }
        _ => Ok(()),
    }
}

/// `ErrorResponseException(error, description, BAD_REQUEST)`.
pub(super) fn bad_request(target: &Realm, error_code: &str, description: &str) -> Response {
    error(
        Some(target),
        400,
        format!(
            r#"{{"error":{},"error_description":{}}}"#,
            json_string(error_code),
            json_string(description)
        ),
    )
}

/// A `BadRequestException(message)` / `NotFoundException(message)`: `{"error": message}`.
pub(super) fn plain(target: &Realm, status: u16, message: &str) -> Response {
    error(
        Some(target),
        status,
        format!(r#"{{"error":{}}}"#, json_string(message)),
    )
}

/// The binary answer of a `@Produces(APPLICATION_OCTET_STREAM)` `@NoCache` method.
fn octets(target: &Realm, bytes: Vec<u8>) -> Response {
    let r = Response::new(200)
        .header("content-length", bytes.len().to_string())
        .header("Cache-Control", "no-cache")
        .header("Content-Type", "application/octet-stream")
        .length_by_vertx();
    // Not a JSON answer: the generic header set, without `X-Frame-Options`.
    crate::realm::http::security_headers(r, Some(target), false).body(bytes)
}

/// `checkKeystoreFormat(null)` of a JSON `null` body.
fn null_config() -> Response {
    super::uncaught_null(
        None,
        "org.keycloak.representations.KeyStoreConfig.getFormat()",
        "config",
    )
}

/// `POST clients/{id}/certificates/{attr}/download`: `ClientAttributeCertificateResource.getKeystore`.
pub async fn download(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    attr: &str,
) -> Response {
    let p = auth.on(target);
    // `auth.clients().requireView(client)`.
    if let Err(r) = p.require(p.can_view_client(&client.id)) {
        return r;
    }
    let config = match config(request) {
        Ok(Some(c)) => c,
        // `checkKeystoreFormat(null)`: a NullPointerException.
        Ok(None) => return null_config(),
        Err(r) => return r,
    };
    if let Err(r) = check_format(target, &config) {
        return r;
    }
    if jwks_in_use(client) {
        // `getCertificateFromClient` of a JWKS client: a public key only, so neither key nor certificate.
        return plain(target, 404, "keypair not generated for client");
    }
    let get = |suffix: &str| {
        client
            .attribute(&format!("{attr}.{suffix}"))
            .map(str::to_owned)
    };
    let (private_pem, cert_pem) = (get("private.key"), get("certificate"));
    if private_pem.is_none() && cert_pem.is_none() {
        return plain(target, 404, "keypair not generated for client");
    }
    if private_pem.is_some() && config.key_password.is_none() {
        return bad_request(
            target,
            "password-missing",
            "Need to specify a key password for jks download",
        );
    }
    if config.store_password.is_none() {
        return bad_request(
            target,
            "password-missing",
            "Need to specify a store password for jks download",
        );
    }
    match keystore(
        target,
        client,
        &config,
        private_pem.as_deref(),
        cert_pem.as_deref(),
    ) {
        Ok(bytes) => octets(target, bytes),
        Err(r) => r,
    }
}

/// `KeycloakErrorHandler`'s record for a certificate upload `PemUtils.decodeCertificate` cannot read (oracle, wave 119:
/// the text of an input without a PEM header; the exception chain is `Caused by:` lines).
pub(super) fn uncaught_certificate_pem() -> Response {
    const BC: &str = "org.bouncycastle.jcajce.provider.asymmetric.x509.CertificateFactory$ExCertificateException: parsing issue: malformed PEM data: no header found";
    super::uncaught(&format!(
        "java.lang.RuntimeException: org.keycloak.common.util.PemException: {BC}\nCaused by: org.keycloak.common.util.PemException: {BC}\nCaused by: {BC}\nCaused by: java.io.IOException: malformed PEM data: no header found"
    ))
}

/// The same for a public key `PemUtils.decodePublicKey` cannot read.
pub(super) fn uncaught_public_key_pem() -> Response {
    const SPEC: &str = "java.security.spec.InvalidKeySpecException: encoded key spec not recognized: failed to construct sequence from byte[]: EOF found reading length";
    super::uncaught(&format!(
        "java.lang.RuntimeException: org.keycloak.common.util.PemException: {SPEC}\nCaused by: org.keycloak.common.util.PemException: {SPEC}\nCaused by: {SPEC}"
    ))
}

/// `uploadForm.getFirst("keyAlias").asString()` of a key store upload without the part.
pub(super) fn uncaught_missing_key_alias() -> Response {
    super::uncaught(
        "java.lang.NullPointerException: Cannot invoke \"org.keycloak.http.FormPartValue.asString()\" because the return value of \"jakarta.ws.rs.core.MultivaluedMap.getFirst(Object)\" is null",
    )
}

/// A key set with a null key: `JWK.getPublicKeyUse()` on null.
pub(super) fn uncaught_null_jwk() -> Response {
    super::uncaught_null(None, "org.keycloak.jose.jwk.JWK.getPublicKeyUse()", "jwk")
}

/// `POST clients/{id}/certificates/{attr}/generate-and-download`: `generateAndGetKeystore`. Only the certificate is
/// kept on the client.
pub async fn generate_and_download(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    attr: &str,
) -> Response {
    let p = auth.on(target);
    // `auth.clients().requireConfigure(client)`.
    if let Err(r) = p.require(p.can_configure_client(&client.id)) {
        return r;
    }
    let config = match config(request) {
        Ok(Some(c)) => c,
        Ok(None) => return null_config(),
        Err(r) => return r,
    };
    if let Err(r) = check_format(target, &config) {
        return r;
    }
    if config.key_password.is_none() {
        return bad_request(
            target,
            "password-missing",
            "Need to specify a key password for jks generation and download",
        );
    }
    if config.store_password.is_none() {
        return bad_request(
            target,
            "password-missing",
            "Need to specify a store password for jks generation and download",
        );
    }
    let key_size = config
        .key_size
        .filter(|s| *s > 0)
        .unwrap_or(DEFAULT_KEY_SIZE);
    let validity = config
        .validity
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_VALIDITY_YEARS);
    let Ok(bits) = usize::try_from(key_size) else {
        return error(None, 500, SERVER_ERROR);
    };
    // `generateV1SelfSignedCertificate` signs with SHA256withRSA: a key too short for the digest (under 496 bits) cannot.
    if bits < 496 {
        return super::uncaught(
            "java.lang.RuntimeException: Error creating X509v1Certificate.\nCaused by: org.bouncycastle.operator.RuntimeOperatorException: exception obtaining signature: java.lang.IllegalArgumentException: input data too large\nCaused by: java.security.SignatureException: java.lang.IllegalArgumentException: input data too large",
        );
    }
    let Some((certificate, private_key)) = key_pair_certificate(&client.client_id, bits, validity)
    else {
        return error(None, 500, SERVER_ERROR);
    };
    let bytes = match keystore(
        target,
        client,
        &config,
        Some(&private_key),
        Some(&certificate),
    ) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let rep = certificate_rep(None, None, Some(&certificate), None);
    if let Err(r) = store_certificate_info(
        request,
        auth,
        target,
        client,
        attr,
        None,
        None,
        Some(&certificate),
        None,
        rep,
    )
    .await
    {
        return r;
    }
    octets(target, bytes)
}

/// `use.jwks.string` on an OIDC client: `getCertificateFromClient` reads the JWKS instead of the attributes.
fn jwks_in_use(client: &Client) -> bool {
    client.protocol.as_deref() == Some("openid-connect")
        && client
            .attribute("use.jwks.string")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

/// `getKeystore(config, privatePem, certPem)`: the key entry (or the certificate alone) under `keyAlias` (the client
/// id by default), and unless `realmCertificate` is false the realm's active RSA certificate under `realmAlias` (the
/// realm name by default). Passwords are trimmed.
fn keystore(
    target: &Realm,
    client: &Client,
    config: &Config,
    private_pem: Option<&str>,
    cert_pem: Option<&str>,
) -> Result<Vec<u8>, Response> {
    let fail = |message: &str| {
        super::warn(&format!("keyclaw: client key store: {message}"));
        error(None, 500, SERVER_ERROR)
    };
    // `KeystoreFormat.valueOf(format)`: null and names not in upper case fail here (500).
    let Some(format) = config.format.as_deref().and_then(value_of) else {
        return Err(fail("no keystore format constant"));
    };
    let alias = config
        .key_alias
        .clone()
        .unwrap_or_else(|| client.client_id.clone());
    let decode = |pem: &str| crate::crypto::b64_decode(&mime_base64(&remove_begin_end(pem)));
    let Some(cert) = cert_pem.and_then(decode) else {
        return Err(fail("the client has no certificate"));
    };
    let key = match private_pem {
        Some(pem) => Some(
            pkcs8(&decode(pem).ok_or_else(|| fail("undecodable private key"))?)
                .ok_or_else(|| fail("not an RSA or EC PKCS #8 private key"))?,
        ),
        None => None,
    };
    let realm_cert = if config.realm_certificate != Some(false) {
        let key = crate::realm::keys::active_or_fallback_blocking(target, "SIG", "RS256")
            .map_err(|e| fail(&e))?;
        match &key.material {
            Material::Rsa {
                certificate: Some(c),
                ..
            } => Some((
                config
                    .realm_alias
                    .clone()
                    .unwrap_or_else(|| target.name.clone()),
                c.der.clone(),
            )),
            _ => return Err(fail("the realm's RSA key has no certificate")),
        }
    } else {
        None
    };
    let key_password = config
        .key_password
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let store_password = config
        .store_password
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();
    let entries = Entries {
        alias: &alias,
        key: key.as_deref(),
        cert: &cert,
        realm: realm_cert.as_ref().map(|(a, c)| (a.as_str(), c.as_slice())),
    };
    match format {
        Format::Jks => write_jks(&entries, key_password, store_password).map_err(|e| fail(&e)),
        // BouncyCastle's PKCS12 store (`DefaultCryptoProvider.getKeyStore`): the key password is not used, the key is
        // protected with the store password (oracle, 2026-10-04: its downloads open with the store password only).
        Format::Pkcs12 => {
            write_pkcs12(&entries, store_password, store_password).map_err(|e| fail(&e))
        }
        // BouncyCastle's BCFKS store: the key is protected with the key password (oracle, 2026-10-05).
        Format::Bcfks => Ok(write_bcfks(&entries, key_password, store_password)),
    }
}

/// `PemUtils.decodePrivateKey` ("supported algorithms: RSA, EC"): the stored key as PKCS #8 (keys stored as PKCS #1
/// `RSAPrivateKey` are wrapped). An EC key stored as SEC1 `ECPrivateKey`, as uploads store it, is refused there too.
fn pkcs8(der: &[u8]) -> Option<Vec<u8>> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
    if rsa::PrivateKey::from_pkcs8_der(der).is_ok() {
        return Some(der.to_vec());
    }
    if crate::crypto::keystore::ber::parse(der)
        .and_then(|n| n.sequence())
        .and_then(|info| {
            info.get(1)
                .and_then(|a| a.sequence())
                .and_then(|a| a.first().and_then(|o| o.oid()))
        })
        == Some(crate::crypto::keystore::OID_EC)
    {
        return Some(der.to_vec());
    }
    let key = rsa::PrivateKey::from_pkcs1_der(der).ok()?;
    Some(key.to_pkcs8_der().ok()?.as_bytes().to_vec())
}

/// `KeycloakModelUtils.getPemFromKey` (BouncyCastle's `JcaMiscPEMGenerator` over `key.getEncoded()`): an RSA key as
/// its PKCS #1 `RSAPrivateKey` and an EC key as its SEC1 `ECPrivateKey` (the PKCS #8 `privateKey` octets), as the
/// oracle stores and answers them; other keys as their PKCS #8 encoding. A key SUN decoded (`sun`, a JKS store)
/// encodes an Edwards curve key as a version 1 `PrivateKeyInfo` without the public key; BouncyCastle keeps the
/// encoding it read (oracle, 2026-10-05).
fn stored_key(pkcs8: Vec<u8>, sun: bool) -> Vec<u8> {
    use crate::crypto::der::{integer_unsigned, sequence, tlv};
    use crate::crypto::keystore::ber;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    if let Some(der) = rsa::PrivateKey::from_pkcs8_der(&pkcs8)
        .ok()
        .and_then(|k| k.to_pkcs1_der().ok())
    {
        return der.as_bytes().to_vec();
    }
    let Some(info) = ber::parse(&pkcs8).and_then(|n| n.sequence()) else {
        return pkcs8;
    };
    let algorithm = info.get(1).and_then(|a| a.sequence());
    let oid = algorithm
        .as_ref()
        .and_then(|a| a.first().and_then(|o| o.oid()));
    let private = info.get(2).filter(|p| p.tag == ber::OCTET_STRING);
    match (oid, private) {
        (Some(crate::crypto::keystore::OID_EC), Some(p)) if sun => p.body.to_vec(),
        (Some(crate::crypto::keystore::OID_EC), Some(p)) => {
            let curve = algorithm.as_ref().and_then(|a| a.get(1));
            bc_ec_private_key(p.body, curve.map(|c| c.raw))
        }
        (
            Some(crate::crypto::keystore::OID_ED25519 | crate::crypto::keystore::OID_ED448),
            Some(p),
        ) if sun => sequence(&[
            integer_unsigned(&[0]),
            info[1].raw.to_vec(),
            tlv(ber::OCTET_STRING, p.body),
        ]),
        _ => pkcs8,
    }
}

/// BouncyCastle's `ECPrivateKey` encoding of a key it loaded: the SEC1 sequence with the named-curve parameters as
/// `[0]` (the PKCS #8 algorithm's curve), then the public key `[1]` when the stored one has it. SUN leaves `[0]` out
/// of the `privateKey` octets, so a PKCS12 or BCFKS key read by BouncyCastle is rebuilt (oracle, 2026-10-06).
fn bc_ec_private_key(sec1: &[u8], curve: Option<&[u8]>) -> Vec<u8> {
    use crate::crypto::der::{sequence, tlv};
    use crate::crypto::keystore::ber;
    let Some(curve) = curve.filter(|c| c.first() == Some(&ber::OID)) else {
        return sec1.to_vec();
    };
    let Some(items) = ber::parse(sec1).and_then(|n| n.sequence()) else {
        return sec1.to_vec();
    };
    let (Some(version), Some(d)) = (items.first(), items.get(1)) else {
        return sec1.to_vec();
    };
    let mut parts = vec![version.raw.to_vec(), d.raw.to_vec(), tlv(0xA0, curve)];
    if let Some(public) = items.iter().skip(2).find(|n| n.tag == 0xA1) {
        parts.push(public.raw.to_vec());
    }
    sequence(&parts)
}

/// What goes into a downloaded key store.
struct Entries<'a> {
    alias: &'a str,
    /// The PKCS #8 private key, when the client has one.
    key: Option<&'a [u8]>,
    cert: &'a [u8],
    /// The realm's certificate and its alias.
    realm: Option<(&'a str, &'a [u8])>,
}

/// Java `char`s as big-endian bytes, as SUN's JKS digest and `KeyProtector` take a password.
fn java_password_bytes(password: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(password)
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect()
}

fn write_bcfks(entries: &Entries, key_password: &str, store_password: &str) -> Vec<u8> {
    use crate::crypto::keystore::BcfksEntry;
    let mut out = vec![match entries.key {
        Some(pkcs8) => BcfksEntry::PrivateKey {
            alias: entries.alias,
            pkcs8,
            chain: vec![entries.cert],
        },
        None => BcfksEntry::Certificate {
            alias: entries.alias,
            der: entries.cert,
        },
    }];
    if let Some((alias, der)) = entries.realm {
        out.push(BcfksEntry::Certificate { alias, der });
    }
    crate::crypto::keystore::write_bcfks(&out, store_password, key_password)
}

fn write_jks(
    entries: &Entries,
    key_password: &str,
    store_password: &str,
) -> Result<Vec<u8>, String> {
    let options = jks::KeyStoreOptions {
        min_password_len: 0,
        password_bytes: java_password_bytes,
        ..jks::KeyStoreOptions::default()
    };
    let mut store = jks::KeyStore::with_options(options);
    let now = std::time::SystemTime::now();
    let certificate = |der: &[u8]| jks::Certificate {
        cert_type: "X.509".into(),
        content: der.to_vec(),
    };
    match entries.key {
        Some(key) => {
            let entry = jks::PrivateKeyEntry {
                creation_time: now,
                private_key: key.to_vec(),
                certificate_chain: vec![certificate(entries.cert)],
            };
            store
                .set_private_key_entry(entries.alias, entry, key_password.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        None => {
            let entry = jks::TrustedCertificateEntry {
                creation_time: now,
                certificate: certificate(entries.cert),
            };
            store
                .set_trusted_certificate_entry(entries.alias, entry)
                .map_err(|e| e.to_string())?;
        }
    }
    if let Some((alias, der)) = entries.realm {
        let entry = jks::TrustedCertificateEntry {
            creation_time: now,
            certificate: certificate(der),
        };
        store
            .set_trusted_certificate_entry(alias, entry)
            .map_err(|e| e.to_string())?;
    }
    let mut out = Vec::new();
    store
        .store(&mut out, store_password.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// PKCS #12: the key bag shrouded with `key_password` and the certificate bags encrypted with `store_password`, both
/// PBES2 (PBKDF2-HMAC-SHA256, 10000 iterations, AES-256-CBC), and an HMAC-SHA256 MAC under the store password; a
/// trusted certificate carries Oracle's trusted-key-usage attribute, which both SUN's and BouncyCastle's readers take
/// for a trusted certificate entry. (`p12-keystore` writes PKCS #12 under one password only; this writer keeps the two
/// apart for readers that need it, and Keycloak's own store passes the store password for both.)
fn write_pkcs12(
    entries: &Entries,
    key_password: &str,
    store_password: &str,
) -> Result<Vec<u8>, String> {
    use crate::crypto::der::{null, sequence, set, tlv};
    const ITERATIONS: u32 = 10_000;
    let oid = |dotted: &str| crate::crypto::der::oid(&oid_body(dotted));
    let explicit0 = |content: Vec<u8>| tlv(0xa0, &content);
    let octets = |b: &[u8]| tlv(0x04, b);
    let integer = |n: u32| crate::crypto::der::integer_unsigned(&n.to_be_bytes());
    let bmp = |s: &str| {
        tlv(
            0x1e,
            &s.encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect::<Vec<u8>>(),
        )
    };
    let attribute = |id: &str, value: Vec<u8>| sequence(&[oid(id), set(&[value])]);
    // PBES2 over `data`: (AlgorithmIdentifier, ciphertext).
    let pbes2 = |password: &str, data: &[u8]| -> (Vec<u8>, Vec<u8>) {
        use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
        let salt = crate::crypto::random_bytes(20);
        let iv = crate::crypto::random_bytes(16);
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, ITERATIONS, &mut key);
        let encrypted = cbc::Encryptor::<aes::Aes256>::new(&key.into(), iv.as_slice().into())
            .encrypt_padded_vec_mut::<Pkcs7>(data);
        let algorithm = sequence(&[
            oid("1.2.840.113549.1.5.13"),
            sequence(&[
                sequence(&[
                    oid("1.2.840.113549.1.5.12"),
                    sequence(&[
                        octets(&salt),
                        integer(ITERATIONS),
                        integer(32),
                        sequence(&[oid("1.2.840.113549.2.9"), null()]),
                    ]),
                ]),
                sequence(&[oid("2.16.840.1.101.3.4.1.42"), octets(&iv)]),
            ]),
        ]);
        (algorithm, encrypted)
    };
    let local_key_id = octets(format!("Time {}", crate::clock::current_time_millis()).as_bytes());
    let cert_bag = |der: &[u8], attributes: Vec<Vec<u8>>| {
        sequence(&[
            oid("1.2.840.113549.1.12.10.1.3"),
            explicit0(sequence(&[
                oid("1.2.840.113549.1.9.22.1"),
                explicit0(octets(der)),
            ])),
            set(&attributes),
        ])
    };
    let mut cert_bags = Vec::new();
    let mut key_bags = Vec::new();
    match entries.key {
        Some(key) => {
            let (algorithm, encrypted) = pbes2(key_password, key);
            key_bags.push(sequence(&[
                oid("1.2.840.113549.1.12.10.1.2"),
                explicit0(sequence(&[algorithm, octets(&encrypted)])),
                set(&[
                    attribute("1.2.840.113549.1.9.21", local_key_id.clone()),
                    attribute("1.2.840.113549.1.9.20", bmp(entries.alias)),
                ]),
            ]));
            cert_bags.push(cert_bag(
                entries.cert,
                vec![
                    attribute("1.2.840.113549.1.9.21", local_key_id.clone()),
                    attribute("1.2.840.113549.1.9.20", bmp(entries.alias)),
                ],
            ));
        }
        None => cert_bags.push(cert_bag(entries.cert, trusted_attributes(entries.alias))),
    }
    if let Some((alias, der)) = entries.realm {
        cert_bags.push(cert_bag(der, trusted_attributes(alias)));
    }
    let data =
        |content: &[u8]| sequence(&[oid("1.2.840.113549.1.7.1"), explicit0(octets(content))]);
    let mut safes = Vec::new();
    if !key_bags.is_empty() {
        safes.push(data(&sequence(&key_bags)));
    }
    let (algorithm, encrypted) = pbes2(store_password, &sequence(&cert_bags));
    safes.push(sequence(&[
        oid("1.2.840.113549.1.7.6"),
        explicit0(sequence(&[
            integer(0),
            sequence(&[
                oid("1.2.840.113549.1.7.1"),
                algorithm,
                tlv(0x80, &encrypted),
            ]),
        ])),
    ]));
    let auth_safe = sequence(&safes);
    let mac_salt = crate::crypto::random_bytes(20);
    let mac_key = pkcs12::kdf::derive_key::<sha2::Sha256>(
        &crate::crypto::keystore::pkcs12_password_bytes(store_password),
        &mac_salt,
        pkcs12::kdf::Pkcs12KeyType::Mac,
        ITERATIONS as i32,
        32,
    );
    let mac = {
        use hmac::Mac;
        let mut m =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(&mac_key).map_err(|e| e.to_string())?;
        m.update(&auth_safe);
        m.finalize().into_bytes().to_vec()
    };
    let mac_data = sequence(&[
        sequence(&[
            sequence(&[oid("2.16.840.1.101.3.4.2.1"), null()]),
            octets(&mac),
        ]),
        octets(&mac_salt),
        integer(ITERATIONS),
    ]);
    Ok(sequence(&[integer(3), data(&auth_safe), mac_data]))
}

/// A trusted certificate bag's attributes: `friendlyName` and Oracle's trusted key usage (any extended key usage).
fn trusted_attributes(alias: &str) -> Vec<Vec<u8>> {
    use crate::crypto::der::{oid, sequence, set, tlv};
    let bmp = tlv(
        0x1e,
        &alias
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<u8>>(),
    );
    vec![
        sequence(&[oid(&oid_body("1.2.840.113549.1.9.20")), set(&[bmp])]),
        sequence(&[
            oid(&oid_body("2.16.840.1.113894.746875.1.1")),
            set(&[oid(&oid_body("2.5.29.37.0"))]),
        ]),
    ]
}

/// The content octets of a dotted object identifier.
fn oid_body(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|a| a.parse().expect("OID arc"))
        .collect();
    let mut out = Vec::new();
    let mut push = |mut v: u64| {
        let mut chunk = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            chunk.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        chunk.reverse();
        out.extend(chunk);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    out
}

/// `CertificateInfoHelper.updateClientModelCertificateInfo` (attributes set or removed; the JWKS attributes of an OIDC
/// client removed), then the ACTION admin event with `rep`.
#[allow(clippy::too_many_arguments)]
async fn store_certificate_info(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    attr: &str,
    private_key: Option<&str>,
    public_key: Option<&str>,
    certificate: Option<&str>,
    kid: Option<&str>,
    rep: String,
) -> Result<(), Response> {
    let mut attributes: Vec<(String, Option<&str>)> = [
        ("private.key", private_key),
        ("public.key", public_key),
        ("certificate", certificate),
        ("kid", kid),
    ]
    .into_iter()
    .map(|(suffix, value)| (format!("{attr}.{suffix}"), value))
    .collect();
    if client.protocol.as_deref() == Some("openid-connect") {
        attributes.extend([
            ("use.jwks.string".to_owned(), None),
            ("jwks.string".to_owned(), None),
        ]);
    }
    store_attributes(request, auth, target, client, &attributes, rep).await
}

/// `CertificateInfoHelper.updateClientModelJwksString`: the four attributes removed, the key set kept as the client's
/// `jwks.string` and `use.jwks.string` on; then the ACTION admin event with `rep`.
async fn store_jwks_string(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    attr: &str,
    jwks: &str,
    rep: String,
) -> Result<(), Response> {
    let mut attributes: Vec<(String, Option<&str>)> =
        ["private.key", "public.key", "certificate", "kid"]
            .into_iter()
            .map(|suffix| (format!("{attr}.{suffix}"), None))
            .collect();
    attributes.extend([
        ("use.jwks.string".to_owned(), Some("true")),
        ("jwks.string".to_owned(), Some(jwks)),
    ]);
    store_attributes(request, auth, target, client, &attributes, rep).await
}

/// `setOrRemoveAttr` of each attribute in order, committed with the ACTION admin event carrying `rep`.
async fn store_attributes(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    attributes: &[(String, Option<&str>)],
    rep: String,
) -> Result<(), Response> {
    let tables = client_rows(&target.id, &client.id)
        .await
        .map_err(|e| server_error(&e))?;
    let mut st = Staging::stored(tables);
    for (name, value) in attributes {
        model_clients::set_attribute(&mut st, &client.id, name, *value);
    }
    let (_, writes) = st.finish();
    let ev = event(
        request,
        auth,
        target,
        "CLIENT",
        Operation::Action,
        &relative_path(request, target),
    )
    .representation(rep);
    commit(target, writes, Some(&ev)).await
}

// ---------------------------------------------------------------------------------------------------------------
// Uploads
// ---------------------------------------------------------------------------------------------------------------

/// `CertificateInfoHelper.CERTIFICATE_PEM`, `PUBLIC_KEY_PEM`, `JSON_WEB_KEY_SET`.
pub(super) const CERTIFICATE_PEM: &str = "Certificate PEM";
pub(super) const PUBLIC_KEY_PEM: &str = "Public Key PEM";
pub(super) const JSON_WEB_KEY_SET: &str = "JSON Web Key Set";

/// The parts of a `multipart/form-data` body: (name, content) in order.
pub(super) async fn form_parts(request: &Request) -> Option<Vec<(String, Vec<u8>)>> {
    let content_type = request.header("Content-Type")?;
    let boundary = multer::parse_boundary(content_type).ok()?;
    let mut form = multer::Multipart::with_reader(request.body.as_slice(), boundary);
    let mut parts = Vec::new();
    while let Ok(Some(field)) = form.next_field().await {
        let name = field.name().unwrap_or_default().to_owned();
        let bytes = field.bytes().await.ok()?;
        parts.push((name, bytes.to_vec()));
    }
    Some(parts)
}

/// `POST clients/{id}/certificates/{attr}/upload` and `upload-certificate`: `uploadJks` / `uploadJksCertificate`.
pub async fn upload(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    attr: &str,
) -> Response {
    let p = auth.on(target);
    // `uploadJks`: `requireConfigure(client)`; `uploadJksCertificate`: `requireManage(client)`.
    let allowed = if request
        .path()
        .trim_end_matches('/')
        .ends_with("/upload-certificate")
    {
        p.can_manage_client(&client.id)
    } else {
        p.can_configure_client(&client.id)
    };
    if let Err(r) = p.require(allowed) {
        return r;
    }
    let Some(parts) = form_parts(request).await else {
        return plain(target, 400, "keystoreFormat cannot be null");
    };
    let first = |name: &str| {
        parts
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    };
    let Some(format) = first("keystoreFormat").map(|f| String::from_utf8_lossy(f).into_owned())
    else {
        return plain(target, 400, "keystoreFormat cannot be null");
    };
    // `Strings.isEmpty(inputParts.asString())`: an empty part reads as no string (`asString` throws, ignored), so only
    // a missing part is refused here (oracle, 2026-10-04).
    let Some(file) = first("file") else {
        return plain(target, 400, "file cannot be empty");
    };
    let text = || String::from_utf8_lossy(file).into_owned();
    let (private_key, public_key, certificate) = match format.as_str() {
        CERTIFICATE_PEM => {
            let pem = remove_begin_end(&text());
            // `PemUtils.decodeCertificate` of nothing decodes nothing.
            if !pem.is_empty()
                && crate::crypto::b64_decode(&mime_base64(&pem))
                    .and_then(|der| crate::crypto::der::certificate_spki(&der))
                    .is_none()
            {
                return uncaught_certificate_pem();
            }
            (None, None, Some(pem))
        }
        PUBLIC_KEY_PEM => {
            let pem = text();
            if crate::crypto::b64_decode(&mime_base64(&remove_begin_end(&pem)))
                .is_none_or(|der| !is_spki(&der))
            {
                return uncaught_public_key_pem();
            }
            (None, Some(pem), None)
        }
        JSON_WEB_KEY_SET => return upload_jwks(request, auth, target, client, attr, &text()).await,
        other => {
            let Some(alias) = first("keyAlias").map(|a| String::from_utf8_lossy(a).into_owned())
            else {
                // `uploadForm.getFirst("keyAlias").asString()`: a NullPointerException.
                return uncaught_missing_key_alias();
            };
            let key_password =
                first("keyPassword").map(|a| String::from_utf8_lossy(a).into_owned());
            let store_password = first("storePassword")
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .unwrap_or_default();
            match load_keystore(
                other,
                file,
                &alias,
                key_password.as_deref(),
                &store_password,
            ) {
                Ok(found) => found,
                Err(f) => {
                    super::log_error_in(
                        super::CERTIFICATE_INFO_HELPER,
                        &super::with_exception("Error loading keystore", &f.exception),
                    );
                    return plain(target, 400, &f.message);
                }
            }
        }
    };
    if public_key.is_none() && certificate.is_none() {
        return bad_request(
            target,
            "certificate-not-found",
            "Certificate or key with given alias not found in the keystore",
        );
    }
    let rep = certificate_rep(
        private_key.as_deref(),
        public_key.as_deref(),
        certificate.as_deref(),
        None,
    );
    if let Err(r) = store_certificate_info(
        request,
        auth,
        target,
        client,
        attr,
        private_key.as_deref(),
        public_key.as_deref(),
        certificate.as_deref(),
        None,
        rep.clone(),
    )
    .await
    {
        return r;
    }
    // Not `@NoCache`.
    super::entity_with(Some(target), rep, false)
}

/// The JSON Web Key Set part of `getCertificateFromRequest` and `uploadJks`: `jwksStringToSigCertificateRepresentation`
/// (its `IllegalStateException`s are `certificate-not-found`), then for an OIDC client `updateClientModelJwksString`,
/// for others the public key and kid stored as attributes. The answer and the event carry the uploaded text as `jwks`.
async fn upload_jwks(
    request: &Request,
    auth: &AdminAuth,
    target: &Realm,
    client: &Client,
    attr: &str,
    jwks: &str,
) -> Response {
    let (public_key, kid) = match sig_certificate(jwks) {
        Ok(found) => found,
        // A null key is a NullPointerException, not an IllegalStateException.
        Err(JwksFailure::KeySet(KeySetError::NullKey)) => return uncaught_null_jwk(),
        Err(JwksFailure::KeySet(_)) => {
            return bad_request(
                target,
                "certificate-not-found",
                "Certificate or key with given alias not found in the keystore",
            );
        }
        Err(JwksFailure::Key(e)) => return key_failure(None, &e),
    };
    let rep = jwks_rep(&public_key, kid.as_deref(), jwks);
    let stored = if client.protocol.as_deref() == Some("openid-connect") {
        store_jwks_string(request, auth, target, client, attr, jwks, rep.clone()).await
    } else {
        store_certificate_info(
            request,
            auth,
            target,
            client,
            attr,
            None,
            Some(&public_key),
            None,
            kid.as_deref(),
            rep.clone(),
        )
        .await
    };
    if let Err(r) = stored {
        return r;
    }
    // Not `@NoCache`.
    super::entity_with(Some(target), rep, false)
}

/// `GET clients/{id}/certificates/{attr}` of an OIDC client with `use.jwks.string` on (`getKeyInfo`,
/// `getCertificateFromClient`): the signing key of its `jwks.string`, whatever `attr` is. Every failure is uncaught:
/// a missing or key-less set a plain server error, one Jackson cannot bind "Cannot parse the JSON" (`KeycloakErrorHandler`
/// over the `IllegalStateException` wrapping it).
pub(super) fn jwks_key_info(target: &Realm, client: &Client) -> Response {
    let Some(jwks) = client.attribute("jwks.string") else {
        return error(Some(target), 500, SERVER_ERROR);
    };
    match sig_certificate(jwks) {
        Ok((public_key, kid)) => {
            super::entity(Some(target), jwks_rep(&public_key, kid.as_deref(), jwks))
        }
        Err(JwksFailure::KeySet(KeySetError::Syntax)) => error(
            Some(target),
            500,
            r#"{"error":"invalid_request","error_description":"Cannot parse the JSON"}"#,
        ),
        Err(JwksFailure::KeySet(KeySetError::Mapping)) => error(
            Some(target),
            500,
            r#"{"error":"unknown_error","error_description":"Cannot parse the JSON"}"#,
        ),
        Err(JwksFailure::KeySet(_)) => error(Some(target), 500, SERVER_ERROR),
        Err(JwksFailure::Key(e)) => key_failure(Some(target), &e),
    }
}

/// Why a key set gives no certificate representation.
pub(super) enum JwksFailure {
    KeySet(KeySetError),
    Key(KeyError),
}

/// `jwksStringToSigCertificateRepresentation`: the signing key's public key (`KeycloakModelUtils.getPemFromKey`, the
/// base64 `SubjectPublicKeyInfo`) and its `kid`.
pub(super) fn sig_certificate(jwks: &str) -> Result<(String, Option<String>), JwksFailure> {
    let jwk = crate::crypto::jwk::sig_key(jwks).map_err(JwksFailure::KeySet)?;
    let spki = crate::crypto::jwk::public_key_spki(&jwk).map_err(JwksFailure::Key)?;
    Ok((
        crate::crypto::b64(&spki),
        crate::crypto::jwk::text(jwk.get("kid")),
    ))
}

/// `toPublicKey` failed: an uncaught server error.
pub(super) fn key_failure(realm: Option<&Realm>, e: &KeyError) -> Response {
    match e {
        KeyError::Unsupported(kty) => {
            super::warn(&format!("keyclaw does not read {kty} JSON Web Keys yet"))
        }
        KeyError::Invalid(message) => super::log_uncaught(message),
    }
    error(realm, 500, SERVER_ERROR)
}

/// `CertificateRepresentation` of a key set's signing key, in Jackson's write order (`privateKey`, `publicKey`,
/// `certificate`, `kid`, `jwks`), null members left out.
pub(super) fn jwks_rep(public_key: &str, kid: Option<&str>, jwks: &str) -> String {
    let mut out = format!(r#"{{"publicKey":{}"#, json_string(public_key));
    if let Some(kid) = kid {
        out.push_str(&format!(r#","kid":{}"#, json_string(kid)));
    }
    out.push_str(&format!(r#","jwks":{}}}"#, json_string(jwks)));
    out
}

/// Why [`load_keystore`] fails: the `BadRequestException` message, and the exception `logger.error("Error loading
/// keystore", e)` prints (`toString()` and `Caused by:` lines).
pub(super) struct KeystoreFailure {
    pub message: String,
    pub exception: String,
}

/// A key store failure as the JDK or BouncyCastle exception the log prints (oracle).
fn keystore_exception(e: &crate::crypto::keystore::Error) -> String {
    use crate::crypto::keystore::Error;
    match e {
        // `DataInputStream.readFully` past the end: an `EOFException` without a message.
        Error::Io(m) if m == "EOF" => "java.io.EOFException".into(),
        Error::Io(m) => match unrecoverable_cause(e) {
            Some(cause) => format!(
                "java.io.IOException: {m}\nCaused by: java.security.UnrecoverableKeyException: {cause}"
            ),
            None => format!("java.io.IOException: {m}"),
        },
        // SUN's PKCS12 store: an `IOException` caused by the `UnrecoverableKeyException`.
        Error::UnrecoverableKey(m) => {
            format!(
                "java.io.IOException: keystore password was incorrect\nCaused by: java.security.UnrecoverableKeyException: {m}"
            )
        }
        Error::KeyStore(m) => format!("java.security.KeyStoreException: {m}"),
        Error::NoSuchAlgorithm(m) => format!("java.security.NoSuchAlgorithmException: {m}"),
        Error::Certificate(m) => format!("java.security.cert.CertificateException: {m}"),
        Error::Runtime { class, message } => format!("{class}: {message}"),
    }
}

/// The `UnrecoverableKeyException` a SUN load failure's `IOException` is caused by (the keystore module keeps the
/// message only): JKS's wrong password, and PKCS12's safe that the wrong password does not decrypt.
fn unrecoverable_cause(e: &crate::crypto::keystore::Error) -> Option<&'static str> {
    match e.message() {
        "Keystore was tampered with, or password was incorrect" => {
            Some("Password verification failed")
        }
        "keystore password was incorrect" => Some(
            "failed to decrypt safe contents entry: javax.crypto.BadPaddingException: Given final block not properly padded. Such issues can arise if a bad key is used during decryption.",
        ),
        _ => None,
    }
}

/// The key store part of `getCertificateFromRequest`: `CryptoIntegration.getProvider().getKeyStore(format)` (SUN's
/// JKS, BouncyCastle's PKCS12 and BCFKS), `load(file, storePassword)`, `getKey(alias, keyPassword)` (failures ignored)
/// and `getCertificate(alias)`, as (private key, public key, certificate) in base64. A load failure is the message of
/// its `UnrecoverableKeyException` cause, or "error loading keystore", with the exception it logs.
///
/// BouncyCastle's PKCS12 store decrypts every key with the store password on load (a key protected with another
/// password fails the load) and ignores the password `getKey` is given (oracle, 2026-10-05).
#[allow(clippy::type_complexity)]
pub(super) fn load_keystore(
    format: &str,
    file: &[u8],
    alias: &str,
    key_password: Option<&str>,
    store_password: &str,
) -> Result<(Option<String>, Option<String>, Option<String>), KeystoreFailure> {
    use crate::crypto::keystore::{self, Entry, Error};
    const LOADING: &str = "error loading keystore";
    let loading = |e: &Error| KeystoreFailure {
        message: LOADING.into(),
        exception: keystore_exception(e),
    };
    let Some(format_value) = value_of(format) else {
        // `KeystoreFormat.valueOf`, inside the `try`.
        return Err(KeystoreFailure {
            message: LOADING.into(),
            exception: format!(
                "java.lang.IllegalArgumentException: No enum constant org.keycloak.common.util.KeystoreUtil.KeystoreFormat.{format}"
            ),
        });
    };
    let format = format_value;
    let name = match format {
        Format::Jks => "JKS",
        Format::Pkcs12 => "PKCS12",
        Format::Bcfks => "BCFKS",
    };
    // `DefaultCryptoProvider.getKeyStore`: SUN's (dual-format) JKS, BouncyCastle's PKCS12 and BCFKS.
    let loaded = if format == Format::Jks {
        keystore::load(name, file, store_password)
    } else {
        keystore::load_bouncy(name, file, store_password)
    };
    let store = loaded.map_err(|e| KeystoreFailure {
        // `e.getCause() instanceof UnrecoverableKeyException`: its message.
        message: match (&e, unrecoverable_cause(&e)) {
            (Error::UnrecoverableKey(m), _) => m.clone(),
            (_, Some(cause)) => cause.into(),
            _ => LOADING.into(),
        },
        exception: keystore_exception(&e),
    })?;
    let key_password =
        if format == Format::Pkcs12 {
            // `PKCS12KeyStoreSpi.engineLoad` decrypts every key: "exception unwrapping private key", an IOException.
            for a in store.aliases() {
                store.entry(&a, store_password).map_err(|e| {
                let cause = e.message().strip_prefix("Get Key failed: ").unwrap_or(e.message());
                let cause = if cause.starts_with("Given final block not properly padded") {
                    "pad block corrupted"
                } else {
                    cause
                };
                loading(&Error::Io(format!(
                    "exception unwrapping private key - java.security.InvalidKeyException: {cause}"
                )))
            })?;
            }
            Some(store_password)
        } else {
            key_password
        };
    let key = match key_password.map(|p| store.entry(alias, p)) {
        Some(Ok(Some(Entry::PrivateKey { key, .. }))) => Some(key.pkcs8),
        _ => None,
    };
    let cert = store.certificate(alias);
    let sun = format == Format::Jks;
    Ok((
        key.map(|k| crate::crypto::b64(&stored_key(k, sun))),
        None,
        cert.map(|c| crate::crypto::b64(&c)),
    ))
}

/// `PemUtils.decodePublicKey` accepts a SubjectPublicKeyInfo: a SEQUENCE of an algorithm SEQUENCE and a BIT STRING.
pub(super) fn is_spki(der: &[u8]) -> bool {
    let Some(body) = crate::crypto::der::Reader::new(der).sequence() else {
        return false;
    };
    let mut fields = crate::crypto::der::Reader::new(body);
    matches!(
        (fields.read(), fields.read()),
        (Some((0x30, _, _)), Some((0x03, _, _)))
    )
}

/// `PemUtilsProvider.removeBeginEnd`: the armour lines' text and line breaks removed, trimmed.
pub(super) fn remove_begin_end(pem: &str) -> String {
    let begin = fancy_regex::Regex::new("-----BEGIN (.*)-----").expect("regex");
    let end = fancy_regex::Regex::new("-----END (.*)----").expect("regex");
    let pem = begin.replace_all(pem, "");
    let pem = end.replace_all(&pem, "");
    pem.replace("\r\n", "").replace('\n', "").trim().to_owned()
}

/// `Base64.getMimeDecoder()` input: characters outside the alphabet are skipped.
pub(super) fn mime_base64(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn armour_is_removed_as_keycloak_removes_it() {
        assert_eq!(
            remove_begin_end(
                "-----BEGIN CERTIFICATE-----\nMIIB\nAAA=\n-----END CERTIFICATE-----\n"
            ),
            "MIIBAAA="
        );
        assert_eq!(remove_begin_end("  MIIB  "), "MIIB");
    }

    #[test]
    fn a_written_jks_store_reads_back_with_its_passwords() {
        let (cert, stored) = key_pair_certificate("c", 1024, 1).unwrap();
        let key = pkcs8(&crate::crypto::b64_decode(&stored).unwrap()).unwrap();
        assert_eq!(
            crate::crypto::b64(&stored_key(key.clone(), true)),
            stored,
            "stored as PKCS #1"
        );
        let cert = crate::crypto::b64_decode(&cert).unwrap();
        let entries = Entries {
            alias: "Alias",
            key: Some(&key),
            cert: &cert,
            realm: Some(("realm", &cert)),
        };
        let bytes = write_jks(&entries, "keyPass", "storePass").unwrap();
        let store = crate::crypto::keystore::load("JKS", &bytes, "storePass").unwrap();
        let mut aliases = store.aliases();
        aliases.sort();
        assert_eq!(aliases, ["alias", "realm"]);
        match store.entry("alias", "keyPass").unwrap() {
            Some(crate::crypto::keystore::Entry::PrivateKey { key: k, chain }) => {
                assert_eq!(k.pkcs8, key);
                assert_eq!(chain, vec![cert.clone()]);
            }
            other => panic!("{other:?}"),
        }
        let p12 = write_pkcs12(
            &Entries {
                key: Some(&key),
                ..entries
            },
            "keyPass",
            "storePass",
        )
        .unwrap();
        let store = crate::crypto::keystore::load("PKCS12", &p12, "storePass").unwrap();
        let mut aliases = store.aliases();
        aliases.sort();
        assert_eq!(aliases, ["alias", "realm"]);
        match store.entry("alias", "keyPass").unwrap() {
            Some(crate::crypto::keystore::Entry::PrivateKey { key: k, chain }) => {
                assert_eq!(k.pkcs8, key);
                assert_eq!(chain, vec![cert.clone()]);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            store.entry("realm", ""),
            Ok(Some(crate::crypto::keystore::Entry::TrustedCertificate(_)))
        ));
        assert!(crate::crypto::keystore::load("PKCS12", &p12, "wrong").is_err());
    }

    /// The answers and logged exceptions of the oracle probe: garbage, wrong store passwords and files uploaded under another format.
    #[test]
    fn key_store_failures_answer_and_log_as_the_oracle() {
        use crate::crypto::keystore::fixtures::bytes;
        const LOADING: &str = "error loading keystore";
        const PADDING: &str = "failed to decrypt safe contents entry: javax.crypto.BadPaddingException: Given final block not properly padded. Such issues can arise if a bad key is used during decryption.";
        let jks_header = b"\xfe\xed\xfe\xed\x00\x00\x00\x02".to_vec();
        let cases: Vec<(&str, Vec<u8>, &str, String, String)> = vec![
            ("JKS", b"".to_vec(), "x", LOADING.into(), "java.io.EOFException".into()),
            ("JKS", b"garbage".to_vec(), "x", LOADING.into(), "java.io.EOFException".into()),
            ("JKS", b"garbage!".to_vec(), "x", LOADING.into(), "java.io.IOException: Invalid keystore format".into()),
            ("JKS", jks_header.clone(), "x", LOADING.into(), "java.io.EOFException".into()),
            ("PKCS12", b"".to_vec(), "x", LOADING.into(), "java.io.EOFException".into()),
            ("PKCS12", b"garbage".to_vec(), "x", LOADING.into(), "java.io.EOFException".into()),
            (
                "PKCS12",
                b"garbage!".to_vec(),
                "x",
                LOADING.into(),
                "java.io.IOException: stream does not represent a PKCS12 key store".into(),
            ),
            (
                "JKS",
                bytes("jks-rsa.jks"),
                "wrong",
                "Password verification failed".into(),
                "java.io.IOException: Keystore was tampered with, or password was incorrect\nCaused by: java.security.UnrecoverableKeyException: Password verification failed".into(),
            ),
            (
                "PKCS12",
                bytes("pkcs12-rsa.p12"),
                "wrong",
                LOADING.into(),
                "java.io.IOException: PKCS12 key store mac invalid - wrong password or corrupted file.".into(),
            ),
            (
                "BCFKS",
                bytes("bcfks-rsa.bcfks"),
                "wrong",
                LOADING.into(),
                "java.io.IOException: BCFKS KeyStore corrupted: MAC calculation failed".into(),
            ),
            (
                "PKCS12",
                bytes("jks-rsa.jks"),
                "x",
                LOADING.into(),
                "java.io.IOException: password incorrect or store tampered with".into(),
            ),
            (
                "JKS",
                bytes("pkcs12-rsa.p12"),
                "x",
                PADDING.into(),
                format!("java.io.IOException: keystore password was incorrect\nCaused by: java.security.UnrecoverableKeyException: {PADDING}"),
            ),
            (
                "PKCS12",
                bytes("jks-rsa.jks"),
                "password",
                LOADING.into(),
                "java.io.IOException: BC JKS store is read-only and only supports certificate entries".into(),
            ),
            (
                "JKS",
                bytes("bcfks-rsa.bcfks"),
                "password",
                LOADING.into(),
                "java.io.IOException: Invalid keystore format".into(),
            ),
            (
                "PKCS12",
                bytes("pkcs12-sun-rsa-keypw.p12"),
                "storepass",
                LOADING.into(),
                "java.io.IOException: exception unwrapping private key - java.security.InvalidKeyException: pad block corrupted".into(),
            ),
            (
                "PKCS12",
                bytes("pkcs12-sun-rsa-keypw.p12"),
                "wrong",
                LOADING.into(),
                "java.io.IOException: PKCS12 key store mac invalid - wrong password or corrupted file.".into(),
            ),
        ];
        for (format, file, password, message, exception) in cases {
            let Err(f) = load_keystore(format, &file, "keyalias", None, password) else {
                panic!("{format} {file:?} loaded");
            };
            assert_eq!(
                (f.message.as_str(), f.exception.as_str()),
                (message.as_str(), exception.as_str()),
                "{format} {password}"
            );
        }
        // SUN's JKS reads a PKCS12 file with its password.
        let (_, _, cert) = load_keystore(
            "JKS",
            &bytes("pkcs12-rsa.p12"),
            "keyalias",
            None,
            "password",
        )
        .ok()
        .unwrap();
        assert!(cert.is_some());
    }
    /// An EC key BouncyCastle loaded is answered as SEC1 with the `[0]` named-curve parameters (oracle, keytool
    /// P-256 PKCS12: the answer ends `...oAoGCCqGSM49AwEH`); SUN's (JKS) is the `privateKey` octets as they are.
    #[test]
    fn a_bouncycastle_ec_key_gains_its_curve_parameters() {
        use crate::crypto::der::{integer_unsigned, sequence, tlv};
        use crate::crypto::keystore::{OID_EC, ber};
        let curve = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
        let ec_oid = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
        assert_eq!(&ec_oid[2..], OID_EC);
        // What SUN's keytool writes: version and `d` only.
        let sec1 = sequence(&[integer_unsigned(&[1]), tlv(ber::OCTET_STRING, &[7; 32])]);
        let pkcs8 = sequence(&[
            integer_unsigned(&[0]),
            sequence(&[ec_oid.to_vec(), curve.to_vec()]),
            tlv(ber::OCTET_STRING, &sec1),
        ]);
        let bc = stored_key(pkcs8.clone(), false);
        let expected = sequence(&[
            integer_unsigned(&[1]),
            tlv(ber::OCTET_STRING, &[7; 32]),
            tlv(0xA0, &curve),
        ]);
        assert_eq!(bc, expected);
        assert!(bc.ends_with(&[
            0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
        ]));
        assert_eq!(stored_key(pkcs8, true), sec1, "SUN keeps the octets");
        // Parameters and public key already there: the same encoding comes back.
        assert_eq!(stored_key(wrap(&bc, &ec_oid, &curve), false), bc);
        fn wrap(sec1: &[u8], ec_oid: &[u8], curve: &[u8]) -> Vec<u8> {
            sequence(&[
                integer_unsigned(&[0]),
                sequence(&[ec_oid.to_vec(), curve.to_vec()]),
                tlv(ber::OCTET_STRING, sec1),
            ])
        }
    }
}
