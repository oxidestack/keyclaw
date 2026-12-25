//! Encrypted request objects: `DefaultTokenManager.decodeClientJWT`'s JWE branch. The realm's
//! encryption key is the one the header's `kid` names, or without one the highest-priority `ENC` key that has a
//! public key (`getKeysStream` order kept among equal priorities). The content encryption key comes from the header's
//! `alg` whatever algorithm the key was made for: unwrapped with an RSA key (`RSA1_5`, `RSA-OAEP`, `RSA-OAEP-256`:
//! `DefaultCryptoProvider`'s JCA ciphers), or agreed with an EC key (`ECDH-ES`, `ECDH-ES+A128KW/A192KW/A256KW`:
//! `BCEcdhEsAlgorithmProvider`, a realm `ecdh-generated` key). The content is decrypted with the header's `enc`
//! (`JWERegistry`: AES-CBC-HMAC-SHA2 and AES-GCM). The content encryption also runs the other way for encrypted
//! authorization responses (`response_jwe`).

use serde_json::Value;

use crate::oidc::client_jws::java_b64url_decode;
use crate::realm::{Material, Realm};

/// What [`decrypt`] made of a JWE.
#[derive(Debug, PartialEq, Eq)]
pub enum Decrypted {
    /// `jwe.verifyAndDecodeJwe().getContent()`.
    Content(Vec<u8>),
    /// A key agreement or content encryption not ported. Nothing answers it; the variant stays
    /// until `authorize.rs` drops its match arm.
    #[allow(dead_code)]
    NotPorted,
}

/// `RuntimeException("Failed to decrypt JWT")`: every `JWEException` of `verifyAndDecodeJwe`.
pub const FAILED_TO_DECRYPT: &str = "java.lang.RuntimeException: Failed to decrypt JWT";

/// `JOSEParser.parse` building `new JWE(jwt)` (`setupJWEHeader`), then `decodeClientJWT`'s key choice and
/// `verifyAndDecodeJwe`. `Err` is the thrown exception's `toString()`.
pub fn decrypt(realm: &Realm, jwe: &str, header: &Value) -> Result<Decrypted, String> {
    let parts = java_split_dot(jwe);
    if parts.len() != 5 {
        return Err("java.lang.IllegalStateException: Not a JWE String".into());
    }
    let encrypted_key = parts[1];
    let iv = java_b64url_decode(parts[2])?;
    let cipher = java_b64url_decode(parts[3])?;
    let tag = java_b64url_decode(parts[4])?;
    let alg = header.get("alg").and_then(Value::as_str);
    let enc = header.get("enc").and_then(Value::as_str);
    let kid = header.get("kid").and_then(Value::as_str);

    // `decodeClientJWT`: the realm's decryption key.
    let enc_keys = realm.keys.iter().filter(|k| k.key_use == "ENC");
    let key = match kid {
        None => {
            let mut candidates: Vec<_> =
                enc_keys.filter(|k| k.public_key_der().is_some()).collect();
            // `sorted(comparingLong(getProviderPriority).reversed())`: stable, so the first of the highest.
            candidates.sort_by_key(|k| std::cmp::Reverse(k.priority));
            candidates.into_iter().next()
        }
        Some(kid) => enc_keys.into_iter().find(|k| k.kid == kid),
    };
    let private = match key.map(|k| &k.material) {
        Some(Material::Rsa { key, .. }) => PrivateKey::Rsa(key),
        Some(Material::Ec { key, .. }) => PrivateKey::Ec(key),
        _ => {
            return Err(
                "java.lang.RuntimeException: Could not find private key for decrypting token"
                    .into(),
            );
        }
    };

    // `JWERegistry`: an unknown `alg` or `enc` has no provider (`IllegalArgumentException`, a `JWEException`).
    let Some(enc) = enc.and_then(ContentEncryption::named) else {
        return Err(FAILED_TO_DECRYPT.into());
    };
    let alg = alg.unwrap_or_default();
    if !matches!(
        alg,
        "RSA1_5"
            | "RSA-OAEP"
            | "RSA-OAEP-256"
            | "ECDH-ES"
            | "ECDH-ES+A128KW"
            | "ECDH-ES+A192KW"
            | "ECDH-ES+A256KW"
    ) {
        // `dir` and `A128KW` take the key as a secret key; a private key is none (`InvalidKeyException`).
        return Err(FAILED_TO_DECRYPT.into());
    }
    // `getProcessedJWE`: `Base64Url.decode(base64Cek)` before the provider sees it.
    let encrypted_key = java_b64url_decode(encrypted_key).map_err(|_| FAILED_TO_DECRYPT)?;
    // A key of the other kind fails the provider's `Cipher.init` / `KeyAgreement.init` (`InvalidKeyException`).
    let cek = match (private, alg.starts_with("ECDH-ES")) {
        (PrivateKey::Rsa(private), false) => rsa_unwrap(private, alg, &encrypted_key),
        (PrivateKey::Ec(private), true) => ecdh_es_cek(private, alg, enc, header, &encrypted_key),
        _ => None,
    }
    .ok_or(FAILED_TO_DECRYPT)?;
    // The AAD is the header as it came (`getBase64Header`).
    enc.decrypt(&cek, parts[0].as_bytes(), &iv, &cipher, &tag)
        .map(Decrypted::Content)
        .ok_or_else(|| FAILED_TO_DECRYPT.into())
}

/// The content encryption key of a JWE for a credential request (`OID4VCIssuerEndpoint.decryptCredentialRequest`):
/// the realm `ENC` key's private half unwraps it by the header's `alg` (`JWERegistry.getAlgProvider`). `Err` is the
/// `toString()` of the exception `verifyAndDecodeJwe` wraps in a `JWEException`.
pub(crate) fn unwrap_cek(
    key: &Material,
    header: &Value,
    enc: ContentEncryption,
    encrypted_key: &str,
) -> Result<Vec<u8>, String> {
    let alg = header.get("alg").and_then(Value::as_str);
    let Some(alg) = alg else {
        return Err("java.lang.IllegalArgumentException: No provider for alg ".into());
    };
    if !matches!(
        alg,
        "RSA1_5"
            | "RSA-OAEP"
            | "RSA-OAEP-256"
            | "ECDH-ES"
            | "ECDH-ES+A128KW"
            | "ECDH-ES+A192KW"
            | "ECDH-ES+A256KW"
            | "dir"
            | "A128KW"
    ) {
        return Err(format!(
            "java.lang.IllegalArgumentException: Not found provider of algorithm type: {alg}"
        ));
    }
    // The key-wrap providers take a secret key; a private key is none. Only `A128KW` has a provider of its family.
    if alg == "dir" {
        return Err("java.lang.IllegalArgumentException: Empty key".into());
    }
    if alg == "A128KW" {
        return Err("java.lang.IllegalArgumentException: Key length not 128/192/256 bits.".into());
    }
    // `ECDH-ES*`: the header's `epk` is read before the key's kind is.
    if alg.starts_with("ECDH-ES") && header.get("epk").is_none_or(Value::is_null) {
        return Err("java.lang.NullPointerException: Cannot invoke \"org.keycloak.jose.jwk.ECPublicJWK.getCrv()\" because \"jwk\" is null".into());
    }
    let encrypted_key = java_b64url_decode(encrypted_key)?;
    let rsa_failure = || "javax.crypto.BadPaddingException: Padding error in decryption".to_owned();
    match (key, alg.starts_with("ECDH-ES")) {
        (Material::Rsa { key, .. }, false) => {
            rsa_unwrap(key, alg, &encrypted_key).ok_or_else(rsa_failure)
        }
        (Material::Ec { key, .. }, true) => ecdh_es_cek(key, alg, enc, header, &encrypted_key)
            .ok_or_else(|| "java.security.InvalidKeyException: key agreement failed".to_owned()),
        (Material::Rsa { .. }, true) => {
            Err("java.security.InvalidKeyException: can't identify EC private key.".into())
        }
        _ => {
            Err("java.security.InvalidKeyException: the key is not of the algorithm's kind".into())
        }
    }
}

/// The realm key's private half, as `KeyWrapper.getPrivateKey` hands it to the algorithm provider.
enum PrivateKey<'a> {
    Rsa(&'a crate::crypto::RsaKey),
    Ec(&'a crate::crypto::ec::EcKey),
}

/// `BCEcdhEsAlgorithmProvider.decodeCek`: ECDH between the realm key and the header's `epk`, Concat KDF (SHA-256)
/// over the shared secret, then the derived key itself (`ECDH-ES`) or the AES key unwrap of the encrypted key with it
/// (`ECDH-ES+A*KW`, BouncyCastle's `AESWrapEngine`). `None` is any exception of it.
fn ecdh_es_cek(
    key: &crate::crypto::ec::EcKey,
    alg: &str,
    enc: ContentEncryption,
    header: &Value,
    encrypted_key: &[u8],
) -> Option<Vec<u8>> {
    use num_bigint_dig::BigUint;
    // `getKeyDataLength`: the wrap key's size, or for direct agreement the content key's (`getExpectedCEKLength`).
    let key_data_bits = match alg {
        "ECDH-ES+A128KW" => 128,
        "ECDH-ES+A192KW" => 192,
        "ECDH-ES+A256KW" => 256,
        _ => enc.cek_len() * 8,
    };
    // `toPublicKey(header.getEphemeralPublicKey())`: `crv`, `x` and `y` must be set, the curve one of the NIST three.
    let epk = header.get("epk")?;
    let crv = epk.get("crv")?.as_str()?;
    let x = java_b64url_decode(epk.get("x")?.as_str()?).ok()?;
    let y = java_b64url_decode(epk.get("y")?.as_str()?).ok()?;
    let curve = crate::crypto::ec::Curve::named(crv)?;
    // `KeyAgreement.doPhase`: the peer key on the private key's curve.
    if !std::ptr::eq(curve, key.curve) {
        return None;
    }
    let z = key.ecdh(&BigUint::from_bytes_be(&x), &BigUint::from_bytes_be(&y))?;
    // `getAlgorithmID`: the key wrap algorithm, or for direct agreement the content encryption.
    let algorithm_id = if alg == "ECDH-ES" { enc.name() } else { alg };
    let party = |name: &str| -> Option<Vec<u8>> {
        match header.get(name) {
            None | Some(Value::Null) => Some(Vec::new()),
            Some(v) => java_b64url_decode(v.as_str()?).ok(),
        }
    };
    let (apu, apv) = (party("apu")?, party("apv")?);
    let derived = concat_kdf(&z, key_data_bits, algorithm_id.as_bytes(), &apu, &apv);
    if alg == "ECDH-ES" {
        return Some(derived);
    }
    let unwrapped = match derived.len() {
        16 => aes_kw::KekAes128::try_from(&derived[..])
            .ok()?
            .unwrap_vec(encrypted_key),
        24 => aes_kw::KekAes192::try_from(&derived[..])
            .ok()?
            .unwrap_vec(encrypted_key),
        _ => aes_kw::KekAes256::try_from(&derived[..])
            .ok()?
            .unwrap_vec(encrypted_key),
    };
    unwrapped.ok()
}

/// `BCEcdhEsAlgorithmProvider.deriveKey`: NIST SP 800-56A Concat KDF with SHA-256 (BouncyCastle's
/// `ConcatenationKDFGenerator`), `OtherInfo` = AlgorithmID || PartyUInfo || PartyVInfo (each length-prefixed) ||
/// SuppPubInfo (the key length in bits).
pub(super) fn concat_kdf(
    z: &[u8],
    key_data_bits: usize,
    algorithm_id: &[u8],
    apu: &[u8],
    apv: &[u8],
) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut other_info = Vec::new();
    for data in [algorithm_id, apu, apv] {
        other_info.extend_from_slice(&(data.len() as u32).to_be_bytes());
        other_info.extend_from_slice(data);
    }
    other_info.extend_from_slice(&(key_data_bits as u32).to_be_bytes());
    let len = key_data_bits / 8;
    let mut out = Vec::with_capacity(len + 32);
    let mut counter: u32 = 1;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(counter.to_be_bytes());
        h.update(z);
        h.update(&other_info);
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// `String.split("\\.")`: trailing empty strings dropped.
pub(crate) fn java_split_dot(s: &str) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split('.').collect();
    while parts.last().is_some_and(|p| p.is_empty()) {
        parts.pop();
    }
    parts
}

/// `DefaultRsaKeyEncryptionJWEAlgorithmProvider.decodeCek`: `RSA/ECB/PKCS1Padding`, `OAEPWithSHA-1AndMGF1Padding`, or
/// OAEP with SHA-256 for both the digest and MGF1 (`DefaultRsaKeyEncryption256JWEAlgorithmProvider`).
fn rsa_unwrap(key: &crate::crypto::RsaKey, alg: &str, encrypted_key: &[u8]) -> Option<Vec<u8>> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    let der = crate::crypto::b64_decode(&key.stored_private_key())?;
    let private = rsa::PrivateKey::from_pkcs1_der(&der).ok()?;
    match alg {
        "RSA1_5" => pkcs1v15_decrypt(&private, encrypted_key),
        "RSA-OAEP" => private
            .decrypt(rsa::Oaep::<sha1_0_11::Sha1>::new(), encrypted_key)
            .ok(),
        _ => private
            .decrypt(rsa::Oaep::<rsa::sha2::Sha256>::new(), encrypted_key)
            .ok(),
    }
}

/// `RSA/ECB/PKCS1Padding` decryption as the JDK does it: bad padding is an error, where the `rsa` crate's
/// `Pkcs1v15Encrypt` answers a synthetic message (implicit rejection).
fn pkcs1v15_decrypt(private: &rsa::PrivateKey, ciphertext: &[u8]) -> Option<Vec<u8>> {
    use rsa::traits::PublicKeyParts;
    let size = private.size();
    if ciphertext.len() > size {
        return None;
    }
    let c = crate::crypto::boxed_uint(&num_bigint_dig::BigUint::from_bytes_be(ciphertext));
    let m = rsa::hazmat::rsa_decrypt_and_check(private, None::<&mut rand_0_10::rngs::SysRng>, &c)
        .ok()?;
    let bytes = m.to_be_bytes();
    let padded = bytes.get(bytes.len().checked_sub(size)?..)?;
    // `0x00 0x02 PS 0x00 M` with at least eight non-zero bytes of padding.
    if padded.first() != Some(&0) || padded.get(1) != Some(&2) {
        return None;
    }
    let end = padded.iter().skip(2).position(|b| *b == 0)? + 2;
    (end >= 10).then(|| padded[end + 1..].to_vec())
}

/// `JWERegistry.ENC_PROVIDERS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentEncryption {
    A128Gcm,
    A192Gcm,
    A256Gcm,
    A128CbcHs256,
    A192CbcHs384,
    A256CbcHs512,
}

impl ContentEncryption {
    /// The `enc` name (`JWEConstants`).
    pub fn name(self) -> &'static str {
        match self {
            ContentEncryption::A128Gcm => "A128GCM",
            ContentEncryption::A192Gcm => "A192GCM",
            ContentEncryption::A256Gcm => "A256GCM",
            ContentEncryption::A128CbcHs256 => "A128CBC-HS256",
            ContentEncryption::A192CbcHs384 => "A192CBC-HS384",
            ContentEncryption::A256CbcHs512 => "A256CBC-HS512",
        }
    }

    /// `getExpectedCEKLength` in bytes.
    pub fn cek_len(self) -> usize {
        match self {
            ContentEncryption::A128Gcm => 16,
            ContentEncryption::A192Gcm => 24,
            ContentEncryption::A256Gcm => 32,
            ContentEncryption::A128CbcHs256 => 32,
            ContentEncryption::A192CbcHs384 => 48,
            ContentEncryption::A256CbcHs512 => 64,
        }
    }

    pub fn named(enc: &str) -> Option<ContentEncryption> {
        Some(match enc {
            "A128GCM" => ContentEncryption::A128Gcm,
            "A192GCM" => ContentEncryption::A192Gcm,
            "A256GCM" => ContentEncryption::A256Gcm,
            "A128CBC-HS256" => ContentEncryption::A128CbcHs256,
            "A192CBC-HS384" => ContentEncryption::A192CbcHs384,
            "A256CBC-HS512" => ContentEncryption::A256CbcHs512,
            _ => return None,
        })
    }

    /// `encodeJwe` of the provider (`AesGcmEncryptionProvider`, `AesCbcHmacShaEncryptionProvider`): a fresh IV (12
    /// bytes for GCM, 16 for CBC), the cipher text and the authentication tag over `aad` (the encoded header). `None`
    /// for a CEK of the wrong length.
    pub(super) fn encrypt(self, cek: &[u8], aad: &[u8], plain: &[u8]) -> Option<Encrypted> {
        if cek.len() != self.cek_len() {
            return None;
        }
        match self {
            ContentEncryption::A128Gcm => gcm_seal(&ring::aead::AES_128_GCM, cek, aad, plain),
            ContentEncryption::A256Gcm => gcm_seal(&ring::aead::AES_256_GCM, cek, aad, plain),
            ContentEncryption::A192Gcm => gcm192_seal(cek, aad, plain),
            ContentEncryption::A128CbcHs256 => cbc_hmac_seal(16, cek, aad, plain),
            ContentEncryption::A192CbcHs384 => cbc_hmac_seal(24, cek, aad, plain),
            ContentEncryption::A256CbcHs512 => cbc_hmac_seal(32, cek, aad, plain),
        }
    }

    /// `verifyAndDecodeJwe` of the provider: `None` for a wrong key length, tag or padding.
    pub(crate) fn decrypt(
        self,
        cek: &[u8],
        aad: &[u8],
        iv: &[u8],
        cipher: &[u8],
        tag: &[u8],
    ) -> Option<Vec<u8>> {
        match self {
            ContentEncryption::A128Gcm => gcm(&ring::aead::AES_128_GCM, cek, aad, iv, cipher, tag),
            ContentEncryption::A256Gcm => gcm(&ring::aead::AES_256_GCM, cek, aad, iv, cipher, tag),
            ContentEncryption::A192Gcm => gcm192(cek, aad, iv, cipher, tag),
            ContentEncryption::A128CbcHs256 => cbc_hmac(16, cek, aad, iv, cipher, tag),
            ContentEncryption::A192CbcHs384 => cbc_hmac(24, cek, aad, iv, cipher, tag),
            ContentEncryption::A256CbcHs512 => cbc_hmac(32, cek, aad, iv, cipher, tag),
        }
    }
}

/// The IV, cipher text and tag [`ContentEncryption::encrypt`] made.
pub(super) struct Encrypted {
    pub iv: Vec<u8>,
    pub cipher: Vec<u8>,
    pub tag: Vec<u8>,
}

/// `AesGcmEncryptionProvider.encodeJwe`: a 96-bit IV (`JWEUtils.generateSecret(12)`), `AES/GCM/NoPadding` with a
/// 128-bit tag.
fn gcm_seal(
    algorithm: &'static ring::aead::Algorithm,
    cek: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Option<Encrypted> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(algorithm, cek).ok()?);
    let iv = crate::crypto::random_bytes(12);
    let mut cipher = plain.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::try_assume_unique_for_key(&iv).ok()?,
            Aad::from(aad),
            &mut cipher,
        )
        .ok()?;
    Some(Encrypted {
        iv,
        cipher,
        tag: tag.as_ref().to_vec(),
    })
}

/// [`gcm_seal`] for AES-192 (the `aes-gcm` crate).
fn gcm192_seal(cek: &[u8], aad: &[u8], plain: &[u8]) -> Option<Encrypted> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let key =
        aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(cek).ok()?;
    let iv = crate::crypto::random_bytes(12);
    let mut cipher = key
        .encrypt(aes_gcm::Nonce::from_slice(&iv), Payload { msg: plain, aad })
        .ok()?;
    let tag = cipher.split_off(cipher.len() - 16);
    Some(Encrypted { iv, cipher, tag })
}

/// `AesCbcHmacShaEncryptionProvider.encodeJwe`: a 128-bit IV, AES-CBC with PKCS#7 padding under the CEK's second
/// half, the tag the leading half of HMAC-SHA2 (keyed with the first half) over AAD, IV, cipher text and the AAD's bit
/// length.
fn cbc_hmac_seal(aes_len: usize, cek: &[u8], aad: &[u8], plain: &[u8]) -> Option<Encrypted> {
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    use hmac::{Hmac, Mac};
    let (mac_key, aes_key) = cek.split_at(aes_len);
    let iv = crate::crypto::random_bytes(16);
    let cipher = match aes_len {
        16 => cbc::Encryptor::<aes::Aes128>::new_from_slices(aes_key, &iv)
            .ok()?
            .encrypt_padded_vec_mut::<Pkcs7>(plain),
        24 => cbc::Encryptor::<aes::Aes192>::new_from_slices(aes_key, &iv)
            .ok()?
            .encrypt_padded_vec_mut::<Pkcs7>(plain),
        _ => cbc::Encryptor::<aes::Aes256>::new_from_slices(aes_key, &iv)
            .ok()?
            .encrypt_padded_vec_mut::<Pkcs7>(plain),
    };
    let mut input = Vec::with_capacity(aad.len() + iv.len() + cipher.len() + 8);
    input.extend_from_slice(aad);
    input.extend_from_slice(&iv);
    input.extend_from_slice(&cipher);
    input.extend_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], input: &[u8]) -> Option<Vec<u8>> {
        Some(
            <M as hmac::digest::KeyInit>::new_from_slice(key)
                .ok()?
                .chain_update(input)
                .finalize()
                .into_bytes()
                .to_vec(),
        )
    }
    let mut tag = match aes_len {
        16 => mac::<Hmac<sha2::Sha256>>(mac_key, &input)?,
        24 => mac::<Hmac<sha2::Sha384>>(mac_key, &input)?,
        _ => mac::<Hmac<sha2::Sha512>>(mac_key, &input)?,
    };
    tag.truncate(aes_len);
    Some(Encrypted { iv, cipher, tag })
}

/// `AesGcmEncryptionProvider.verifyAndDecodeJwe`: `AES/GCM/NoPadding` with a 128-bit tag over the header as AAD.
fn gcm(
    algorithm: &'static ring::aead::Algorithm,
    cek: &[u8],
    aad: &[u8],
    iv: &[u8],
    cipher: &[u8],
    tag: &[u8],
) -> Option<Vec<u8>> {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
    let key = LessSafeKey::new(UnboundKey::new(algorithm, cek).ok()?);
    let nonce = Nonce::try_assume_unique_for_key(iv).ok()?;
    let mut in_out = Vec::with_capacity(cipher.len() + tag.len());
    in_out.extend_from_slice(cipher);
    in_out.extend_from_slice(tag);
    let plain = key.open_in_place(nonce, Aad::from(aad), &mut in_out).ok()?;
    Some(plain.to_vec())
}

/// [`gcm`] for AES-192, which ring lacks (the `aes-gcm` crate): the same 96-bit IV, and the last 16 bytes of cipher
/// text and tag together the tag, as the JCA cipher reads them.
fn gcm192(cek: &[u8], aad: &[u8], iv: &[u8], cipher: &[u8], tag: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    if iv.len() != 12 {
        return None;
    }
    let key =
        aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(cek).ok()?;
    let mut msg = Vec::with_capacity(cipher.len() + tag.len());
    msg.extend_from_slice(cipher);
    msg.extend_from_slice(tag);
    key.decrypt(aes_gcm::Nonce::from_slice(iv), Payload { msg: &msg, aad })
        .ok()
}

/// `AesCbcHmacShaEncryptionProvider.verifyAndDecodeJwe`: the CEK's first half the HMAC key, its second the AES key
/// (`aes_len` bytes); the tag is the leading half of HMAC-SHA2 over AAD, IV, cipher text and the AAD's bit length.
fn cbc_hmac(
    aes_len: usize,
    cek: &[u8],
    aad: &[u8],
    iv: &[u8],
    cipher: &[u8],
    tag: &[u8],
) -> Option<Vec<u8>> {
    use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
    use hmac::{Hmac, Mac};
    if cek.len() != 2 * aes_len {
        return None;
    }
    let (mac_key, aes_key) = cek.split_at(aes_len);
    let mut input = Vec::with_capacity(aad.len() + iv.len() + cipher.len() + 8);
    input.extend_from_slice(aad);
    input.extend_from_slice(iv);
    input.extend_from_slice(cipher);
    input.extend_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    // `MessageDigest.isEqual`: the leading half of the MAC, constant time, the same length.
    fn verify<M: Mac + hmac::digest::KeyInit>(key: &[u8], input: &[u8], tag: &[u8]) -> bool {
        <M as hmac::digest::KeyInit>::new_from_slice(key)
            .map(|m| m.chain_update(input).verify_truncated_left(tag).is_ok())
            .unwrap_or(false)
    }
    if tag.len() != aes_len {
        return None;
    }
    let verified = match aes_len {
        16 => verify::<Hmac<sha2::Sha256>>(mac_key, &input, tag),
        24 => verify::<Hmac<sha2::Sha384>>(mac_key, &input, tag),
        _ => verify::<Hmac<sha2::Sha512>>(mac_key, &input, tag),
    };
    if !verified {
        return None;
    }
    match aes_len {
        16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(aes_key, iv)
            .ok()?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .ok(),
        24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(aes_key, iv)
            .ok()?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .ok(),
        _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(aes_key, iv)
            .ok()?
            .decrypt_padded_vec_mut::<Pkcs7>(cipher)
            .ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7516 appendix A.2: RSA1_5 with A128CBC-HS256, the CEK and its pieces as the RFC gives them.
    #[test]
    fn cbc_hmac_decrypts_rfc7516_a2() {
        let cek: [u8; 32] = [
            4, 211, 31, 197, 84, 157, 252, 254, 11, 100, 157, 250, 63, 170, 106, 206, 107, 124,
            212, 45, 111, 107, 9, 219, 200, 177, 0, 240, 143, 156, 44, 207,
        ];
        let aad = b"eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0";
        let iv = java_b64url_decode("AxY8DCtDaGlsbGljb3RoZQ").unwrap();
        let cipher = java_b64url_decode("KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY").unwrap();
        let tag = java_b64url_decode("9hH0vgRfYgPnAHOd8stkvw").unwrap();
        assert_eq!(
            ContentEncryption::A128CbcHs256
                .decrypt(&cek, aad, &iv, &cipher, &tag)
                .as_deref(),
            Some(&b"Live long and prosper."[..])
        );
        let mut bad = tag.clone();
        bad[0] ^= 1;
        assert_eq!(
            ContentEncryption::A128CbcHs256.decrypt(&cek, aad, &iv, &cipher, &bad),
            None
        );
    }

    #[test]
    fn gcm_round_trips_and_rejects_a_wrong_aad() {
        use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
        for (alg, enc, len) in [
            (&ring::aead::AES_128_GCM, ContentEncryption::A128Gcm, 16),
            (&ring::aead::AES_256_GCM, ContentEncryption::A256Gcm, 32),
        ] {
            let cek = vec![5u8; len];
            let iv = [3u8; 12];
            let key = LessSafeKey::new(UnboundKey::new(alg, &cek).unwrap());
            let mut data = b"{\"scope\":\"openid\"}".to_vec();
            let tag = key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(iv),
                    Aad::from(b"hdr"),
                    &mut data,
                )
                .unwrap();
            assert_eq!(
                enc.decrypt(&cek, b"hdr", &iv, &data, tag.as_ref())
                    .as_deref(),
                Some(&b"{\"scope\":\"openid\"}"[..])
            );
            assert_eq!(enc.decrypt(&cek, b"hdx", &iv, &data, tag.as_ref()), None);
        }
    }

    #[test]
    fn rsa_unwrap_matches_each_padding() {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        let key = crate::crypto::RsaKey::generate(2048).unwrap();
        let der = crate::crypto::b64_decode(&key.stored_private_key()).unwrap();
        let public = rsa::PrivateKey::from_pkcs1_der(&der)
            .unwrap()
            .to_public_key();
        let mut rng = rand_0_10::rngs::SysRng;
        let cek = [9u8; 32];
        let wrapped = [
            (
                "RSA1_5",
                public
                    .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &cek)
                    .unwrap(),
            ),
            (
                "RSA-OAEP",
                public
                    .encrypt(&mut rng, rsa::Oaep::<sha1_0_11::Sha1>::new(), &cek)
                    .unwrap(),
            ),
            (
                "RSA-OAEP-256",
                public
                    .encrypt(&mut rng, rsa::Oaep::<rsa::sha2::Sha256>::new(), &cek)
                    .unwrap(),
            ),
        ];
        for (alg, w) in &wrapped {
            assert_eq!(rsa_unwrap(&key, alg, w).as_deref(), Some(&cek[..]), "{alg}");
        }
        // OAEP with SHA-1 does not open an OAEP-256 wrap.
        assert_eq!(rsa_unwrap(&key, "RSA-OAEP", &wrapped[2].1), None);
    }

    /// A P-256 key from its private scalar, as SunEC encodes it (PKCS#8, named curve).
    fn p256_key(d: &str) -> crate::crypto::ec::EcKey {
        let mut der = vec![
            0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
            0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27,
            0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20,
        ];
        der.extend(java_b64url_decode(d).unwrap());
        crate::crypto::ec::EcKey::from_pkcs8(&der).unwrap()
    }

    /// RFC 7518 appendix C: Bob's key, Alice's ephemeral key, ECDH-ES with A128GCM, apu "Alice", apv "Bob".
    #[test]
    fn ecdh_es_derives_rfc7518_c() {
        let bob = p256_key("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw");
        let header = serde_json::json!({
            "alg": "ECDH-ES", "enc": "A128GCM", "apu": "QWxpY2U", "apv": "Qm9i",
            "epk": {"kty": "EC", "crv": "P-256", "x": "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0",
                    "y": "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps"}
        });
        let cek = ecdh_es_cek(&bob, "ECDH-ES", ContentEncryption::A128Gcm, &header, &[]).unwrap();
        assert_eq!(cek, java_b64url_decode("VqqN6vgjbSBcIijNcacQGg").unwrap());
        // Another curve's point, or one off the curve, agrees on nothing.
        let mut wrong = header.clone();
        wrong["epk"]["crv"] = "P-384".into();
        assert_eq!(
            ecdh_es_cek(&bob, "ECDH-ES", ContentEncryption::A128Gcm, &wrong, &[]),
            None
        );
        let mut off = header.clone();
        off["epk"]["y"] = "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFppo".into();
        assert_eq!(
            ecdh_es_cek(&bob, "ECDH-ES", ContentEncryption::A128Gcm, &off, &[]),
            None
        );
        let mut none = header.clone();
        none.as_object_mut().unwrap().remove("epk");
        assert_eq!(
            ecdh_es_cek(&bob, "ECDH-ES", ContentEncryption::A128Gcm, &none, &[]),
            None
        );
    }

    /// ECDH-ES+A*KW: the derived key unwraps the encrypted key (RFC 3394), the key length in the KDF input.
    #[test]
    fn ecdh_es_key_wrap_unwraps_the_cek() {
        use num_bigint_dig::BigUint;
        let bob = p256_key("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw");
        let alice = p256_key("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo");
        let b64 = |v: &BigUint| crate::crypto::b64url(&crate::crypto::ec::fixed(v, 32));
        let z = alice.ecdh(&bob.x, &bob.y).unwrap();
        let cek = [7u8; 24];
        for (alg, bits) in [
            ("ECDH-ES+A128KW", 128),
            ("ECDH-ES+A192KW", 192),
            ("ECDH-ES+A256KW", 256),
        ] {
            let kek = concat_kdf(&z, bits, alg.as_bytes(), b"", b"");
            let wrapped = match bits {
                128 => aes_kw::KekAes128::try_from(&kek[..])
                    .unwrap()
                    .wrap_vec(&cek),
                192 => aes_kw::KekAes192::try_from(&kek[..])
                    .unwrap()
                    .wrap_vec(&cek),
                _ => aes_kw::KekAes256::try_from(&kek[..])
                    .unwrap()
                    .wrap_vec(&cek),
            }
            .unwrap();
            let header = serde_json::json!({
                "alg": alg, "enc": "A192GCM",
                "epk": {"kty": "EC", "crv": "P-256", "x": b64(&alice.x), "y": b64(&alice.y)}
            });
            assert_eq!(
                ecdh_es_cek(&bob, alg, ContentEncryption::A192Gcm, &header, &wrapped).as_deref(),
                Some(&cek[..]),
                "{alg}"
            );
            let mut bad = wrapped.clone();
            bad[0] ^= 1;
            assert_eq!(
                ecdh_es_cek(&bob, alg, ContentEncryption::A192Gcm, &header, &bad),
                None
            );
        }
    }

    #[test]
    fn gcm192_round_trips_and_rejects_a_wrong_aad() {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let cek = [5u8; 24];
        let iv = [3u8; 12];
        let key = aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(&cek)
            .unwrap();
        let sealed = key
            .encrypt(
                aes_gcm::Nonce::from_slice(&iv),
                Payload {
                    msg: b"{\"a\":1}",
                    aad: b"hdr",
                },
            )
            .unwrap();
        let (data, tag) = sealed.split_at(sealed.len() - 16);
        let enc = ContentEncryption::A192Gcm;
        assert_eq!(
            enc.decrypt(&cek, b"hdr", &iv, data, tag).as_deref(),
            Some(&b"{\"a\":1}"[..])
        );
        assert_eq!(enc.decrypt(&cek, b"hdx", &iv, data, tag), None);
        assert_eq!(enc.decrypt(&cek[..16], b"hdr", &iv, data, tag), None);
    }

    #[test]
    fn java_split_drops_trailing_empties() {
        assert_eq!(java_split_dot("a.b.c.d."), vec!["a", "b", "c", "d"]);
        assert_eq!(java_split_dot("a..c.d.e"), vec!["a", "", "c", "d", "e"]);
    }
}
