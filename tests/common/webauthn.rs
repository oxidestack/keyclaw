//! A software WebAuthn authenticator for the scenario harnesses: what a browser's
//! `navigator.credentials.create()` hands `webauthnRegister.js`, built from a JWK fixture so that a scenario can
//! post a registration the server verifies.
//!
//! A `webauthn` step (`{"webauthn": {...}}`, see [`create`]) sends nothing. It builds the `clientDataJSON` and a
//! `none` or `packed` attestation object for the given challenge, origin
//! and relying party id, and keeps them base64url-encoded as `{{<into>-client-data}}` and `{{<into>-attestation}}`,
//! with the credential id as `{{<into>-id}}`, for the form post of `webauthn-register.ftl`.

#![allow(dead_code)] // not every harness uses every helper

use serde_json::Value;

/// The authenticator data flags (WebAuthn §6.1): user present, user verified, attested credential data included.
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_AT: u8 = 0x40;

/// A `webauthn` step's spec as the variables it sets.
///
/// Spec members:
/// - `jwk` (required): an EC P-256 JWK under `tests/fixtures/` (its `x` and `y` become the COSE key, `alg` ES256);
/// - `challenge` (required): the page's `challenge`, base64url, as captured;
/// - `origin` (required): the `origin` of the client data, e.g. `http://localhost:{{http-port}}`;
/// - `rp_id` (default `localhost`): hashed into the authenticator data's `rpIdHash`;
/// - `credential_id` (default `AAECAwQFBgcICQoLDA0ODw`, bytes 0..16): base64url of the credential id;
/// - `aaguid` (default all zeroes): the authenticator's AAGUID as a UUID;
/// - `flags` (default `UP | UV | AT`, 69): the flags byte;
/// - `sign_count` (default 0);
/// - `type` (default `webauthn.create`): the client data's `type`;
/// - `fmt` (default `none`): the attestation statement format; `none` and any other name but `packed` and `fido-u2f` carry an empty
///   statement (unless a format's own members below apply);
/// - for `fmt: packed`, the statement is signed over `authData || SHA-256(clientDataJSON)`: with
///   `att_certs` (a list of DER fixtures under `tests/fixtures/`, leaf first) and `att_jwk` (the leaf's EC P-256 key)
///   it is an x5c attestation, without them a self attestation signed with `jwk`; `att_alg` (default -7, ES256) is
///   the statement's `alg`, `att_omit` (`"alg"`, `"sig"`) leaves that member out, `att_tamper` (`true`) flips the
///   signature's last byte;
/// - for `fmt: fido-u2f`, the statement is `sig` (ES256 with `att_jwk` over `0x00 || rpIdHash ||
///   SHA-256(clientDataJSON) || credentialId || 0x04 || x || y` of the credential key) and `x5c` (`att_certs`);
///   `att_tamper` flips the signature's last byte, `att_omit` (`"sig"`, `"x5c"`) leaves that member out;
/// - for `fmt: tpm`, the statement is `ver`, `alg`, `x5c` (`att_certs`), `sig`, `certInfo` (TPMS_ATTEST,
///   type CERTIFY, `extraData` the hash of `authData || clientDataHash`, the credential key's pubArea hashed into
///   its `name`) and `pubArea` (TPMT_PUBLIC of the credential key). `sig` is made over `certInfo` with `att_jwk` (EC
///   P-256, `att_alg` default -7) or, with `att_rsa` (a PKCS#8 DER fixture), RSASSA-PKCS1 (`att_alg` default -257);
///   `att_tamper` (`true`) flips the signature's last byte, `"garbage"` replaces it; `att_omit` (`ver`, `alg`, `x5c`, `sig`,
///   `certInfo`, `pubArea`) leaves a member out. Knobs: `tpm_ver` (default `2.0`), `tpm_magic` (default 4283712327),
///   `tpm_type` (default 32791, TPM_ST_ATTEST_CERTIFY), `tpm_extra: "bad"` (a wrong `extraData`), `tpm_name: "bad"` (a
///   wrong name digest), `tpm_name_alg` (default 11, SHA-256), `tpm_pub` (`tamper`: a flipped `x`; `rsa`: type RSA;
///   `curve4`: curve P-384; `surplus`: a trailing byte; `type`: an unknown type; `short`: cut short), `tpm_cert_info`
///   (`surplus`, `short`);
/// - for `fmt: android-key`, the statement is `alg`, `sig` (over `authData || clientDataHash`, made with
///   the credential key, or with `att_jwk` under `ak_key: other`) and `x5c`: a leaf certificate built at run time
///   (its attestation challenge is the clientDataHash) and signed by `webauthn/ca-android.pk8.der`, then the fixtures
///   of `att_certs`. The leaf holds the credential key (`ak_key: other`: the key of `att_jwk`). Knobs: `ak_challenge`
///   (`bad`, `short`), `ak_ext` (`omit`: no attestation extension; `garbage`: not DER; `short`: five elements only;
///   `scalar`: the software list is an INTEGER), `ak_tee` (`software`: origin and purpose in the software list only;
///   `none`: in neither), `ak_origin` (default 0), `ak_purpose` (a list, default [2]), `ak_all_apps` (`tee` | `software`),
///   `ak_origin_type` (`bool`: the origin is a BOOLEAN), `ak_cert` (`expired`), `att_alg` (default -7), `att_omit`
///   (`alg`, `sig`, `x5c`), `att_tamper`;
/// - for `fmt: android-safetynet`, the statement is `ver` and `response`, a JWS (ES256 with `att_jwk`)
///   whose header carries `x5c` (`att_certs`, default the `webauthn/safetynet-leaf.der` fixture) and whose payload is the
///   SafetyNet response built at run time. Knobs: `sn_ver` (default `17`), `sn_nonce` (`bad`; `junk`: not base64), `sn_ts` (milliseconds
///   added to the current time, default -5000), `sn_cts` (`false`, `null`), `sn_omit` (a payload member), `sn_alg` (the
///   header's `alg`, default `ES256`), `sn_header_omit` (`x5c`, `alg`), `sn_jws` (`parts`: two parts; `json`: payload not
///   JSON), `att_tamper` (flips the signature's last byte), `att_omit` (`ver`, `response`);
/// - `into` (required): the variable name prefix.
pub fn create(spec: &Value) -> Vec<(String, String)> {
    use ciborium::value::Value as Cbor;
    if spec["kind"].as_str() == Some("get") {
        return get(spec);
    }
    let into = spec["into"]
        .as_str()
        .unwrap_or_else(|| panic!("webauthn: \"into\" names the variables, in {spec}"))
        .to_owned();
    let text = |name: &str| {
        spec[name]
            .as_str()
            .unwrap_or_else(|| panic!("webauthn {into}: \"{name}\" is required"))
            .to_owned()
    };
    let jwk = fixture_jwk(&into, &text("jwk"));
    assert_eq!(
        jwk["crv"].as_str(),
        Some("P-256"),
        "webauthn {into}: only P-256 keys (ES256) are implemented"
    );
    let coordinate = |name: &str| {
        jwk[name]
            .as_str()
            .and_then(keyclaw::crypto::b64url_decode)
            .unwrap_or_else(|| panic!("webauthn {into}: the JWK has no base64url {name}"))
    };
    let challenge = text("challenge");
    let origin = text("origin");
    let rp_id = spec["rp_id"].as_str().unwrap_or("localhost");
    let credential_id = keyclaw::crypto::b64url_decode(
        spec["credential_id"]
            .as_str()
            .unwrap_or("AAECAwQFBgcICQoLDA0ODw"),
    )
    .unwrap_or_else(|| panic!("webauthn {into}: credential_id is base64url"));
    let aaguid = uuid_bytes(
        spec["aaguid"]
            .as_str()
            .unwrap_or("00000000-0000-0000-0000-000000000000"),
    );
    let flags = spec["flags"]
        .as_u64()
        .map_or(FLAG_UP | FLAG_UV | FLAG_AT, |f| f as u8);
    let sign_count = spec["sign_count"].as_u64().unwrap_or(0) as u32;
    let kind = spec["type"].as_str().unwrap_or("webauthn.create");
    let fmt = spec["fmt"].as_str().unwrap_or("none");

    // `CollectedClientData` as browsers serialise it: type, challenge, origin, crossOrigin, in that order.
    let client_data = format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
        Value::from(kind),
        Value::from(challenge),
        Value::from(origin)
    );
    // The COSE_Key of an EC2 ES256 key in CTAP2 canonical order: kty 2, alg -7, crv 1, x, y.
    let cose = Cbor::Map(vec![
        (Cbor::from(1), Cbor::from(2)),
        (Cbor::from(3), Cbor::from(-7)),
        (Cbor::from(-1), Cbor::from(1)),
        (Cbor::from(-2), Cbor::Bytes(coordinate("x"))),
        (Cbor::from(-3), Cbor::Bytes(coordinate("y"))),
    ]);
    let mut auth_data = keyclaw::crypto::sha256(rp_id.as_bytes());
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    if flags & FLAG_AT != 0 {
        auth_data.extend_from_slice(&aaguid);
        auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&credential_id);
        auth_data.extend_from_slice(&cbor(&cose));
    }
    let statement = if fmt == "packed" {
        packed_statement(spec, &into, &jwk, &auth_data, client_data.as_bytes())
    } else if fmt == "fido-u2f" {
        let mut key = vec![4u8];
        key.extend(coordinate("x"));
        key.extend(coordinate("y"));
        u2f_statement(
            spec,
            &into,
            &key,
            &auth_data,
            &credential_id,
            client_data.as_bytes(),
        )
    } else if fmt == "android-key" {
        android_key_statement(
            spec,
            &into,
            &jwk,
            (&coordinate("x"), &coordinate("y")),
            &auth_data,
            client_data.as_bytes(),
        )
    } else if fmt == "android-safetynet" {
        safetynet_statement(spec, &into, &auth_data, client_data.as_bytes())
    } else if fmt == "tpm" {
        tpm_statement(
            spec,
            &into,
            (&coordinate("x"), &coordinate("y")),
            &auth_data,
            client_data.as_bytes(),
        )
    } else {
        Cbor::Map(Vec::new())
    };
    let attestation = Cbor::Map(vec![
        (Cbor::from("fmt"), Cbor::from(fmt)),
        (Cbor::from("attStmt"), statement),
        (Cbor::from("authData"), Cbor::Bytes(auth_data)),
    ]);
    vec![
        (
            format!("{into}-client-data"),
            keyclaw::crypto::b64url(client_data.as_bytes()),
        ),
        (
            format!("{into}-attestation"),
            keyclaw::crypto::b64url(&cbor(&attestation)),
        ),
        (
            format!("{into}-id"),
            keyclaw::crypto::b64url(&credential_id),
        ),
    ]
}

/// A `webauthn` step with `"kind": "get"`: what `navigator.credentials.get()` hands `webauthnAuthenticate.js` for
/// the passkeys conditional UI, signed with the JWK's private key (`d`).
///
/// Spec members: `jwk` (required, EC P-256 with `d`), `challenge` (required), `origin` (required), `rp_id` (default
/// `localhost`), `credential_id` (default `AAECAwQFBgcICQoLDA0ODw`), `user_handle` (the plain string the authenticator
/// stores as the user handle, i.e. the user's id; absent: no `{{into}}-user-handle`), `flags` (default `UP | UV`, 5),
/// `sign_count` (default 1), `type` (default `webauthn.get`), `tamper` (`true`: the signature's last byte is
/// flipped), `into` (required).
///
/// Variables: `{{into}}-client-data`, `-authenticator-data`, `-signature` (ASN.1 DER, as browsers send it), `-id` and,
/// with a `user_handle`, `-user-handle` (base64url).
fn get(spec: &Value) -> Vec<(String, String)> {
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    let into = spec["into"]
        .as_str()
        .unwrap_or_else(|| panic!("webauthn: \"into\" names the variables, in {spec}"))
        .to_owned();
    let text = |name: &str| {
        spec[name]
            .as_str()
            .unwrap_or_else(|| panic!("webauthn {into}: \"{name}\" is required"))
            .to_owned()
    };
    let jwk = fixture_jwk(&into, &text("jwk"));
    let member = |name: &str| {
        jwk[name]
            .as_str()
            .and_then(keyclaw::crypto::b64url_decode)
            .unwrap_or_else(|| panic!("webauthn {into}: the JWK has no base64url {name}"))
    };
    let mut public = vec![4u8];
    public.extend(member("x"));
    public.extend(member("y"));
    let rng = ring::rand::SystemRandom::new();
    let pair = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &member("d"),
        &public,
        &rng,
    )
    .unwrap_or_else(|e| panic!("webauthn {into}: the JWK's key pair: {e}"));
    debug_assert_eq!(pair.public_key().as_ref(), &public[..]);
    let rp_id = spec["rp_id"].as_str().unwrap_or("localhost");
    let credential_id = keyclaw::crypto::b64url_decode(
        spec["credential_id"]
            .as_str()
            .unwrap_or("AAECAwQFBgcICQoLDA0ODw"),
    )
    .unwrap_or_else(|| panic!("webauthn {into}: credential_id is base64url"));
    let flags = spec["flags"]
        .as_u64()
        .map_or(FLAG_UP | FLAG_UV, |f| f as u8);
    let sign_count = spec["sign_count"].as_u64().unwrap_or(1) as u32;
    let kind = spec["type"].as_str().unwrap_or("webauthn.get");
    let client_data = format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
        Value::from(kind),
        Value::from(text("challenge")),
        Value::from(text("origin"))
    );
    let mut auth_data = keyclaw::crypto::sha256(rp_id.as_bytes());
    auth_data.push(flags);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend(keyclaw::crypto::sha256(client_data.as_bytes()));
    let mut signature = pair
        .sign(&rng, &signed)
        .unwrap_or_else(|e| panic!("webauthn {into}: signing: {e}"))
        .as_ref()
        .to_vec();
    if spec["tamper"].as_bool() == Some(true) {
        *signature.last_mut().expect("a signature") ^= 1;
    }
    let mut out = vec![
        (
            format!("{into}-client-data"),
            keyclaw::crypto::b64url(client_data.as_bytes()),
        ),
        (
            format!("{into}-authenticator-data"),
            keyclaw::crypto::b64url(&auth_data),
        ),
        (
            format!("{into}-signature"),
            keyclaw::crypto::b64url(&signature),
        ),
        (
            format!("{into}-id"),
            keyclaw::crypto::b64url(&credential_id),
        ),
    ];
    if let Some(handle) = spec["user_handle"].as_str() {
        out.push((
            format!("{into}-user-handle"),
            keyclaw::crypto::b64url(handle.as_bytes()),
        ));
    }
    out
}

/// The `packed` attestation statement (WebAuthn section 8.2): `alg`, `sig` and, for an x5c attestation, `x5c`.
fn packed_statement(
    spec: &Value,
    into: &str,
    credential_jwk: &Value,
    auth_data: &[u8],
    client_data: &[u8],
) -> ciborium::value::Value {
    use ciborium::value::Value as Cbor;
    let certs: Vec<Vec<u8>> = spec["att_certs"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| {
                    let name = f.as_str().expect("att_certs: fixture names");
                    assert!(!name.starts_with('/') && !name.contains(".."));
                    std::fs::read(
                        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("tests/fixtures")
                            .join(name),
                    )
                    .unwrap_or_else(|e| panic!("webauthn {into}: {name}: {e}"))
                })
                .collect()
        })
        .unwrap_or_default();
    let signer = match spec["att_jwk"].as_str() {
        Some(f) => fixture_jwk(into, f),
        None => credential_jwk.clone(),
    };
    let mut signed = auth_data.to_vec();
    signed.extend(keyclaw::crypto::sha256(client_data));
    let mut signature = sign_es256(into, &signer, &signed);
    if spec["att_tamper"].as_bool() == Some(true) {
        *signature.last_mut().expect("a signature") ^= 1;
    }
    let omit = spec["att_omit"].as_str().unwrap_or("");
    let alg = spec["att_alg"].as_i64().unwrap_or(-7);
    let mut members = Vec::new();
    if omit != "alg" {
        members.push((Cbor::from("alg"), Cbor::from(alg)));
    }
    if omit != "sig" {
        members.push((Cbor::from("sig"), Cbor::Bytes(signature)));
    }
    if !certs.is_empty() {
        members.push((
            Cbor::from("x5c"),
            Cbor::Array(certs.into_iter().map(Cbor::Bytes).collect()),
        ));
    }
    Cbor::Map(members)
}

/// The `fido-u2f` attestation statement (WebAuthn section 8.6): `sig` over `0x00 || rpIdHash || clientDataHash ||
/// credentialId || publicKeyU2F` and `x5c` (the attestation certificate, `att_certs`; `att_omit: "x5c"` leaves it out,
/// `att_omit: "sig"` leaves the signature out).
fn u2f_statement(
    spec: &Value,
    into: &str,
    public_key: &[u8],
    auth_data: &[u8],
    credential_id: &[u8],
    client_data: &[u8],
) -> ciborium::value::Value {
    use ciborium::value::Value as Cbor;
    let certs: Vec<Vec<u8>> = spec["att_certs"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| {
                    let name = f.as_str().expect("att_certs: fixture names");
                    assert!(!name.starts_with('/') && !name.contains(".."));
                    std::fs::read(
                        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("tests/fixtures")
                            .join(name),
                    )
                    .unwrap_or_else(|e| panic!("webauthn {into}: {name}: {e}"))
                })
                .collect()
        })
        .unwrap_or_default();
    let signer = fixture_jwk(into, spec["att_jwk"].as_str().expect("att_jwk"));
    let mut signed = vec![0u8];
    signed.extend_from_slice(&auth_data[..32]);
    signed.extend(keyclaw::crypto::sha256(client_data));
    signed.extend_from_slice(credential_id);
    signed.extend_from_slice(public_key);
    let mut signature = sign_es256(into, &signer, &signed);
    if spec["att_tamper"].as_bool() == Some(true) {
        *signature.last_mut().expect("a signature") ^= 1;
    }
    let omit = spec["att_omit"].as_str().unwrap_or("");
    let mut members = Vec::new();
    if omit != "sig" {
        members.push((Cbor::from("sig"), Cbor::Bytes(signature)));
    }
    if omit != "x5c" {
        members.push((
            Cbor::from("x5c"),
            Cbor::Array(certs.into_iter().map(Cbor::Bytes).collect()),
        ));
    }
    Cbor::Map(members)
}

/// The `tpm` attestation statement (WebAuthn section 8.3), see [`create`] for the knobs.
fn tpm_statement(
    spec: &Value,
    into: &str,
    (x, y): (&[u8], &[u8]),
    auth_data: &[u8],
    client_data: &[u8],
) -> ciborium::value::Value {
    use ciborium::value::Value as Cbor;
    let text = |name: &str| spec[name].as_str().unwrap_or("");
    let number = |name: &str, default: u64| spec[name].as_u64().unwrap_or(default);
    let certs: Vec<Vec<u8>> = spec["att_certs"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| {
                    let name = f.as_str().expect("att_certs: fixture names");
                    assert!(!name.starts_with('/') && !name.contains(".."));
                    std::fs::read(
                        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("tests/fixtures")
                            .join(name),
                    )
                    .unwrap_or_else(|e| panic!("webauthn {into}: {name}: {e}"))
                })
                .collect()
        })
        .unwrap_or_default();
    let rsa_key = spec["att_rsa"].as_str();
    let alg = spec["att_alg"]
        .as_i64()
        .unwrap_or(if rsa_key.is_some() { -257 } else { -7 });
    // The hash of the signature algorithm (`extraData`) and of a TPMI_ALG_HASH (the name).
    let digest = |algorithm: &'static ring::digest::Algorithm, data: &[u8]| {
        ring::digest::digest(algorithm, data).as_ref().to_vec()
    };
    let alg_digest = match alg {
        -35 | -258 => &ring::digest::SHA384,
        -36 | -259 => &ring::digest::SHA512,
        _ => &ring::digest::SHA256,
    };
    let sized = |bytes: &[u8]| {
        let mut out = (bytes.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    };

    // TPMT_PUBLIC of the credential key (an ECC key, ECDSA, no symmetric algorithm).
    let mut pub_area = Vec::new();
    let pub_knob = text("tpm_pub");
    let pub_type: u16 = match pub_knob {
        "rsa" => 0x0001,
        "type" => 0x7777,
        _ => 0x0023,
    };
    pub_area.extend_from_slice(&pub_type.to_be_bytes());
    pub_area.extend_from_slice(&0x000bu16.to_be_bytes()); // nameAlg SHA-256
    pub_area.extend_from_slice(&0x0004_0472u32.to_be_bytes()); // objectAttributes
    pub_area.extend(sized(&[]));
    if pub_type == 0x0001 {
        pub_area.extend_from_slice(&[0x00, 0x10, 0x00, 0x10]); // symmetric, scheme
        pub_area.extend_from_slice(&2048u16.to_be_bytes());
        pub_area.extend_from_slice(&0u32.to_be_bytes()); // exponent 0 = 65537
        pub_area.extend(sized(&[0xab; 256]));
    } else {
        pub_area.extend_from_slice(&[0x00, 0x10, 0x00, 0x10]); // symmetric, scheme
        let curve: u16 = if pub_knob == "curve4" { 4 } else { 3 };
        pub_area.extend_from_slice(&curve.to_be_bytes());
        pub_area.extend_from_slice(&[0x00, 0x10]); // kdf
        let mut x = x.to_vec();
        if pub_knob == "tamper" {
            *x.last_mut().expect("x") ^= 1;
        }
        pub_area.extend(sized(&x));
        pub_area.extend(sized(y));
    }
    let mut pub_area_sent = pub_area.clone();
    match pub_knob {
        "surplus" => pub_area_sent.push(0),
        "short" => pub_area_sent.truncate(pub_area.len() - 5),
        _ => {}
    }

    // TPMS_ATTEST.
    let mut to_be_signed = auth_data.to_vec();
    to_be_signed.extend(keyclaw::crypto::sha256(client_data));
    let mut extra = digest(alg_digest, &to_be_signed);
    if text("tpm_extra") == "bad" {
        *extra.last_mut().expect("digest") ^= 1;
    }
    let name_alg = number("tpm_name_alg", 0x000b) as u16;
    let name_hash = match name_alg {
        0x0004 => &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        0x000c => &ring::digest::SHA384,
        0x000d => &ring::digest::SHA512,
        _ => &ring::digest::SHA256,
    };
    let mut name = name_alg.to_be_bytes().to_vec();
    name.extend(digest(name_hash, &pub_area));
    if text("tpm_name") == "bad" {
        *name.last_mut().expect("name") ^= 1;
    }
    let mut cert_info = (number("tpm_magic", 0xff54_4347) as u32)
        .to_be_bytes()
        .to_vec();
    cert_info.extend_from_slice(&(number("tpm_type", 0x8017) as u16).to_be_bytes());
    cert_info.extend(sized(&[0x00, 0x0b, 0xaa, 0xbb])); // qualifiedSigner
    cert_info.extend(sized(&extra));
    cert_info.extend_from_slice(&1234u64.to_be_bytes()); // clock
    cert_info.extend_from_slice(&1u32.to_be_bytes()); // resetCount
    cert_info.extend_from_slice(&2u32.to_be_bytes()); // restartCount
    cert_info.push(1); // safe
    cert_info.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes()); // firmwareVersion
    cert_info.extend(sized(&name));
    cert_info.extend(sized(&[0x00, 0x0b, 0xcc, 0xdd])); // qualifiedName
    let mut cert_info_sent = cert_info.clone();
    match text("tpm_cert_info") {
        "surplus" => cert_info_sent.push(0),
        "short" => cert_info_sent.truncate(cert_info.len() - 3),
        _ => {}
    }

    // The signature over the (unmodified) certInfo.
    let mut signature = if let Some(f) = rsa_key {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(f);
        let der = std::fs::read(&path).unwrap_or_else(|e| panic!("webauthn {into}: {f}: {e}"));
        let pair = ring::signature::RsaKeyPair::from_pkcs8(&der)
            .unwrap_or_else(|e| panic!("webauthn {into}: {f}: {e}"));
        let padding: &'static dyn ring::signature::RsaEncoding = match alg {
            -258 => &ring::signature::RSA_PKCS1_SHA384,
            -259 => &ring::signature::RSA_PKCS1_SHA512,
            _ => &ring::signature::RSA_PKCS1_SHA256,
        };
        let mut sig = vec![0; pair.public().modulus_len()];
        pair.sign(
            padding,
            &ring::rand::SystemRandom::new(),
            &cert_info,
            &mut sig,
        )
        .unwrap_or_else(|e| panic!("webauthn {into}: signing: {e}"));
        sig
    } else {
        let signer = fixture_jwk(into, spec["att_jwk"].as_str().expect("att_jwk"));
        sign_es256(into, &signer, &cert_info)
    };
    match spec["att_tamper"].as_bool() {
        Some(true) => *signature.last_mut().expect("a signature") ^= 1,
        _ if spec["att_tamper"].as_str() == Some("garbage") => signature = vec![1, 2, 3],
        _ => {}
    }

    let omit = text("att_omit");
    let mut members = Vec::new();
    let mut member = |name: &str, value: Cbor| {
        if omit != name {
            members.push((Cbor::from(name), value));
        }
    };
    member("ver", Cbor::from(spec["tpm_ver"].as_str().unwrap_or("2.0")));
    member("alg", Cbor::from(alg));
    member(
        "x5c",
        Cbor::Array(certs.into_iter().map(Cbor::Bytes).collect()),
    );
    member("sig", Cbor::Bytes(signature));
    member("certInfo", Cbor::Bytes(cert_info_sent));
    member("pubArea", Cbor::Bytes(pub_area_sent));
    Cbor::Map(members)
}

/// The fixtures named by `att_certs` (DER), in order.
fn att_certs(spec: &Value, into: &str) -> Vec<Vec<u8>> {
    spec["att_certs"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| {
                    let name = f.as_str().expect("att_certs: fixture names");
                    assert!(!name.starts_with('/') && !name.contains(".."));
                    std::fs::read(
                        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("tests/fixtures")
                            .join(name),
                    )
                    .unwrap_or_else(|e| panic!("webauthn {into}: {name}: {e}"))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// DER: tag, length, content.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        0..=127 => out.push(content.len() as u8),
        128..=255 => out.extend([0x81, content.len() as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

fn der_int(n: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = n
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    der(0x02, &bytes)
}

/// `[number] EXPLICIT content` (context-specific, constructed), tag numbers above 30 in the long form.
fn explicit(number: u32, content: &[u8]) -> Vec<u8> {
    let mut tag = Vec::new();
    if number < 31 {
        tag.push(0xa0 | number as u8);
    } else {
        tag.push(0xbf);
        let mut digits = vec![(number & 0x7f) as u8];
        let mut rest = number >> 7;
        while rest > 0 {
            digits.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        digits.reverse();
        tag.extend(digits);
    }
    let mut out = tag;
    let framed = der(0, content);
    out.extend_from_slice(&framed[1..]);
    out
}

/// The `android-key` attestation statement (WebAuthn section 8.4), see [`create`] for the knobs.
fn android_key_statement(
    spec: &Value,
    into: &str,
    credential_jwk: &Value,
    (x, y): (&[u8], &[u8]),
    auth_data: &[u8],
    client_data: &[u8],
) -> ciborium::value::Value {
    use ciborium::value::Value as Cbor;
    let text = |name: &str| spec[name].as_str().unwrap_or("");
    let client_data_hash = keyclaw::crypto::sha256(client_data);
    let other = text("ak_key") == "other";
    let signer = if other {
        fixture_jwk(into, spec["att_jwk"].as_str().expect("att_jwk"))
    } else {
        credential_jwk.clone()
    };
    let (kx, ky) = if other {
        let member = |name: &str| {
            signer[name]
                .as_str()
                .and_then(keyclaw::crypto::b64url_decode)
                .expect("the att_jwk's coordinates")
        };
        (member("x"), member("y"))
    } else {
        (x.to_vec(), y.to_vec())
    };

    // KeyDescription (the Android key attestation extension).
    let mut challenge = client_data_hash.clone();
    match text("ak_challenge") {
        "bad" => *challenge.last_mut().expect("hash") ^= 1,
        "short" => challenge.truncate(16),
        _ => {}
    }
    let origin = spec["ak_origin"].as_u64().unwrap_or(0);
    let purposes: Vec<u64> = spec["ak_purpose"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_else(|| vec![2]);
    let list = |with_keys: bool, all_apps: bool| {
        let mut entries = Vec::new();
        if with_keys {
            let ints: Vec<u8> = purposes.iter().flat_map(|p| der_int(*p)).collect();
            entries.extend(explicit(1, &der(0x31, &ints)));
            let value = if text("ak_origin_type") == "bool" {
                der(0x01, &[0xff])
            } else {
                der_int(origin)
            };
            entries.extend(explicit(702, &value));
        }
        if all_apps {
            entries.extend(explicit(600, &der(0x05, &[])));
        }
        der(0x30, &entries)
    };
    let (software, tee) = match text("ak_tee") {
        "software" => (
            list(true, text("ak_all_apps") == "software"),
            list(false, text("ak_all_apps") == "tee"),
        ),
        "none" => (
            list(false, text("ak_all_apps") == "software"),
            list(false, text("ak_all_apps") == "tee"),
        ),
        _ => (
            list(false, text("ak_all_apps") == "software"),
            list(true, text("ak_all_apps") == "tee"),
        ),
    };
    let software = if text("ak_ext") == "scalar" {
        der_int(1)
    } else {
        software
    };
    let mut description = Vec::new();
    description.extend(der_int(4));
    description.extend(der(0x0a, &[1]));
    description.extend(der_int(4));
    description.extend(der(0x0a, &[1]));
    description.extend(der(0x04, &challenge));
    if text("ak_ext") != "short" {
        description.extend(der(0x04, &[]));
        description.extend(software);
        description.extend(tee);
    }
    let description = der(0x30, &description);

    // The leaf certificate, signed by the Android root.
    let oid_ecdsa_sha256 = der(
        0x30,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    );
    let name = |cn: &str| {
        der(
            0x30,
            &der(
                0x31,
                &der(
                    0x30,
                    &[der(0x06, &[0x55, 0x04, 0x03]), der(0x0c, cn.as_bytes())].concat(),
                ),
            ),
        )
    };
    let mut point = vec![0u8, 4];
    point.extend(&kx);
    point.extend(&ky);
    let spki = der(
        0x30,
        &[
            der(
                0x30,
                &[
                    der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                    der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
                ]
                .concat(),
            ),
            der(0x03, &point),
        ]
        .concat(),
    );
    let attestation_oid = der(
        0x06,
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11],
    );
    let extension_value = match text("ak_ext") {
        "garbage" => der(0x04, &[0x01, 0x02, 0x03]),
        _ => der(0x04, &description),
    };
    let mut extensions = Vec::new();
    if text("ak_ext") != "omit" {
        extensions.extend(der(0x30, &[attestation_oid, extension_value].concat()));
    }
    let not_after: &[u8] = if text("ak_cert") == "expired" {
        b"210101000000Z"
    } else {
        b"491231235959Z"
    };
    let tbs = der(
        0x30,
        &[
            explicit(0, &der_int(2)),
            der_int(500),
            oid_ecdsa_sha256.clone(),
            name("keycloak-rs android root"),
            der(
                0x30,
                &[der(0x17, b"250101000000Z"), der(0x17, not_after)].concat(),
            ),
            name("Android Keystore Key"),
            spki,
            explicit(3, &der(0x30, &extensions)),
        ]
        .concat(),
    );
    let ca_der = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/webauthn/ca-android.pk8.der"),
    )
    .unwrap_or_else(|e| panic!("webauthn {into}: ca-android.pk8.der: {e}"));
    let rng = ring::rand::SystemRandom::new();
    let ca = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &ca_der,
        &rng,
    )
    .unwrap_or_else(|e| panic!("webauthn {into}: the CA key: {e}"));
    let issued = ca.sign(&rng, &tbs).expect("signing the certificate");
    let mut bit_string = vec![0u8];
    bit_string.extend_from_slice(issued.as_ref());
    let leaf = der(
        0x30,
        &[tbs, oid_ecdsa_sha256, der(0x03, &bit_string)].concat(),
    );

    let mut signed = auth_data.to_vec();
    signed.extend(&client_data_hash);
    let mut signature = sign_es256(into, &signer, &signed);
    if spec["att_tamper"].as_bool() == Some(true) {
        *signature.last_mut().expect("a signature") ^= 1;
    }
    let mut chain = vec![leaf];
    chain.extend(att_certs(spec, into));
    let omit = text("att_omit");
    let mut members = Vec::new();
    if omit != "alg" {
        members.push((
            Cbor::from("alg"),
            Cbor::from(spec["att_alg"].as_i64().unwrap_or(-7)),
        ));
    }
    if omit != "sig" {
        members.push((Cbor::from("sig"), Cbor::Bytes(signature)));
    }
    if omit != "x5c" {
        members.push((
            Cbor::from("x5c"),
            Cbor::Array(chain.into_iter().map(Cbor::Bytes).collect()),
        ));
    }
    Cbor::Map(members)
}

/// The `android-safetynet` attestation statement (WebAuthn section 8.5), see [`create`] for the knobs.
fn safetynet_statement(
    spec: &Value,
    into: &str,
    auth_data: &[u8],
    client_data: &[u8],
) -> ciborium::value::Value {
    use base64::Engine;
    use ciborium::value::Value as Cbor;
    let text = |name: &str| spec[name].as_str().unwrap_or("");
    let std64 = base64::engine::general_purpose::STANDARD;
    let mut certs = att_certs(spec, into);
    if spec["att_certs"].is_null() {
        certs = att_certs(
            &serde_json::json!({"att_certs": ["webauthn/safetynet-leaf.der"]}),
            into,
        );
    }
    let mut signed = auth_data.to_vec();
    signed.extend(keyclaw::crypto::sha256(client_data));
    let mut nonce = keyclaw::crypto::sha256(&signed);
    if text("sn_nonce") == "bad" {
        *nonce.last_mut().expect("hash") ^= 1;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock")
        .as_millis() as i64;
    let nonce_text = if text("sn_nonce") == "junk" {
        "not*base64".to_owned()
    } else {
        std64.encode(&nonce)
    };
    let mut payload = serde_json::json!({
        "nonce": nonce_text,
        "timestampMs": now + spec["sn_ts"].as_i64().unwrap_or(-5000),
        "apkPackageName": "com.google.android.gms",
        "apkCertificateDigestSha256": ["AAAA"],
        "apkDigestSha256": "BBBB",
        "ctsProfileMatch": true,
        "basicIntegrity": true,
    });
    match text("sn_cts") {
        "false" => payload["ctsProfileMatch"] = Value::Bool(false),
        "null" => payload["ctsProfileMatch"] = Value::Null,
        _ => {}
    }
    if let Some(member) = spec["sn_omit"].as_str() {
        payload.as_object_mut().expect("object").remove(member);
    }
    let mut header = serde_json::json!({
        "alg": spec["sn_alg"].as_str().unwrap_or("ES256"),
        "x5c": certs.iter().map(|c| std64.encode(c)).collect::<Vec<_>>(),
    });
    if let Some(member) = spec["sn_header_omit"].as_str() {
        header.as_object_mut().expect("object").remove(member);
    }
    let url = |bytes: &[u8]| keyclaw::crypto::b64url(bytes);
    let head = url(header.to_string().as_bytes());
    let body = if text("sn_jws") == "json" {
        url(b"not json")
    } else {
        url(payload.to_string().as_bytes())
    };
    let signer = fixture_jwk(into, spec["att_jwk"].as_str().expect("att_jwk"));
    let der_signature = sign_es256(into, &signer, format!("{head}.{body}").as_bytes());
    // The JWS signature is r || s, 32 bytes each.
    let mut raw = Vec::new();
    {
        let body = &der_signature[2..];
        let mut at = 0;
        for _ in 0..2 {
            let len = body[at + 1] as usize;
            let int = &body[at + 2..at + 2 + len];
            let int = if int.len() > 32 {
                &int[int.len() - 32..]
            } else {
                int
            };
            raw.extend(std::iter::repeat_n(0u8, 32 - int.len()));
            raw.extend_from_slice(int);
            at += 2 + len;
        }
    }
    if spec["att_tamper"].as_bool() == Some(true) {
        *raw.last_mut().expect("a signature") ^= 1;
    }
    let jws = if text("sn_jws") == "parts" {
        format!("{head}.{body}")
    } else {
        format!("{head}.{body}.{}", url(&raw))
    };
    let omit = text("att_omit");
    let mut members = Vec::new();
    if omit != "ver" {
        members.push((
            Cbor::from("ver"),
            Cbor::from(spec["sn_ver"].as_str().unwrap_or("17")),
        ));
    }
    if omit != "response" {
        members.push((Cbor::from("response"), Cbor::Bytes(jws.into_bytes())));
    }
    Cbor::Map(members)
}

/// ES256 over `message`, ASN.1 DER, with the private key (`d`) of an EC P-256 JWK.
fn sign_es256(into: &str, jwk: &Value, message: &[u8]) -> Vec<u8> {
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
    let member = |name: &str| {
        jwk[name]
            .as_str()
            .and_then(keyclaw::crypto::b64url_decode)
            .unwrap_or_else(|| panic!("webauthn {into}: the JWK has no base64url {name}"))
    };
    let mut public = vec![4u8];
    public.extend(member("x"));
    public.extend(member("y"));
    let rng = ring::rand::SystemRandom::new();
    let pair = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &member("d"),
        &public,
        &rng,
    )
    .unwrap_or_else(|e| panic!("webauthn {into}: the JWK's key pair: {e}"));
    pair.sign(&rng, message)
        .unwrap_or_else(|e| panic!("webauthn {into}: signing: {e}"))
        .as_ref()
        .to_vec()
}

fn cbor(value: &ciborium::value::Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).expect("CBOR into a Vec");
    out
}

fn fixture_jwk(into: &str, fixture: &str) -> Value {
    assert!(
        !fixture.starts_with('/') && !fixture.contains(".."),
        "webauthn {into}: jwk {fixture} must be a plain path under tests/fixtures/"
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    serde_json::from_slice(
        &std::fs::read(&path)
            .unwrap_or_else(|e| panic!("webauthn {into}: {}: {e}", path.display())),
    )
    .unwrap_or_else(|e| panic!("webauthn {into}: {} is not JSON: {e}", path.display()))
}

fn uuid_bytes(uuid: &str) -> Vec<u8> {
    let hex: String = uuid.chars().filter(|c| *c != '-').collect();
    assert_eq!(hex.len(), 32, "webauthn: aaguid {uuid} is a UUID");
    (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("aaguid hex"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn an_assertion_is_signed_over_the_authenticator_data_and_the_client_data_hash() {
        let vars = create(&json!({
            "kind": "get",
            "jwk": "dpop/key.jwk.json",
            "challenge": "Y2hhbGxlbmdl",
            "origin": "http://localhost:8080",
            "user_handle": "user-1",
            "into": "get",
        }));
        let get = |name: &str| {
            keyclaw::crypto::b64url_decode(&vars.iter().find(|(n, _)| n == name).unwrap().1)
                .unwrap()
        };
        let auth = get("get-authenticator-data");
        assert_eq!(auth.len(), 37);
        assert_eq!(auth[32], FLAG_UP | FLAG_UV);
        assert_eq!(&auth[33..], &[0, 0, 0, 1]);
        assert_eq!(get("get-user-handle"), b"user-1");
        let mut signed = auth;
        signed.extend(keyclaw::crypto::sha256(&get("get-client-data")));
        let jwk = fixture_jwk("t", "dpop/key.jwk.json");
        let mut public = vec![4u8];
        for m in ["x", "y"] {
            public.extend(keyclaw::crypto::b64url_decode(jwk[m].as_str().unwrap()).unwrap());
        }
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_ASN1, public)
            .verify(&signed, &get("get-signature"))
            .expect("the DER signature verifies");
    }

    #[test]
    fn registration_carries_client_data_and_a_none_attestation() {
        let vars = create(&json!({
            "jwk": "dpop/key.jwk.json",
            "challenge": "Y2hhbGxlbmdl",
            "origin": "http://localhost:8080",
            "into": "reg",
        }));
        let get = |name: &str| {
            vars.iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        let client = keyclaw::crypto::b64url_decode(&get("reg-client-data")).unwrap();
        assert_eq!(
            String::from_utf8(client).unwrap(),
            r#"{"type":"webauthn.create","challenge":"Y2hhbGxlbmdl","origin":"http://localhost:8080","crossOrigin":false}"#
        );
        assert_eq!(get("reg-id"), "AAECAwQFBgcICQoLDA0ODw");
        let attestation = keyclaw::crypto::b64url_decode(&get("reg-attestation")).unwrap();
        let value: ciborium::value::Value = ciborium::de::from_reader(&attestation[..]).unwrap();
        let map = value.as_map().unwrap();
        assert_eq!(map[0].1.as_text(), Some("none"));
        let auth = map[2].1.as_bytes().unwrap();
        assert_eq!(&auth[..32], &keyclaw::crypto::sha256(b"localhost")[..]);
        assert_eq!(auth[32], FLAG_UP | FLAG_UV | FLAG_AT);
        // signCount, AAGUID, the id's length and the id.
        assert_eq!(&auth[33..37], &[0, 0, 0, 0]);
        assert_eq!(&auth[37..53], &[0u8; 16]);
        assert_eq!(&auth[53..55], &[0, 16]);
        assert_eq!(&auth[55..71], &(0u8..16).collect::<Vec<_>>()[..]);
        let key: ciborium::value::Value = ciborium::de::from_reader(&auth[71..]).unwrap();
        assert_eq!(key.as_map().unwrap().len(), 5);
    }
}
