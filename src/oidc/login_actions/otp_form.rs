//! `auth-otp-form` (`OTPFormAuthenticator`): the one-time code form of the browser flow and its action
//! (`validateOTP`), with the TOTP check of `OTPCredentialProvider.isValid` (`TimeBasedOTP`, `HmacOTP`).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use hmac::{Hmac, Mac};
use serde_json::Value;

use crate::admin::attack_detection;
use crate::http1::Request;
use crate::oidc::Params;
use crate::oidc::event::EventBuilder;
use crate::realm::Realm;
use crate::theme::login_forms::TotpLoginView;
use crate::users::{Credential, User};

/// `OTPFormAuthenticator.UNNAMED`: the label of an OTP credential without one.
const UNNAMED: &str = "unnamed";

/// The user's OTP credentials by priority (`getStoredCredentialsByTypeStream`).
fn otp_credentials(user: &User) -> Vec<&Credential> {
    let mut creds: Vec<&Credential> = user
        .credentials
        .iter()
        .filter(|c| c.kind == "otp")
        .collect();
    creds.sort_by_key(|c| c.priority);
    creds
}

/// `TotpLoginBean`: the OTP credentials and the selected one (the default, the first by priority, when none is).
pub fn login_view(user: &User, selected: Option<&str>) -> TotpLoginView {
    let creds = otp_credentials(user);
    TotpLoginView {
        credentials: creds
            .iter()
            .map(|c| {
                let label = c.user_label.clone().filter(|l| !l.is_empty());
                (
                    c.id.clone(),
                    Some(label.unwrap_or_else(|| UNNAMED.to_owned())),
                )
            })
            .collect(),
        selected: selected
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| creds.first().map(|c| c.id.clone())),
    }
}

/// What the form's action decided.
pub enum Outcome {
    /// The code is valid: `context.success(otp)`.
    Success,
    /// The form again, with the error message on the `totp` field when there is one, and the selected credential.
    Challenge {
        message: Option<&'static str>,
        selected: String,
    },
}

/// `AbstractUsernameFormAuthenticator.SESSION_INVALID`: the auth note set when the form's user was found locked or
/// disabled, so that a further post while still locked answers `invalid_authentication_session`.
const SESSION_INVALID: &str = "SESSION_INVALID";

/// `OTPFormAuthenticator.validateOTP` for the flow's user, in the tab `tab_id` of the root session `root_id`.
pub async fn action(
    request: &Request,
    realm: &Realm,
    root_id: &str,
    tab_id: &str,
    user: &User,
    posted: &Params,
    event: &mut EventBuilder,
) -> Result<Outcome, String> {
    let otp = posted.first("otp");
    let selected = match posted
        .first("selectedCredentialId")
        .filter(|s| !s.is_empty())
    {
        Some(s) => s.to_owned(),
        None => otp_credentials(user)
            .first()
            .map(|c| c.id.clone())
            .unwrap_or_default(),
    };
    event.detail("selected_credential_id", Some(&selected));
    // `enabledUser`: `isDisabledByBruteForce` (the `...Totp` messages on the code field), then a disabled user.
    let refusal = if let Some(error) = attack_detection::disabled_error(realm, user) {
        event.user(Some(&user.id));
        event.error(error);
        Some(if error == "user_temporarily_disabled" {
            "accountTemporarilyDisabledMessageTotp"
        } else {
            "accountPermanentlyDisabledMessageTotp"
        })
    } else if !user.enabled {
        event.user(Some(&user.id));
        event.error("user_disabled");
        Some("accountDisabledMessage")
    } else {
        None
    };
    let mut state = super::required_actions::state(root_id, tab_id);
    if refusal.is_none() && state.note(SESSION_INVALID).is_some() {
        // The brute-force lock was lifted or the user enabled in the meantime.
        state.remove_note(SESSION_INVALID);
        super::required_actions::put_state(root_id, tab_id, state.clone());
    }
    if let Some(message) = refusal {
        if state.note(SESSION_INVALID) == Some("true") {
            event.user(Some(&user.id));
            event.error("invalid_authentication_session");
        } else {
            state.set_note(SESSION_INVALID, "true");
            super::required_actions::put_state(root_id, tab_id, state);
        }
        return Ok(Outcome::Challenge {
            message: Some(message),
            selected,
        });
    }
    let Some(otp) = otp else {
        return Ok(Outcome::Challenge {
            message: None,
            selected,
        });
    };
    // `UserCredentialManager.isValid`: the linked user storage first (`dummy`'s hardcoded code for `test-user`), then the stored credential `selected` names.
    let valid = crate::providers::custom_storage::dummy_validates_otp(realm, user, otp)
        || is_valid(realm, user, &selected, otp).await?;
    if !valid {
        event.user(Some(&user.id));
        event.error("invalid_user_credentials");
        // `failureChallenge`: `logFailure` for the authenticated user.
        attack_detection::failed_login_after(realm, request, &user.id, event).await?;
        return Ok(Outcome::Challenge {
            message: Some("invalidTotpMessage"),
            selected,
        });
    }
    Ok(Outcome::Success)
}

/// `OTPCredentialProvider.isValid`: for a TOTP credential the code within the realm's look-around window, used once
/// unless the realm's policy lets codes be reused; for an HOTP credential the code at the stored counter or up to the
/// window after it, which moves the stored counter past it (`updateCounter`, `updateStoredCredential`).
pub async fn is_valid(
    realm: &Realm,
    user: &User,
    credential_id: &str,
    code: &str,
) -> Result<bool, String> {
    let Some(credential) = user
        .credentials
        .iter()
        .find(|c| c.kind == "otp" && c.id == credential_id)
    else {
        return Ok(false);
    };
    let data: Value = serde_json::from_str(&credential.credential_data).unwrap_or(Value::Null);
    let secret: Value = serde_json::from_str(&credential.secret_data).unwrap_or(Value::Null);
    let value = secret["value"].as_str().unwrap_or_default();
    let secret = match data["secretEncoding"].as_str() {
        None => value.as_bytes().to_vec(),
        Some(e) if e.eq_ignore_ascii_case("BASE32") => {
            base32_decode(value).ok_or_else(|| "OTP secret is not valid Base32".to_owned())?
        }
        Some(e) => {
            return Err(format!(
                "java.lang.RuntimeException: Unsupported secret encoding: {e}"
            ));
        }
    };
    let sub_type = data["subType"].as_str().unwrap_or("totp");
    let digits = data["digits"].as_u64().unwrap_or(6) as u32;
    let period = data["period"].as_i64().filter(|p| *p > 0).unwrap_or(30);
    let algorithm = data["algorithm"].as_str().unwrap_or("HmacSHA1");
    let window = realm.column_i64("otp_policy_window");
    if sub_type == "hotp" {
        let counter = data["counter"].as_i64().unwrap_or(0);
        let next = validate_hotp(&secret, code, algorithm, digits, counter, window)?;
        if next < 0 {
            return Ok(false);
        }
        // `OTPCredentialData` rewritten with the new counter (`secretEncoding` only when set).
        let mut updated = format!(
            r#"{{"subType":"hotp","digits":{digits},"counter":{next},"period":{},"algorithm":{}"#,
            data["period"].as_i64().unwrap_or(0),
            crate::json::json_string(algorithm),
        );
        if let Some(e) = data["secretEncoding"].as_str() {
            updated.push_str(&format!(
                r#","secretEncoding":{}"#,
                crate::json::json_string(e)
            ));
        }
        updated.push('}');
        crate::store::backend()
            .execute(&[crate::store::Write::Update {
                table: "credential",
                key: vec![("id", serde_json::json!(credential.id))],
                set: vec![
                    ("credential_data", serde_json::json!(updated)),
                    ("version", serde_json::json!(credential.version + 1)),
                ],
            }])
            .await?;
        return Ok(true);
    }
    if sub_type != "totp" {
        return Ok(false);
    }
    // `TimeBasedOTP.Clock` reads the system clock (`GregorianCalendar`), not `Time` with its offset (
    // LevelOfAssuranceFlowTest.testMaxAgeConditionWithAcr enters a code under a time offset).
    if !validate_totp(
        &secret,
        code,
        algorithm,
        digits,
        period,
        window,
        crate::clock::system_millis() / 1000,
    )? {
        return Ok(false);
    }
    let now = crate::clock::current_time_millis() / 1000;
    // `OTPPolicy.isCodeReusable`: the realm attribute `realmReusableOtpCode`.
    if realm.attribute("realmReusableOtpCode") == Some("true") {
        return Ok(true);
    }
    // `BackwardsCompatibilityUserStorage.isValid` validates the code statelessly: no single-use bookkeeping.
    if crate::providers::custom_storage::backwards_disableable(user).len() == 1 {
        return Ok(true);
    }
    // `SingleUseObjectProvider.putIfAbsent(credentialId.code, period * (2 * window + 1))`.
    let key = format!("{}.{code}", credential.id);
    let until = now + period * (2 * window + 1);
    let mut used = used_codes().lock().expect("used OTP codes");
    used.retain(|_, u| *u >= now);
    if used.contains_key(&key) {
        return Ok(false);
    }
    used.insert(key, until);
    Ok(true)
}

fn used_codes() -> &'static Mutex<HashMap<String, i64>> {
    static USED: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    USED.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `TimeBasedOTP.validateTOTP`: the code against the intervals `now / period` and `window` either side of it.
pub fn validate_totp(
    secret: &[u8],
    code: &str,
    algorithm: &str,
    digits: u32,
    period: i64,
    window: i64,
    now: i64,
) -> Result<bool, String> {
    let current = now / period;
    for delta in -window..=window {
        if generate(secret, (current + delta) as u64, digits, algorithm)? == code {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `HmacOTP.generateOTP` (RFC 4226 dynamic truncation) for a moving factor.
pub fn generate(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: &str,
) -> Result<String, String> {
    let msg = counter.to_be_bytes();
    let hash: Vec<u8> = match algorithm {
        "HmacSHA1" => mac::<Hmac<sha1::Sha1>>(secret, &msg),
        "HmacSHA256" => mac::<Hmac<sha2::Sha256>>(secret, &msg),
        "HmacSHA512" => mac::<Hmac<sha2::Sha512>>(secret, &msg),
        other => return Err(format!("unsupported OTP algorithm {other}")),
    };
    let offset = (hash[hash.len() - 1] & 0xf) as usize;
    let binary = (u32::from(hash[offset] & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);
    let otp = u64::from(binary) % 10u64.pow(digits);
    Ok(format!("{otp:0width$}", width = digits as usize))
}

fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m =
        <M as hmac::digest::KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

/// RFC 4648 Base32 (upper or lower case, padding optional), as `org.keycloak.models.utils.Base32.decode` reads it.
fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for c in s.trim_end_matches('=').chars() {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------------------------
// CONFIGURE_TOTP (`UpdateTotp`, `TotpBean`, `TotpUtils`, `CredentialHelper.createOTPCredential`)
// ---------------------------------------------------------------------------------------------------------------

/// The realm's `OTPPolicy` as stored (`otp_policy_*` columns, `DEFAULT_POLICY` where a column is missing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtpPolicy {
    pub kind: String,
    pub algorithm: String,
    pub initial_counter: i64,
    pub digits: i64,
    pub look_ahead_window: i64,
    pub period: i64,
}

impl OtpPolicy {
    pub fn of(realm: &Realm) -> OtpPolicy {
        let num = |name: &str, default: i64| {
            realm
                .columns
                .get(name)
                .and_then(Value::as_i64)
                .unwrap_or(default)
        };
        OtpPolicy {
            kind: realm
                .column_str("otp_policy_type")
                .unwrap_or("totp")
                .to_owned(),
            algorithm: realm
                .column_str("otp_policy_alg")
                .unwrap_or("HmacSHA1")
                .to_owned(),
            initial_counter: num("otp_policy_counter", 0),
            digits: num("otp_policy_digits", 6),
            look_ahead_window: num("otp_policy_window", 1),
            period: num("otp_policy_period", 30),
        }
    }

    /// `OTPPolicy.getAlgorithmKey`.
    pub fn algorithm_key(&self) -> &str {
        match self.algorithm.as_str() {
            "HmacSHA1" => "SHA1",
            "HmacSHA256" => "SHA256",
            "HmacSHA512" => "SHA512",
            other => other,
        }
    }

    /// The message keys of the `OTPApplicationProvider`s that support the policy, in the order
    /// `session.getAllProviders` yields them on 26.5.3 (FreeOTP, Microsoft Authenticator, Google Authenticator).
    pub fn supported_applications(&self) -> Vec<&'static str> {
        let mut out = vec!["totpAppFreeOTPName"];
        if self.digits == 6
            && self.algorithm == "HmacSHA1"
            && self.kind == "totp"
            && self.period == 30
        {
            out.push("totpAppMicrosoftAuthenticatorName");
        }
        if self.kind != "totp" || self.period == 30 {
            out.push("totpAppGoogleName");
        }
        out
    }

    /// `OTPPolicy.getKeyURI(realm, user, secret)`: the `otpauth://` URI of the QR code.
    pub fn key_uri(&self, issuer: &str, account: &str, secret: &str) -> String {
        let account = url_encode(account);
        let issuer = url_encode(&issuer.replace(':', " ")).replace('+', "%20");
        let mut uri = format!(
            "otpauth://{}/{issuer}:{account}?secret={}&digits={}&algorithm={}&issuer={issuer}",
            self.kind,
            base32_encode(secret.as_bytes()),
            self.digits,
            // `algToKeyUriAlg.get(algorithm)`: null for any other algorithm.
            match self.algorithm.as_str() {
                "HmacSHA1" => "SHA1",
                "HmacSHA256" => "SHA256",
                "HmacSHA512" => "SHA512",
                _ => "null",
            },
        );
        if self.kind == "hotp" {
            uri.push_str(&format!("&counter={}", self.initial_counter));
        } else if self.kind == "totp" {
            uri.push_str(&format!("&period={}", self.period));
        }
        uri
    }

    /// `OTPCredentialData` as `JsonSerialization` writes it (no `secretEncoding`: null and left out).
    fn credential_data(&self) -> String {
        format!(
            r#"{{"subType":{},"digits":{},"counter":{},"period":{},"algorithm":{}}}"#,
            crate::json::json_string(&self.kind),
            self.digits,
            self.initial_counter,
            self.period,
            crate::json::json_string(&self.algorithm),
        )
    }
}

/// `URLEncoder.encode(s, UTF_8)`: `application/x-www-form-urlencoded`, spaces as `+`.
fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'*' | b'_' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `HmacOTP.generateSecret(length)`: random characters of its alphabet (which has no `X`, `Y` or `Z`).
pub fn generate_secret(length: usize) -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVW1234567890";
    let mut rng = rand::rngs::OsRng;
    (0..length)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

/// `Base32.encode`: RFC 3548 Base32 without padding.
pub fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 0x1f) as usize] as char);
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// `TotpUtils.encode`: the Base32 secret in groups of four, separated by spaces.
pub fn encode_secret(secret: &str) -> String {
    let encoded = base32_encode(secret.as_bytes());
    let chars: Vec<char> = encoded.chars().collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `TotpUtils.qrCode`: the key URI as a 246 x 246 QR code PNG (ZXing's `QRCodeWriter`: error correction L, a quiet
/// zone of 4 modules, the largest whole module size that fits, centred), Base64.
pub fn qr_code(uri: &str) -> Result<String, String> {
    use base64::Engine as _;
    Ok(base64::engine::general_purpose::STANDARD.encode(qr_png(uri, 246, 246)?))
}

/// `QRCodeWriter.encode(text, QR_CODE, width, height)` written as a PNG: error correction L, a quiet zone of 4
/// modules, the largest whole module size that fits both dimensions, centred; the image is at least as large as the
/// code with its quiet zone.
pub fn qr_png(text: &str, width: usize, height: usize) -> Result<Vec<u8>, String> {
    const QUIET_ZONE: usize = 4;
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L)
        .map_err(|e| format!("com.google.zxing.WriterException: {e}"))?;
    let modules = code.width();
    let colors = code.to_colors();
    let with_zone = modules + 2 * QUIET_ZONE;
    let out_w = width.max(with_zone);
    let out_h = height.max(with_zone);
    let multiple = (out_w / with_zone).min(out_h / with_zone).max(1);
    let left = (out_w - modules * multiple) / 2;
    let top = (out_h - modules * multiple) / 2;
    // A 1-bit grayscale image: 1 is white, 0 a dark module.
    let row_bytes = out_w.div_ceil(8);
    let mut pixels = vec![0xffu8; row_bytes * out_h];
    for y in 0..modules {
        for x in 0..modules {
            if colors[y * modules + x] != qrcode::Color::Dark {
                continue;
            }
            for dy in 0..multiple {
                let py = top + y * multiple + dy;
                for dx in 0..multiple {
                    let px = left + x * multiple + dx;
                    pixels[py * row_bytes + px / 8] &= !(0x80 >> (px % 8));
                }
            }
        }
    }
    let mut png = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut png, out_w as u32, out_h as u32);
        encoder.set_color(png::ColorType::Grayscale);
        encoder.set_depth(png::BitDepth::One);
        let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
        writer
            .write_image_data(&pixels)
            .map_err(|e| e.to_string())?;
    }
    Ok(png)
}

/// `HmacOTP.validateHOTP`: the counter after the one whose code matches, from `counter` to `counter + window`; -1
/// when none does.
pub fn validate_hotp(
    secret: &[u8],
    code: &str,
    algorithm: &str,
    digits: u32,
    counter: i64,
    window: i64,
) -> Result<i64, String> {
    for c in counter..=counter + window {
        if generate(secret, c as u64, digits, algorithm)? == code {
            return Ok(c + 1);
        }
    }
    Ok(-1)
}

/// `CredentialValidation.validOTP` of a code against the posted (raw) secret under the realm's policy.
pub fn valid_otp(policy: &OtpPolicy, secret: &str, code: &str) -> Result<bool, String> {
    if policy.kind != "totp" {
        // `HmacOTP.validateHOTP` from the policy's initial counter.
        return Ok(validate_hotp(
            secret.as_bytes(),
            code,
            &policy.algorithm,
            policy.digits as u32,
            policy.initial_counter,
            policy.look_ahead_window,
        )? > -1);
    }
    // `TimeBasedOTP.Clock`: the system clock, not `Time`'s offset.
    let now = crate::clock::system_millis() / 1000;
    validate_totp(
        secret.as_bytes(),
        code,
        &policy.algorithm,
        policy.digits as u32,
        policy.period,
        policy.look_ahead_window,
        now,
    )
}

/// `JpaUserCredentialStore.validateDuplicateCredential` of a new OTP credential: another OTP credential of the user
/// whose label equals this one, trimmed, ignoring case.
pub fn duplicate_label(user: &User, label: Option<&str>) -> bool {
    let Some(label) = label else { return false };
    user.credentials.iter().any(|c| {
        c.kind == "otp"
            && c.user_label
                .as_deref()
                .is_some_and(|l| l.eq_ignore_ascii_case(label.trim()))
    })
}

/// `JpaUserCredentialStore.PRIORITY_DIFFERENCE`.
const PRIORITY_DIFFERENCE: i64 = 10;

/// `OTPCredentialProvider.createCredential(OTPCredentialModel.createFromPolicy(realm, secret, label))`: its id and
/// the insert, after the user's other credentials.
pub fn credential_insert(
    policy: &OtpPolicy,
    user: &User,
    secret: &str,
    label: Option<&str>,
) -> (String, crate::store::Write) {
    let priority = user
        .credentials
        .iter()
        .map(|c| c.priority)
        .max()
        .map_or(PRIORITY_DIFFERENCE, |p| p + PRIORITY_DIFFERENCE);
    let id = crate::crypto::uuid_v4();
    let secret_data = format!(r#"{{"value":{}}}"#, crate::json::json_string(secret));
    let write = crate::store::Write::Insert {
        table: "credential",
        values: vec![
            ("id", serde_json::json!(id)),
            ("type", serde_json::json!("otp")),
            ("user_id", serde_json::json!(user.id)),
            (
                "created_date",
                serde_json::json!(crate::clock::current_time_millis()),
            ),
            ("user_label", serde_json::json!(label)),
            ("secret_data", serde_json::json!(secret_data)),
            (
                "credential_data",
                serde_json::json!(policy.credential_data()),
            ),
            ("priority", serde_json::json!(priority)),
            ("version", serde_json::json!(0)),
        ],
    };
    (id, write)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B test vectors (8 digits).
    #[test]
    fn rfc6238_vectors() {
        let sha1 = b"12345678901234567890";
        let sha256 = b"12345678901234567890123456789012";
        let sha512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        for (time, a, b, c) in [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (2000000000, "69279037", "90698825", "38618901"),
        ] {
            let t = (time / 30) as u64;
            assert_eq!(generate(sha1, t, 8, "HmacSHA1").unwrap(), a);
            assert_eq!(generate(sha256, t, 8, "HmacSHA256").unwrap(), b);
            assert_eq!(generate(sha512, t, 8, "HmacSHA512").unwrap(), c);
        }
    }

    #[test]
    fn the_window_accepts_the_neighbouring_intervals_only() {
        let secret = b"12345678901234567890";
        let code = generate(secret, 1000, 6, "HmacSHA1").unwrap();
        assert!(validate_totp(secret, &code, "HmacSHA1", 6, 30, 1, 1001 * 30).unwrap());
        assert!(validate_totp(secret, &code, "HmacSHA1", 6, 30, 1, 999 * 30).unwrap());
        assert!(!validate_totp(secret, &code, "HmacSHA1", 6, 30, 1, 1002 * 30).unwrap());
        assert!(!validate_totp(secret, &code, "HmacSHA1", 6, 30, 0, 1001 * 30).unwrap());
    }

    #[test]
    fn base32_decodes_rfc4648() {
        assert_eq!(base32_decode("MZXW6YTBOI======").unwrap(), b"foobar");
        assert_eq!(base32_decode("mzxw6ytb").unwrap(), b"fooba");
    }

    #[test]
    fn base32_encodes_as_keycloak_does() {
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32_encode(b"f"), "MY");
        assert_eq!(
            base32_decode(&base32_encode(b"12345678901234567890")).unwrap(),
            b"12345678901234567890"
        );
        assert_eq!(encode_secret("foobar"), "MZXW 6YTB OI");
    }

    #[test]
    fn generated_secrets_use_the_hmac_otp_alphabet() {
        let s = generate_secret(20);
        assert_eq!(s.len(), 20);
        assert!(
            s.chars()
                .all(|c| c.is_ascii_alphanumeric() && !"XYZ".contains(c))
        );
    }

    #[test]
    fn key_uri_follows_the_key_uri_format() {
        let policy = OtpPolicy {
            kind: "totp".into(),
            algorithm: "HmacSHA1".into(),
            initial_counter: 0,
            digits: 6,
            look_ahead_window: 1,
            period: 30,
        };
        assert_eq!(
            policy.key_uri("My Realm: test", "tina@x", "foobar"),
            "otpauth://totp/My%20Realm%20%20test:tina%40x?secret=MZXW6YTBOI&digits=6&algorithm=SHA1&issuer=My%20Realm%20%20test&period=30"
        );
        assert_eq!(
            policy.supported_applications(),
            [
                "totpAppFreeOTPName",
                "totpAppMicrosoftAuthenticatorName",
                "totpAppGoogleName"
            ]
        );
    }

    #[test]
    fn the_qr_code_is_a_246_pixel_png() {
        use base64::Engine as _;
        let png = base64::engine::general_purpose::STANDARD
            .decode(qr_code("otpauth://totp/a:b?secret=MZXW6YTBOI").unwrap())
            .unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 246);
    }
}
