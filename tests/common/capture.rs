//! Step captures shared by the scenario harnesses: a step's `capture` keeps values from its answer that later steps
//! use as `{{name}}` in their path, headers and body.
//!
//! A capture is `"name": "<regex>"`, the regex's first group over the raw answer body (before any normalisation), or
//! `"name": {"header": "<header name>", "regex": "<regex>"}`, the first group over the values of that response
//! header (name matched case-insensitively), tried in the order the server sent them; the first match wins. That is
//! how a browser flow carries its cookies: `{"header": "Set-Cookie", "regex": "^AUTH_SESSION_ID=([^;]+)"}` captured
//! from one answer, `"Cookie": "AUTH_SESSION_ID={{session}}"` sent with the next request, and a `Location` query
//! parameter with `{"header": "Location", "regex": "[?&]code=([^&]+)"}`. A capture without a match keeps nothing
//! (an earlier value of the same name stays), so a later step's `{{name}}` is sent literally. A `mail` step's body
//! captures run over [`mail_text`], the captured messages with the bodies that declare quoted-printable decoded.
//! Either form may add `"encode": "form"` (a body capture then is `{"regex", "encode"}`): the captured value is kept percent-encoded as an
//! `application/x-www-form-urlencoded` value ([`form_encode`]), so a `SAMLResponse` read from an auto-post page can be
//! posted again in a form body or a query (`+`, `/`, `=` of base64 escaped).
//!
//! A JSON capture, `"name": {"json": "<JSON pointer>"}` (RFC 6901; `""` is the whole answer), keeps the answer body's
//! value at that pointer as compact JSON text (a string keeps its quotes), so `{{name}}` can stand for a whole
//! representation in a later body, and `{"json_merge": {"base": "{{name}}", "patch": {...}}}` as a body piece sends it
//! with an RFC 7386 merge patch applied (see `body_bytes`): a test that reads a component or user and writes it back
//! changed. A body that is not JSON or a pointer that leads nowhere keeps nothing, like a regex without
//! a match. The golden still records the raw answer; the capture only reuses it, so both targets send the same bytes.
//!
//! A `totp` step (`{"totp": {"secret": "{{secret}}", "into": "code"}}`, see [`totp`]) sends nothing: it turns a
//! literal or captured OTP secret into the code current at the time it runs and keeps it under `into`, so a later
//! step can post it (the `CONFIGURE_TOTP` required action, the OTP form).
//!
//! A `dpop` step (see [`dpop`]) signs a DPoP proof (RFC 9449) with a JWK fixture and keeps it, with the key's
//! thumbprint, for later steps.

#![allow(dead_code)] // not every harness uses every helper

use serde_json::Value;
use std::collections::HashMap;

/// Values captured by earlier steps, by name.
pub type Vars = HashMap<String, String>;

/// `{{name}}` in a step's path, headers and body becomes the value an earlier step captured under that name.
pub fn substitute(step: &Value, vars: &Vars) -> Value {
    let mut step = step.clone();
    if vars.is_empty() {
        return step;
    }
    let fill = |s: &str| {
        let mut s = s.to_owned();
        for (k, v) in vars {
            s = s.replace(&format!("{{{{{k}}}}}"), v);
        }
        s
    };
    for field in [
        "path",
        "headers",
        "body",
        "totp",
        "hotp",
        "dpop",
        "jws",
        "webauthn",
        "put_file",
        "files_requests",
        "smtp_script",
    ] {
        if let Some(v) = step.get_mut(field) {
            super::walk_strings(v, &fill);
        }
    }
    step
}

/// A `mail` step's answer (`{"mails": [{"commands", "messages": [[line, ...], ...]}]}`) as the text its `capture`
/// regexes run over: every message's lines joined with CRLF, messages one after the other. A body whose part (or
/// the message itself, when it is not multipart) declares `Content-Transfer-Encoding: quoted-printable` is decoded
/// (soft line breaks dropped, `=3D` and the other escapes turned back into bytes; anything that is not an escape
/// stays as sent); headers, boundary lines and the bodies of `7bit`, `8bit` and `base64` parts stay verbatim, so an
/// `=4F` in a `7bit` part is four characters. The answer compared with the golden stays the raw capture.
pub fn mail_text(result: &Value) -> Value {
    let text = result["mails"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|mail| mail["messages"].as_array().into_iter().flatten())
        .flat_map(|message| {
            let lines: Vec<&str> = message
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            message_text(&lines)
        })
        .collect::<Vec<u8>>();
    serde_json::json!({ "body": String::from_utf8_lossy(&text) })
}

/// One message's lines, each ending in CRLF, with every quoted-printable body decoded. Walks the MIME structure:
/// a header block (folded lines joined) up to the first empty line gives the body's `Content-Transfer-Encoding`
/// and, for a multipart `Content-Type`, a `boundary`; a body line `--<boundary>` opens the next part's header block,
/// `--<boundary>--` closes the multipart (its epilogue is not decoded).
fn message_text(lines: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut boundaries: Vec<String> = Vec::new();
    let mut in_headers = true;
    let mut headers: Vec<String> = Vec::new();
    let mut quoted_printable = false;
    let mut body = String::new();
    let flush = |out: &mut Vec<u8>, body: &mut String, quoted_printable: bool| {
        if quoted_printable {
            out.extend(
                quoted_printable::decode(body.as_bytes(), quoted_printable::ParseMode::Robust)
                    .expect("robust quoted-printable decoding does not fail"),
            );
        } else {
            out.extend(body.as_bytes());
        }
        body.clear();
    };
    for line in lines {
        if in_headers {
            out.extend(line.as_bytes());
            out.extend(b"\r\n");
            if line.is_empty() {
                in_headers = false;
                quoted_printable = false;
                for header in &headers {
                    let Some((name, value)) = header.split_once(':') else {
                        continue;
                    };
                    let name = name.trim();
                    if name.eq_ignore_ascii_case("Content-Transfer-Encoding") {
                        quoted_printable = value.trim().eq_ignore_ascii_case("quoted-printable");
                    } else if name.eq_ignore_ascii_case("Content-Type") {
                        boundaries.extend(boundary(value));
                    }
                }
                headers.clear();
            } else if line.starts_with([' ', '\t']) && !headers.is_empty() {
                headers.last_mut().unwrap().push_str(line);
            } else {
                headers.push((*line).to_owned());
            }
            continue;
        }
        let delimiter = line.trim_end().strip_prefix("--").and_then(|rest| {
            boundaries.iter().find_map(|b| {
                let after = rest.strip_prefix(b.as_str())?;
                match after {
                    "" => Some(false),
                    "--" => Some(true),
                    _ => None,
                }
            })
        });
        match delimiter {
            Some(closing) => {
                flush(&mut out, &mut body, quoted_printable);
                out.extend(line.as_bytes());
                out.extend(b"\r\n");
                quoted_printable = false;
                in_headers = !closing;
            }
            None => {
                body.push_str(line);
                body.push_str("\r\n");
            }
        }
    }
    flush(&mut out, &mut body, quoted_printable);
    out
}

/// The `boundary` parameter of a `Content-Type` header value, quoted or not.
fn boundary(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|param| {
        let (name, value) = param.split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let value = value.trim();
        Some(
            value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(value)
                .to_owned(),
        )
    })
}

/// A `totp` step's spec, `{"secret", "encoding", "algorithm", "digits", "period", "into"}`, as the variable name
/// and the code at `now` (seconds since the epoch): `HmacOTP.generateOTP` over the moving factor `now / period`
/// (`TimeBasedOTP.generateTOTP`), through the `totp-rs` crate.
///
/// - `secret`: the key. By default its UTF-8 bytes are the HMAC key, as Keycloak reads the `totpSecret` form field of
///   `login-config-totp.ftl` and a credential's `secretData.value` without `secretEncoding`. With `"encoding":
///   "base32"` it is RFC 4648 Base32 (case, spaces and padding ignored), as the page's grouped `totpSecretEncoded`
///   and a credential with `"secretEncoding": "BASE32"`.
/// - `algorithm`: the realm OTP policy's name, `HmacSHA1` (default), `HmacSHA256` or `HmacSHA512`.
/// - `digits`: 6 (default) or 8, as the policy allows. `period`: seconds, 30 by default.
/// - `into`: the variable later steps use as `{{into}}`.
pub fn totp(spec: &Value, now: u64) -> (String, String) {
    let otp = Otp::parse("totp", spec);
    let period = otp.field("period").map_or(30, |p| {
        p.as_u64().filter(|p| *p > 0).unwrap_or_else(|| {
            panic!(
                "totp {}: period {p} is not a positive number of seconds",
                otp.into
            )
        })
    });
    let code = otp.code(period, now);
    (otp.into, code)
}

/// An `hotp` step's spec, `{"secret", "encoding", "algorithm", "digits", "counter", "into"}`, as the variable name
/// and the RFC 4226 code at `counter` (`HmacOTP.generateHOTP`, the moving factor being the counter itself), through
/// the `totp-rs` crate with a one-second step. `secret`, `encoding`, `algorithm`, `digits` and `into` are those of
/// [`totp`]; `counter` is a number (or a captured `{{counter}}` string of digits), 0 by default. Keycloak accepts
/// the codes at the stored counter and `otpPolicyLookAheadWindow` more, and stores the matching counter plus one.
pub fn hotp(spec: &Value) -> (String, String) {
    let otp = Otp::parse("hotp", spec);
    let counter = otp.field("counter").map_or(0, |c| {
        c.as_u64()
            .or_else(|| c.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or_else(|| {
                panic!(
                    "hotp {}: counter {c} is not a non-negative number",
                    otp.into
                )
            })
    });
    let code = otp.code(1, counter);
    (otp.into, code)
}

/// The fields `totp` and `hotp` steps share: the key, algorithm, digits and target variable.
struct Otp<'a> {
    spec: &'a Value,
    into: String,
    key: Vec<u8>,
    algorithm: totp_rs::Algorithm,
    digits: usize,
}

impl<'a> Otp<'a> {
    fn field(&self, name: &str) -> Option<&'a Value> {
        self.spec.get(name).filter(|v| !v.is_null())
    }

    fn parse(step: &str, spec: &'a Value) -> Self {
        let field = |name: &str| spec.get(name).filter(|v| !v.is_null());
        let into = field("into")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{step}: \"into\" names the variable, in {spec}"))
            .to_owned();
        let secret = field("secret")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{step} {into}: \"secret\" is a string"));
        let key: Vec<u8> = match field("encoding").map(|e| e.as_str().unwrap_or_default()) {
            None | Some("raw") => secret.as_bytes().to_vec(),
            Some("base32") => {
                let normalised: String = secret
                    .chars()
                    .filter(|c| !c.is_whitespace() && *c != '=')
                    .map(|c| c.to_ascii_uppercase())
                    .collect();
                totp_rs::Secret::try_from_base32(&normalised)
                    .unwrap_or_else(|e| {
                        panic!("{step} {into}: secret {secret:?} is not Base32: {e:?}")
                    })
                    .as_bytes()
                    .to_vec()
            }
            Some(other) => panic!("{step} {into}: encoding {other:?} is not raw or base32"),
        };
        let algorithm = match field("algorithm").map(|a| a.as_str().unwrap_or_default()) {
            None | Some("HmacSHA1") => totp_rs::Algorithm::SHA1,
            Some("HmacSHA256") => totp_rs::Algorithm::SHA256,
            Some("HmacSHA512") => totp_rs::Algorithm::SHA512,
            Some(other) => panic!(
                "{step} {into}: algorithm {other:?} is not HmacSHA1, HmacSHA256 or HmacSHA512"
            ),
        };
        let digits = field("digits").map_or(6, |d| {
            d.as_u64()
                .filter(|d| (6..=8).contains(d))
                .unwrap_or_else(|| panic!("{step} {into}: digits {d} is not 6, 7 or 8"))
        }) as usize;
        Otp {
            spec,
            into,
            key,
            algorithm,
            digits,
        }
    }

    /// The code for moving factor `time / step`.
    fn code(&self, step: u64, time: u64) -> String {
        // `build_noncompliant`: Keycloak takes keys shorter than RFC 4226's 128 bits (a literal secret in a scenario).
        totp_rs::Builder::new()
            .with_algorithm(self.algorithm)
            .with_digits(self.digits as u8)
            .with_step_duration(step)
            .with_secret(self.key.clone())
            .build_noncompliant()
            .generate(time)
            .to_string()
    }
}

/// A step's `capture` applied to its raw answer (`{"status", "headers": [[name, value], ...], "body"}`).
pub fn capture(step: &Value, result: &Value, vars: &mut Vars) {
    let Some(captures) = step["capture"].as_object() else {
        return;
    };
    let body = result["body"].as_str().unwrap_or_default();
    for (name, spec) in captures {
        if let Some(pointer) = spec.get("json") {
            let pointer = pointer
                .as_str()
                .unwrap_or_else(|| panic!("capture {name}: \"json\" is a JSON pointer"));
            if let Some(value) = serde_json::from_str::<Value>(body)
                .ok()
                .and_then(|v| v.pointer(pointer).cloned())
            {
                vars.insert(name.clone(), value.to_string());
            }
            continue;
        }
        let encode = match spec.get("encode").map(|e| e.as_str()) {
            None => false,
            Some(Some("form")) => true,
            Some(other) => panic!("capture {name}: \"encode\" is \"form\", not {other:?}"),
        };
        let (header, pattern) = match spec {
            Value::String(pattern) => (None, pattern.as_str()),
            // `{"regex"}` alone (with `encode`) runs over the body.
            Value::Object(o) => (
                o.get("header").map(|h| {
                    h.as_str()
                        .unwrap_or_else(|| panic!("capture {name}: \"header\" names a header"))
                }),
                o.get("regex")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| panic!("capture {name}: \"regex\" is a regex")),
            ),
            other => panic!("capture {name}: a regex or {{\"header\", \"regex\"}}, not {other}"),
        };
        let re = regex::Regex::new(pattern)
            .unwrap_or_else(|e| panic!("capture {name}: bad regex {pattern:?}: {e}"));
        let first = |s: &str| {
            re.captures(s)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str().to_owned())
        };
        let value = match header {
            None => first(body),
            Some(header) => result["headers"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|h| {
                    h[0].as_str()
                        .is_some_and(|n| n.eq_ignore_ascii_case(header))
                })
                .find_map(|h| first(h[1].as_str().unwrap_or_default())),
        };
        if let Some(value) = value {
            let value = if encode { form_encode(&value) } else { value };
            vars.insert(name.clone(), value);
        }
    }
}

/// RFC 7386 JSON merge patch: an object patch merges key by key (a `null` removes the key), anything else replaces.
pub fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(patch) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Default::default());
    }
    let target = target.as_object_mut().unwrap();
    for (k, v) in patch {
        if v.is_null() {
            target.remove(k);
        } else {
            merge_patch(target.entry(k.clone()).or_insert(Value::Null), v);
        }
    }
}

/// `URLEncoder.encode(value, UTF-8)`: ASCII letters, digits and `-_.*` as they are, a space as `+`, every other byte
/// as `%XX` (upper case).
pub fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn body_and_header_captures_fill_later_steps() {
        let result = json!({
            "status": 302,
            "headers": [
                ["Set-Cookie", "KC_RESTART=;Version=1;Path=/realms/demo/;Max-Age=0"],
                ["set-cookie", "AUTH_SESSION_ID=abc.def;Version=1;Path=/realms/demo/"],
                ["Location", "http://x/cb?state=s&code=c1.s2.u3"],
            ],
            "body": "{\"access_token\":\"tok\"}",
        });
        let step = json!({ "capture": {
            "token": "\"access_token\":\"([^\"]+)\"",
            "session": { "header": "Set-Cookie", "regex": "^AUTH_SESSION_ID=([^;]+)" },
            "code": { "header": "location", "regex": "[?&]code=([^&]+)" },
            "none": { "header": "Set-Cookie", "regex": "^NOPE=([^;]*)" },
        }});
        let mut vars = Vars::new();
        vars.insert("none".into(), "kept".into());
        capture(&step, &result, &mut vars);
        assert_eq!(vars["token"], "tok");
        assert_eq!(vars["session"], "abc.def");
        assert_eq!(vars["code"], "c1.s2.u3");
        assert_eq!(vars["none"], "kept");
        let next = json!({
            "path": "/x?code={{code}}",
            "headers": { "Cookie": "AUTH_SESSION_ID={{session}}" },
            "body": "t={{token}}&u={{unknown}}",
            "capture": { "x": "{{token}}" },
        });
        let filled = substitute(&next, &vars);
        assert_eq!(filled["path"], "/x?code=c1.s2.u3");
        assert_eq!(filled["headers"]["Cookie"], "AUTH_SESSION_ID=abc.def");
        assert_eq!(filled["body"], "t=tok&u={{unknown}}");
        assert_eq!(filled["capture"]["x"], "{{token}}");
    }

    #[test]
    fn a_json_capture_feeds_a_merged_body() {
        let result = json!({ "status": 200, "headers": [],
            "body": "{\"id\":\"c1\",\"config\":{\"editMode\":[\"WRITABLE\"],\"a\":[\"1\"]},\"x\":null}" });
        let step = json!({ "capture": { "whole": { "json": "" }, "mode": { "json": "/config/editMode/0" },
            "none": { "json": "/nope" } } });
        let mut vars = Vars::new();
        capture(&step, &result, &mut vars);
        assert_eq!(vars["mode"], "\"WRITABLE\"");
        assert!(!vars.contains_key("none"));
        let next = json!({ "body": { "json_merge": { "base": "{{whole}}",
            "patch": { "config": { "editMode": ["{{mode}}"], "a": null }, "n": 1 } } } });
        let filled = substitute(&next, &vars);
        let sent: Value =
            serde_json::from_slice(&crate::common::body_bytes(&filled).unwrap()).unwrap();
        // the patch's own `{{mode}}` is the quoted capture inside a string; the merge replaces the array wholesale
        assert_eq!(sent["id"], "c1");
        assert_eq!(sent["config"], json!({ "editMode": ["\"WRITABLE\""] }));
        assert_eq!(sent["n"], 1);
        let mut t = json!({"a": {"b": 1, "c": 2}, "d": 3});
        merge_patch(&mut t, &json!({"a": {"b": null, "e": [1]}, "d": 4}));
        assert_eq!(t, json!({"a": {"c": 2, "e": [1]}, "d": 4}));
        merge_patch(&mut t, &json!([1]));
        assert_eq!(t, json!([1]));
    }

    #[test]
    fn an_encoded_capture_is_a_form_value() {
        let result = json!({
            "status": 200,
            "headers": [["Location", "http://x/?v=a b"]],
            "body": "<input name=\"SAMLResponse\" value=\"PD94+bWw/x==\"/>",
        });
        let step = json!({ "capture": {
            "resp": { "regex": "value=\"([^\"]+)\"", "encode": "form" },
            "loc": { "header": "Location", "regex": "v=(.*)$", "encode": "form" },
            "plain": "value=\"([^\"]+)\"",
        }});
        let mut vars = Vars::new();
        capture(&step, &result, &mut vars);
        assert_eq!(vars["resp"], "PD94%2BbWw%2Fx%3D%3D");
        assert_eq!(vars["loc"], "a+b");
        assert_eq!(vars["plain"], "PD94+bWw/x==");
        assert_eq!(form_encode("é~-_.*"), "%C3%A9%7E-_.*");
    }

    /// RFC 6238 Appendix B: the 8-digit codes at the listed times for the SHA1, SHA256 and SHA512 seeds (ASCII
    /// "1234567890" repeated to 20, 32 and 64 bytes), period 30.
    #[test]
    fn totp_matches_the_rfc_6238_test_vectors() {
        let seed = |n: usize| "1234567890".repeat(7)[..n].to_owned();
        let vectors: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (time, sha1, sha256, sha512) in vectors {
            for (algorithm, len, want) in [
                ("HmacSHA1", 20, sha1),
                ("HmacSHA256", 32, sha256),
                ("HmacSHA512", 64, sha512),
            ] {
                let spec = json!({ "secret": seed(len), "algorithm": algorithm, "digits": 8, "into": "c" });
                assert_eq!(
                    totp(&spec, time),
                    ("c".to_owned(), want.to_owned()),
                    "{algorithm} at {time}"
                );
            }
        }
    }

    /// Keycloak's defaults (HmacSHA1, 6 digits, 30 s) are the last six digits of the RFC's codes; a Base32 secret as
    /// the page shows it (grouped, lower case) is the same key; a captured secret is substituted first.
    #[test]
    fn totp_defaults_base32_and_captured_secrets() {
        let raw = json!({ "secret": "12345678901234567890", "into": "c" });
        assert_eq!(totp(&raw, 59).1, "287082");
        assert_eq!(totp(&raw, 1111111109).1, "081804");
        let base32 = json!({
            "secret": "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
            "encoding": "base32",
            "into": "c",
        });
        assert_eq!(totp(&base32, 59).1, "287082");
        let period = json!({ "secret": "12345678901234567890", "period": 60, "into": "c" });
        assert_eq!(totp(&period, 118).1, "287082");
        let mut vars = Vars::new();
        vars.insert("secret".into(), "12345678901234567890".into());
        let step = substitute(
            &json!({ "totp": { "secret": "{{secret}}", "into": "code" } }),
            &vars,
        );
        assert_eq!(
            totp(&step["totp"], 59),
            ("code".to_owned(), "287082".to_owned())
        );
    }

    /// RFC 4226 Appendix D: the 6-digit HOTP codes of the ASCII secret "12345678901234567890" at counters 0..=9;
    /// a captured secret and counter are substituted first, and the Base32 form of the secret is the same key.
    #[test]
    fn hotp_matches_the_rfc_4226_test_vectors() {
        let codes = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, want) in codes.into_iter().enumerate() {
            let spec = json!({ "secret": "12345678901234567890", "counter": counter, "into": "c" });
            assert_eq!(
                hotp(&spec),
                ("c".to_owned(), want.to_owned()),
                "counter {counter}"
            );
        }
        let default = json!({ "secret": "12345678901234567890", "into": "c" });
        assert_eq!(hotp(&default).1, "755224");
        let base32 = json!({
            "secret": "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
            "encoding": "base32",
            "counter": 3,
            "into": "c",
        });
        assert_eq!(hotp(&base32).1, "969429");
        let mut vars = Vars::new();
        vars.insert("secret".into(), "12345678901234567890".into());
        vars.insert("n".into(), "2".into());
        let step = substitute(
            &json!({ "hotp": { "secret": "{{secret}}", "counter": "{{n}}", "into": "code" } }),
            &vars,
        );
        assert_eq!(
            hotp(&step["hotp"]),
            ("code".to_owned(), "359152".to_owned())
        );
    }

    #[test]
    fn mail_captures_read_the_decoded_text() {
        let result = json!({ "mails": [
            { "commands": ["EHLO x"], "messages": [] },
            { "commands": [], "messages": [[
                "Content-Transfer-Encoding: quoted-printable",
                "",
                "<a href=3D\"http://localhost:8080/realms/r/login-actions/action-token?key=3DeyJ=",
                "hbGc.x-y&amp;client_id=3Dc\">link</a>",
                "Prices =E2=82=AC",
            ]] },
        ]});
        let step = json!({ "capture": {
            "link": "href=\"([^\"]+)\"",
            "key": "key=([A-Za-z0-9_.-]+)",
            "euro": "Prices (.)",
            "command": "(EHLO x)",
        }});
        let mut vars = Vars::new();
        capture(&step, &mail_text(&result), &mut vars);
        assert_eq!(
            vars["link"],
            "http://localhost:8080/realms/r/login-actions/action-token?key=eyJhbGc.x-y&amp;client_id=c"
        );
        assert_eq!(vars["key"], "eyJhbGc.x-y");
        assert_eq!(vars["euro"], "\u{20ac}");
        assert!(!vars.contains_key("command"), "commands are not mail text");
    }

    /// Only a part that declares quoted-printable is decoded: in a `7bit` part `tab_id=4F2a` (a value that starts
    /// with two hex digits) stays as sent, in the `quoted-printable` part `=3D` and `=4F` are `=` and `O`; headers and
    /// the epilogue after the closing boundary are not decoded either.
    #[test]
    fn mail_text_decodes_only_quoted_printable_parts() {
        let result = json!({ "mails": [{ "commands": [], "messages": [[
            "Subject: =4F header",
            "MIME-Version: 1.0",
            "Content-Type: multipart/alternative; ",
            "\tboundary=\"----=_Part_1\"",
            "",
            "------=_Part_1",
            "Content-Type: text/plain; charset=UTF-8",
            "Content-Transfer-Encoding: 7bit",
            "",
            "plain tab_id=4F2a&x=3D",
            "------=_Part_1",
            "Content-Type: text/html; charset=UTF-8",
            "content-transfer-encoding: Quoted-Printable",
            "",
            "html tab_id=3D4F2a =4Fk soft=",
            "break",
            "------=_Part_1--",
            "epilogue =4F",
        ], [
            "Content-Transfer-Encoding: 7bit",
            "",
            "single =4F",
        ]] }]});
        let text = mail_text(&result);
        assert_eq!(
            text["body"],
            "Subject: =4F header\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; \r\n\
             \tboundary=\"----=_Part_1\"\r\n\r\n------=_Part_1\r\n\
             Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n\
             plain tab_id=4F2a&x=3D\r\n------=_Part_1\r\n\
             Content-Type: text/html; charset=UTF-8\r\ncontent-transfer-encoding: Quoted-Printable\r\n\r\n\
             html tab_id=4F2a Ok softbreak\r\n------=_Part_1--\r\nepilogue =4F\r\n\
             Content-Transfer-Encoding: 7bit\r\n\r\nsingle =4F\r\n"
        );
        let step = json!({ "capture": {
            "plain": "plain tab_id=([^&\\s]+)",
            "html": "html tab_id=([^&\\s]+)",
        }});
        let mut vars = Vars::new();
        capture(&step, &text, &mut vars);
        assert_eq!(vars["plain"], "4F2a");
        assert_eq!(vars["html"], "4F2a");
    }
}

/// A `dpop` step's spec, `{"jwk": "<EC JWK with d under tests/fixtures/>", "htu": "<URL>", "htm": "POST", "into":
/// "<name>"}`, as the variables it sets: `<name>`, a compact ES256 (or the key's curve's) DPoP proof with the key's
/// public `jwk` in its header, `typ` `dpop+jwt`, the claims `jti` (fresh unless the spec gives one), `htm` (`POST` by
/// default), `htu` and `iat` (now plus the optional `iat_offset` seconds), and `<name>-jkt`, the RFC 7638 thumbprint of
/// that key (computed here, not by the product). `htu` may name `{{http-port}}` and any captured variable. Optional
/// `ath` (an access token's SHA-256, base64url) is added as the claim. Signing uses the crate's own EC arithmetic;
/// the target is what verifies the proof, so a signing bug shows up as a refused proof on the oracle.
pub fn dpop(spec: &Value, now: u64) -> Vec<(String, String)> {
    use num_bigint_dig::BigUint;
    let field = |name: &str| spec.get(name).filter(|v| !v.is_null());
    let text = |name: &str| field(name).and_then(Value::as_str);
    let into = text("into")
        .unwrap_or_else(|| panic!("dpop: \"into\" names the variable, in {spec}"))
        .to_owned();
    let fixture = text("jwk").unwrap_or_else(|| panic!("dpop {into}: \"jwk\" names a fixture"));
    assert!(
        !fixture.starts_with('/') && !fixture.contains(".."),
        "dpop {into}: jwk {fixture} must be a plain path under tests/fixtures/"
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let jwk: Value = serde_json::from_slice(
        &std::fs::read(&path).unwrap_or_else(|e| panic!("dpop {into}: {}: {e}", path.display())),
    )
    .unwrap_or_else(|e| panic!("dpop {into}: {} is not JSON: {e}", path.display()));
    let member = |name: &str| {
        jwk.get(name)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("dpop {into}: the JWK has no {name}"))
            .to_owned()
    };
    let crv = member("crv");
    let curve = keyclaw::crypto::ec::Curve::named(&crv)
        .unwrap_or_else(|| panic!("dpop {into}: curve {crv} is not supported"));
    let alg = match crv.as_str() {
        "P-256" => "ES256",
        "P-384" => "ES384",
        "P-521" => "ES512",
        other => panic!("dpop {into}: curve {other} has no JWS algorithm here"),
    };
    let d = keyclaw::crypto::b64url_decode(&member("d"))
        .unwrap_or_else(|| panic!("dpop {into}: d is not base64url"));
    let public = serde_json::json!({
        "kty": "EC", "crv": crv, "x": member("x"), "y": member("y"),
    });
    // RFC 7638: the required members in lexicographic order, no whitespace.
    let jkt = keyclaw::crypto::b64url(&keyclaw::crypto::sha256(
        format!(
            "{{\"crv\":\"{crv}\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            member("x"),
            member("y")
        )
        .as_bytes(),
    ));
    let jti = text("jti").map_or_else(
        || keyclaw::crypto::b64url(&keyclaw::crypto::random_bytes(16)),
        str::to_owned,
    );
    let iat = now as i64 + field("iat_offset").and_then(Value::as_i64).unwrap_or(0);
    let mut claims = serde_json::json!({
        "jti": jti,
        "htm": text("htm").unwrap_or("POST"),
        "htu": text("htu").unwrap_or_else(|| panic!("dpop {into}: \"htu\" is the proof's URL")),
        "iat": iat,
    });
    if let Some(ath) = text("ath") {
        claims["ath"] = Value::String(ath.to_owned());
    }
    // `ath_token`: the access token itself; its hash is `ath` (RFC 9449 section 4.2: base64url of SHA-256).
    if let Some(token) = text("ath_token") {
        claims["ath"] = Value::String(keyclaw::crypto::b64url(&keyclaw::crypto::sha256(
            token.as_bytes(),
        )));
    }
    let header = serde_json::json!({"typ": "dpop+jwt", "alg": alg, "jwk": public});
    let signing_input = format!(
        "{}.{}",
        keyclaw::crypto::b64url(header.to_string().as_bytes()),
        keyclaw::crypto::b64url(claims.to_string().as_bytes())
    );
    let digest = match alg {
        "ES256" => keyclaw::crypto::sha256(signing_input.as_bytes()),
        other => panic!("dpop {into}: {other} is not implemented in the harness"),
    };
    let signature = curve.sign(&BigUint::from_bytes_be(&d), &digest);
    vec![
        (
            into.clone(),
            format!("{signing_input}.{}", keyclaw::crypto::b64url(&signature)),
        ),
        (format!("{into}-jkt"), jkt),
    ]
}

/// A `jws` step's spec, `{"jwk": "<EC P-256 JWK with d under tests/fixtures/>", "header": {...},
/// "claims": {...}, "iat_offset": <s>, "exp_offset": <s>, "into": "<name>"}`, as the variable it sets: `<name>`, a
/// compact ES256 JWS of `claims` (after substitution, so a claim may name `{{files-url}}`), its header `alg` `ES256`
/// plus the given `header` members (`kid`, `typ`). `iat_offset` / `exp_offset` add `iat` / `exp` as now plus that many
/// seconds; without them the claims are signed as written. Signing as in [`dpop`]; the target verifies.
pub fn jws(spec: &Value, now: u64) -> (String, String) {
    use num_bigint_dig::BigUint;
    let into = spec["into"]
        .as_str()
        .unwrap_or_else(|| panic!("jws: \"into\" names the variable, in {spec}"))
        .to_owned();
    if let Some(pem) = spec["rsa_pem"].as_str() {
        return jws_rs256(spec, &into, pem, now);
    }
    let fixture = spec["jwk"]
        .as_str()
        .unwrap_or_else(|| panic!("jws {into}: \"jwk\" names a fixture"));
    assert!(
        !fixture.starts_with('/') && !fixture.contains(".."),
        "jws {into}: jwk {fixture} must be a plain path under tests/fixtures/"
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let jwk: Value = serde_json::from_slice(
        &std::fs::read(&path).unwrap_or_else(|e| panic!("jws {into}: {}: {e}", path.display())),
    )
    .unwrap_or_else(|e| panic!("jws {into}: {} is not JSON: {e}", path.display()));
    assert_eq!(
        jwk["crv"].as_str(),
        Some("P-256"),
        "jws {into}: only P-256 keys (ES256) are implemented"
    );
    let curve = keyclaw::crypto::ec::Curve::named("P-256").expect("P-256");
    let d = jwk["d"]
        .as_str()
        .and_then(keyclaw::crypto::b64url_decode)
        .unwrap_or_else(|| panic!("jws {into}: the JWK has no base64url d"));
    let mut header = serde_json::json!({"alg": "ES256"});
    if let Some(extra) = spec["header"].as_object() {
        for (k, v) in extra {
            header[k] = v.clone();
        }
    }
    let mut claims = spec["claims"].clone();
    assert!(claims.is_object(), "jws {into}: \"claims\" is an object");
    if let Some(offset) = spec["iat_offset"].as_i64() {
        claims["iat"] = Value::from(now as i64 + offset);
    }
    if let Some(offset) = spec["exp_offset"].as_i64() {
        claims["exp"] = Value::from(now as i64 + offset);
    }
    let signing_input = format!(
        "{}.{}",
        keyclaw::crypto::b64url(header.to_string().as_bytes()),
        keyclaw::crypto::b64url(claims.to_string().as_bytes())
    );
    let digest = keyclaw::crypto::sha256(signing_input.as_bytes());
    let signature = curve.sign(&BigUint::from_bytes_be(&d), &digest);
    (
        into,
        format!("{signing_input}.{}", keyclaw::crypto::b64url(&signature)),
    )
}

/// A `jws` step with `"rsa_pem": "<PKCS#8 PEM RSA key under tests/fixtures/>"`: the same claims signed
/// as RS256, the key being one a realm imported (`privateKey`), so a token the product never issued, such as an old
/// offline token with `session_state` and no `sid`, verifies against the realm's active RSA key (no `kid` unless the
/// `header` gives one).
fn jws_rs256(spec: &Value, into: &str, fixture: &str, now: u64) -> (String, String) {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{SignatureEncoding, Signer};
    assert!(
        !fixture.starts_with('/') && !fixture.contains(".."),
        "jws {into}: rsa_pem {fixture} must be a plain path under tests/fixtures/"
    );
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let pem = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("jws {into}: {}: {e}", path.display()));
    let key = rsa::PrivateKey::from_pkcs8_pem(&pem).unwrap_or_else(|e| {
        panic!(
            "jws {into}: {} is not a PKCS#8 PEM RSA key: {e}",
            path.display()
        )
    });
    let mut header = serde_json::json!({"alg": "RS256"});
    if let Some(extra) = spec["header"].as_object() {
        for (k, v) in extra {
            header[k] = v.clone();
        }
    }
    let mut claims = spec["claims"].clone();
    assert!(claims.is_object(), "jws {into}: \"claims\" is an object");
    if let Some(offset) = spec["iat_offset"].as_i64() {
        claims["iat"] = Value::from(now as i64 + offset);
    }
    if let Some(offset) = spec["exp_offset"].as_i64() {
        claims["exp"] = Value::from(now as i64 + offset);
    }
    let signing_input = format!(
        "{}.{}",
        keyclaw::crypto::b64url(header.to_string().as_bytes()),
        keyclaw::crypto::b64url(claims.to_string().as_bytes())
    );
    let signer = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(key);
    let signature = signer.sign(signing_input.as_bytes()).to_bytes();
    (
        into.to_owned(),
        format!("{signing_input}.{}", keyclaw::crypto::b64url(&signature)),
    )
}
