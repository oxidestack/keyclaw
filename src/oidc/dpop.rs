//! DPoP proofs (RFC 9449) as `DPoPUtil` checks them: `handleDPoPHeader` at the token and PAR endpoints (the proof in
//! the `DPoP` header validated and kept for the request) and `validateDPoPJkt` at the code exchange (a code issued
//! for a `dpop_jkt` needs a proof of that key).
//!
//! Token binding (`DpopProtocolMapper`, `cnf.jkt`, `token_type` `DPoP`), the `ath` check of a proof sent with an access
//! token (userinfo) and the binding checks (`validateBinding`) are here too. The proof the token endpoint validated is the
//! request's `DPOP_SESSION_ATTRIBUTE` ([`with_proof`], [`current_proof`]).
//!
//! The `dpop-bind-enforcer` client policy executor's request-time checks are in
//! `realm::client_policies::trigger`; its refresh-token-only binding
//! (`DPOP_BINDING_ONLY_REFRESH_TOKEN_SESSION_ATTRIBUTE`) is [`set_bind_only_refresh`] / [`bind_only_refresh`].

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde_json::Value;

use super::client_jws::{self, Jws};
use super::event::{EventBuilder, details};
use super::{Answer, CorsMode};
use crate::http1::Request;
use crate::realm::Realm;
use crate::realm::model::Client;

/// `DPoPUtil.DEFAULT_PROOF_LIFETIME`.
const PROOF_LIFETIME: i64 = 10;
/// `DPoPUtil.DEFAULT_ALLOWED_CLOCK_SKEW`.
const CLOCK_SKEW: i64 = 15;

/// A validated proof (`DPoP` with its thumbprint).
#[derive(Debug, Clone)]
pub struct Proof {
    /// `JWKSUtils.computeThumbprint` of the header's `jwk`.
    pub thumbprint: String,
}

tokio::task_local! {
    /// `session.getAttribute(DPoPUtil.DPOP_SESSION_ATTRIBUTE)`: the proof `handleDPoPHeader` validated for the request.
    static PROOF: Option<Proof>;
    /// `session.getAttribute(DPoPUtil.DPOP_BINDING_ONLY_REFRESH_TOKEN_SESSION_ATTRIBUTE)`.
    static ONLY_REFRESH: std::cell::Cell<bool>;
}

/// Runs `f` with `proof` as the request's DPoP session attribute.
pub async fn with_proof<F: std::future::Future>(proof: Option<Proof>, f: F) -> F::Output {
    PROOF
        .scope(proof, ONLY_REFRESH.scope(std::cell::Cell::new(false), f))
        .await
}

/// The `dpop-bind-enforcer` executor asks that the request's proof bind the refresh token only.
pub fn set_bind_only_refresh() {
    let _ = ONLY_REFRESH.try_with(|c| c.set(true));
}

/// Whether the request's proof binds the refresh token only.
pub fn bind_only_refresh() -> bool {
    ONLY_REFRESH.try_with(std::cell::Cell::get).unwrap_or(false)
}

/// The request's DPoP session attribute (none outside the token endpoint's grants).
pub fn current_proof() -> Option<Proof> {
    PROOF.try_with(Clone::clone).ok().flatten()
}

/// `DPoPUtil.validateBinding`: `confirmation` is the token's `cnf.jkt`; the `VerificationException` message when it
/// is missing or another key's.
pub fn validate_binding(confirmation: Option<&str>, proof: &Proof) -> Result<(), String> {
    match confirmation {
        None => Err("No DPoP key thumbprint in access token".into()),
        Some(jkt) if jkt != proof.thumbprint => {
            Err("DPoP confirmation doesn't match DPoP proof".into())
        }
        Some(_) => Ok(()),
    }
}

/// `DPoPUtil.isDPoPToken`: the token's `cnf.jkt`, when it has one.
pub fn confirmation_of(claims: &Value) -> Option<String> {
    claims.get("cnf")?.get("jkt")?.as_str().map(str::to_owned)
}

/// Why a proof is refused.
#[derive(Debug, PartialEq)]
pub enum Refusal {
    /// A `VerificationException`: its message.
    Invalid(String),
    /// A runtime exception the validator does not catch (a `jwk` of a key type `JWKParser` does not know): its text,
    /// for the log; the endpoint answers 500.
    Uncaught(String),
}

/// `handleDPoPHeader`: `Ok(None)` when the `dpop` feature is off, or neither the client requires DPoP
/// (`dpop.bound.access.tokens`) nor the request carries a `DPoP` header.
pub fn handle_header(
    request: &Request,
    realm: &Realm,
    client: Option<&Client>,
) -> Result<Option<Proof>, Refusal> {
    if !crate::realm::features::default_enabled("dpop") {
        return Ok(None);
    }
    let required = client.is_some_and(|c| c.attribute_true("dpop.bound.access.tokens"));
    let header = request.header("DPoP");
    if !required && header.is_none() {
        return Ok(None);
    }
    // `UriInfo.getAbsolutePath()` of the session's context: the frontend base and the request path.
    let uri = format!(
        "{}{}",
        crate::hostname::frontend(request, Some(realm)),
        request.path()
    );
    validate(
        header,
        &uri,
        &request.method,
        crate::clock::current_time(),
        None,
    )
    .map(Some)
}

/// `new Validator(session).request(request).uriInfo(...).accessToken(token).validate()`: the request's proof against
/// the access token it comes with (userinfo, the admin and account APIs).
pub fn validate_for_token(
    request: &Request,
    realm: &Realm,
    access_token: &str,
) -> Result<Proof, Refusal> {
    let uri = format!(
        "{}{}",
        crate::hostname::frontend(request, Some(realm)),
        request.path()
    );
    validate(
        request.header("DPoP"),
        &uri,
        &request.method,
        crate::clock::current_time(),
        Some(access_token),
    )
}

/// `DPoPUtil.withDPoPVerifier`'s check of a verified access token (`claims`, `encoded`) against the request's
/// `Authorization` scheme (`dpop_scheme`: the scheme is `DPoP`, case-sensitive): the scheme against the token's
/// type, the token's client and its `dpop.bound.access.tokens`, then the request's proof with `ath` and the token's
/// binding. `AppAuthManager.BearerTokenAuthenticator` (admin, account, `example-realm`) and the userinfo endpoint run it.
pub fn check_scheme(
    request: &Request,
    realm: &Realm,
    dpop_scheme: bool,
    encoded: &str,
    claims: &Value,
) -> Result<(), Refusal> {
    let dpop_token = claims.get("typ").and_then(Value::as_str) == Some("DPoP");
    if !dpop_scheme && dpop_token {
        return Err(invalid(
            "The access token type is DPoP but Authorization Header is not DPoP",
        ));
    }
    if dpop_scheme && !dpop_token {
        return Err(invalid(
            "The access token type is not DPoP but Authorization Header is DPoP",
        ));
    }
    let Some(client) = claims
        .get("azp")
        .and_then(Value::as_str)
        .and_then(|azp| realm.any_client_by_client_id(azp))
    else {
        return Err(invalid("Client not found"));
    };
    if client.attribute_true("dpop.bound.access.tokens") && !dpop_scheme {
        return Err(invalid(
            "This client requires DPoP, but no DPoP Authorization header is present",
        ));
    }
    if dpop_scheme {
        let proof = validate_for_token(request, realm, encoded)?;
        let confirmation = confirmation_of(claims);
        validate_binding(confirmation.as_deref(), &proof).map_err(|message| {
            invalid(match confirmation {
                None => "No DPoP confirmation in access token".to_owned(),
                Some(_) => message,
            })
        })?;
    }
    Ok(())
}

/// `handleDPoPHeader`'s refusal at an endpoint: the reason as the event's detail, `invalid_dpop_proof`, and the
/// `CorsErrorResponseException` (400 `invalid_request`). `None` for an uncaught failure, answered by the caller.
pub fn refuse(refusal: &Refusal, event: &mut EventBuilder) -> Option<String> {
    match refusal {
        Refusal::Invalid(message) => {
            event.detail(details::REASON, Some(message));
            event.error("invalid_dpop_proof");
            Some(message.clone())
        }
        Refusal::Uncaught(e) => {
            super::log_uncaught(e);
            None
        }
    }
}

/// The token endpoint's answer to a refused proof.
pub fn token_endpoint_answer<'a>(
    refusal: &Refusal,
    event: &mut EventBuilder,
    client: &'a Client,
) -> Answer<'a> {
    match refuse(refusal, event) {
        Some(message) => Answer::error(400, "invalid_request", &message, CorsMode::Client(client)),
        None => Answer::error(
            500,
            "unknown_error",
            "For more on this error consult the server log.",
            CorsMode::None,
        ),
    }
}

/// `DPoPUtil.validateDPoPJkt`: the refusal's description (`invalid_request`), the reason and event error already
/// recorded.
pub fn check_jkt(
    dpop_jkt: Option<&str>,
    proof: Option<&Proof>,
    event: &mut EventBuilder,
) -> Option<&'static str> {
    let jkt = dpop_jkt?;
    let description = match proof {
        None => "DPoP Proof missing",
        Some(p) if p.thumbprint != jkt => {
            "DPoP Proof public key thumbprint does not match dpop_jkt"
        }
        Some(_) => return None,
    };
    event.detail(details::REASON, Some(description));
    event.error("invalid_request");
    Some(description)
}

fn invalid(message: impl Into<String>) -> Refusal {
    Refusal::Invalid(message.into())
}

/// `DPoPUtil.validateDPoP` for a proof `token` sent to `uri` with `method`, at `now` (epoch seconds), with the
/// `DPoPAccessTokenHashCheck` when `access_token` is given.
pub fn validate(
    token: Option<&str>,
    uri: &str,
    method: &str,
    now: i64,
    access_token: Option<&str>,
) -> Result<Proof, Refusal> {
    let Some(token) = token.filter(|t| !t.trim().is_empty()) else {
        return Err(invalid("DPoP proof is missing"));
    };
    // `TokenVerifier.getHeader()` parses the whole token: header and `DPoP` claims.
    let header_failure = || invalid("DPoP header verification failure");
    let jws = Jws::parse(token).map_err(|_| header_failure())?;
    let header = header_json(token).ok_or_else(header_failure)?;
    let claims = jws.claims().map_err(|_| header_failure())?;
    let content: Value = serde_json::from_slice(&jws.content).map_err(|_| header_failure())?;
    let text = |name: &str| -> Result<Option<String>, Refusal> {
        match content.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(Value::Number(n)) => Ok(Some(n.to_string())),
            Some(Value::Bool(b)) => Ok(Some(b.to_string())),
            Some(_) => Err(header_failure()),
        }
    };
    let htm = text("htm")?;
    let htu = text("htu")?;
    let typ = match header.get("typ") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        Some(_) => return Err(header_failure()),
    };
    let jwk = match header.get("jwk") {
        None | Some(Value::Null) => None,
        Some(v @ Value::Object(_)) => Some(v.clone()),
        Some(_) => return Err(header_failure()),
    };

    if typ.as_deref() != Some("dpop+jwt") {
        return Err(invalid(format!(
            "Invalid or missing type in DPoP header: {}",
            typ.as_deref().unwrap_or("null")
        )));
    }
    // `header.getAlgorithm().name()`: no `alg` is a `NullPointerException`.
    let Some(alg) = jws.alg.clone() else {
        return Err(Refusal::Uncaught(
            "java.lang.NullPointerException: Cannot invoke \"org.keycloak.jose.jws.Algorithm.name()\" because the return value of \"org.keycloak.jose.jws.JWSHeader.getAlgorithm()\" is null".into(),
        ));
    };
    // `getDPoPSupportedAlgorithms`: the asymmetric signature providers.
    if client_jws::verifier_kind(&alg) != Some(true) {
        return Err(invalid(format!("Unsupported DPoP algorithm: {alg}")));
    }
    let Some(jwk) = jwk else {
        return Err(invalid("No JWK in DPoP header"));
    };
    // `JWKSUtils.getKeyWrapper`: `null` for a key type `JWKParser` does not support, then `key.getPublicKey()`.
    let kty = jwk.get("kty").and_then(Value::as_str);
    if !matches!(kty, Some("RSA" | "EC" | "OKP")) {
        return Err(Refusal::Uncaught(
            "java.lang.NullPointerException: Cannot invoke \"org.keycloak.crypto.KeyWrapper.getPublicKey()\" because \"key\" is null".into(),
        ));
    }
    let Some(mut key) = client_jws::jwk_key(&jwk) else {
        return Err(Refusal::Uncaught(
            "java.lang.RuntimeException: Unable to create public key from the JWK in the DPoP header".into(),
        ));
    };
    // `key.setAlgorithm(header.getAlgorithm().name())`.
    key.algorithm = None;
    if !client_jws::verify_asymmetric(&key, &alg, &jws) {
        return Err(invalid(
            "DPoP verification failure: org.keycloak.exceptions.TokenSignatureInvalidException: Invalid token signature",
        ));
    }
    // `DPoPClaimsCheck`.
    let blank = |v: &Option<String>| v.as_deref().is_none_or(|s| s.trim().is_empty());
    let (Some(iat), false, false, false) =
        (claims.iat, blank(&claims.jti), blank(&htm), blank(&htu))
    else {
        return Err(invalid("DPoP mandatory claims are missing"));
    };
    let jti = claims.jti.unwrap_or_default();
    let (htm, htu) = (htm.unwrap_or_default(), htu.unwrap_or_default());
    // `DPoPHTTPCheck`: the URIs compared without their query.
    let Some(proof_uri) = normalize(&htu) else {
        return Err(invalid("Malformed HTTP URL in DPoP proof"));
    };
    if Some(proof_uri) != normalize(uri) {
        return Err(invalid("DPoP HTTP URL mismatch"));
    }
    if htm != method {
        return Err(invalid("DPoP HTTP method mismatch"));
    }
    // `DPoPIsActiveCheck`.
    if !(iat <= now + CLOCK_SKEW && iat >= now - PROOF_LIFETIME - CLOCK_SKEW) {
        return Err(invalid("DPoP proof is not active"));
    }
    // `DPoPReplayCheck`: `SHA1(jti + "\n" + htu)` single-use until the proof's lifetime ends.
    let hash = hex(&crate::crypto::sha1(format!("{jti}\n{htu}").as_bytes()));
    if !put_if_absent(hash, iat + PROOF_LIFETIME + CLOCK_SKEW, now) {
        return Err(invalid("DPoP proof has already been used"));
    }
    if let Some(access_token) = access_token {
        // `DPoPAccessTokenHashCheck`: `ath` is the whole SHA-256 (`HashUtils.accessTokenHash(PS256, token, true)`).
        let Some(ath) = text("ath")? else {
            return Err(invalid("No access token hash in DPoP proof"));
        };
        if ath != crate::crypto::b64url(&crate::crypto::sha256(access_token.as_bytes())) {
            return Err(invalid("DPoP proof access token hash mismatch"));
        }
    }
    Ok(Proof {
        thumbprint: thumbprint(&jwk),
    })
}

/// The JWS header as JSON (already parsed once by [`Jws::parse`]).
fn header_json(token: &str) -> Option<serde_json::Map<String, Value>> {
    let first = token.split('.').next()?;
    let bytes = client_jws::java_b64url_decode(first).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

/// `UriBuilder.fromUri(uri).replaceQuery("")` compared as `java.net.URI`s: scheme and host ignoring case, the rest
/// exactly; `None` for a string that is not an absolute URI.
fn normalize(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once(':')?;
    if scheme.is_empty()
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        || rest.contains(' ')
    {
        return None;
    }
    let (before_fragment, fragment) = match rest.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (rest, None),
    };
    let without_query = before_fragment.split('?').next().unwrap_or_default();
    let (authority, path) = match without_query.strip_prefix("//") {
        Some(r) => match r.find('/') {
            Some(i) => (r[..i].to_owned(), &r[i..]),
            None => (r.to_owned(), ""),
        },
        None => (String::new(), without_query),
    };
    let authority = match authority.rsplit_once('@') {
        Some((user, host)) => format!("{user}@{}", host.to_ascii_lowercase()),
        None => authority.to_ascii_lowercase(),
    };
    let mut out = format!("{}://{authority}{path}", scheme.to_ascii_lowercase());
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn replays() -> &'static Mutex<HashMap<String, i64>> {
    static SEEN: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    SEEN.get_or_init(|| Mutex::new(HashMap::new()))
}

/// `SingleUseObjectProvider.putIfAbsent(key, lifespan)`: false when the key is already held.
fn put_if_absent(key: String, until: i64, now: i64) -> bool {
    let mut seen = replays().lock().unwrap_or_else(|e| e.into_inner());
    seen.retain(|_, t| *t > now);
    if seen.contains_key(&key) {
        return false;
    }
    seen.insert(key, until);
    true
}

/// `JWKSUtils.computeThumbprint` (RFC 7638): SHA-256 of the required members, sorted by name, as Jackson writes a
/// `TreeMap<String, String>`.
pub fn thumbprint(jwk: &Value) -> String {
    let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or_default();
    let required: &[&str] = match kty {
        "RSA" => &["e", "n"],
        "EC" => &["crv", "x", "y"],
        "OKP" => &["crv", "x"],
        _ => &[],
    };
    let mut members: Vec<(&str, Option<String>)> = vec![("kty", Some(kty.to_owned()))];
    for name in required {
        let value = jwk.get(*name).and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Null => None,
            other => Some(other.to_string()),
        });
        members.push((name, value));
    }
    members.sort_by(|a, b| a.0.cmp(b.0));
    let body: Vec<String> = members
        .iter()
        .map(|(k, v)| {
            let value = v
                .as_deref()
                .map_or_else(|| "null".to_owned(), crate::json::json_string);
            format!("{}:{value}", crate::json::json_string(k))
        })
        .collect();
    let json = format!("{{{}}}", body.join(","));
    crate::crypto::b64url(&crate::crypto::sha256(json.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7638 section 3.1's example key and thumbprint.
    #[test]
    fn the_rfc_7638_example_thumbprint() {
        let jwk = serde_json::json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        });
        assert_eq!(
            thumbprint(&jwk),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn the_proof_uri_is_compared_without_its_query() {
        assert_eq!(
            normalize("HTTP://LocalHost:8080/realms/a/token?x=1"),
            normalize("http://localhost:8080/realms/a/token")
        );
        assert_ne!(
            normalize("http://localhost:8080/realms/A/token"),
            normalize("http://localhost:8080/realms/a/token")
        );
        assert_eq!(normalize("not a uri"), None);
    }

    #[test]
    fn a_missing_or_blank_proof_is_missing() {
        for token in [None, Some(""), Some("  ")] {
            assert_eq!(
                validate(token, "http://h/t", "POST", 0, None).unwrap_err(),
                Refusal::Invalid("DPoP proof is missing".into())
            );
        }
    }

    /// A proof signed with an EC P-256 key (iat 1700000000, htu the demo realm's token endpoint), generated with
    /// Python `cryptography`; its thumbprint computed independently there. The oracle scenario `dpop_jkt` cannot
    /// carry an accepted proof (it needs a fresh `iat` and the target's port).
    const PROOF: &str = "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6IkVDIiwiY3J2IjoiUC0yNTYiLCJ4IjoiTFZZcVlYNmQtd1EzMW1FNkE0Yjd1Y0pCam82SlY5VFhxZjE3RlJpSU1ubyIsInkiOiJPT3pYMmJheFpuUnRoYmwwLTRwcm45SzZzNHVhUU8zYllBaWpnTkI0Yk04In19.eyJqdGkiOiJ1bml0LTEiLCJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cDovL2xvY2FsaG9zdDo4MDgwL3JlYWxtcy9kZW1vL3Byb3RvY29sL29wZW5pZC1jb25uZWN0L3Rva2VuIiwiaWF0IjoxNzAwMDAwMDAwfQ.SY2FcnRa9dN_cigmeA8hKFG4yyVhuL9tXdL3pXyVq8UbbU_wYpwfS-Lb8lqFf0voTTZY5s-IUb5NJydwwJkUpw";
    const URI: &str = "http://localhost:8080/realms/demo/protocol/openid-connect/token";

    #[test]
    fn a_valid_proof_is_accepted_once_with_its_thumbprint() {
        assert_eq!(
            validate(Some(PROOF), URI, "GET", 1_700_000_000, None).unwrap_err(),
            Refusal::Invalid("DPoP HTTP method mismatch".into())
        );
        assert_eq!(
            validate(Some(PROOF), URI, "POST", 1_700_000_026, None).unwrap_err(),
            Refusal::Invalid("DPoP proof is not active".into())
        );
        assert_eq!(
            validate(Some(PROOF), URI, "POST", 1_699_999_984, None).unwrap_err(),
            Refusal::Invalid("DPoP proof is not active".into())
        );
        let proof = validate(Some(PROOF), URI, "POST", 1_700_000_005, None).unwrap();
        assert_eq!(
            proof.thumbprint,
            "VV_895_kjl_m2kyVCZRvTVTZLriBZqGIfhM8PZ4j1B8"
        );
        assert_eq!(
            validate(Some(PROOF), URI, "POST", 1_700_000_006, None).unwrap_err(),
            Refusal::Invalid("DPoP proof has already been used".into())
        );
    }

    #[test]
    fn a_binding_needs_the_proofs_key() {
        let proof = Proof {
            thumbprint: "k1".into(),
        };
        assert_eq!(validate_binding(Some("k1"), &proof), Ok(()));
        assert_eq!(
            validate_binding(Some("k2"), &proof),
            Err("DPoP confirmation doesn't match DPoP proof".into())
        );
        assert_eq!(
            validate_binding(None, &proof),
            Err("No DPoP key thumbprint in access token".into())
        );
    }

    #[test]
    fn the_confirmation_is_the_cnf_jkt() {
        let claims = serde_json::json!({"cnf": {"jkt": "k1"}});
        assert_eq!(confirmation_of(&claims).as_deref(), Some("k1"));
        assert_eq!(
            confirmation_of(&serde_json::json!({"cnf": {"x5t#S256": "c"}})),
            None
        );
        assert_eq!(confirmation_of(&serde_json::json!({})), None);
    }
}
