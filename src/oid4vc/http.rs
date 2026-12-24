//! The OID4VCI issuer's HTTP surface under `oid4vc-vci`: the nonce endpoint
//! (`OID4VCIssuerEndpoint.getCNonce`, `POST /realms/{realm}/protocol/oid4vc/nonce`) and the `jwt-vc-issuer` well-known
//! (`JWTVCIssuerWellKnownProvider`, on the realm-scoped route `RealmsResource.getWellKnown` and on
//! `/.well-known/{provider}/realms/{realm}`, `ServerMetadataResource`). The credential and credential-offer endpoints
//! and the `openid-credential-issuer` document are handled elsewhere.

use crate::clock::current_time;
use crate::http1::{Request, Response};
use crate::json::{Json, json_string};
use crate::oid4vc::{issuer_metadata, offer, signing};
use crate::realm::Realm;
use crate::realm::http::{path_segment, percent_decode, security_headers};

const REALM_NOT_FOUND: &str = r#"{"error":"Realm does not exist"}"#;
const UNKNOWN_ERROR: &str = r#"{"error":"unknown_error","error_description":"For more on this error consult the server log."}"#;
/// `JWTVCIssuerWellKnownProviderFactory.PROVIDER_ID`.
const JWT_VC_ISSUER: &str = "jwt-vc-issuer";
/// `OID4VCIssuerEndpoint.NONCE_PATH`.
const NONCE_PATH: &str = "nonce";
/// `OID4VCIConstants.C_NONCE_LIFETIME_IN_SECONDS`.
const C_NONCE_LIFETIME: &str = "vc.c-nonce-lifetime-seconds";
/// `JwtCNonceHandler.NONCE_DEFAULT_LENGTH` and `NONCE_LENGTH_RANDOM_OFFSET`.
const NONCE_DEFAULT_LENGTH: usize = 50;
const NONCE_LENGTH_RANDOM_OFFSET: usize = 15;

/// A JSON error answer with the security headers of `realm` (what the realm resources' `KeycloakErrorHandler` writes).
pub(super) fn error(realm: Option<&Realm>, status: u16, body: &str) -> Response {
    let r = Response::new(status)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json");
    security_headers(r, realm, true).body(body.to_owned())
}

pub(super) fn realm_not_found() -> Response {
    error(None, 404, REALM_NOT_FOUND)
}

/// RESTEasy's answer to a request its resource method cannot take (a query parameter that does not convert).
pub(super) fn not_found(_request: &Request, realm: &Realm) -> Response {
    error(Some(realm), 404, r#"{"error":"HTTP 404 Not Found"}"#)
}

/// The OID4VCI answers for `request`; `None` for any other path (or with `oid4vc-vci` off, which registers none).
pub async fn handle(request: &Request) -> Option<Response> {
    if !crate::realm::features::enabled("oid4vc-vci") {
        return None;
    }
    let path = request.path();
    if let Some(name) = path
        .strip_prefix("/.well-known/jwt-vc-issuer/realms/")
        .filter(|n| !n.is_empty() && !n.contains('/'))
    {
        return jwt_vc_issuer(request, name, false);
    }
    if let Some(name) = path
        .strip_prefix("/.well-known/openid-credential-issuer/realms/")
        .filter(|n| !n.is_empty() && !n.contains('/'))
    {
        return credential_issuer(request, name, false).await;
    }
    let rest = path.strip_prefix("/realms/")?;
    let (name, tail) = rest.split_once('/')?;
    if name.is_empty() {
        return None;
    }
    match tail {
        ".well-known/jwt-vc-issuer" => {
            // `getWellKnown`'s `@Produces` mismatch is answered before the realm resolves (`realm::http`).
            if crate::realm::http::well_known_unacceptable(request) {
                return None;
            }
            jwt_vc_issuer(request, name, true)
        }
        ".well-known/openid-credential-issuer" => {
            if crate::realm::http::well_known_unacceptable(request) {
                return None;
            }
            credential_issuer(request, name, true).await
        }
        "protocol/oid4vc/nonce" if request.method == "POST" => nonce(request, name).await,
        "protocol/oid4vc/credential" => super::credential::credential(request, name).await,
        "protocol/oid4vc/credential-offer-uri" => offer::offer_uri(request, name).await,
        t if t
            .strip_prefix("protocol/oid4vc/credential-offer/")
            .is_some_and(|n| !n.is_empty() && !n.contains('/')) =>
        {
            let nonce = &t["protocol/oid4vc/credential-offer/".len()..];
            offer::offer(request, name, nonce).await
        }
        _ => None,
    }
}

/// `Cors.builder().allowAllOrigins().auth()`.
fn cors(r: Response, request: &Request) -> Response {
    match request.header("Origin") {
        Some(origin) => r
            .header("Access-Control-Allow-Origin", origin)
            .header("Access-Control-Allow-Credentials", "true"),
        None => r,
    }
}

/// The deprecation headers `addDeprecationHeadersIfOldRoute` and `JWTVCIssuerWellKnownProvider` add on the realm route.
fn deprecated(r: Response, request: &Request, realm: &Realm, provider: &str) -> Response {
    let successor =
        crate::hostname::try_base(request, Some(realm), crate::hostname::UrlType::Frontend)
            .map(|b| {
                b.join(&format!(
                    "/.well-known/{provider}/realms/{}",
                    path_segment(&realm.name)
                ))
            })
            .unwrap_or_default();
    r.header(
        "Warning",
        format!("299 - \"Deprecated endpoint; use {successor}\""),
    )
    .header("Deprecation", "true")
    .header("Link", format!("<{successor}>; rel=\"successor-version\""))
}

/// `OID4VCIssuerWellKnownProvider.getConfig`: the issuer metadata, JSON or (when the realm signs it and `Accept` asks)
/// `application/jwt`; `GET`/`HEAD` only.
async fn credential_issuer(request: &Request, name: &str, old_route: bool) -> Option<Response> {
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return None;
    }
    let name = percent_decode(name);
    let Some(realm) = crate::realm::realm(&name) else {
        return Some(error(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    let issuer = match crate::hostname::try_realm_issuer(request, realm) {
        Ok(b) => b.to_string(),
        Err(e) => {
            crate::oidc::log_uncaught(&e.exception());
            return Some(error(Some(realm), 500, UNKNOWN_ERROR));
        }
    };
    let (body, jwt) =
        match issuer_metadata::response(realm, &issuer, request.header("Accept")).await {
            Ok(r) => r,
            Err(e) => {
                crate::oidc::log_uncaught(&e);
                return Some(error(Some(realm), 500, UNKNOWN_ERROR));
            }
        };
    let mut r = Response::new(200);
    if old_route {
        r = deprecated(r, request, realm, "openid-credential-issuer");
    }
    r = cors(r, request);
    if request.method != "HEAD" {
        r = r.header("content-length", body.len().to_string());
    }
    r = r
        .header(
            "Cache-Control",
            "no-cache, must-revalidate, no-transform, no-store",
        )
        .header(
            "Content-Type",
            if jwt {
                "application/jwt"
            } else {
                "application/json"
            },
        );
    Some(security_headers(r, Some(realm), !jwt).body(body))
}

/// `JWTVCIssuerWellKnownProvider.getConfig`: `{issuer, jwks}`, `GET`/`HEAD` only (the other methods are not handled
/// here: the realm resource's own answers apply).
fn jwt_vc_issuer(request: &Request, name: &str, old_route: bool) -> Option<Response> {
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return None;
    }
    let name = percent_decode(name);
    let Some(realm) = crate::realm::realm(&name) else {
        return Some(error(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    let issuer = match crate::hostname::try_realm_issuer(request, realm) {
        Ok(b) => b,
        Err(e) => {
            crate::oidc::log_uncaught(&e.exception());
            return Some(error(Some(realm), 500, UNKNOWN_ERROR));
        }
    };
    let body = format!(
        r#"{{"issuer":{},"jwks":{}}}"#,
        json_string(&issuer.to_string()),
        crate::realm::http::jwks_body(realm)
    );
    let mut r = Response::new(200);
    if old_route {
        r = deprecated(r, request, realm, JWT_VC_ISSUER);
    }
    r = cors(r, request);
    if request.method != "HEAD" {
        r = r.header("content-length", body.len().to_string());
    }
    r = r
        .header(
            "Cache-Control",
            "no-cache, must-revalidate, no-transform, no-store",
        )
        .header("Content-Type", "application/json");
    Some(security_headers(r, Some(realm), true).body(body))
}

/// `JwtCNonceHandler.buildCNonce`: an `ES256` (else `RS256`) JWS over `{exp, iss, aud, salt, source_endpoint}`.
async fn build_c_nonce(
    realm: &Realm,
    issuer: &str,
    audience: &str,
    source: &str,
) -> Result<String, String> {
    let lifetime = realm
        .attribute(C_NONCE_LIFETIME)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(60);
    let expires_at = current_time() + lifetime;
    let length = NONCE_DEFAULT_LENGTH
        + (crate::crypto::random_bytes(1)[0] as usize % NONCE_LENGTH_RANDOM_OFFSET);
    let salt = crate::crypto::b64(&crate::crypto::random_bytes(length));
    // `selectSigningKey`: the active ES256 key (added as a fallback when the realm has none), RS256 on failure.
    let (key, alg) = match crate::realm::keys::active_or_fallback(realm, "SIG", "ES256").await {
        Ok(k) => (k, "ES256"),
        Err(_) => (
            crate::realm::keys::active_or_fallback(realm, "SIG", "RS256").await?,
            "RS256",
        ),
    };
    let signer = signing::Signer {
        kid: key.kid.clone(),
        key,
        algorithm: alg.to_owned(),
    };
    let claims = Json::Object(vec![
        ("exp".into(), Json::Number(expires_at.to_string())),
        ("iss".into(), Json::String(issuer.to_owned())),
        ("aud".into(), Json::String(audience.to_owned())),
        ("salt".into(), Json::String(salt)),
        ("source_endpoint".into(), Json::String(source.to_owned())),
    ]);
    // `JWSBuilder.jsonContent(..).sign(..)`: no `typ`, no `x5c`.
    let header = signing::header(alg, None, &signer.kid, &[]);
    signing::compact(&signer, &header, &claims).map_err(|e| format!("{e:?}"))
}

/// `OID4VCIssuerEndpoint.getCNonce`: the `c_nonce` body, a separately generated `DPoP-Nonce` header.
async fn nonce(request: &Request, name: &str) -> Option<Response> {
    let name = percent_decode(name);
    let Some(realm) = crate::realm::realm(&name) else {
        return Some(error(None, 404, REALM_NOT_FOUND));
    };
    let realm = &*realm;
    let issuer = match crate::hostname::try_realm_issuer(request, realm) {
        Ok(b) => b.to_string(),
        Err(e) => {
            crate::oidc::log_uncaught(&e.exception());
            return Some(error(Some(realm), 500, UNKNOWN_ERROR));
        }
    };
    let source = format!("{issuer}/protocol/oid4vc/{NONCE_PATH}");
    let audience = format!("{issuer}/protocol/oid4vc/credential");
    let built = async {
        let body = build_c_nonce(realm, &issuer, &audience, &source).await?;
        let header = build_c_nonce(realm, &issuer, &audience, &source).await?;
        Ok::<_, String>((body, header))
    }
    .await;
    let (body_nonce, header_nonce) = match built {
        Ok(n) => n,
        Err(e) => {
            crate::oidc::log_uncaught(&e);
            return Some(error(Some(realm), 500, UNKNOWN_ERROR));
        }
    };
    let body = format!(r#"{{"c_nonce":{}}}"#, json_string(&body_nonce));
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Cache-Control", "no-store")
        .header("Content-Type", "application/json;charset=UTF-8")
        .header("DPoP-Nonce", header_nonce);
    Some(security_headers(r, Some(realm), true).body(body))
}
