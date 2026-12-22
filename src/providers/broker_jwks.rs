//! The old suite JAR's realm resources `missing-use-jwks` and `unsupported-key-jwks`
//! (`org.keycloak.testsuite.broker.oidc.MissingUseJwksRestResource` and `UnsupportedKeyJwksRestResource` under
//! `upstream/keycloak/testsuite/integration-arquillian/servers/auth-server/services/testsuite-providers/src/main/java/`):
//! `GET jwks`, the realm's enabled keys as a JWKS, the first with the `use` of RSA and EC keys cleared, the second
//! with one more EC key of curve `unsupportedsecp256k1`. The broker tests point a client's `jwks.uri` or an
//! identity provider's `jwksUrl` at them.

use super::timeoffset::json;
use crate::http1::{Request, Response};
use crate::realm::http::{jwks_body_shaped, security_headers};

pub const MISSING_USE: &str = "missing-use-jwks";
pub const UNSUPPORTED_KEY: &str = "unsupported-key-jwks";

const REALM_DOES_NOT_EXIST: &str = r#"{"error":"Realm does not exist"}"#;
const NOT_FOUND: &str = r#"{"error":"HTTP 404 Not Found"}"#;
const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;

/// `UnsupportedKeyJwksRestResource.jwks`'s extra key, member order as `JWK` serialises it.
const UNSUPPORTED_JWK: &str = r#"{"kid":"kf9t2WAuldbXS-e12bQf5anGnmxM4U5tfW0YaI1CqWQ","kty":"EC","crv":"unsupportedsecp256k1","x":"6nr5nOtISf6qopXw2YbjrlbJ7ZzPqtIAXjoibtq3PLk","y":"Ct4wJp2CMSmL-eFBtIXowpJgw4Pn7HdR27laqI4zj14"}"#;

/// `/realms/{realm}/{id}[/{sub}]` for the two ids.
pub fn handle(request: &Request, id: &str, realm: &str, sub: &str) -> Response {
    let Some(realm) = crate::realm::realm(&crate::realm::http::percent_decode(realm)) else {
        return json(None, 404, REALM_DOES_NOT_EXIST);
    };
    let realm = &*realm;
    if sub.trim_end_matches('/') != "jwks" {
        return json(Some(realm), 404, NOT_FOUND);
    }
    if request.method == "OPTIONS" {
        return crate::admin::automatic_options(request, Some(realm), "HEAD, GET, OPTIONS");
    }
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return json(Some(realm), 405, METHOD_NOT_ALLOWED);
    }
    let body = if id == MISSING_USE {
        jwks_body_shaped(realm, false, &[])
    } else {
        jwks_body_shaped(realm, true, &[UNSUPPORTED_JWK])
    };
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body)
}
