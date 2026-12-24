//! `LoadBalancerResource` (`services/.../resources/LoadBalancerResource.java`), the root resource `/lb-check`,
//! deployed only with the `multi-site` feature (`KeycloakProcessor.java:897`, `MultiSiteUtils.isMultiSiteEnabled`).
//! `GET` answers `UP` (200) or `DOWN` (503) as text, by whether any `LoadBalancerCheckProvider` is down.
//!
//! keyclaw keeps no remote Infinispan store, so the one provider that can be down, the remote store's persistence
//! check (`RemoteLoadBalancerCheckProviderFactory`), never is: the answer is always `UP`.

use crate::http1::{Request, Response};
use crate::realm::http::security_headers;

const METHOD_NOT_ALLOWED: &str = r#"{"error":"HTTP 405 Method Not Allowed"}"#;

/// `MultiSiteUtils.isMultiSiteEnabled`.
pub(crate) fn enabled(config: &crate::config::Config) -> bool {
    crate::config::multi_site(config)
}

/// `/lb-check`, with the feature on and the request its own; anything else falls through. A resource method's path
/// matches with one trailing slash too.
pub fn handle(request: &Request) -> Option<Response> {
    if !matches!(request.path(), "/lb-check" | "/lb-check/")
        || !enabled(crate::providers::server_options::get())
    {
        return None;
    }
    Some(match request.method.as_str() {
        "GET" => security_headers(
            Response::new(200)
                .header("content-length", "2")
                .header("Content-Type", "text/plain;charset=utf-8"),
            None,
            false,
        )
        .body("UP"),
        // HEAD carries neither the length nor the body.
        "HEAD" => security_headers(
            Response::new(200).header("Content-Type", "text/plain;charset=utf-8"),
            None,
            false,
        ),
        _ => Response::new(405)
            .header("content-length", METHOD_NOT_ALLOWED.len().to_string())
            .header("Content-Type", "application/json")
            .body(METHOD_NOT_ALLOWED),
    })
}
