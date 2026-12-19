//! `TestingResourceProvider.simulatePostRequest` (`TestingResourceProvider.java:973-1017` in
//! `upstream/keycloak/testsuite/integration-arquillian/servers/auth-server/services/testsuite-providers/src/main/java/
//! org/keycloak/testsuite/rest/`): `GET simulate-post-request?postRequestUrl=&encodedFormParameters=`, the page with a
//! self-submitting form that `URLUtils.sendPOSTRequestWithWebDriver` navigates to.

use super::{Params, uncaught};
use crate::http1::{Request, Response};
use crate::oidc::authorize::escape_attribute;
use crate::realm::Realm;
use crate::realm::http::security_headers;

/// `String.split(regex)` for a one-character separator: trailing empty strings are dropped, and the empty input
/// gives one empty string.
fn java_split(s: &str, sep: char) -> Vec<&str> {
    let mut parts: Vec<&str> = s.split(sep).collect();
    if s.is_empty() {
        return parts;
    }
    while parts.last() == Some(&"") {
        parts.pop();
    }
    parts
}

/// The `Map<String, String>` of `encodedFormParameters`: a later duplicate replaces the value, the entry keeps its
/// place (upstream's `HashMap` order is not contract).
fn form_params(encoded: &str) -> Vec<(String, String)> {
    let mut params: Vec<(String, String)> = Vec::new();
    for param in java_split(encoded, '&') {
        let parts = java_split(param, '=');
        let value = if parts.len() == 2 { parts[1] } else { "" };
        // `"=".split("=")` is empty: upstream's `paramParts[0]` throws there, which is an uncaught 500.
        let key = parts.first().copied().unwrap_or("");
        match params.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value.to_string(),
            None => params.push((key.to_string(), value.to_string())),
        }
    }
    params
}

pub(super) fn page(post_url: &str, params: &[(String, String)]) -> String {
    let mut b = String::new();
    b.push_str("<HTML>  <HEAD>    <TITLE>OIDC Form_Post Response</TITLE>  </HEAD>");
    b.push_str("  <BODY Onload=\"document.forms[0].submit()\">");
    b.push_str("    <FORM METHOD=\"POST\" ACTION=\"");
    b.push_str(post_url);
    b.push_str("\">");
    for (k, v) in params {
        b.push_str("  <INPUT TYPE=\"HIDDEN\" NAME=\"");
        b.push_str(k);
        b.push_str("\" VALUE=\"");
        b.push_str(&escape_attribute(v));
        b.push_str("\" />");
    }
    b.push_str("      <NOSCRIPT>");
    b.push_str("        <P>JavaScript is disabled. We strongly recommend to enable it. Click the button below to continue .</P>");
    b.push_str("        <INPUT name=\"continue\" TYPE=\"SUBMIT\" VALUE=\"CONTINUE\" />");
    b.push_str("      </NOSCRIPT>    </FORM>  </BODY></HTML>");
    b
}

pub(super) fn handle(request: &Request, realm: &Realm) -> Response {
    let params = Params::of(request);
    let Some(encoded) = params.one("encodedFormParameters") else {
        return uncaught(realm, "java.lang.NullPointerException");
    };
    if encoded == "="
        || java_split(&encoded, '&')
            .iter()
            .any(|p| java_split(p, '=').is_empty())
    {
        return uncaught(realm, "java.lang.ArrayIndexOutOfBoundsException");
    }
    let url = params
        .one("postRequestUrl")
        .unwrap_or_else(|| "null".into());
    let body = page(&url, &form_params(&encoded));
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "text/html;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_follows_java() {
        assert_eq!(java_split("a=b&c=&", '&'), vec!["a=b", "c="]);
        assert_eq!(java_split("", '&'), vec![""]);
        assert_eq!(java_split("a=", '='), vec!["a"]);
        assert_eq!(java_split("=b", '='), vec!["", "b"]);
    }

    #[test]
    fn page_escapes_values_only() {
        let p = form_params("code=a&b=1&state=x\"y&b=2&e=");
        assert_eq!(p[1], ("b".into(), "2".into()));
        let html = page("http://h/x?a=1&b=2", &p);
        assert!(html.contains("ACTION=\"http://h/x?a=1&b=2\">"));
        assert!(html.contains("NAME=\"state\" VALUE=\"x&quot;y\" />"));
        assert!(html.contains("NAME=\"e\" VALUE=\"\" />"));
    }
}
