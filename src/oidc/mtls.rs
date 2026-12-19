//! OAuth 2.0 mutual-TLS certificate-bound tokens (RFC 8705): `MtlsHoKTokenUtil` and the client attribute
//! `tls.client.certificate.bound.access.tokens` (`OIDCAdvancedConfigWrapper.isUseMtlsHokToken`).

use crate::crypto;
use crate::realm::model::Client;
use serde_json::Value;

/// `MtlsHoKTokenUtil.CERT_VERIFY_ERROR_DESC`.
pub const CERT_VERIFY_ERROR_DESC: &str =
    "Client certificate missing, or its thumbprint and one in the refresh token did NOT match";

/// `Details.REASON` of a bound client's request without a certificate (`checkAndBindMtlsHoKToken`).
pub const BIND_MISSING_DESC: &str = "Client Certification missing for MTLS HoK Token Binding";

/// `isUseMtlsHokToken`.
pub fn bound_client(client: &Client) -> bool {
    client.attribute_true("tls.client.certificate.bound.access.tokens")
}

/// `bindTokenWithClientCertificate`: the `x5t#S256` thumbprint (base64url of the SHA-256 of the DER) of the first
/// certificate of the request's chain, `None` without one.
pub fn thumbprint() -> Option<String> {
    let chain = crate::tls::client_certificates();
    let first = chain.first()?;
    Some(crypto::b64url(&crypto::sha256(first)))
}

/// `AccessToken.Confirmation.certThumbprint` of a decoded token.
pub fn confirmation_of(claims: &Value) -> Option<String> {
    claims
        .get("cnf")?
        .get("x5t#S256")?
        .as_str()
        .map(str::to_owned)
}

/// `verifyTokenBindingWithClientCertificate`: the token carries a confirmation, the request a certificate, and the
/// thumbprints are equal. A bound-looking token without `x5t#S256` (a DPoP one) fails: `getCertThumbprint()` is null
/// and the comparison throws, a 500 upstream; kept as a failure here.
pub fn verify_binding(token_x5t: Option<&str>, has_confirmation: bool) -> bool {
    if !has_confirmation {
        return false;
    }
    let Some(current) = thumbprint() else {
        return false;
    };
    token_x5t.is_some_and(|t| t == current)
}

/// The refresh token takes the access token's `x5t#S256` confirmation, replacing the DPoP one.
pub fn bind_refresh(refresh: &mut super::tokens::Claims, access: &super::tokens::Claims) {
    if let Some(x5t) = &access.cnf_x5t {
        refresh.cnf_x5t = Some(x5t.clone());
        refresh.cnf_jkt = None;
    }
}

/// `ClientPolicyException.getErrorStatus()` of the executor's refusals: `holder-of-key-enforcer` throws its
/// certificate mismatch as `not_allowed` with 401 (other refusals are 400).
pub fn policy_status(error: &str, detail: &str) -> u16 {
    if error == "not_allowed" && detail == CERT_VERIFY_ERROR_DESC {
        401
    } else {
        400
    }
}
