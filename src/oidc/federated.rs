//! The keys of identity providers that sign client assertions (federated client authentication): the
//! loaders (`OIDCIdentityProviderPublicKeyLoader`, `HardcodedPublicKeyLoader`, `SpiffeBundleEndpointLoader`,
//! `KubernetesJwksEndpointLoader`) behind `PublicKeyStorageProvider` (`InfinispanPublicKeyStorageProvider`: keys cached
//! per identity provider, reloaded on a key id miss at most every 10 seconds), and signature verification as the
//! providers' `verifySignature` does it.
//!
//! JWKS and discovery documents are fetched over HTTP or HTTPS with the shared outgoing client (`src/outgoing.rs`,
//! `SimpleHttp`).

use serde_json::Value;

use super::client_jws::{self, Jws};
use super::key_storage::{self, Found, Loaded, jwks_keys};
use crate::outgoing::{blocking, get_json};
use crate::realm::Realm;
use crate::realm::idps::{IdentityProvider, Kind};

/// `PublicKeyStorageUtils.getIdpModelCacheKey`.
fn model_key(realm_id: &str, internal_id: &str) -> String {
    format!("{realm_id}::idp::{internal_id}")
}

/// Drops an identity provider's cached keys (its configuration changed or it was removed).
pub fn invalidate_keys(realm_id: &str, internal_id: &str) {
    key_storage::invalidate(&model_key(realm_id, internal_id));
}

/// `OIDCIdentityProviderPublicKeyLoader` / `HardcodedPublicKeyLoader` for an OIDC provider's config.
fn oidc_loader(
    idp: &IdentityProvider,
    kid: Option<&str>,
    alg: Option<&str>,
) -> Option<Box<dyn Fn() -> Result<Loaded, String>>> {
    let plain = Loaded::keys;
    if idp.use_jwks_url() {
        let url = idp.config("jwksUrl").map(str::to_owned);
        return Some(Box::new(move || {
            let url = url.clone().ok_or("JWKS URL is null")?;
            // `JWKSHttpUtils.sendJwksRequest`: `HttpClientProvider.getString`, no `Accept` header.
            let jwks = get_json(&url, None, &[])?;
            Ok(plain(jwks_keys(&jwks, "sig", true)))
        }));
    }
    let pem = idp
        .config("publicKeySignatureVerifier")
        .filter(|p| !p.trim().is_empty())?
        .to_owned();
    if pem.trim().starts_with('{') {
        return Some(Box::new(move || {
            Ok(plain(
                serde_json::from_str::<Value>(&pem)
                    .map(|jwks| jwks_keys(&jwks, "sig", false))
                    .unwrap_or_default(),
            ))
        }));
    }
    let kid = idp
        .config("publicKeySignatureVerifierKeyId")
        .filter(|k| !k.trim().is_empty())
        .map(|k| k.trim().to_owned())
        .or(kid.map(str::to_owned));
    let alg = alg.map(str::to_owned);
    Some(Box::new(move || {
        Ok(hardcoded(kid.clone(), &pem, alg.as_deref()))
    }))
}

/// `HardcodedPublicKeyLoader`: the PEM read as the algorithm's key type (an HMAC algorithm reads a base64url secret).
fn hardcoded(kid: Option<String>, pem: &str, alg: Option<&str>) -> Loaded {
    let mut loaded = Loaded {
        keys: Vec::new(),
        expiration: None,
        secrets: Vec::new(),
    };
    let alg_s = alg.unwrap_or("");
    if alg_s.starts_with("HS") {
        if let Some(secret) = crate::crypto::b64url_decode(pem.trim()) {
            loaded.secrets.push((kid, secret));
        }
        return loaded;
    }
    // `JavaAlgorithm.isEddsaJavaAlgorithm`: `EdDSA`, `Ed25519`, `Ed448`.
    let wanted = match alg_s {
        "EdDSA" | "Ed25519" | "Ed448" => "OKP",
        _ => match &alg_s.get(..2).unwrap_or("") {
            &"RS" | &"PS" => "RSA",
            &"ES" => "EC",
            _ => return loaded,
        },
    };
    if let Some(mut key) = client_jws::pem_public_key(pem).filter(|k| k.key_type == wanted) {
        key.kid = kid;
        key.algorithm = alg.map(str::to_owned);
        loaded.keys.push(key);
    }
    loaded
}

/// `SpiffeBundleEndpointLoader`: `jwt-svid` keys, else `sig` keys (keys without `use` count), with the bundle's
/// `spiffe_refresh_hint` as the expiration time.
fn spiffe_loader(idp: &IdentityProvider) -> Box<dyn Fn() -> Result<Loaded, String>> {
    let url = idp.config("bundleEndpoint").map(str::to_owned);
    Box::new(move || {
        let url = url.clone().ok_or("bundle endpoint is null")?;
        let jwks = get_json(&url, None, &[])?;
        let mut keys = jwks_keys(&jwks, "jwt-svid", true);
        if keys.is_empty() {
            keys = jwks_keys(&jwks, "sig", true);
        }
        Ok(Loaded {
            keys,
            expiration: jwks.get("spiffe_refresh_hint").and_then(Value::as_i64),
            secrets: Vec::new(),
        })
    })
}

/// `KubernetesJwksEndpointLoader`: the issuer's discovery document, then its `jwks_uri` (`sig` keys only), both with
/// the pod's service account token as a bearer token when that token's issuer is the provider's.
fn kubernetes_loader(idp: &IdentityProvider) -> Box<dyn Fn() -> Result<Loaded, String>> {
    let issuer = idp.issuer().map(str::to_owned);
    Box::new(move || {
        let issuer = issuer.clone().ok_or("issuer is null")?;
        let auth = service_account_token(&token_path(), &issuer).map(|t| format!("Bearer {t}"));
        let headers: Vec<(&str, &str)> =
            auth.iter().map(|a| ("Authorization", a.as_str())).collect();
        let discovery = get_json(
            &format!("{issuer}/.well-known/openid-configuration"),
            Some("application/json"),
            &headers,
        )?;
        let jwks_uri = discovery["jwks_uri"]
            .as_str()
            .ok_or("no jwks_uri")?
            .to_owned();
        let jwks = get_json(&jwks_uri, Some("application/jwk-set+json"), &headers)?;
        Ok(Loaded {
            keys: jwks_keys(&jwks, "sig", false),
            expiration: None,
            secrets: Vec::new(),
        })
    })
}

/// `KubernetesConstants.SERVICE_ACCOUNT_TOKEN_PATH`.
const SERVICE_ACCOUNT_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// The token file: the pod's, unless the test seam `KEYCLOAK_RS_SERVICE_ACCOUNT_TOKEN_PATH` names another (
/// the oracle scenarios cannot write under `/var/run/secrets` on the host). Unset in a product run.
fn token_path() -> String {
    std::env::var("KEYCLOAK_RS_SERVICE_ACCOUNT_TOKEN_PATH")
        .unwrap_or_else(|_| SERVICE_ACCOUNT_TOKEN_PATH.to_owned())
}

/// `KubernetesJwksEndpointLoader.getToken`: the token file's contents when the file exists and the token's `iss` is
/// `issuer`; a WARN when it cannot be read as a JWT.
fn service_account_token(path: &str, issuer: &str) -> Option<String> {
    let path = std::path::Path::new(path);
    if !path.exists() {
        return None;
    }
    // `None`: unreadable; `Some(None)`: another issuer's token (a DEBUG upstream).
    let read = || -> Option<Option<String>> {
        let token = std::fs::read_to_string(path).ok()?;
        let payload = crate::crypto::b64url_decode(token.trim().split('.').nth(1)?)?;
        let claims: Value = serde_json::from_slice(&payload).ok()?;
        Some((claims["iss"].as_str() == Some(issuer)).then_some(token))
    };
    match read() {
        Some(token) => token,
        None => {
            crate::logging::log(&crate::logging::Record {
                level: crate::logging::Level::Warn,
                category: "org.keycloak.broker.kubernetes.KubernetesJwksEndpointLoader",
                logger_class: "org.jboss.logging.Logger",
                thread: "executor-thread-1",
                thread_id: 0,
                message: "Failed to read service account token file",
            });
            None
        }
    }
}

/// The provider's `verifySignature` for a client assertion.
pub fn verify_signature(realm_id: &str, idp: &IdentityProvider, jws: &Jws) -> bool {
    let kid = jws.kid.as_deref();
    let Some(alg) = jws.alg.as_deref() else {
        return false;
    };
    let model = model_key(realm_id, &idp.internal_id);
    let loader: Box<dyn Fn() -> Result<Loaded, String>> =
        match crate::realm::idps::kind(&idp.provider_id) {
            Some(Kind::Spiffe) => spiffe_loader(idp),
            Some(Kind::Kubernetes) => kubernetes_loader(idp),
            _ => match oidc_loader(idp, kid, Some(alg)) {
                Some(l) => l,
                None => {
                    crate::admin::warn(&format!(
                        "No public key saved on identityProvider {}",
                        idp.alias.as_deref().unwrap_or("null")
                    ));
                    return false;
                }
            },
        };
    // `getPublicKey` throws when the loader fails; the authenticator logs it and refuses the assertion.
    let found = blocking(|| key_storage::public_key(&model, kid, Some(alg), &*loader))
        .unwrap_or_else(|m| {
            key_storage::warn(&m);
            None
        });
    match found {
        None => false,
        Some(Found::Secret(secret)) => {
            client_jws::verifier_kind(alg) == Some(false)
                && client_jws::verify_hmac_bytes(&secret, alg, jws)
        }
        Some(Found::Public(mut key)) => {
            if key.algorithm.is_none() {
                key.algorithm = Some(alg.to_owned());
            }
            client_jws::verifier_kind(alg) == Some(true)
                && client_jws::verify_asymmetric(&key, alg, jws)
        }
    }
}

/// `IdentityProviderResource.reloadKeys`: an enabled OIDC provider with a JWKS URL reloads (when allowed).
pub async fn reload_keys(realm: &Realm, idp: &IdentityProvider) -> bool {
    // `SAMLIdentityProvider.reloadKeys`: an enabled provider with `useMetadataDescriptorUrl` reloads the descriptor's keys.
    if idp.provider_id == "saml" {
        let url = idp
            .config("metadataDescriptorUrl")
            .map(str::to_owned)
            .unwrap_or_default();
        if !idp.enabled
            || !idp
                .config("useMetadataDescriptorUrl")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        {
            return false;
        }
        let model = crate::saml::metadata_keys::idp_model_key(&realm.id, &idp.internal_id);
        return blocking(|| crate::saml::metadata_keys::reload_keys(&model, &url, true))
            .unwrap_or_else(|m| {
                key_storage::warn(&m);
                false
            });
    }
    if crate::realm::idps::kind(&idp.provider_id) != Some(Kind::Oidc)
        || !idp.enabled
        || !idp.use_jwks_url()
    {
        return false;
    }
    let Some(loader) = oidc_loader(idp, None, None) else {
        return false;
    };
    let model = model_key(&realm.id, &idp.internal_id);
    blocking(|| key_storage::reload_keys(&model, &*loader)).unwrap_or_else(|m| {
        key_storage::warn(&m);
        false
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_account_token_is_sent_to_its_own_issuer_only() {
        let path =
            std::env::temp_dir().join(format!("keyclaw-sa-token-{}", crate::crypto::uuid_v4()));
        let path_s = path.to_string_lossy().into_owned();
        assert_eq!(
            service_account_token(&path_s, "https://kubernetes.default.svc"),
            None
        );
        // Header `{"alg":"none"}`, payload `{"iss":"https://kubernetes.default.svc"}`.
        let token =
            "eyJhbGciOiJub25lIn0.eyJpc3MiOiJodHRwczovL2t1YmVybmV0ZXMuZGVmYXVsdC5zdmMifQ.c2ln";
        std::fs::write(&path, token).unwrap();
        assert_eq!(
            service_account_token(&path_s, "https://kubernetes.default.svc").as_deref(),
            Some(token)
        );
        assert_eq!(service_account_token(&path_s, "https://other"), None);
        std::fs::write(&path, "not a token").unwrap();
        assert_eq!(
            service_account_token(&path_s, "https://kubernetes.default.svc"),
            None
        );
        std::fs::remove_file(&path).unwrap();
    }
}
