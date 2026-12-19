//! The feature endpoints of `TestingResourceProvider` (`TestingResourceProvider.java:845-920` in
//! `upstream/keycloak/testsuite/integration-arquillian/servers/auth-server/services/testsuite-providers/src/main/java/
//! org/keycloak/testsuite/rest/`), which the old suite's `@EnableFeature`/`@DisableFeature` with `skipRestart = true`
//! drive (`KeycloakContainerFeaturesController`, `KeycloakTestingClient.enableFeature`):
//!
//! - `GET list-disabled-features`: `Profile.getInstance().getDisabledFeatures()`, the enum names. Upstream's set is a
//!   `HashSet` of enums (identity hash order, different in every JVM); keyclaw writes catalogue order.
//! - `POST enable-feature/{feature}`, `disable-feature/{feature}`: `updateFeature`. An unversioned key changes every
//!   version of the feature, `<key>:v<n>` that version only (`Integer.parseInt` of the text after the colon with every
//!   `v` removed; a malformed number is an uncaught 500); an unknown key or version is a `BadRequestException`. The
//!   running profile is replaced (`Profile.init`, no dependency check), and the disabled features are answered.
//! - `POST reset-feature/{feature}`: `resetFeature` only rewrites a `profile.properties` the next start reads
//!   (`jboss.server.config.dir`); the running profile stays as it is (oracle,
//!   `tests/scenarios/testsuite_providers_present_features.json`). An unknown key fails in
//!   `getFeatureVersions(key).iterator().next()`, an uncaught 500.
//!
//! The methods' `@Consumes(APPLICATION_JSON)` refuses nothing: none of them takes an entity (oracle).

use super::{JSON, json, uncaught};
use crate::http1::{Request, Response};
use crate::realm::Realm;
use crate::realm::features;
use crate::realm::http::security_headers;

const BAD_REQUEST: &str = r#"{"error":"HTTP 400 Bad Request"}"#;

/// The answer to `(method, sub)` when it routes to a feature endpoint.
pub(super) fn handle(request: &Request, realm: &Realm, sub: &str) -> Option<Response> {
    let method = request.method.as_str();
    if sub == "list-disabled-features" {
        return match method {
            "GET" => Some(disabled_answer(realm)),
            "HEAD" => Some(security_headers(
                Response::new(200).header("Content-Type", "application/json;charset=UTF-8"),
                Some(realm),
                true,
            )),
            _ => None,
        };
    }
    if method != "POST" {
        return None;
    }
    let (action, feature) = sub.split_once('/')?;
    if feature.is_empty() || feature.contains('/') {
        return None;
    }
    let feature = crate::realm::http::percent_decode(feature);
    match action {
        "enable-feature" => Some(update(realm, &feature, true)),
        "disable-feature" => Some(update(realm, &feature, false)),
        "reset-feature" => Some(reset(request, realm, &feature)),
        _ => None,
    }
}

/// Whether `(method, sub)` is a feature endpoint answering a JSON entity (`@Produces(APPLICATION_JSON)` on a method
/// returning `Set<Profile.Feature>`).
pub(super) fn produces(method: &str, sub: &str) -> Option<&'static str> {
    match (method, sub.split_once('/').map_or(sub, |(a, _)| a)) {
        ("GET" | "HEAD", "list-disabled-features") => Some(JSON),
        ("POST", "enable-feature" | "disable-feature") => Some(JSON),
        _ => None,
    }
}

/// `getDisabledFeatures()` as Jackson writes `Set<Profile.Feature>`: the enum names.
fn disabled() -> String {
    let profile = features::profile();
    let names: Vec<String> = features::catalogue()
        .iter()
        .zip(&profile.enabled)
        .filter(|(_, on)| !**on)
        .map(|(f, _)| format!("\"{}\"", f.name))
        .collect();
    format!("[{}]", names.join(","))
}

fn disabled_answer(realm: &Realm) -> Response {
    let body = disabled();
    let r = Response::new(200)
        .header("content-length", body.len().to_string())
        .header("Content-Type", "application/json;charset=UTF-8");
    security_headers(r, Some(realm), true).body(body)
}

/// `updateFeature(featureKey, shouldEnable)`.
fn update(realm: &Realm, key: &str, on: bool) -> Response {
    let indexes = if key.contains(':') {
        // `featureKey.split(":")`: Java drops the trailing empty strings.
        let mut parts: Vec<&str> = key.split(':').collect();
        while parts.last() == Some(&"") {
            parts.pop();
        }
        if parts.len() < 2 {
            return uncaught(
                realm,
                &format!(
                    "java.lang.ArrayIndexOutOfBoundsException: Index {} out of bounds for length {}",
                    parts.len(),
                    parts.len()
                ),
            );
        }
        let digits = parts[1].replace('v', "");
        let Ok(version) = digits.parse::<i32>() else {
            return uncaught(
                realm,
                &format!("java.lang.NumberFormatException: For input string: \"{digits}\""),
            );
        };
        let all = features::catalogue();
        features::versions(parts[0])
            .into_iter()
            .filter(|&i| i64::from(all[i].version) == i64::from(version))
            .take(1)
            .collect::<Vec<_>>()
    } else {
        features::versions(key)
    };
    if indexes.is_empty() {
        // `System.err.printf("Feature '%s' doesn't exist!!\n", featureKey)`.
        eprintln!("Feature '{key}' doesn't exist!!");
        return json(Some(realm), 400, BAD_REQUEST);
    }
    features::set_enabled(&indexes, on);
    disabled_answer(realm)
}

/// `resetFeature(featureKey)`: the running profile is left alone.
fn reset(request: &Request, realm: &Realm, key: &str) -> Response {
    let unversioned = key.split(':').next().unwrap_or_default();
    if features::versions(unversioned).is_empty() {
        return uncaught(realm, "java.util.NoSuchElementException");
    }
    crate::admin::no_content(request, Some(realm))
}
