//! The old suite's `CustomOIDCWellKnownProviderFactory` (`integration-arquillian-testsuite-providers` 26.5.3). It extends `OIDCWellKnownProviderFactory` under the alias `openid-configuration` at priority 1, so it wins
//! `/.well-known/openid-configuration` over the default factory (priority 100; `RealmsResource.getWellKnownResponse`
//! sorts the alias's factories by priority). Its `init` reads the JAR's
//! `classpath:wellknown/oidc-well-known-config-override.json` (`initConfigOverrideFromFile`, which logs the INFO line
//! [`OVERRIDING`]); its provider is `CustomOIDCWellKnownProvider`:
//!
//! - `getMtlsEndpointAliases`: the aliases' `registration_endpoint` becomes [`MTLS_REGISTRATION`];
//! - `OIDCWellKnownProvider.checkConfigOverride`: the file's properties replace the document's (in place) or are added
//!   after them;
//! - `getConfig`: then `foo` = `bar` among the other claims.
//!
//! Its id `custom-testsuite-oidc-well-known-factory` is no alias, so `/.well-known/<id>` stays 404.

use std::sync::OnceLock;

/// The JAR member `initConfigOverrideFromFile` reads.
pub const OVERRIDE_FILE: &str = "wellknown/oidc-well-known-config-override.json";

/// `OIDCWellKnownProviderFactory.initConfigOverrideFromFile`'s INFO line (category
/// `org.keycloak.protocol.oidc.OIDCWellKnownProviderFactory`).
pub const OVERRIDING: &str = "Overriding default OIDC well-known endpoint configuration with the options from file \
                              'classpath:wellknown/oidc-well-known-config-override.json'";

/// The INFO line's category.
pub const CATEGORY: &str = "org.keycloak.protocol.oidc.OIDCWellKnownProviderFactory";

/// `CustomOIDCWellKnownProvider.getMtlsEndpointAliases`' registration endpoint.
const MTLS_REGISTRATION: &str = "https://placeholder-host-set-by-testsuite-provider/registration";

/// The override file's top-level properties as raw JSON, in file order; set once when the JAR is installed.
static OVERRIDE: OnceLock<Vec<(String, String)>> = OnceLock::new();

/// Registers the JAR's override file (its bytes). A file that is not a JSON object registers nothing, as upstream's
/// `IOException` path keeps the default document.
pub fn install(file: &[u8]) {
    if let Some(entries) = std::str::from_utf8(file).ok().and_then(members) {
        let _ = OVERRIDE.set(entries);
        crate::logging::info(CATEGORY, "main", OVERRIDING);
    }
}

/// Whether the custom factory serves `/.well-known/openid-configuration`.
pub fn active() -> bool {
    OVERRIDE.get().is_some()
}

/// The custom provider's document from the default one's JSON text, or the text unchanged when the JAR is not
/// installed.
pub fn customize(document: String) -> String {
    match OVERRIDE.get() {
        Some(entries) => apply(&document, entries).unwrap_or(document),
        None => document,
    }
}

fn apply(document: &str, overrides: &[(String, String)]) -> Option<String> {
    let mut doc = members(document)?;
    if let Some((_, aliases)) = doc.iter_mut().find(|(k, _)| k == "mtls_endpoint_aliases") {
        let mut inner = members(aliases)?;
        set(
            &mut inner,
            "registration_endpoint",
            serde_json::to_string(MTLS_REGISTRATION).ok()?,
        );
        *aliases = object(&inner);
    }
    for (key, value) in overrides {
        set(&mut doc, key, value.clone());
    }
    set(&mut doc, "foo", "\"bar\"".to_owned());
    Some(object(&doc))
}

/// Replaces `key`'s value where it is, or appends it.
fn set(members: &mut Vec<(String, String)>, key: &str, value: String) {
    match members.iter_mut().find(|(k, _)| k == key) {
        Some((_, v)) => *v = value,
        None => members.push((key.to_owned(), value)),
    }
}

fn object(members: &[(String, String)]) -> String {
    let body: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("{}:{v}", serde_json::to_string(k).unwrap_or_default()))
        .collect();
    format!("{{{}}}", body.join(","))
}

/// A JSON object's top-level members in text order, each value as compact JSON text (a nested object keeps its text
/// order the same way), or `None` when the text is not an object.
fn members(text: &str) -> Option<Vec<(String, String)>> {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(text).ok()?;
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let (mut depth, mut i) = (0usize, 0usize);
    // The current member: its key and where its value starts.
    let mut key: Option<(String, usize)> = None;
    let mut expect_key = false;
    while i < bytes.len() {
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                expect_key = depth == 1;
            }
            b'}' | b']' => {
                if depth == 1 {
                    found.extend(key.take().map(|(k, at)| (k, text[at..i].trim().to_owned())));
                }
                depth = depth.saturating_sub(1);
            }
            b',' if depth == 1 => {
                found.extend(key.take().map(|(k, at)| (k, text[at..i].trim().to_owned())));
                expect_key = true;
            }
            b':' if depth == 1 && key.as_ref().is_some_and(|(_, at)| *at == 0) => {
                if let Some((_, at)) = key.as_mut() {
                    *at = i + 1;
                }
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                if depth == 1 && expect_key {
                    key = Some((serde_json::from_str(text.get(start..=i)?).ok()?, 0));
                    expect_key = false;
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
        .into_iter()
        .map(|(k, raw)| {
            let value = if raw.starts_with('{') {
                object(&members(&raw)?)
            } else {
                serde_json::to_string(&serde_json::from_str::<serde_json::Value>(&raw).ok()?)
                    .ok()?
            };
            Some((k, value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_replace_in_place_append_new_members_then_foo() {
        let doc = r#"{"a":1,"mtls_endpoint_aliases":{"token_endpoint":"t","registration_endpoint":"r","x":"y"},"b":["p","q"],"c":true}"#;
        let file = br#"{
  "z-new": "v",
  "z-new-compound": {"nested1": "nested-value"},
  "b": ["q", "custom"]
}"#;
        let overrides = members(std::str::from_utf8(file).unwrap()).unwrap();
        assert_eq!(
            apply(doc, &overrides).unwrap(),
            r#"{"a":1,"mtls_endpoint_aliases":{"token_endpoint":"t","registration_endpoint":"https://placeholder-host-set-by-testsuite-provider/registration","x":"y"},"b":["q","custom"],"c":true,"z-new":"v","z-new-compound":{"nested1":"nested-value"},"foo":"bar"}"#
        );
    }

    #[test]
    fn the_jar_override_file_parses_in_file_order() {
        let jar = std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "tests/fixtures/providers/integration-arquillian-testsuite-providers-26.5.3.jar",
        ))
        .unwrap();
        let file = super::super::member(&jar, OVERRIDE_FILE).unwrap();
        let keys: Vec<String> = members(std::str::from_utf8(&file).unwrap())
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            keys,
            [
                "some-new-property",
                "some-new-property-compound",
                "introspection_endpoint_auth_methods_supported"
            ]
        );
    }
}
