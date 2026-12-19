//! `vault.AbstractKeycloakVaultTest$KeycloakVaultServerTest`: not a lambda but a serialized `RunOnServer`
//! instance with the fields `testKey` and `expectedSecret`. Its `run(session)` reads three secrets through
//! `session.vault()` (the session realm's): `testKey` is present and `expectedSecret`, `${vault.invalid_entry}` is
//! absent, and the plain `mysecret` is itself.
//!
//! The secrets come from the configured vault ([`crate::realm::keys::vault_string_secret`]): the file vault for
//! `KeycloakPlaintextVaultTest`, the keystore vault for `KeycloakKeystoreVaultTest`.

use crate::java::jser::Value;
use crate::providers::run_on_server::{Answer, Thrown};
use crate::realm::Realm;

const VAULT_SERVER_TEST: &str =
    "org.keycloak.testsuite.vault.AbstractKeycloakVaultTest$KeycloakVaultServerTest";

/// The instance's fields, when `object` is one.
fn recognise(object: &Value) -> Option<(String, String)> {
    match object {
        Value::Object { class, .. } if class == VAULT_SERVER_TEST => {
            let field = |name: &str| match object.field(name) {
                Some(Value::Null) | None => Some(String::new()),
                Some(v) => v.as_str().map(str::to_owned),
            };
            Some((field("testKey")?, field("expectedSecret")?))
        }
        _ => None,
    }
}

/// `Assert.assertEquals(String, String)` on success; a failure is reported as an `AssertionError` with JUnit's
/// `expected:<…> but was:<…>` text (the `ComparisonFailure` it really is keeps no template here).
fn assert_equals(expected: &str, actual: &str) -> Result<(), Thrown> {
    if expected == actual {
        Ok(())
    } else {
        Err(Thrown::Assertion(format!(
            "expected:<{expected}> but was:<{actual}>"
        )))
    }
}

fn body(realm: &Realm, key: &str, expected: &str) -> Result<(), Thrown> {
    let secret = |value: &str| crate::realm::keys::vault_string_secret(value, &realm.name);
    let found = secret(key);
    // `Assert.assertTrue(optional.isPresent())`: `fail(null)`.
    let found = found.ok_or(Thrown::AssertionNoMessage)?;
    assert_equals(expected, &found)?;
    if secret("${vault.invalid_entry}").is_some() {
        return Err(Thrown::AssertionNoMessage);
    }
    let plain = secret("mysecret").ok_or(Thrown::AssertionNoMessage)?;
    assert_equals("mysecret", &plain)
}

pub(super) fn run(realm: &Realm, object: &Value) -> Option<Answer> {
    let (key, expected) = recognise(object)?;
    Some(body(realm, &key, &expected).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_objects_are_not_recognised() {
        assert_eq!(recognise(&Value::Null), None);
        assert_eq!(recognise(&Value::Str("x".into())), None);
    }
}
