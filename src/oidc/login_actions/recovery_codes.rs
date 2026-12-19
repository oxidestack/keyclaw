//! Recovery authentication codes: `RecoveryAuthnCodesUtils` (generation, SHA-512 hashing),
//! `RecoveryAuthnCodesCredentialModel.createFromValues`, `RecoveryAuthnCodesCredentialProvider.createCredential` and
//! `UpdateTotp.isRecoveryCodesEnabledInAuthenticationFlow`.

use base64::Engine;
use serde_json::json;
use sha2::{Digest, Sha512};

use crate::realm::Realm;
use crate::realm::model::Execution;
use crate::store::{self, Write};
use crate::users::User;

/// `RecoveryAuthnCodesCredentialModel.TYPE`.
pub const TYPE: &str = "recovery-authn-codes";

/// `RecoveryAuthnCodesFormAuthenticator.GENERATED_RECOVERY_AUTHN_CODES_NOTE`.
pub const GENERATED_CODES_NOTE: &str = "RecoveryAuthnCodes.generatedRecoveryAuthnCodes";
/// `RecoveryAuthnCodesFormAuthenticator.GENERATED_AT_NOTE`.
pub const GENERATED_AT_NOTE: &str = "RecoveryAuthnCodes.generatedAt";

/// `RecoveryAuthnCodesFormAuthenticatorFactory.PROVIDER_ID`, the one authenticator whose reference category is
/// `recovery-authn-codes`.
const FORM_AUTHENTICATOR: &str = "auth-recovery-authn-code-form";

/// `RecoveryAuthnCodesUtils.QUANTITY_OF_CODES_TO_GENERATE` and `CODE_LENGTH`.
const QUANTITY: usize = 12;
const CODE_LENGTH: usize = 12;
/// `RecoveryAuthnCodesUtils.UPPERNUM`.
const UPPERNUM: &[u8] = b"ABCDEFGHIJKLMNPQRSTUVWXYZ123456789";

/// `JpaUserCredentialStore.PRIORITY_DIFFERENCE`.
const PRIORITY_DIFFERENCE: i64 = 10;

/// `RecoveryAuthnCodesUtils.generateRawCodes`: twelve codes of twelve characters.
pub fn generate_raw_codes() -> Vec<String> {
    use rand::Rng;
    let mut rng = rand::rngs::OsRng;
    (0..QUANTITY)
        .map(|_| {
            (0..CODE_LENGTH)
                .map(|_| UPPERNUM[rng.gen_range(0..UPPERNUM.len())] as char)
                .collect()
        })
        .collect()
}

/// `RecoveryAuthnCodesUtils.hashRawCode`: SHA-512 of the UTF-8 bytes, Base64 (`createFromValues`).
fn hashed(code: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(Sha512::digest(code.as_bytes()))
}

/// `RecoveryAuthnCodesCredentialData` as Keycloak's `JsonSerialization` writes it (null `hashIterations` left out).
fn credential_data(total: usize, remaining: usize) -> String {
    format!(r#"{{"algorithm":"SHA-512","totalCodes":{total},"remainingCodes":{remaining}}}"#)
}

/// `RecoveryAuthnCodesSecretData`: the hashed codes numbered from 1.
fn secret_data(codes: &[String]) -> String {
    let codes: Vec<String> = codes
        .iter()
        .enumerate()
        .map(|(i, c)| {
            format!(
                r#"{{"number":{},"encodedHashedValue":"{}"}}"#,
                i + 1,
                hashed(c)
            )
        })
        .collect();
    format!(r#"{{"codes":[{}]}}"#, codes.join(","))
}

/// `CredentialHelper.createRecoveryCodesCredential` of a local user: `RecoveryAuthnCodesCredentialProvider
/// .createCredential` removes the stored recovery-codes credential (the ones after it move up one place) and stores
/// the new one (`createFromValues`, created at `generated_at`) after the user's other credentials.
pub fn credential_writes(
    user: &User,
    codes: &[String],
    generated_at: i64,
    label: Option<&str>,
) -> Vec<Write> {
    let mut writes = Vec::new();
    let mut credentials: Vec<(String, i64, i64)> = user
        .credentials
        .iter()
        .map(|c| (c.id.clone(), c.priority, c.version))
        .collect();
    if let Some(old) = user.credentials.iter().find(|c| c.kind == TYPE) {
        let current = old.priority;
        for (id, priority, version) in credentials.iter_mut() {
            if *priority > current {
                *priority -= PRIORITY_DIFFERENCE;
                *version += 1;
                writes.push(Write::Update {
                    table: "credential",
                    key: vec![("id", json!(id))],
                    set: vec![("priority", json!(*priority)), ("version", json!(*version))],
                });
            }
        }
        writes.push(Write::Delete {
            table: "credential",
            key: vec![("id", json!(old.id))],
        });
        credentials.retain(|(id, ..)| id != &old.id);
    }
    let priority = credentials
        .iter()
        .map(|(_, p, _)| *p)
        .max()
        .map_or(PRIORITY_DIFFERENCE, |p| p + PRIORITY_DIFFERENCE);
    writes.push(Write::Insert {
        table: "credential",
        values: vec![
            ("id", json!(crate::crypto::uuid_v4())),
            ("type", json!(TYPE)),
            ("user_id", json!(user.id)),
            ("created_date", json!(generated_at)),
            ("user_label", json!(label)),
            ("secret_data", json!(secret_data(codes))),
            (
                "credential_data",
                json!(credential_data(codes.len(), codes.len())),
            ),
            ("priority", json!(priority)),
            ("version", json!(0)),
        ],
    });
    writes
}

/// `UpdateTotp.isRecoveryCodesEnabledInAuthenticationFlow`: an execution of the recovery-codes form that is not
/// `DISABLED`, in a flow none of whose enclosing executions is `DISABLED`.
pub async fn enabled_in_authentication_flow(realm: &Realm) -> Result<bool, String> {
    const DISABLED: i64 = 3;
    fn any(executions: &[Execution]) -> bool {
        executions.iter().any(|e| {
            e.requirement != DISABLED
                && (e.authenticator.as_deref() == Some(FORM_AUTHENTICATOR) || any(&e.children))
        })
    }
    let flows = store::backend()
        .select("authentication_flow", &[("realm_id", json!(realm.id))])
        .await?;
    for f in flows.iter() {
        let top = f.value("top_level");
        let top_level = top
            .as_bool()
            .unwrap_or_else(|| matches!(top.as_str(), Some("true" | "t" | "1")));
        if !top_level {
            continue;
        }
        let executions = crate::oidc::browser::flow_of(f.str("id")).await?;
        if any(&executions) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_twelve_of_twelve_from_uppernum() {
        let codes = generate_raw_codes();
        assert_eq!(codes.len(), 12);
        for c in &codes {
            assert_eq!(c.len(), 12);
            assert!(c.bytes().all(|b| UPPERNUM.contains(&b)));
        }
    }

    #[test]
    fn secret_data_numbers_the_sha512_hashes() {
        let data = secret_data(&["ABC".into()]);
        assert_eq!(
            data,
            format!(
                r#"{{"codes":[{{"number":1,"encodedHashedValue":"{}"}}]}}"#,
                base64::engine::general_purpose::STANDARD.encode(Sha512::digest(b"ABC"))
            )
        );
    }
}
