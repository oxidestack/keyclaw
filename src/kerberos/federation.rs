//! `KerberosFederationProvider.authenticate`: the SPNEGO token of an `Authorization: Negotiate` header to the realm's
//! user, over the realm's enabled `kerberos` user storage providers (`UserStorageManager.getUserByCredential`).

use serde_json::json;

use crate::admin::components::{KerberosProvider, enabled_kerberos};
use crate::realm::Realm;
use crate::users::User;

const CATEGORY: &str = "org.keycloak.federation.kerberos.KerberosFederationProvider";
const KERBEROS_PRINCIPAL: &str = "KERBEROS_PRINCIPAL";

/// What validating a token ended in (`CredentialValidationOutput`).
#[derive(Debug)]
pub enum Outcome {
    /// `AUTHENTICATED`: the user, and the client asked to delegate its credentials.
    Authenticated { user: User, delegated: bool },
    /// `null` or `fallback()`: no provider handles Kerberos credentials, or none accepted the token.
    Fallback,
}

fn log(level: crate::logging::Level, category: &'static str, message: &str) {
    crate::logging::log(&crate::logging::Record {
        level,
        category,
        logger_class: "org.jboss.logging.Logger",
        thread: "executor-thread-1",
        thread_id: 1,
        message,
    });
}

/// `KerberosPrincipal`: the realm part upper-cased; exactly one `@`.
fn normalise(principal: &str) -> Option<(String, String)> {
    let mut parts = principal.split('@');
    let (prefix, realm) = (parts.next()?, parts.next()?);
    parts
        .next()
        .is_none()
        .then(|| (prefix.to_owned(), realm.to_uppercase()))
}

/// The accepted client of `token` (`SPNEGOAuthenticator.authenticate`) against one provider's keytab.
fn spnego(
    key_tab: Option<&str>,
    server_principal: Option<&str>,
    token: &[u8],
) -> Option<super::Accepted> {
    let path = key_tab?;
    let server = server_principal?;
    let result = std::fs::read(path)
        .map_err(|e| super::Error(format!("{path}: {e}")))
        .and_then(|bytes| super::parse_keytab(&bytes))
        .and_then(|keys| {
            let (name, realm) = server.split_once('@').unwrap_or((server, ""));
            let keys: Vec<_> = keys
                .into_iter()
                .filter(|k| k.name == name && (realm.is_empty() || k.realm == realm))
                .collect();
            super::accept(token, &keys, crate::clock::current_time_millis() / 1000)
        });
    match result {
        Ok(accepted) => Some(accepted),
        Err(e) => {
            log(
                crate::logging::Level::Warn,
                "org.keycloak.federation.kerberos.impl.SPNEGOAuthenticator",
                &format!("SPNEGO login failed: {e}"),
            );
            None
        }
    }
}

/// `findOrCreateAuthenticatedUser`: the local user holding the principal, or a new one linked to the provider;
/// `None` for a user of another provider.
async fn find_or_create(
    realm: &Realm,
    provider: &KerberosProvider,
    prefix: &str,
    krb_realm: &str,
) -> Result<Option<User>, String> {
    let principal = format!("{prefix}@{krb_realm}");
    let backend = crate::store::backend();
    let rows = backend
        .select(
            "user_attribute",
            &[
                ("name", json!(KERBEROS_PRINCIPAL)),
                ("value", json!(principal)),
            ],
        )
        .await?;
    for r in rows.iter() {
        if let Some(user) = crate::users::by_id_in(&realm.id, r.str("user_id")).await? {
            if user.federation_link.as_deref() != Some(provider.id.as_str()) {
                log(
                    crate::logging::Level::Warn,
                    CATEGORY,
                    &format!(
                        "User with username {principal} already exists, but is not linked to provider [{}]",
                        provider.id
                    ),
                );
                return Ok(None);
            }
            return Ok(Some(user));
        }
    }
    // `importUserToKeycloak`: the email is guessed from the Kerberos realm; the username is the prefix for the
    // provider's own realm, else the whole email.
    let email = format!("{prefix}@{}", krb_realm.to_lowercase());
    let same_realm = provider
        .kerberos_realm
        .as_deref()
        .is_some_and(|r| r.eq_ignore_ascii_case(krb_realm));
    let username = if same_realm {
        prefix.to_owned()
    } else {
        email.clone()
    };
    let id = crate::crypto::uuid_v4();
    let imported = crate::ldap::Imported {
        username: username.clone(),
        email: Some(email),
        first_name: None,
        last_name: None,
        email_verified: false,
        enabled: None,
        attributes: vec![(KERBEROS_PRINCIPAL.to_owned(), principal)],
    };
    let mut writes =
        crate::admin::users::ldap_import_writes(realm, &id, &provider.id, &imported).await?;
    if provider.update_profile_first_login {
        for action in ["UPDATE_PROFILE"] {
            writes.push(crate::store::Write::Insert {
                table: "user_required_action",
                values: vec![("user_id", json!(id)), ("required_action", json!(action))],
            });
        }
    }
    backend.execute(&writes).await?;
    crate::users::by_id_in(&realm.id, &id).await
}

/// `UserStorageManager.getUserByCredential` for a Kerberos credential: each provider by priority (the `kerberos`
/// components and the `ldap` ones with Kerberos authentication allowed) validates the token until one finds the user.
pub async fn authenticate(realm: &Realm, token: &[u8]) -> Result<Outcome, String> {
    enum Source {
        Kerberos(KerberosProvider),
        Ldap(crate::ldap::KerberosSettings),
    }
    let mut sources: Vec<(i64, Source)> = enabled_kerberos(realm)
        .await?
        .into_iter()
        .map(|p| (p.priority, Source::Kerberos(p)))
        .collect();
    sources.extend(
        crate::ldap::providers(realm)
            .iter()
            .filter_map(crate::ldap::Provider::kerberos_settings)
            .map(|k| (k.priority, Source::Ldap(k))),
    );
    sources.sort_by_key(|(priority, _)| *priority);
    for (_, source) in &sources {
        let (key_tab, server) = match source {
            Source::Kerberos(p) => (p.key_tab.as_deref(), p.server_principal.as_deref()),
            Source::Ldap(k) => (k.key_tab.as_deref(), k.server_principal.as_deref()),
        };
        let accepted = spnego(key_tab, server, token);
        let Some(accepted) = accepted else {
            continue;
        };
        let Some((prefix, krb_realm)) = normalise(&accepted.principal) else {
            continue;
        };
        let user = match source {
            Source::Kerberos(p) => find_or_create(realm, p, &prefix, &krb_realm).await?,
            Source::Ldap(k) => {
                let principal = format!("{prefix}@{krb_realm}");
                let Some(provider) = crate::ldap::providers(realm)
                    .into_iter()
                    .find(|p| p.component_id() == k.id)
                else {
                    continue;
                };
                match provider
                    .kerberos_user(&prefix, &principal)
                    .await
                    .map_err(|e| match e {
                        crate::users::UserError::Failed(m) => m,
                        crate::users::UserError::Duplicate(d) => d.to_string(),
                    })? {
                    Some(crate::ldap::Found::Local(id)) => {
                        crate::users::by_id_in(&realm.id, &id).await?
                    }
                    Some(crate::ldap::Found::Federated(user)) => Some(*user),
                    None => None,
                }
            }
        };
        if let Some(user) = user {
            return Ok(Outcome::Authenticated {
                user,
                delegated: accepted.delegated,
            });
        }
    }
    Ok(Outcome::Fallback)
}

/// `SpnegoAuthenticator.authenticate` for an `Authorization` header value: a `Negotiate` header with exactly one
/// token goes to [`authenticate`]; any other scheme or a malformed header is `attempted` (a [`Outcome::Fallback`]).
pub async fn authenticate_header(realm: &Realm, header: &str) -> Result<Outcome, String> {
    use base64::Engine as _;
    let mut parts = header.split(' ');
    if !parts
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("Negotiate"))
    {
        return Ok(Outcome::Fallback);
    }
    let (Some(token), None) = (parts.next(), parts.next()) else {
        return Ok(Outcome::Fallback);
    };
    // `Base64.getMimeDecoder()` ignores what is not in the alphabet.
    let clean: String = token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'))
        .collect();
    let Ok(bytes) =
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(clean.trim_end_matches('='))
    else {
        return Ok(Outcome::Fallback);
    };
    authenticate(realm, &bytes).await
}
