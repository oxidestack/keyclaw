//! `X509ClientCertificateAuthenticator` (`auth-x509-client-username-form`), the browser flow's client certificate
//! login: `authenticate` reads the request's TLS client certificate (`DefaultClientCertificateLookup`), validates it
//! (the same [`run_validation`] as the direct grant's), maps it to a user and either shows the identity confirmation
//! page (`forceChallenge(createX509ConfirmPage)`) or goes on to the next execution (`context.attempted()`) with the
//! error messages the failed attempt put on the login form (`createErrorResponse` sets them on the session's
//! `LoginFormsProvider`, which the next form renders).
//!
//! A configuration with the confirmation page disallowed is `context.success(CLIENT_CERT)` at once
//! ([`Decision::Confirm`]'s `confirm`).

use super::{
    CATEGORY, Cert, MAPPING_SOURCE_SELECTION, SOURCES, Validation, attack_detection, details, dn,
    federated_disabled, find, identity, log, run_validation,
};
use crate::oidc::event::EventBuilder;
use crate::realm::Realm;
use crate::realm::model::Execution;
use crate::users::User;

/// `AbstractX509ClientCertificateAuthenticator.CONFIRMATION_PAGE_DISALLOWED`.
const CONFIRMATION_PAGE_DISALLOWED: &str = "x509-cert-auth.confirmation-page-disallowed";

/// How `authenticate` ended.
pub(crate) enum Decision {
    /// `context.attempted()`: the walk goes on to the next execution; `errors` are the messages the next form shows
    /// (`FormMessage`s: the error, then its parameters split at line breaks).
    Attempted {
        errors: Vec<String>,
        /// `createInfoResponse`: the info message the next form shows (a certificate with no configuration).
        info: Option<String>,
    },
    /// `context.forceChallenge(createSuccessResponse(...))`: the confirmation page for `user`; `subject_dn` is the
    /// certificate's `getSubjectDN().toString()`. Without `confirm` (`confirmationPageDisallowed`) the user is
    /// logged in at once, `context.success(CLIENT_CERT)`.
    Confirm {
        user: User,
        subject_dn: String,
        confirm: bool,
    },
}

fn attempted(errors: &[&str]) -> Decision {
    Decision::Attempted {
        errors: errors.iter().map(|s| (*s).to_owned()).collect(),
        info: None,
    }
}

/// The messages of `createErrorResponse(context, subjectDN, errorMessage, errorParameters)`: the message, then every
/// parameter split at line breaks.
fn failed(message: &str, parameters: &[&str]) -> Decision {
    let mut errors = vec![message.to_owned()];
    for parameter in parameters {
        errors.extend(parameter.split('\n').map(str::to_owned));
    }
    Decision::Attempted { errors, info: None }
}

/// The request's client certificate as `getSubjectDN().toString()` shows its subject.
pub(crate) fn subject_dn() -> Option<String> {
    let chain = crate::tls::client_certificates();
    let cert = Cert::parse(chain.first()?)?;
    Some(dn::display(&cert.subject))
}

/// `recordX509CertificateAuditDataViaContextEvent` of the request's client certificate.
pub(crate) fn record_details(event: &mut EventBuilder) {
    let chain = crate::tls::client_certificates();
    let Some(cert) = chain.first().and_then(|der| Cert::parse(der)) else {
        return;
    };
    event
        .detail("x509_cert_serial_number", Some(&cert.serial(false)))
        .detail(
            "x509_cert_subject_distinguished_name",
            Some(&dn::display(&cert.subject)),
        )
        .detail(
            "x509_cert_issuer_distinguished_name",
            Some(&dn::display(&cert.issuer)),
        );
}

/// `X509ClientCertificateAuthenticator.authenticate` for the request's client certificate.
pub(crate) async fn authenticate(
    realm: &Realm,
    execution: &Execution,
    event: &mut EventBuilder,
    attempted_username: &mut Option<String>,
) -> Result<Decision, String> {
    let chain = crate::tls::client_certificates();
    let Some(first) = chain.first() else {
        // No client certificate: fall through to the rest of the flow.
        return Ok(attempted(&[]));
    };
    let Some(cert) = Cert::parse(first) else {
        return Ok(attempted(&[]));
    };
    // `saveX509CertificateAuditDataToAuthSession` / `recordX509CertificateAuditDataViaContextEvent`.
    event
        .detail("x509_cert_serial_number", Some(&cert.serial(false)))
        .detail(
            "x509_cert_subject_distinguished_name",
            Some(&dn::display(&cert.subject)),
        )
        .detail(
            "x509_cert_issuer_distinguished_name",
            Some(&dn::display(&cert.issuer)),
        );
    let configs = crate::oidc::browser::execution_configs(realm).await?;
    let Some(config) = configs.get(&execution.id) else {
        log(
            crate::logging::Level::Warn,
            CATEGORY,
            "[authenticate] x509 Client Certificate Authentication configuration is not available.",
        );
        return Ok(Decision::Attempted {
            errors: Vec::new(),
            info: Some("X509 client authentication has not been configured yet".into()),
        });
    };
    let confirm = !config
        .get(CONFIRMATION_PAGE_DISALLOWED)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    match run_validation(config, &chain, &cert)? {
        Validation::Passed => {}
        Validation::Failed(message) => {
            log(crate::logging::Level::Error, CATEGORY, &message);
            return Ok(failed(
                "Certificate validation's failed.",
                &["Certificate revoked or incorrect."],
            ));
        }
        Validation::Unsupported => {
            return Err(
                "the browser x509 authenticator's revocation source is not supported".into(),
            );
        }
    }
    let selection = config
        .get(MAPPING_SOURCE_SELECTION)
        .map_or("Match SubjectDN using regular expression", String::as_str);
    let Some(source) = SOURCES
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(selection))
        .map(|(_, s)| *s)
    else {
        return Ok(attempted(&[]));
    };
    let identity = match identity(config, source, &cert) {
        Ok(identity) => identity,
        Err(None) => {
            return Err("the browser x509 authenticator's mapping source is not supported".into());
        }
        Err(Some(_)) => return Ok(attempted(&[])),
    };
    let Some(identity) = identity else {
        event.error("invalid_user_credentials");
        log(
            crate::logging::Level::Warn,
            CATEGORY,
            "[authenticate] Unable to extract user identity from certificate.",
        );
        return Ok(failed(
            "Unable to extract user identity from specified certificate",
            &[],
        ));
    };
    event.detail(details::USERNAME, Some(&identity));
    *attempted_username = Some(identity.clone());
    let found = match find(realm, config, &identity).await? {
        Ok(found) => found,
        Err(message) => {
            log(
                crate::logging::Level::Error,
                "org.keycloak.services",
                "KC-SERVICES0024: ",
            );
            return Ok(failed(
                "X509 certificate authentication's failed.",
                &[&message],
            ));
        }
    };
    let Some(mut found) = found else {
        event.error("user_not_found");
        return Ok(failed(
            "X509 certificate authentication's failed.",
            &["Invalid user"],
        ));
    };
    if federated_disabled(realm, &found).await? {
        found.enabled = false;
    }
    if let Some(error) = attack_detection::disabled_error(realm, &found) {
        event.user(Some(&found.id));
        event.error(error);
        return Ok(failed(
            "X509 certificate authentication's failed.",
            &["Invalid user"],
        ));
    }
    if !found.enabled {
        event.user(Some(&found.id));
        event.error("user_disabled");
        return Ok(failed(
            "X509 certificate authentication's failed.",
            &["User is disabled"],
        ));
    }
    Ok(Decision::Confirm {
        user: found,
        subject_dn: dn::display(&cert.subject),
        confirm,
    })
}
