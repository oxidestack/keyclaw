#![recursion_limit = "512"]
// A database connection is made by its vendor's one opener only (clippy.toml).
#![deny(clippy::disallowed_methods)]
/// Installs ring as the process-level rustls `CryptoProvider`. The binary calls it first thing in
/// `main`, before anything opens a TLS connection; it is idempotent, so any other entry point may call it too.
///
/// rustls picks a process default from its crate features only while exactly one of `ring` and `aws-lc-rs` is
/// enabled; a dependency turning on `aws-lc-rs` (tiberius's default `tokio-rustls` features did, at 1fbc0606) made
/// every rustls user without an explicit provider (ldap3's LDAPS, mysql_async's TLS) panic. Installing explicitly
/// keeps the process default independent of the dependency graph's features.
pub fn install_crypto_provider() {
    // Err means a provider is already installed (an earlier call): nothing to do.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub mod account;
pub mod action_token;
pub mod admin;
pub mod authz;
pub mod authz_protection;
pub mod caches;
pub mod cli;
pub mod clock;
pub mod commands;
pub mod config;
pub mod credential;
pub mod crypto;
pub mod email;
pub mod exportimport;
pub mod hostname;
pub mod http1;
pub mod java;
pub mod json;
pub mod kerberos;
pub mod lb_check;
pub mod ldap;
pub mod lightweight;
pub mod logging;
pub mod main_plane;
pub mod management;
pub mod mappersync;
pub mod marshalling;
pub mod metrics;
pub mod oid4vc;
pub mod oidc;
pub mod outgoing;
pub mod providers;
pub mod realm;
pub mod saml;
pub mod scheduled;
pub mod scripts;
pub mod server;
pub mod show_config;
pub mod stack;
pub mod storage;
pub mod store;
pub mod telemetry_logs;
pub mod theme;
pub mod tls;
pub mod tracing_provider;
pub(crate) mod trust_anchors;
pub mod user_profile;
pub mod user_storage_sync;
pub mod users;
pub mod validation;
pub mod welcome;
pub mod workflows;
pub mod x509_lookup;
pub(crate) mod x509_v1;
