//! The process-level rustls `CryptoProvider`.
//!
//! rustls picks a process default from its crate features only while exactly one of `ring` and `aws-lc-rs` is
//! enabled. At 1fbc0606 tiberius's default `tokio-rustls` features enabled `aws-lc-rs` beside the tree's `ring`, and
//! every rustls user without an explicit provider (LDAPS through ldap3, mysql_async's TLS) panicked at
//! `rustls-0.23.45/src/crypto/mod.rs:249`. The start-up init installs ring explicitly, so the process default no
//! longer depends on which features some dependency turns on.
//!
//! One test function: the process default is process-global state, and the steps must run in order.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

#[test]
fn start_up_installs_ring_as_the_process_crypto_provider() {
    // Nothing in a fresh process has installed a provider yet.
    assert!(
        CryptoProvider::get_default().is_none(),
        "a provider was installed before the start-up init ran"
    );

    keyclaw::install_crypto_provider();
    // Idempotent: a second call (another entry point, a test harness) neither panics nor replaces the first.
    let first = CryptoProvider::get_default()
        .cloned()
        .expect("no process-level CryptoProvider after the init");
    keyclaw::install_crypto_provider();
    let second = CryptoProvider::get_default()
        .cloned()
        .expect("the process-level CryptoProvider went away");
    assert!(
        Arc::ptr_eq(&first, &second),
        "the second init replaced the installed provider"
    );

    // It is ring's provider: the same cipher suites and key-exchange groups in the same order.
    let ring = keyclaw::ring_provider();
    let suites = |p: &CryptoProvider| {
        p.cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect::<Vec<_>>()
    };
    let groups = |p: &CryptoProvider| p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>();
    assert_eq!(suites(&first), suites(&ring));
    assert_eq!(groups(&first), groups(&ring));

    // A TLS client built the way the dependencies without an explicit provider build theirs (mysql_async's
    // `ClientConfig::builder()`, ldap3's LDAPS connector) uses the installed provider.
    // rustls 0.23.48 deprecated `builder()` in favour of `builder_with_provider`; the dependencies still call it.
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    assert!(
        Arc::ptr_eq(config.crypto_provider(), &first),
        "a default-built TLS client does not use the installed provider"
    );
}
