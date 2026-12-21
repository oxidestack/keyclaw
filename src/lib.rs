/// Installs ring as the process-level rustls `CryptoProvider`. The binary calls it first thing in
/// `main`, before anything opens a TLS connection; it is idempotent, so any other entry point may call it too.
///
/// rustls picks a process default from its crate features only while exactly one of `ring` and `aws-lc-rs` is
/// enabled; a dependency turning on `aws-lc-rs` (tiberius's default `tokio-rustls` features did, at 1fbc0606) made
/// every rustls user without an explicit provider (ldap3's LDAPS, mysql_async's TLS) panic. Installing explicitly
/// keeps the process default independent of the dependency graph's features.
pub fn install_crypto_provider() {
    // Err means a provider is already installed (an earlier call): nothing to do.
    let _ = ring_provider().install_default();
}

/// The rustls provider every TLS endpoint of keyclaw is built on: ring with its default cipher suites and key
/// exchange groups (TLS 1.3 AES-256-GCM, AES-128-GCM and ChaCha20-Poly1305; the ECDHE TLS 1.2 suites; X25519, P-256
/// and P-384).
///
/// rustls deprecated `ring::default_provider` at 0.23.48 only because ring has no post-quantum key exchange. That is
/// the reason to stay: Keycloak 26.5.3's JSSE (JDK 21) negotiates no post-quantum group either (probed on 2026-12-21
/// with a TLS 1.3 handshake), so aws-lc-rs's default `X25519MLKEM768` would be an answer the oracle never gives, and aws-lc-sys
/// is the C build the tree keeps out. The one `allow` here is the only place the deprecated function is named.
///
/// The key exchange groups are listed X25519, P-256, P-384, the order rustls 0.23.46 shipped (0.23.49 moved P-384
/// to the front). On the client side that order is what a ClientHello offers and sends its first key share for, and
/// the JDK's JSSE (the oracle's own outgoing connections) leads with X25519. The server side does not read the order:
/// since 0.23.48 it picks by rustls's own group rank (P-384, then X25519, then P-256) where the oracle answers the
/// client's first group; `docs/divergences.md` carries that row.
#[allow(deprecated)]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::ring::kx_group;
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    provider
}

pub mod account;
pub mod action_token;
pub mod admin;
pub mod authz;
pub mod authz_protection;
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
pub mod ldap;
pub mod logging;
pub mod main_plane;
pub mod management;
pub mod mappersync;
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
pub mod storage;
pub mod store;
pub mod telemetry_logs;
pub mod theme;
pub mod tls;
pub mod tracing_provider;
pub mod user_profile;
pub mod user_storage_sync;
pub mod users;
pub mod validation;
pub mod welcome;
pub mod workflows;
