oracledb 26.0.0-beta.6 (UPL-1.0 OR Apache-2.0, used under Apache-2.0), the crate as published on crates.io, with these changes

- `Cargo.toml`: `rustls` is `default-features = false, features = ["ring", "std", "tls12"]` (the default feature set builds
  `aws-lc-sys`); `webpki-roots` (CDLA-Permissive-2.0, off the CNCF allowlist) is replaced by `rustls-native-certs`; the
  `[[bin]]`, `[[example]]`, `[[test]]` tables and the dev-dependencies are dropped (their files are not vendored: `src/bin`,
  `examples/`, `tests/`).
- `src/transport.rs`: the fallback provider is `rustls::crypto::ring::default_provider()`, and the trust roots are the system's
  (`rustls_native_certs::load_native_certs()`) instead of `webpki_roots::TLS_SERVER_ROOTS`. keyclaw installs ring as the
  process default (`src/storage/oracle/connect.rs`).
- `src/transport.rs` (user decision 2026-11-22): the server certificate is checked by `OjdbcServerVerifier`, which
  wraps rustls' `WebPkiServerVerifier` (chain, validity, signatures) and, as ojdbc17 does, (a) accepts a name mismatch
  (`NotValidForName`: ojdbc never compares the certificate's names with the host) and (b) accepts a trusted certificate that is
  itself a trust anchor (self-signed `CA:TRUE`, webpki's `CaUsedAsEndEntity`), checking only its validity period. Chain trust is
  still enforced; the handshake signatures still go through webpki. `Cargo.toml`: `x509-cert` (Apache-2.0 OR MIT) reads that
  certificate's subject, key and validity.

- `Config::set_server_chain_check` / `ChainCheck` (`src/config/base.rs`, `src/transport.rs`): the caller's check of the
  server's chain, asked before webpki, which does not ask whether a root certificate may issue (keyclaw:
  `src/trust_anchors.rs`).

Wired in by `[patch.crates-io]` in the root `Cargo.toml`. Re-sync when a stable `oracledb` is published.

## Descriptor `SSL_SERVER_CERT_DN` check

`SSL_SERVER_CERT_DN` of a connect descriptor's `SECURITY` section (unless `SSL_SERVER_DN_MATCH` is off) is compared with the
server certificate's subject once the TLS handshake completes (`ServerDnCheck` in `src/transport.rs`; the handshake is driven
eagerly only when the check is configured); a different name fails with `ErrorKind::ServerDnMismatch` (`ORA-17954`, text as
ojdbc17's). `Description::expected_server_dn` supplies the DN; `Client::connect_phase_one` hands it to `Transport::connect`.
