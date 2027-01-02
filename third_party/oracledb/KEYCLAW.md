oracledb 26.0.0-beta.6 (UPL-1.0 OR Apache-2.0, used under Apache-2.0), the crate as published on crates.io, with these changes

- `Cargo.toml`: `rustls` is `default-features = false, features = ["ring", "std", "tls12"]` (the default feature set builds
  `aws-lc-sys`); `webpki-roots` (CDLA-Permissive-2.0, off the CNCF allowlist) is replaced by `rustls-native-certs`; the
  `[[bin]]`, `[[example]]`, `[[test]]` tables and the dev-dependencies are dropped (their files are not vendored: `src/bin`,
  `examples/`, `tests/`).
- `src/transport.rs`: the fallback provider is `rustls::crypto::ring::default_provider()`, and the trust roots are the system's
  (`rustls_native_certs::load_native_certs()`) instead of `webpki_roots::TLS_SERVER_ROOTS`. keyclaw installs ring as the
  process default (`src/storage/oracle/connect.rs`).
- `src/transport.rs` (user decision 2026-11-22): the server certificate is checked by `OjdbcServerVerifier`, which
  wraps rustls' `WebPkiServerVerifier` (chain, validity, signatures) and, as ojdbc17 does, (a) leaves the names to
  `ServerNameCheck` (below) and (b) accepts a trusted certificate that is
  itself a trust anchor (self-signed `CA:TRUE`, webpki's `CaUsedAsEndEntity`), checking only its validity period. Chain trust is
  still enforced; the handshake signatures still go through webpki. `Cargo.toml`: `x509-cert` (Apache-2.0 OR MIT) reads that
  certificate's subject, key and validity.

- `Config::set_server_chain_check` / `ChainCheck` (`src/config/base.rs`, `src/transport.rs`): the caller's check of the
  server's chain, asked before webpki, which does not ask whether a root certificate may issue (keyclaw:
  `src/trust_anchors.rs`). Without one TLS is not started (`ErrorKind::ServerChainUnchecked`).
- `Config::addresses` / `ServerAddress`, `Config::descriptor_names_a_wallet` (`src/config/base.rs`): what the connect string
  was read as, so that keyclaw asks the parser the connection is made by. `connect_options.rs` also reads an `ADDRESS_LIST`
  within another and `MY_WALLET_DIRECTORY`.

Wired in by `[patch.crates-io]` in the root `Cargo.toml`. Re-sync when a stable `oracledb` is published.

## Server name check

`ServerNameCheck` (`src/transport.rs`) is ojdbc17's `DNVerifier`, made once the TLS handshake completes and before the
first packet: the certificate's subject equals the configured distinguished name (`ErrorKind::ServerDnMismatch`, ORA-17954),
or an alternative name or the first common name matches the host connected to or the configured one
(`ErrorKind::ServerNameMismatch`, ORA-17965). With `SSL_ALLOW_WEAK_DN_MATCH` the service name matches too (ORA-17966), and the
check waits for the listener's `ACCEPT`, before the login (`Transport::check_names`). `Description::server_name_check` joins
the descriptor's SECURITY section with `Config::set_server_names` (`ServerNames`); without either the host is checked.

`Client::connect_phase_one` refuses a redirect from a TCPS address to another protocol, with a SECURITY section or that
does not parse (`ErrorKind::RedirectRefused`, ORA-17962 to 17964). A wallet without a private key replaces the system's roots.
