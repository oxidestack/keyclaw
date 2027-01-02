mysql_async 0.37.1 (MIT OR Apache-2.0), unmodified except:

- built on mysql_common 0.38.2 (curve25519-dalek 5): its authentication is ported from the removed `AuthPlugin::gen_data` /
  `read_add_data` to `auth::plugins::AuthProc` (`plugin_response`, `PluginContext`, `continue_parsec_auth` in
  `src/conn/mod.rs`; `src/conn/routines/change_user.rs`), and `crypto::encrypt` returns a `Result`. Native, caching_sha2,
  old, clear and ed25519 answers are the plugins' first `run`; parsec runs the scramble step, then the ext-salt step.

- the `webpki-roots` dependency and the built-in root store it fed are removed (`src/io/tls/rustls_io.rs`,
  `Cargo.toml`): its data is CDLA-Permissive-2.0, which is not on the CNCF third-party licence allowlist (`deny.toml`).
  Roots come from `SslOpts::with_root_certs` only (keyclaw passes the system's, `src/storage/mysql/connect.rs`).
- `PathOrBuf` is exported (`src/lib.rs`), the type `SslOpts::with_root_certs` takes.
- tests, benches and dev-dependencies are dropped.

Wired in by `[patch.crates-io]` in the root `Cargo.toml`. Drop the patch when upstream makes the roots optional.
- `build_tls_connector` builds the WebPKI verifier only when certificates are checked (an empty root store cannot
  build one); signatures are verified with ring's algorithms directly.
- `SslOpts::with_untrusted_leaf` / `UntrustedLeaf` (`src/opts/mod.rs`, `src/io/tls/rustls_io.rs`): the
  server's end-entity certificate is left in the sink when its verification fails, and a chain that does not
  validate is let through (an expired certificate and a host name that does not match a valid chain still fail);
  the skip of the host name check (`with_danger_skip_domain_validation`) matches the rustls error, not its text
  (rustls 0.23 no longer prints `NotValidForName`, so the skip never applied); `Conn::greeting_nonce` and `Conn::handshake_ok_info`
  (`src/conn/mod.rs`) give the greeting's scramble and the info of the OK packet that ended the handshake. MariaDB
  Connector/J accepts such a certificate by the fingerprint the server sends there.
- `SslOpts::with_leaf_sink` (every verified server's end-entity certificate goes to the sink, nothing is let
  through; MySQL's refusal texts name its dates and names), `SslOpts::with_cert_policy` / `CertPolicy` / `Validity`
  (`src/opts/mod.rs`, `src/io/tls/rustls_io.rs`): the caller's validity check, asked even when invalid certificates are
  accepted (Connector/J's `REQUIRED`/`PREFERRED` still check the dates), and a host-name fallback asked when rustls says
  the name does not match (a certificate without alternative names is matched by its common name). An expired
  certificate is no longer excluded from the let-through of `with_untrusted_leaf` (MariaDB's PKIX wraps the expiry, so
  the fingerprint decides). `continue_parsec_auth` (`src/conn/mod.rs`) refuses an ext-salt that is not `'P'` and at
  most 3 iterations, read from the raw packet, as MariaDB Connector/J 3.5.6 does (`DriverError::InvalidParsecSalt`), and
  returns `UnknownAuthPlugin` instead of panicking when the parsec client is not built in. The `client_ed25519` feature is
  enabled by the root `Cargo.toml` (MariaDB `ed25519` logins).
- `perform_auth_switch` (`src/conn/mod.rs`) gives the `ed25519` and `parsec` plugins the switch request's
  data whole (`raw_plugin_data`). mysql_common's `AuthSwitchRequest::plugin_data` drops a trailing 0x00 (the
  terminator of mysql_native_password's scramble), but MariaDB's nonce for those plugins is 32 random bytes with no
  terminator: one login in 256 signed 31 bytes and the server answered `Access denied`.
- `CertPolicy::with_chain_check` / `ChainCheck` (`src/opts/mod.rs`, `src/io/tls/rustls_io.rs`): the caller's check of the
  server's chain, asked before webpki, which does not ask whether a root certificate may issue (keyclaw:
  `src/trust_anchors.rs`).
- While the sink of `with_untrusted_leaf` holds a certificate (`Conn::server_unproven`, `src/conn/mod.rs`), the login answers
  only the plugins by which the server proves it, as MariaDB Connector/J does: the first answer is
  `mysql_native_password`'s whatever the greeting names, and a switch to a plugin other than native, ed25519 and parsec,
  or with an empty password, ends with `DriverError::ServerNotProven` before anything is sent. The sink is filled only
  for a certificate that was let through.
- `CertPolicy::with_login_proof` (`Conn::check_login_proof`, called by `Conn::new` right after the login): asked whether the
  login proved the certificate in that sink, before the first query; if not, `DriverError::CertificateNotProven`. keyclaw's
  `connect.rs` compares the fingerprint there.
- `CertPolicy::with_trusted_itself`: a server certificate that is itself a trusted one needs no chain; its host name is
  checked in the handshake.
- `OptsBuilder::sha256_password`, `server_public_key`, `public_key_retrieval` (`Conn::send_password`): a password that has to
  be sent itself goes over TLS, or encrypted with the given RSA key; the server is asked for its key only when that is allowed
  (`DriverError::PublicKeyRetrievalDisabled` otherwise, both drivers' default). The `sha256_password` plugin is spoken
  when enabled.
- A switch to a plugin that is not spoken sends nothing (an empty packet before).
- `SslOpts::with_protocol_versions`, `SslOpts::with_cipher_suites` (`src/opts/mod.rs`, `src/io/tls/rustls_io.rs`): the TLS
  versions and the cipher suites the URL allows.
- A second switch request ends the login with `DriverError::UnexpectedPacket`, whatever plugin the first one named
  (`perform_auth_switch`).
