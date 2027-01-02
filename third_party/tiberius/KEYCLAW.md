tiberius 0.13.0 (MIT/Apache-2.0), the crate as published on crates.io, unmodified except in `Cargo.toml`:

- the `tokio-rustls` dependency is `default-features = false, features = ["ring", "tls12"]`. Upstream leaves its default
  features on, which pull rustls' `aws-lc-rs` provider and so `aws-lc-sys` (cmake and C, and the multi-arch cross build)
  into the build. keyclaw installs ring as the process default (`src/storage/mssql/connect.rs`), as for the other TLS
  clients, so aws-lc was never used. `logging` (the other default) is not needed.

Wired in by `[patch.crates-io]` in the root `Cargo.toml`, as `mysql_async` is. Drop the patch when upstream stops
enabling the aws-lc default.
- `src/client/tls_stream/rustls_tls_stream.rs`: the fallback provider (used only when the process has installed no default)
  and the two tests that build one are `rustls::crypto::ring` instead of `rustls::crypto::aws_lc_rs`, which is not
  compiled without the feature (the import no longer resolves). The import and three `default_provider` calls (the fallback and two tests); the comments and the name of one test still say aws-lc-rs.
- `Config::verify_as_jdbc` / `ChainCheck` (`src/client/config.rs`, `JdbcNameVerifier` in `rustls_tls_stream.rs`): the name is
  matched as mssql-jdbc matches it, and the caller's check of the chain is asked before webpki, which does not ask whether a
  root certificate may issue (keyclaw: `src/trust_anchors.rs`).
- `Config::tls_version` (`src/client/config.rs`, `rustls_tls_stream.rs`): the one TLS version `sslProtocol` names.
