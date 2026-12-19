falcon-rust 0.3.1 (MIT), the crate as published on crates.io, with these changes:

- `src/fastrng.rs` (new) and `src/falcon.rs` (`SecretKey::gen_b0`): key generation draws from an in-crate ChaCha12
  generator (`FastRng`, same seed expansion as rand's `StdRng`) instead of `rand::rngs::StdRng`. rand's instance is the
  one every other rand user in the graph links, built at opt-level 0 in debug builds, so the dev profile override for
  this crate did not reach it; Falcon-1024 keygen took 0.7-14 s there. Release behaviour is unchanged in kind.
- `Cargo.toml`: the `[[example]]` table, the dev-dependencies and the test profile tables are dropped (`examples/`,
  `vectors/`, `proptest-regressions/` and `Cargo.lock` are not vendored). The `#[cfg(test)]` modules in `src/` need
  those dev-dependencies and are not built here.
