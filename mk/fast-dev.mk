# Opt-in faster local builds: stable 1.98 as the reference, with rustc's parallel front end switched on
# (`-Zthreads=N`, a nightly-only flag that the stable compiler accepts under RUSTC_BOOTSTRAP=1, so there is no second
# toolchain to install). Nothing here is read by CI, the Dockerfile or `make image`, and a plain `cargo build` is
# unchanged. Use `make fast-build`, `make fast-test-build` or `make fast-check`; `FAST_THREADS=<n>` sets the thread
# count and FAST_TARGET_DIR the build dir (separate from the default one: the flag changes every unit's hash).
# To remove: delete this file and the "Faster local builds" paragraph of CONTRIBUTING.md.
FAST_THREADS ?= 4
FAST_TARGET_DIR ?= target/fast-dev
FAST_ENV = RUSTC_BOOTSTRAP=1 RUSTFLAGS='$(strip $(RUSTFLAGS) -Zthreads=$(FAST_THREADS))' CARGO_TARGET_DIR='$(FAST_TARGET_DIR)'

.PHONY: fast-build fast-test-build fast-check
fast-build: ## cargo build with the parallel front end (FAST_THREADS, default 4); not for CI or images
	$(FAST_ENV) cargo build $(CARGO_ARGS)

fast-test-build: ## cargo test --no-run with the parallel front end
	$(FAST_ENV) cargo test --no-run $(CARGO_ARGS)

fast-check: ## cargo check with the parallel front end
	$(FAST_ENV) cargo check $(CARGO_ARGS)
