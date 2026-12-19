#!/usr/bin/env bash
# Links the job's Rust builds with the toolchain's own rust-lld instead of the image's GNU ld.
#
#   bash ci/lld.sh      in a job (the rust image, or a runner with a rustup toolchain), after the checkout and before the
#                       first cargo command
#
# Why: GNU ld linking keyclaw's bin was OOM-killed ("ld terminated with signal 9") in `test` and `postgres` at the same
# second, the jobs sharing a 16 GiB CI VM with every other job. Measured on the CI image with `test`'s first step: a link's peak RSS is close either way (keyclaw's
# bin 1.7 GiB with GNU ld, 1.6 with rust-lld), but rust-lld's is mostly mmapped input files, which the kernel can
# reclaim, where GNU ld's is anonymous memory: the job's unreclaimable peak while its 40 test binaries link four at a
# time fell from 6.1 GiB to 1.1 GiB, and the link time from 135 s to 25 s. rust-lld ships with every rustup toolchain
# (lib/rustlib/<host>/bin/gcc-ld/ld.lld, the wrapper rustc itself uses where lld is the default), so nothing is
# installed. Stable rustc cannot ask for its own lld
# (`-C linker-features=+lld` is unstable), so the C driver is pointed at it: `-B<gcc-ld>` puts that ld.lld first on
# cc's search path and `-fuse-ld=lld` picks it.
#
# The flags go into $CARGO_HOME/config.toml, for every Linux GNU target (cargo's `[target.<cfg>]` rustflags), so every
# cargo command of the job takes them with no change to its command line. A RUSTFLAGS variable would override them, so
# this refuses to run under one. CARGO_HOME defaults to ~/.cargo, as cargo's own does.
set -euo pipefail

CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}
[[ -z ${RUSTFLAGS:-} ]] || { echo "RUSTFLAGS is set ('$RUSTFLAGS'): cargo would ignore $CARGO_HOME/config.toml's rustflags" >&2; exit 2; }
host=$(rustc -vV | sed -n 's/^host: //p')
gccld=$(rustc --print sysroot)/lib/rustlib/$host/bin/gcc-ld
[[ -x $gccld/ld.lld ]] || { echo "no rust-lld in this toolchain: $gccld/ld.lld" >&2; exit 2; }
mkdir -p "$CARGO_HOME"
cat > "$CARGO_HOME/config.toml" << EOF
# Written by ci/lld.sh: link with the toolchain's rust-lld.
[target.'cfg(all(target_os = "linux", target_env = "gnu"))']
rustflags = ["-C", "link-arg=-fuse-ld=lld", "-C", "link-arg=-B$gccld"]
EOF
echo "linking with rust-lld ($gccld/ld.lld), via $CARGO_HOME/config.toml"
