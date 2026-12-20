# keyclaw

<!-- languages:begin -->
**English** · [Русский](README.ru.md) · [中文](README.zh-CN.md) · [Español](README.es.md)
<!-- languages:end -->

[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![CI](https://github.com/oxidestack/keyclaw/actions/workflows/ci.yml/badge.svg)](https://github.com/oxidestack/keyclaw/actions/workflows/ci.yml)

A reimplementation of [Keycloak](https://www.keycloak.org)™ 26.5.3 in Rust. The goal is a drop-in: the same HTTP
wire behaviour, the same PostgreSQL schema and stored formats, the same container image layout, command line and
configuration, so that clients, existing databases and deployments work with keyclaw unchanged, with one native
binary instead of a JVM.

**Status: unfinished.** This is a work in progress, published as it is so that development continues in the open.
Do not put it in front of real users or real data yet. Large areas of Keycloak are ported and checked against the
real server, others are partial or missing. [`docs/divergences.md`](docs/divergences.md) lists the known differences
from Keycloak 26.5.3; a row there is work to do, never an accepted difference.

What exists today, counted from this tree:

- more than 1,100 oracle scenarios (`tests/scenarios/`) and about 170 process scenarios (`tests/process/`), each
  recorded from the real Keycloak 26.5.3 image and replayed against keyclaw;
- database suites for PostgreSQL, MySQL, SQL Server, Oracle and the embedded H2 file store, which compare the
  schema and stored rows with the ones Keycloak writes;
- drivers that run Keycloak's own test suites and a third-party client's suite against both images
  (`upstream-tests/`, `consumer-tests/`);
- a container image built from this tree, checked against Keycloak's image (`make image`).

How far the upstream suites pass is not stated here: it is measured by running them, and the numbers change with
every commit.

## How it is tested

Keycloak 26.5.3 itself, the `quay.io/keycloak/keycloak:26.5.3` image, is the reference (the *oracle*): when it, the
upstream documentation and this repository disagree, the oracle is right. Every change in behaviour starts by asking
the oracle what it does.

1. **Oracle scenarios** (`tests/scenarios/<name>.json` with `<name>.golden.json`): a sequence of requests replayed
   against a server started with the scenario's options. The goldens are recorded from the oracle image; answers are
   compared with exact header names, casing and order.
2. **Process scenarios** (`tests/process/`): `kc.sh` invocations, with exit codes and error semantics.
3. **Upstream suites**: Keycloak's own test suites, run unmodified against the oracle and against keyclaw, with the
   per-test results diffed (`upstream-tests/`).
4. **Consumer suites**: the test suites of third-party clients, run on both images (`consumer-tests/`).

## Quick start

Clone with the submodules: `upstream/keycloak` is Keycloak's source at tag `26.5.3` (read-only reference), and
`crates/` holds the ported Java libraries.

```sh
git clone --recursive https://github.com/oxidestack/keyclaw.git
cd keyclaw
```

In a clone made without `--recursive`, run `git submodule update --init` once.

You need: a current stable Rust toolchain (the CI uses 1.98) and `git`.

```sh
cargo build --release     # the server; the Rust edition is 2024
cargo test                # unit tests and the oracle scenarios replayed against keyclaw
```

`cargo test` replays the recorded goldens and needs no Keycloak container, but some scenarios start helper containers
(a directory server, a database) and need Docker; `KEYCLOAK_RS_NO_DOCKER=1` skips those and names them.
One scenario, by a substring of its name:

```sh
KEYCLOAK_RS_SCENARIO=health cargo test --test oracle
```

Writing the actual answers to a directory for diffing against the goldens: add `KEYCLOAK_RS_DUMP=<dir>`.

With Docker:

```sh
make image                # the drop-in image, tagged keycloak-rs:26.5.3
make oracle               # a Keycloak 26.5.3 to explore by hand (start-dev, admin/admin, :28080)
make record               # re-record the goldens from the oracle (slow: one container per scenario)
make upstream-tests UPSTREAM_TARGET=rs TRANCHE=smoke   # a tranche of Keycloak's own suite on keyclaw
```

The heavy suites are slow and start many containers; the project runs them in GitHub Actions on pull requests rather
than on a developer's machine ([CONTRIBUTING.md](CONTRIBUTING.md)).

The project was renamed from keycloak-rs to keyclaw; the rename of the image, the `KEYCLOAK_RS_*` variables and the
documentation is not finished, so those names still appear.

## Contributing and getting help

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and send a change; commits are signed off
([DCO](https://developercertificate.org/)). Bugs and ideas go to [issues](https://github.com/oxidestack/keyclaw/issues),
vulnerabilities to a private report ([SECURITY.md](SECURITY.md)). Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md).

## Licence

The code is licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`). Material taken from elsewhere
keeps its own licence and is attributed in [`NOTICE`](NOTICE).

Keycloak is a trademark of The Linux Foundation. keyclaw is an independent project and is not affiliated with or
endorsed by the Keycloak project or The Linux Foundation.
