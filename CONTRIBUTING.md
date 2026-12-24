# Contributing to keyclaw

Thank you for helping. This page says where to ask, how to build and test, how the behaviour is held to Keycloak's,
and how to write the commits of a pull request.

## Where to go

- **A bug**: [open an issue](https://github.com/oxidestack/keyclaw/issues/new/choose) with the request, the answer, and
  what Keycloak 26.5.3 answers to the same. A difference from Keycloak is the most useful bug report there is.
- **An idea** you would like to talk through before it becomes a request: open a feature request issue.
- **A vulnerability**: never in a public issue. [`SECURITY.md`](SECURITY.md) says how to report it privately.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md). Who maintains the project and how decisions
are made is in [GOVERNANCE.md](GOVERNANCE.md) and [MAINTAINERS.md](MAINTAINERS.md).

## What the project promises

keyclaw is meant to behave **identically** to Keycloak 26.5.3, down to the PostgreSQL schema, so that clients and
existing databases work with it unchanged. The real `quay.io/keycloak/keycloak:26.5.3` image is the reference (the
*oracle*): where it, Keycloak's documentation and this repository disagree, the image wins. Every change in behaviour
starts by asking the oracle what it does, not by reading documentation. The project is unfinished;
[`docs/divergences.md`](docs/divergences.md) lists where keyclaw still answers differently, and a row there is work to
do, never an accepted difference.

## Building

Clone with the submodules (`upstream/keycloak` is Keycloak's source at tag `26.5.3`, read-only; `crates/` holds the
ported Java libraries):

```sh
git clone --recursive https://github.com/oxidestack/keyclaw.git
```

In a clone made without `--recursive`, run `git submodule update --init` once.

- `cargo build` builds the server.
- `make image` builds the drop-in container image for your machine's architecture; it needs Docker.

Faster local builds (opt-in, never used by CI or `make image`): `make fast-build`, `make fast-test-build` and
`make fast-check` run the same commands on the stable compiler with rustc's parallel front end (`-Zthreads=4`, set
with `FAST_THREADS`; `RUSTC_BOOTSTRAP=1` lets stable accept the flag, so no second toolchain is installed) in a
separate build directory (`target/fast-dev`). On a loaded 10-core Mac a cold build took 221 s against 248 s and a cold
`cargo test --no-run` 253 s against 290 s (about 12% less); an incremental rebuild after an edit in `src/admin` showed
no gain (about 35-53 s either way), so use plain `cargo` for edit-build loops. The reference build stays plain
`cargo` on the pinned stable toolchain. To remove the opt-in, delete `mk/fast-dev.mk` and this paragraph.

## Testing

Tests sit at a few seams only; add a test at one of them, not next to a private function.

- **Oracle scenarios** (`tests/scenarios/<name>.json` and `<name>.golden.json`, run by `tests/oracle.rs`): requests
  replayed against a server started with the scenario's options. The goldens are recorded from the oracle image. New
  behaviour goes in as a scenario first, failing; then `make record` records the golden (one container per scenario,
  Docker needed), and the code makes `cargo test --test oracle` pass. The header of `tests/oracle.rs` lists every
  scenario field. Do not change an existing golden unless the change is the point of your pull request.
- **Process scenarios** (`tests/process/`): `kc.sh` invocations, with exit codes and error semantics.
- **Upstream and consumer suites** (`upstream-tests/`, `consumer-tests/`): Keycloak's own suites and a third-party
  client's, run unmodified against the oracle and against keyclaw.
- **Unit tests** only for modules whose upstream has unit tests with wire-visible inputs and outputs (JOSE, password
  hashing).

Useful commands:

| Task | Command |
|---|---|
| Unit tests and the oracle scenarios | `cargo test` |
| One scenario (a substring of its name) | `KEYCLOAK_RS_SCENARIO=health cargo test --test oracle` |
| Write the actual answers for diffing against the goldens | `KEYCLOAK_RS_DUMP=<dir>` |
| Skip the scenarios that need Docker | `KEYCLOAK_RS_NO_DOCKER=1` |
| A Keycloak 26.5.3 to explore by hand (`:28080`, admin/admin) | `make oracle`, then `make oracle-stop` |
| One tranche of Keycloak's own suite on one target | `make upstream-tests UPSTREAM_TARGET=rs TRANCHE=smoke` |
| Third-party provider JARs on one target, then the gate (`PROVIDERS_TARGET=oracle\|rs`; `make providers-suite-all` runs both) | `make providers-suite PROVIDERS_TARGET=oracle`, `make providers-suite-gate` |
| The tools' tests and the licence gate | `make tools-test`, `make deny` |

The test code is not a place to emulate Java's collection order: where Keycloak's output order comes from a
`HashMap` or `HashSet`, compare sets of values instead and say so in a comment.

## Heavy suites run in GitHub Actions

The upstream suites, the database suites and the container-image checks are slow and start many containers, so they
are not expected to run on your machine. Open a pull request and the GitHub Actions workflows run them; a red check
names the job and why. Run the narrow tests locally (one scenario, one class), push, and let the workflows do the wide
runs. A test that needs Docker fails where Docker is missing rather than passing silently.

## Commit messages

Commits follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) and are signed off
([DCO](https://developercertificate.org/)):

```text
<type>(<scope>): <description>

<body: what changed and why>

Signed-off-by: Your Name <you@example.org>
```

- **Type**: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`, `revert`.
- **Description**: imperative, lower-case, no full stop; the first line at most 72 characters.
- Describe the change in the commit and the pull request in their own words; do not refer to files that are not in this
  repository.

### Signing off

The sign-off is your statement, under the [Developer Certificate of Origin](https://developercertificate.org/), that
you wrote the change or otherwise have the right to submit it under the project's licence. There is no contributor
licence agreement. Sign off with the name and address your commits are authored with:

```sh
git config user.name "Your Name"
git config user.email you@example.org
git commit -s
```

A commit you forgot to sign off is signed off again with `git commit --amend -s --no-edit`, or, for every commit of a
branch, `git rebase --signoff main`; then push the branch with `--force-with-lease`.

## Pull requests

- One change per pull request, with the tests that show it: a behaviour change comes with the scenario that failed
  before it.
- Pull requests are merged by rebase, so each commit lands as written: squash your fixups
  (`git commit --fixup`, `git rebase -i --autosquash`) before asking for a merge.
- A change to a README page updates its translations (`README.ru.md`, `README.zh-CN.md`, `README.es.md`) in the same
  pull request, or says which it leaves behind.
- A new difference from Keycloak is never merged as accepted: it is a row in `docs/divergences.md` with the reason it
  is not yet matched.
- For a larger change, start with an issue, so that the approach is agreed before the code is written.

## Licences

By contributing you agree that your code is licensed under the [Apache License, Version 2.0](LICENSE), as the rest of
the repository. Code or data taken from elsewhere keeps its own licence: say where it comes from and under which
licence in the pull request, and it is attributed in [`NOTICE`](NOTICE). A dependency must be under a licence the
`make deny` gate allows (`deny.toml`).
