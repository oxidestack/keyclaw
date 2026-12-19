# Performance: keyclaw against the oracle

Standing decision: during porting a path is optimised when keyclaw is measurably slower or heavier
than Keycloak 26.5.3 on it, and that work is filed next to its porting area. The comparison here is that
measurement.

## Running it

```sh
make image                # the drop-in image under test, keycloak-rs:26.5.3
make bench                # bench/all.sh: both targets on dev-file and PostgreSQL, then the report
make bench-smoke          # seconds per flow: checks that every flow answers on both targets
```

The report lands in `bench/results/<UTC time>/report.md` (git-ignored) with the raw files beside it. A report kept
for the record is copied here as `<keycloak version>-<date>.md` with its host.

Run it on a quiet Linux host with Docker, in the host's native architecture: a loaded machine measures its own load,
and an emulated image measures the emulator. `KEYCLAW_IMAGE` and `ORACLE_IMAGE` select the images; the rest of the
knobs (`BENCH_VUS`, `BENCH_DURATION`, `BENCH_RATE`, `BENCH_MEMORY`, `BENCH_FLOWS`, `BENCH_TARGETS`, `BENCH_STORES`, ...)
are listed at the top of `bench/run.sh`.

## What it measures

Each target runs alone on the host, with the same PostgreSQL container (`postgres:18.1-alpine`, a fresh database per
start), the same memory limit (`BENCH_MEMORY`, 2 GiB by default; the oracle's JVM sizes its heap from it), no CPU limit,
and the same realm built over the admin REST API (`bench/fixture.py`). Load comes from k6 (`grafana/k6`, run as a
container; the scripts are `bench/flows.js`).

| Metric | How |
|---|---|
| Cold start to ready | `docker run` to the first 200 of `/health/ready` on the management port; median of `BENCH_STARTS` fresh stores. On PostgreSQL also one start on the database the previous start created |
| Idle RSS | the container's anonymous memory (cgroup `anon`: heap and stacks, no page cache), averaged over `BENCH_IDLE` s, after start and again after the load |
| Throughput, p50, p99 per flow | k6 closed loop, `BENCH_VUS` users for `BENCH_DURATION` after a discarded warm-up of every flow (the JIT gets its chance) |
| CPU per operation, RSS peak | the cgroup's CPU time and anon memory sampled from the Docker stats API while each flow runs |
| CPU and RSS under a fixed load | k6 constant arrival rate (`BENCH_RATE`/s) of a mix: 40 % client credentials, 30 % introspection, 20 % refresh, 10 % password grant |

Flows: password grant, client credentials, refresh, token introspection, authorization code with a browser login
(login page, credentials POST, code exchange: one sample per whole login), admin reads (realm, user, client GET) and
admin writes (user POST, client POST, realm PUT).

The verdict column says `keyclaw worse` when keyclaw is worse than the oracle by more than `BENCH_NOISE` (5 %).
Every such row of a kept report has a ticket.
