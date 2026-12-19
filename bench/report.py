#!/usr/bin/env python3
"""report.py <outdir>: Markdown report of a bench/all.sh run: keyclaw vs the oracle per metric and store.

Every metric has a direction (lower or higher is better). `keyclaw/oracle` is the ratio of the two values; the
verdict is `keyclaw worse` when keyclaw is worse by more than BENCH_NOISE (default 0.05, 5 %), `par` within it, and
`keyclaw better` otherwise. A run whose flow answered errors says so next to the flow: a fast error is no result.
"""
import json
import os
import statistics
import sys
from pathlib import Path

out = Path(sys.argv[1])
NOISE = float(os.environ.get("BENCH_NOISE", "0.05"))
FLOW_OPS = {
    "password": ["password"],
    "client_credentials": ["client_credentials"],
    "refresh": ["refresh"],
    "introspect": ["introspect"],
    "auth_code": ["auth_code"],
    "admin_read": ["admin_realm_get", "admin_user_get", "admin_client_get"],
    "admin_write": ["admin_user_post", "admin_client_post", "admin_realm_put"],
}
MIX_OPS = ["client_credentials", "introspect", "refresh", "password"]


def load(p):
    try:
        return json.loads(Path(p).read_text())
    except (OSError, ValueError):
        return None


def trend(summary, op):
    return ((summary or {}).get("metrics", {}).get(f"op_{op}") or {}).get("values")


def errors(summary):
    return int((((summary or {}).get("metrics", {}).get("op_errors") or {}).get("values") or {}).get("count", 0))


def run_seconds(summary):
    return summary["state"]["testRunDurationMs"] / 1000


rows = []  # (store, group, metric, unit, oracle, keyclaw, lower_is_better, note)


def add(store, group, metric, unit, o, k, lower=True, note=""):
    rows.append((store, group, metric, unit, o, k, lower, note))


def collect(store):
    res = {t: out / f"{t}-{store}" for t in ("oracle", "keyclaw")}
    if not all((d / "run.json").exists() for d in res.values()):
        return False
    run = {t: load(d / "run.json") for t, d in res.items()}
    st = {t: load(d / "starts.json") for t, d in res.items()}
    add(store, "start", "cold start to ready (median)", "s",
        statistics.median(st["oracle"]["cold_start_s"]), statistics.median(st["keyclaw"]["cold_start_s"]))
    if st["oracle"].get("existing_store_start_s") is not None:
        add(store, "start", "start on an existing database", "s",
            st["oracle"]["existing_store_start_s"], st["keyclaw"]["existing_store_start_s"])
    for name, label in (("idle", "idle RSS after start"), ("idle-after", "idle RSS after the load")):
        r = {t: load(d / f"{name}.res.json") or {} for t, d in res.items()}
        add(store, "memory", label, "MiB", r["oracle"].get("rss_avg_mib"), r["keyclaw"].get("rss_avg_mib"))
    add(store, "memory", "image size", "MB", run["oracle"]["image_size_mb"], run["keyclaw"]["image_size_mb"])
    for flow, ops in FLOW_OPS.items():
        s = {t: load(d / "flows" / f"{flow}.json") for t, d in res.items()}
        r = {t: load(d / "flows" / f"{flow}.res.json") or {} for t, d in res.items()}
        if not all(s.values()):
            continue
        err = {t: errors(s[t]) for t in s}
        note = "" if not any(err.values()) else f"errors: oracle {err['oracle']}, keyclaw {err['keyclaw']}"
        total = {t: 0 for t in s}
        for op in ops:
            m = {t: trend(s[t], op) or {} for t in s}
            for t in s:
                total[t] += m[t].get("count", 0)
            add(store, flow, f"{op} throughput", "req/s", m["oracle"].get("count", 0) / run_seconds(s["oracle"]),
                m["keyclaw"].get("count", 0) / run_seconds(s["keyclaw"]), lower=False, note=note)
            add(store, flow, f"{op} p50", "ms", m["oracle"].get("med"), m["keyclaw"].get("med"), note=note)
            add(store, flow, f"{op} p99", "ms", m["oracle"].get("p(99)"), m["keyclaw"].get("p(99)"), note=note)
        cpu = {t: (r[t].get("cpu_seconds", 0) * 1000 / total[t]) if total[t] else None for t in s}
        add(store, flow, "CPU per operation", "ms", cpu["oracle"], cpu["keyclaw"], note=note)
        add(store, flow, "RSS peak under load", "MiB", r["oracle"].get("rss_peak_mib"), r["keyclaw"].get("rss_peak_mib"),
            note=note)
    s = {t: load(d / "mix.json") for t, d in res.items()}
    r = {t: load(d / "mix.res.json") or {} for t, d in res.items()}
    if all(s.values()):
        err = {t: errors(s[t]) for t in s}
        note = "" if not any(err.values()) else f"errors: oracle {err['oracle']}, keyclaw {err['keyclaw']}"
        rate = run["oracle"]["rate"]
        g = f"fixed load ({rate}/s mix)"
        add(store, g, "CPU (average cores)", "cores", r["oracle"].get("cpu_cores_avg"), r["keyclaw"].get("cpu_cores_avg"),
            note=note)
        add(store, g, "RSS average", "MiB", r["oracle"].get("rss_avg_mib"), r["keyclaw"].get("rss_avg_mib"), note=note)
        add(store, g, "RSS peak", "MiB", r["oracle"].get("rss_peak_mib"), r["keyclaw"].get("rss_peak_mib"), note=note)
        for op in MIX_OPS:
            m = {t: trend(s[t], op) or {} for t in s}
            add(store, g, f"{op} p50", "ms", m["oracle"].get("med"), m["keyclaw"].get("med"), note=note)
            add(store, g, f"{op} p99", "ms", m["oracle"].get("p(99)"), m["keyclaw"].get("p(99)"), note=note)
    return True


def verdict(o, k, lower):
    if o is None or k is None or o == 0:
        return None, "n/a"
    ratio = k / o
    worse = ratio > 1 + NOISE if lower else ratio < 1 - NOISE
    better = ratio < 1 - NOISE if lower else ratio > 1 + NOISE
    return ratio, "keyclaw worse" if worse else "keyclaw better" if better else "par"


def fmt(v):
    if v is None:
        return "-"
    return f"{v:.0f}" if abs(v) >= 100 else f"{v:.1f}" if abs(v) >= 10 else f"{v:.2f}"


host = load(out / "host.json") or {}
stores = [s for s in ("devfile", "postgres") if collect(s)]
run = load(out / f"oracle-{stores[0]}" / "run.json") if stores else {}
print("# keyclaw vs Keycloak 26.5.3: resources and speed\n")
print(f"- Date: {host.get('date', '?')}")
print(f"- Host: {host.get('host') or '?'}; Docker {host.get('docker_version', '?')} on {host.get('docker_os', '?')}; "
      f"{host.get('docker_cpus', '?')} CPUs ({host.get('cpu_model') or '?'}), {host.get('docker_mem_gib', '?')} GiB, "
      f"swap {host.get('swap_mib', '?')} MiB; "
      f"load average {fmt(host.get('load_before'))} before, {fmt(host.get('load_after'))} after")
for t in ("oracle", "keyclaw"):
    r = load(out / f"{t}-{stores[0]}" / "run.json") if stores else None
    if r:
        print(f"- {t}: `{r['image']}` ({r['image_id'][:19]})")
if run:
    print(f"- Each target alone on the host with PostgreSQL and the load generator (k6); memory limit "
          f"{run['memory_limit']}, no CPU limit; {run['users']} users; closed loop {run['vus']} virtual users for "
          f"{run['duration']} per flow after a warm-up; fixed load {run['rate']} iterations/s for {run['mix_duration']}.")
print(f"- Verdict: `keyclaw worse` when keyclaw is worse than the oracle by more than {NOISE:.0%}.\n")

worse = []
for store in stores:
    print(f"## {'dev-file (start-dev)' if store == 'devfile' else 'PostgreSQL (start)'}\n")
    print("| Area | Metric | Unit | Oracle | keyclaw | keyclaw/oracle | Verdict |")
    print("|---|---|---|---:|---:|---:|---|")
    for (s, g, m, u, o, k, lower, note) in rows:
        if s != store:
            continue
        ratio, v = verdict(o, k, lower)
        if v == "keyclaw worse":
            worse.append((s, g, m, u, o, k))
        r = "-" if ratio is None else f"{ratio:.2f}"
        print(f"| {g} | {m}{' (' + note + ')' if note else ''} | {u} | {fmt(o)} | {fmt(k)} | {r} | {v} |")
    print()

print("## Where keyclaw is worse\n")
if not worse:
    print("Nowhere beyond the noise band.")
for (s, g, m, u, o, k) in worse:
    print(f"- {s} / {g} / {m}: oracle {fmt(o)} {u}, keyclaw {fmt(k)} {u}")
