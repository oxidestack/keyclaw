#!/usr/bin/env bash
# all.sh [outdir]: the whole comparison on this Docker host: oracle and keyclaw on dev-file, then on PostgreSQL
# (bench/run.sh each), then the report (bench/report.py) to <outdir>/report.md. The PostgreSQL container and the
# Docker network are removed at the end, as are any leftovers of an interrupted run.
# BENCH_TARGETS and BENCH_STORES narrow the matrix; the rest of the knobs are run.sh's.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-bench/results/$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$out"
out=$(cd "$out" && pwd)
PREFIX=${BENCH_PREFIX:-keycloak-rs-bench}
TARGETS=${BENCH_TARGETS:-oracle keyclaw}
STORES=${BENCH_STORES:-devfile postgres}

cleanup() {
  for c in "$PREFIX-oracle" "$PREFIX-keyclaw" "$PREFIX-k6" "$PREFIX-pg"; do docker rm -f -v "$c" >/dev/null 2>&1 || true; done
  docker network rm "$PREFIX-net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

python3 - "$out/host.json" <<'EOF'
import json, os, platform, subprocess, sys, datetime
def sh(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout.strip()
info = {
    "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    "docker_os": sh("docker", "info", "--format", "{{.OperatingSystem}} / {{.KernelVersion}} / {{.Architecture}}"),
    "docker_cpus": sh("docker", "info", "--format", "{{.NCPU}}"),
    "docker_mem_gib": round(int(sh("docker", "info", "--format", "{{.MemTotal}}") or 0) / 2**30, 1),
    "docker_version": sh("docker", "version", "--format", "{{.Server.Version}}"),
    "cpu_model": sh("sh", "-c", "lscpu 2>/dev/null | sed -n 's/^Model name: *//p' | head -n 1") or platform.processor(),
    "load_before": os.getloadavg()[0],
    # swapped-out pages leave the anon figure: a host that swaps under-reports RSS
    "swap_mib": sh("sh", "-c", "free -m 2>/dev/null | awk '/^Swap/ {print $2}'") or "?",
    "host": os.environ.get("BENCH_HOST_LABEL", ""),
}
json.dump(info, open(sys.argv[1], "w"), indent=1)
EOF

for store in $STORES; do
  for target in $TARGETS; do
    "$here/run.sh" "$target" "$store" "$out"
  done
done
python3 -c 'import json,os,sys; p=sys.argv[1]; d=json.load(open(p)); d["load_after"]=os.getloadavg()[0]; json.dump(d,open(p,"w"),indent=1)' "$out/host.json"
python3 "$here/report.py" "$out" >"$out/report.md"
echo "report: $out/report.md" >&2
