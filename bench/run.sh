#!/usr/bin/env bash
# run.sh <target> <store> <outdir>: measure one target (oracle | keyclaw) on one store (devfile | postgres) on this
# Docker host and leave raw results in <outdir>/<target>-<store>/. bench/all.sh runs the four combinations and the
# report; `make bench` runs all.sh.
#
# Per combination:
#   1. cold start to ready, BENCH_STARTS times, each on a fresh store (a new container; on postgres a new database):
#      from `docker run` to the first 200 of /health/ready on the management port. On postgres, one more start on the
#      database the previous start left (schema in place).
#   2. idle RSS: BENCH_SETTLE seconds after ready, sampled for BENCH_IDLE seconds.
#   3. the realm fixture (bench/fixture.py), the same requests to both targets.
#   4. warm-up: every flow for BENCH_WARMUP seconds, discarded (the JVM's JIT gets its chance).
#   5. each flow closed-loop (BENCH_VUS users, BENCH_DURATION): throughput, p50/p99, CPU and RSS while it runs.
#   6. the fixed-load mix at BENCH_RATE iterations/s for BENCH_MIX_DURATION: CPU, RSS, p50/p99.
#   7. idle RSS again after the load.
#
# Both targets run with the same memory limit (BENCH_MEMORY, as a deployment sets one; the oracle's JVM sizes its heap
# from it) and no CPU limit. The load generator (k6) and PostgreSQL run on the same host.
set -euo pipefail

target=$1 store=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
PREFIX=${BENCH_PREFIX:-keycloak-rs-bench}
ORACLE_IMAGE=${ORACLE_IMAGE:-quay.io/keycloak/keycloak:26.5.3}
KEYCLAW_IMAGE=${KEYCLAW_IMAGE:-keycloak-rs:26.5.3}
PG_IMAGE=${BENCH_PG_IMAGE:-postgres:18.1-alpine}
K6_IMAGE=${BENCH_K6_IMAGE:-grafana/k6:1.0.0}
MEMORY=${BENCH_MEMORY:-2g}
STARTS=${BENCH_STARTS:-3}
SETTLE=${BENCH_SETTLE:-20}
IDLE=${BENCH_IDLE:-10}
WARMUP=${BENCH_WARMUP:-10s}
VUS=${BENCH_VUS:-8}
DURATION=${BENCH_DURATION:-30s}
RATE=${BENCH_RATE:-20}
MIX_DURATION=${BENCH_MIX_DURATION:-60s}
USERS=${BENCH_USERS:-50}
FLOWS=${BENCH_FLOWS:-password client_credentials refresh introspect auth_code admin_read admin_write}
NET=$PREFIX-net
PG=$PREFIX-pg
SERVER=$PREFIX-$target

case $target in oracle) image=$ORACLE_IMAGE ;; keyclaw) image=$KEYCLAW_IMAGE ;;
  *) echo "run.sh: target is oracle or keyclaw, not $target" >&2; exit 2 ;; esac
case $store in devfile | postgres) ;; *) echo "run.sh: store is devfile or postgres, not $store" >&2; exit 2 ;; esac

dir=$out/$target-$store
rm -rf "$dir" && mkdir -p "$dir/flows"
log() { echo "[$(date -u +%H:%M:%S)] $target/$store: $*" >&2; }

docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null

db=kc_$target
pg_ready() {
  if ! docker inspect "$PG" >/dev/null 2>&1; then
    docker run -d --name "$PG" --network "$NET" -e POSTGRES_PASSWORD=bench "$PG_IMAGE" >/dev/null
  fi
  for _ in $(seq 1 120); do docker exec "$PG" pg_isready -U postgres -q 2>/dev/null && return 0; sleep 0.5; done
  echo "run.sh: $PG never became ready" >&2; return 1
}
fresh_db() {
  docker exec "$PG" psql -U postgres -qc "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null
  docker exec "$PG" psql -U postgres -qc "CREATE DATABASE $db" >/dev/null
}

start_server() {
  local args=(--name "$SERVER" --network "$NET" --memory "$MEMORY" -p 127.0.0.1::8080 -p 127.0.0.1::9000
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin -e KC_HEALTH_ENABLED=true)
  if [ "$store" = postgres ]; then
    args+=(-e KC_DB=postgres -e "KC_DB_URL=jdbc:postgresql://$PG:5432/$db" -e KC_DB_USERNAME=postgres
      -e KC_DB_PASSWORD=bench "$image" start --http-enabled=true --hostname-strict=false)
  else
    args+=("$image" start-dev)
  fi
  docker rm -f "$SERVER" >/dev/null 2>&1 || true
  local t0
  t0=$(python3 -c 'import time; print(time.time())')
  docker run -d "${args[@]}" >/dev/null
  mport=$(docker port "$SERVER" 9000/tcp | head -n 1 | sed 's/.*://')
  hport=$(docker port "$SERVER" 8080/tcp | head -n 1 | sed 's/.*://')
  if ! python3 "$here/ready.py" "http://127.0.0.1:$mport/health/ready" "$t0" 600; then
    docker logs --tail 50 "$SERVER" >&2
    echo "run.sh: $target/$store not ready within 600 s" >&2
    return 1
  fi
}

if [ "$store" = postgres ]; then pg_ready; fi

# 1. cold starts
starts=()
for i in $(seq 1 "$STARTS"); do
  if [ "$store" = postgres ]; then fresh_db; fi
  s=$(start_server)
  log "cold start $i: ${s}s"
  starts+=("$s")
  if [ "$i" -lt "$STARTS" ]; then docker rm -f "$SERVER" >/dev/null; fi
done
restart=null
if [ "$store" = postgres ]; then
  docker rm -f "$SERVER" >/dev/null
  restart=$(start_server)
  log "start on the existing database: ${restart}s"
fi
printf '{"cold_start_s": [%s], "existing_store_start_s": %s}\n' "$(IFS=,; echo "${starts[*]}")" "$restart" \
  >"$dir/starts.json"
# start_server ran in a subshell: read the ports again
mport=$(docker port "$SERVER" 9000/tcp | head -n 1 | sed 's/.*://')
hport=$(docker port "$SERVER" 8080/tcp | head -n 1 | sed 's/.*://')

sample() { # sample <name> <command...>: run the command while sampling the server
  local name=$1; shift
  python3 "$here/sample.py" "$SERVER" "$dir/$name.res.json" 0.5 &
  local sp=$! code=0
  "$@" || code=$?
  kill -TERM "$sp"; wait "$sp" || true
  return $code
}

# 2. idle
sleep "$SETTLE"
sample idle sleep "$IDLE"
log "idle: $(cat "$dir/idle.res.json")"

# 3. fixture
python3 "$here/fixture.py" "http://127.0.0.1:$hport" "$USERS" >"$dir/fixture.json"
user_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["user_id"])' "$dir/fixture.json")
app_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["app_client_id"])' "$dir/fixture.json")

k6() { # k6 <flow> <summary-file> <k6 env...>: the script goes in on stdin, the JSON summary comes out on stdout
  local flow=$1 summary=$2; shift 2
  docker run --rm -i --name "$PREFIX-k6" --network "$NET" "$K6_IMAGE" run --quiet --no-color \
    -e "BASE=http://$SERVER:8080" -e "FLOW=$flow" -e "USERS=$USERS" -e "USER_ID=$user_id" -e "APP_ID=$app_id" \
    -e "RUN=$target-$store-$flow-$RANDOM" "$@" - <"$here/flows.js" >"$dir/$summary" 2>"$dir/flows/$flow.k6.log"
}

# 4. warm-up
for f in $FLOWS; do
  log "warm-up $f"
  k6 "$f" "flows/$f.warmup.json" -e MODE=closed -e "VUS=$VUS" -e "DURATION=$WARMUP" || true
done

# 5. closed-loop flows
for f in $FLOWS; do
  log "flow $f"
  code=0
  sample "flows/$f" k6 "$f" "flows/$f.json" -e MODE=closed -e "VUS=$VUS" -e "DURATION=$DURATION" || code=$?
  echo "$code" >"$dir/flows/$f.exit"
done

# 6. fixed-load mix
log "mix at $RATE/s"
code=0
sample mix k6 mix mix.json -e MODE=rate -e "RATE=$RATE" -e "VUS=$VUS" -e "DURATION=$MIX_DURATION" || code=$?
echo "$code" >"$dir/mix.exit"

# 7. idle after load
sleep "$SETTLE"
sample idle-after sleep "$IDLE"

printf '{"target": "%s", "store": "%s", "image": "%s", "image_id": "%s", "image_size_mb": %s, "memory_limit": "%s",
 "vus": %s, "duration": "%s", "rate": %s, "mix_duration": "%s", "users": %s}\n' \
  "$target" "$store" "$image" "$(docker image inspect --format '{{.Id}}' "$image")" \
  "$(docker image inspect --format '{{.Size}}' "$image" | awk '{printf "%.0f", $1/1000000}')" "$MEMORY" \
  "$VUS" "$DURATION" "$RATE" "$MIX_DURATION" "$USERS" >"$dir/run.json"
docker logs "$SERVER" >"$dir/server.log" 2>&1 || true
docker rm -f "$SERVER" >/dev/null
if [ "$store" = postgres ]; then
  docker exec "$PG" psql -U postgres -qc "DROP DATABASE IF EXISTS $db WITH (FORCE)" >/dev/null
fi
log done
