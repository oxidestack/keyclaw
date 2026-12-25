#!/usr/bin/env bash
# Tests of ci/mysql-schema.sh's image pull and its mysql_pool servers: `bash ci/mysql-schema_test.sh`, exit 0 when all pass.
# A fake `docker` (REAL_DOCKER) fails the first N pulls, or all of them.
set -u
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/mysql-schema.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: expected [$2], got [$3]"; fails=$((fails + 1)); fi; }
cat > "$tmp/docker" <<'F'
#!/usr/bin/env bash
n=$(cat "$FAKE_COUNT" 2> /dev/null || echo 0); echo $((n + 1)) > "$FAKE_COUNT"
[[ $((n + 1)) -gt ${FAKE_FAIL:-0} ]]
F
chmod +x "$tmp/docker"
run() { REAL_DOCKER=$tmp/docker FAKE_COUNT=$tmp/count MYSQL_PULL_BACKOFF=0 MYSQL_PULL_ATTEMPTS=3 bash "$SCRIPT" pull img:1 2>&1; }

rm -f "$tmp/count"; out=$(FAKE_FAIL=0 run); code=$?
check "first pull works: exit 0" 0 "$code"
rm -f "$tmp/count"; out=$(FAKE_FAIL=2 run); code=$?
check "two timeouts are retried: exit 0" 0 "$code"
check "the retries are announced" 2 "$(grep -c 'retrying in' <<< "$out")"
rm -f "$tmp/count"; out=$(FAKE_FAIL=99 run); code=$?
check "a persistent failure: exit 125" 125 "$code"
check "a persistent failure names the image pull" 1 "$(grep -c '== image pull failed: img:1 ' <<< "$out")"
check "no more attempts than allowed" 3 "$(cat "$tmp/count")"

# The pool group's server: `pool-env VENDOR` starts the container with the vendor's image and a fixed
# published port, and sets the variables tests/mysql_pool.rs reads. A fake docker records its arguments.
cat > "$tmp/docker2" <<'F'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
F
chmod +x "$tmp/docker2"
for vendor in mariadb mysql; do
    : > "$tmp/log"
    out=$(REAL_DOCKER=$tmp/docker2 PATH=$tmp:$PATH FAKE_LOG=$tmp/log MYSQL_LOG_DIR=$tmp/logs bash -c "ln -sf $tmp/docker2 $tmp/docker; bash $SCRIPT pool-env $vendor" 2>&1); code=$?
    upper=$(echo "$vendor" | tr '[:lower:]' '[:upper:]')
    check "$vendor pool server: exit 0" 0 "$code"
    check "$vendor runs its own image, root/root, on a fixed 127.0.0.1 port" 1 "$(grep -cE "^run -d --name keycloak-rs-ci-pool-$vendor-[0-9]+ -p 127\.0\.0\.1:[0-9]+:3306 -e ${upper}_ROOT_PASSWORD=root .*[/ ]$vendor:" "$tmp/log" || true)"
    port=$(sed -n "s/^KEYCLOAK_RS_MYSQL_${upper}_PORT=//p" <<< "$out")
    check "$vendor port is named for the test and matches the published one" 1 "$(grep -c "127.0.0.1:$port:3306" "$tmp/log")"
    check "$vendor stop command" 1 "$(grep -cE "^KEYCLOAK_RS_MYSQL_STOP_${upper}=docker stop -t 30 keycloak-rs-ci-pool-$vendor-[0-9]+\$" <<< "$out")"
    check "$vendor start command logs a restart, then starts the container" 1 "$(grep -cE "^KEYCLOAK_RS_MYSQL_START_${upper}=echo $vendor >> '$tmp/logs/pool-restarts.log'; docker start keycloak-rs-ci-pool-$vendor-[0-9]+\$" <<< "$out")"
done
# A refused port publish: the failed `run` leaves a container, which is removed before the next attempt.
cat > "$tmp/docker3" <<'F'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
if [[ $1 = run ]]; then
    n=$(cat "$FAKE_COUNT" 2> /dev/null || echo 0); echo $((n + 1)) > "$FAKE_COUNT"
    [[ $((n + 1)) -gt ${FAKE_FAIL:-0} ]] || exit 125
fi
F
chmod +x "$tmp/docker3"
pool() { : > "$tmp/log"; rm -f "$tmp/count"; REAL_DOCKER=$tmp/docker3 PATH=$tmp:$PATH FAKE_LOG=$tmp/log FAKE_COUNT=$tmp/count FAKE_FAIL=$1 MYSQL_POOL_BACKOFF=0 MYSQL_POOL_ATTEMPTS=3 MYSQL_LOG_DIR=$tmp/logs bash -c "ln -sf $tmp/docker3 $tmp/docker; bash $SCRIPT pool-env mariadb" 2>&1; }
out=$(pool 2); code=$?
check "two refused publishes are retried: exit 0" 0 "$code"
check "the retries are announced" 2 "$(grep -c 'retrying in' <<< "$out")"
check "each failed attempt's container is removed" 2 "$(grep -cE '^rm -f -v keycloak-rs-ci-pool-mariadb-' "$tmp/log")"
check "the success is announced" 1 "$(grep -c 'started on attempt 3 of 3' <<< "$out")"
out=$(pool 99); code=$?
check "a persistent failure fails the start" 1 "$code"
check "a persistent failure gives up after the allowed attempts" 3 "$(cat "$tmp/count")"
check "a persistent failure says so" 1 "$(grep -c 'start failed 3 times, giving up' <<< "$out")"
# The `docker` wrapper the suites call: a throwaway database server's data directory goes to tmpfs, the pool
# servers' and everything else's does not.
shim() { : > "$tmp/log"; REAL_DOCKER=$tmp/docker2 FAKE_LOG=$tmp/log MYSQL_LOG_DIR=$tmp/logs KEYCLOAK_RS_RUN_ID=t bash "$SCRIPT" docker "$@" > /dev/null 2>&1; cat "$tmp/log"; }
mkdir -p "$tmp/logs"
check "a suite's mysql server gets a tmpfs data dir" 1 "$(shim run -d --name n -p 127.0.0.1::3306 mirror.gcr.io/mysql:8.4 | grep -c -- '--tmpfs /var/lib/mysql:rw,size=2g')"
check "a suite's mariadb server gets a tmpfs data dir" 1 "$(shim run -d --name n mirror.gcr.io/mariadb:11.8 | grep -c -- '--tmpfs /var/lib/mysql')"
check "a pool server keeps its data dir" 0 "$(shim run -d --name keycloak-rs-ci-pool-mysql-1 -p 127.0.0.1:2:3306 mirror.gcr.io/mysql:8.4 | grep -c -- '--tmpfs')"
check "another image is left alone" 0 "$(shim run -d --name n quay.io/keycloak/keycloak:26.5.3 | grep -c -- '--tmpfs')"
check "the tmpfs run is still labelled" 1 "$(shim run -d mirror.gcr.io/mysql:8.4 | grep -c -- '--label keycloak-rs.run=t')"
((fails == 0)) && echo "all passed" || { echo "$fails failed"; exit 1; }
