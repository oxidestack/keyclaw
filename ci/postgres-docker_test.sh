#!/usr/bin/env bash
# Tests of the guard of ci/postgres-docker.sh: `bash ci/postgres-docker_test.sh`, exit 0 when all pass. The created-containers
# log is like a real run's (the five tests: 7 PostgreSQL containers, 2 oracle containers); a test whose containers are
# missing must fail the guard.
set -u
SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/postgres-docker.sh"
fails=0
work="$(mktemp -d "${TMPDIR:-/tmp}/postgres-docker-test.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cat > "$work/passed" << 'EOF'
readiness_follows_the_database_as_the_oracle
readiness_with_cache_local_follows_the_database_as_the_oracle
pool_sizes_follow_the_db_pool_options_as_the_oracle
an_exhausted_pool_fails_after_the_acquisition_timeout_as_the_oracle
tls_follows_the_ssl_options_as_the_oracle
EOF
pg='run -d --label keycloak-rs.run=1 --name pg postgres:18.1-alpine'
kc='create --label keycloak-rs.run=1 --name kc quay.io/keycloak/keycloak:26.5.3 start'
net='network create --label keycloak-rs.run=1 n'
{ for _ in 1 2 3 4 5 6 7; do echo "$pg"; done; echo "$kc"; echo "$kc"; for _ in 1 2 3; do echo "$net"; done; } > "$work/ok.log"
grep -v 'keycloak/keycloak' "$work/ok.log" > "$work/no-oracle.log"
sed '1,2d' "$work/ok.log" > "$work/fewer-pg.log"
check() { # NAME EXPECTED-EXIT CREATED-LOG PASSED-FILE
    bash "$SCRIPT" check "$3" "$4" > /dev/null 2>&1
    local got=$?
    if [[ $got -eq $2 ]]; then echo "ok   $1"; else echo "FAIL $1: expected exit $2, got $got"; fails=$((fails + 1)); fi
}
check "this run's containers pass" 0 "$work/ok.log" "$work/passed"
check "a missing oracle container fails" 1 "$work/no-oracle.log" "$work/passed"
check "missing PostgreSQL containers fail" 1 "$work/fewer-pg.log" "$work/passed"
check "no containers at all (everything skipped) fails" 1 /dev/null "$work/passed"
{ cat "$work/passed"; sed -n 1,2p "$work/passed"; } > "$work/repeat"
check "a repeat needs its containers too" 1 "$work/ok.log" "$work/repeat"
exit $((fails > 0))
