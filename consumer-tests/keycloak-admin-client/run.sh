#!/usr/bin/env bash
# keycloak-admin-client's own test suite (the JS admin client, @keycloak/keycloak-admin-client 26.5.3, mocha),
# unmodified, against one Keycloak image: the oracle or keycloak-rs.
#
#   [TESTS=<Describe#title,...>] consumer-tests/keycloak-admin-client/run.sh <label> <image>
#     e.g. run.sh oracle quay.io/keycloak/keycloak:26.5.3; run.sh rs keycloak-rs:26.5.3
#
# The suite is the submodule's js/ workspace at tag 26.5.3 (upstream/keycloak, read-only), exported with `git archive`
# into .suite/ (gitignored, recreated when the submodule moves) and installed from its own pnpm lockfile. It runs as
# upstream's js-ci.yml `keycloak-admin-client` job runs it: the server is `start-dev --http-port 8180` with that job's
# --features and admin/admin bootstrap credentials, then the package's own test command (`mocha --recursive
# "test/**/*.spec.ts" --timeout 10000` with TS_NODE_PROJECT=tsconfig.test.json). The suite hard-codes
# http://127.0.0.1:8180, so mocha runs in a node container sharing the Keycloak container's network namespace. The one
# addition is mocha's built-in xunit reporter, which writes target/<label>/surefire-reports/TEST-mocha.xml
# (classname = the describe path, name = the it() title) for results.py.
#
# The node container gets the upstream job's ubuntu-latest /etc/hosts, where localhost is 127.0.0.1 only: test/
# timeout.spec.ts listens on "localhost" and fetches http://localhost:8888, and with Docker's default hosts file
# (localhost also ::1) its server binds ::1 while fetch connects to 127.0.0.1, failing both tests on every image.
#
# TESTS (from a tranche, consumer-tests/run.sh) is a comma list of `Describe path#it title`; it becomes mocha's --grep
# over full titles. Containers are named $CONSUMER_NAME-kac-<label>[-node] (default keycloak-rs-consumer) and removed
# on exit.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
UPSTREAM=$REPO/upstream/keycloak
UPSTREAM_COMMIT=a09588d41f2c94baf4729db5ef60521430c51cf8 # tag 26.5.3
NODE_IMAGE=${NODE_IMAGE:-node:22.23.3}
# .github/workflows/js-ci.yml, job keycloak-admin-client, "Start Keycloak server".
FEATURES=transient-users,oid4vc-vci,declarative-ui,quick-theme,spiffe,kubernetes-service-accounts,workflows
FEATURES=$FEATURES,client-auth-federated,jwt-authorization-grant
STARTUP_TIMEOUT=${KEYCLOAK_RS_STARTUP_TIMEOUT:-300}

label=${1:?usage: run.sh <label> <image>}
image=${2:?usage: run.sh <label> <image>}
suite=$HERE/.suite
out=$HERE/target/$label
name=${CONSUMER_NAME:-keycloak-rs-consumer}-kac-$label

docker image inspect "$image" > /dev/null || { echo "image $image is not local" >&2; exit 2; }
[ "$(git -C "$UPSTREAM" rev-parse HEAD)" = "$UPSTREAM_COMMIT" ] \
    || { echo "upstream/keycloak is not at $UPSTREAM_COMMIT (26.5.3)" >&2; exit 2; }

# The workspace, verbatim from the submodule, installed once per commit.
if [ "$(cat "$suite/.commit" 2> /dev/null)" != "$UPSTREAM_COMMIT" ]; then
    rm -rf "$suite"
    mkdir -p "$suite" "$HERE/target"
    git -C "$UPSTREAM" archive "$UPSTREAM_COMMIT" js | tar -x -C "$suite"
    docker run --rm --name "$name-install" -v "$suite/js:/js" -w /js "$NODE_IMAGE" sh -c \
        'corepack enable && CI=true pnpm install --frozen-lockfile --filter @keycloak/keycloak-admin-client...' \
        > "$HERE/target/install.log" 2>&1 \
        || { echo "pnpm install failed; see $HERE/target/install.log" >&2; exit 2; }
    echo "$UPSTREAM_COMMIT" > "$suite/.commit"
fi

# `Describe path#it title` lines -> one regex over mocha's full titles (`Describe path it title`); a line without `#`
# is a whole describe block.
pattern() {
    sed -e 's/[][\\.^$*+?(){}|/]/\\&/g' -e '/#/{s/#/ /;s/$/$/;}' -e '/\$$/!s/$/ /' -e 's/^/^/' | paste -sd'|' -
}
grep=()
if [ -n "${TESTS:-}" ]; then
    grep=(--grep "$(tr ',' '\n' <<< "$TESTS" | pattern)")
elif [ -f "$HERE/skips.txt" ]; then
    # skips.txt (`<Describe path>[#<it title>] · <category>: <reason>`) runs on neither target.
    skips=$(grep -v '^#' "$HERE/skips.txt" | sed -e '/^ *$/d' -e 's/ · .*//' | pattern)
    [ -z "$skips" ] || grep=(--grep "$skips" --invert)
fi

cleanup() { docker rm -f -v "$name" "$name-node" > /dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

rm -rf "$out"
mkdir -p "$out/surefire-reports"
docker run -d --name "$name" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$image" \
    start-dev --http-port 8180 --features "$FEATURES" > /dev/null

# Ready when the http port answers, as the upstream job's curl loop waits.
deadline=$((SECONDS + STARTUP_TIMEOUT))
until docker run --rm --network "container:$name" "$NODE_IMAGE" \
    node -e 'fetch("http://127.0.0.1:8180/").then(()=>process.exit(0),()=>process.exit(1))' > /dev/null 2>&1; do
    if ((SECONDS > deadline)) || [ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ]; then
        docker logs "$name" > "$out/server.log" 2>&1
        echo "server did not answer on :8180 within ${STARTUP_TIMEOUT}s; log in $out/server.log" >&2
        exit 2
    fi
    sleep 3
done

printf '127.0.0.1\tlocalhost\n::1\tip6-localhost ip6-loopback\n' > "$out/hosts"
set +e
docker run --rm --name "$name-node" --network "container:$name" -v "$out/hosts:/etc/hosts:ro" \
    -v "$suite/js:/js" -v "$out/surefire-reports:/reports" -w /js/libs/keycloak-admin-client \
    -e TS_NODE_PROJECT=tsconfig.test.json "$NODE_IMAGE" \
    node_modules/.bin/mocha --recursive "test/**/*.spec.ts" --timeout 10000 ${grep[@]+"${grep[@]}"} \
    --reporter xunit --reporter-option output=/reports/TEST-mocha.xml > "$out/mocha.log" 2>&1
code=$?
set -e
docker logs "$name" > "$out/server.log" 2>&1
tail -5 "$out/mocha.log"
echo "mocha exit $code; reports in $out/surefire-reports"
exit $code
