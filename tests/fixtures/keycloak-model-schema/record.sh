#!/usr/bin/env bash
# Records vectors.tsv and src/marshalling/KeycloakModelSchema.proto from the jars of the Keycloak 26.5.3 image, with
# Record.java in a JDK container of the host's own architecture.
#
# Usage: tests/fixtures/keycloak-model-schema/record.sh [--check]
#   --check records into a scratch directory and compares with the committed files, and has Java read written.tsv (what
#   the Rust encoder wrote), exit non-zero on a difference.
# ORACLE_IMAGE and JDK_IMAGE override the two images.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
ORACLE_IMAGE="${ORACLE_IMAGE:-quay.io/keycloak/keycloak:26.5.3}"
JDK_IMAGE="${JDK_IMAGE:-eclipse-temurin:26-jdk}"
mkdir -p "$ROOT/target"
WORK="$(mktemp -d "$ROOT/target/keycloak-model-schema.XXXXXX")"
CONTAINER="keyclaw-model-schema-$$"
trap 'docker rm -f "$CONTAINER" >/dev/null 2>&1 || true; rm -rf "$WORK"' EXIT
mkdir "$WORK/out"

docker create --name "$CONTAINER" "$ORACLE_IMAGE" >/dev/null
docker cp "$CONTAINER:/opt/keycloak/lib/lib/main" "$WORK/libs"
docker cp "$CONTAINER:/opt/keycloak/lib/lib/boot" "$WORK/boot"
docker rm "$CONTAINER" >/dev/null

READ_BACK=
[[ "${1:-}" == "--check" ]] && READ_BACK=/src/written.tsv

docker run --rm --name "$CONTAINER" --user "$(id -u):$(id -g)" \
  -v "$HERE:/src:ro" -v "$WORK:/work" -e READ_BACK="$READ_BACK" "$JDK_IMAGE" sh -ec '
    mkdir /work/classes
    javac -proc:none -d /work/classes -cp "/work/libs/*" /src/Record.java
    java -cp "/work/classes:/work/libs/*:/work/boot/*" Record /work/out/vectors.tsv $READ_BACK
    cd /work/out && jar xf /work/libs/org.keycloak.keycloak-model-infinispan-26.5.3.jar proto/generated/KeycloakModelSchema.proto
  '

if [[ "${1:-}" == "--check" ]]; then
  # Two lines differ from run to run: Java gives a wrapper without a version a random one, and iterates a
  # single-use object's notes in a per-JVM order.
  varying=$'^(SessionEntityWrapper\twithout-version|SingleUseObjectValueEntity\tedge)\t'
  diff <(grep -vE "$varying" "$HERE/vectors.tsv") <(grep -vE "$varying" "$WORK/out/vectors.tsv")
  cmp "$WORK/out/proto/generated/KeycloakModelSchema.proto" "$ROOT/src/marshalling/KeycloakModelSchema.proto"
  echo "PASS"
  exit
fi
cp "$WORK/out/vectors.tsv" "$HERE/vectors.tsv"
cp "$WORK/out/proto/generated/KeycloakModelSchema.proto" "$ROOT/src/marshalling/KeycloakModelSchema.proto"
