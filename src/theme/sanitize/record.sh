#!/usr/bin/env bash
# Records src/theme/sanitize/vectors.json from the oracle: every input of inputs.json through 26.5.3's own
# KeycloakSanitizerMethod.exec, run in the oracle image's JVM (Record.java, compiled here against the image's jars).
#   src/theme/sanitize/record.sh             record vectors.json
#   src/theme/sanitize/record.sh css-schema  print CssSchema.DEFAULT as JSON (the input of css_schema.rs)
#   src/theme/sanitize/record.sh login N [S] check N recorded vectors from index S (default 0) through the login page
#                                            header of an oracle (realm displayNameHtml -> kcSanitize(msg("loginTitleHtml",
#                                            ...))), one throwaway realm per vector
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
image=${KEYCLOAK_RS_ORACLE_IMAGE:-quay.io/keycloak/keycloak:26.5.3}
work=$(mktemp -d)
trap 'rm -rf "$work"; docker rm -f kc-sanitize-record >/dev/null 2>&1 || true' EXIT

if [ "${1:-}" != login ]; then
cid=$(docker create "$image")
docker cp "$cid:/opt/keycloak/lib/lib/main" "$work/lib" >/dev/null
docker rm "$cid" >/dev/null
mkdir -p "$work/classes"
javac --release 21 -nowarn -d "$work/classes" -cp "$work/lib/*" "$here/Record.java"
cp "$here/inputs.json" "$work/classes/inputs.json"
# docker cp rather than a bind mount: the temporary directory need not be shared with the Docker VM.
arg=/tmp/rec/inputs.json
[ "${1:-}" = css-schema ] && arg=--css-schema
docker create --name kc-sanitize-record --entrypoint java "$image" \
  -cp '/tmp/rec:/opt/keycloak/lib/lib/main/*' Record "$arg" >/dev/null
docker cp "$work/classes" kc-sanitize-record:/tmp/rec >/dev/null
docker start -a kc-sanitize-record > "$work/out.json"
docker rm kc-sanitize-record >/dev/null
if [ "${1:-}" = css-schema ]; then
  cat "$work/out.json"
  exit 0
fi
cp "$work/out.json" "$here/vectors.json"
echo "recorded $(jq length "$here/vectors.json") vectors"
exit 0
fi

n=${2:-20}
first=${3:-0}
# KC_SANITIZE_BASE: an already started oracle (admin/admin) instead of a fresh container.
base=${KC_SANITIZE_BASE:-}
if [ -z "$base" ]; then
  docker run -d --name kc-sanitize-record --memory 2g -p 127.0.0.1::8080 \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin "$image" start-dev >/dev/null
  port=$(docker port kc-sanitize-record 8080 | head -1 | sed 's/.*://')
  base="http://127.0.0.1:$port"
fi
admin_token() {
  curl -sf "$base/realms/master/protocol/openid-connect/token" -d grant_type=password -d client_id=admin-cli \
    -d username=admin -d password=admin | jq -r .access_token
}
token=
for _ in $(seq "${KEYCLOAK_RS_STARTUP_TIMEOUT:-600}"); do
  token=$(admin_token) && [ -n "$token" ] && break
  sleep 1
done
[ -n "$token" ] || { echo "oracle did not start" >&2; exit 1; }
fail=0
for i in $(seq "$first" $((first + n - 1))); do
  input=$(jq -r ".[$i][0]" "$here/vectors.json")
  expected=$(jq -r ".[$i][1]" "$here/vectors.json")
  realm="s$i"
  token=$(admin_token)  # admin-cli tokens live 60 s
  jq -n --arg r "$realm" --arg d "$input" '{realm: $r, enabled: true, displayNameHtml: $d}' |
    curl -sf -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d @- "$base/admin/realms" >/dev/null
  page=$(curl -s "$base/realms/$realm/protocol/openid-connect/auth?client_id=account-console&response_type=code&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&redirect_uri=$base/realms/$realm/account/")
  actual=$(printf '%s' "$page" | perl -0777 -ne 'print $1 if m{class="pf-v5-c-brand">(.*?)</div>\n\s*</header>}s')
  if [ "$actual" != "$expected" ]; then
    fail=1
    printf 'MISMATCH %d\n  input:    %s\n  page:     %s\n  recorded: %s\n' "$i" "$input" "$actual" "$expected"
  else
    echo "ok $i"
  fi
  curl -s -X DELETE -H "Authorization: Bearer $token" "$base/admin/realms/$realm" >/dev/null
done
[ $fail = 0 ] && echo "login page agrees on $n vectors"
exit $fail
