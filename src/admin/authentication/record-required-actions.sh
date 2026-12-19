#!/usr/bin/env bash
# Records required_actions.json (the required-action factories keycloak-rs serves) from a running 26.5.3 oracle:
#   docker run -d -p 127.0.0.1:0:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
#     quay.io/keycloak/keycloak:26.5.3 start-dev
#   src/admin/authentication/record-required-actions.sh http://127.0.0.1:<port> \
#     > src/admin/authentication/required_actions.json
# Factories in the order `unregistered-required-actions` lists them once every action of a throwaway realm is removed
# (their display texts), each with its config description as the oracle wrote it (null: not configurable).
set -euo pipefail
base=${1:?oracle base url}
bearer() {
  echo "Authorization: Bearer $(curl -sf "$base/realms/master/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r .access_token)"
}
api() { curl -s -H "$(bearer)" -H 'Content-Type: application/json' -X "$1" "$base/admin/realms/$2" ${3:+-d "$3"}; }
api DELETE ra-catalog > /dev/null || true
api POST "" '{"realm":"ra-catalog","enabled":true}' > /dev/null
trap 'api DELETE ra-catalog > /dev/null || true' EXIT
for alias in $(api GET ra-catalog/authentication/required-actions | jq -r '.[].alias'); do
  api DELETE "ra-catalog/authentication/required-actions/$alias" > /dev/null
done
api GET ra-catalog/authentication/unregistered-required-actions | jq -c '.[]' | while read -r f; do
  id=$(jq -r .providerId <<< "$f")
  code=$(curl -s -o /tmp/ra-desc.$$ -w '%{http_code}' -H "$(bearer)" \
    "$base/admin/realms/ra-catalog/authentication/required-actions/$id/config-description")
  if [[ $code == 200 ]]; then desc=$(jq -Rs . < /tmp/ra-desc.$$); else desc=null; fi
  jq -c --argjson d "$desc" '{id: .providerId, name: .name, configDescription: $d}' <<< "$f"
done | jq -s .
rm -f /tmp/ra-desc.$$
