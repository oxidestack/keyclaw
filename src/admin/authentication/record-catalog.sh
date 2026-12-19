#!/usr/bin/env bash
# Records catalog.json (the authentication provider catalogue keycloak-rs serves) from a running 26.5.3 oracle:
#   docker run -d -p 127.0.0.1:0:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
#     quay.io/keycloak/keycloak:26.5.3 start-dev --features=client-auth-federated,passkeys-conditional-ui-authenticator
#   src/admin/authentication/record-catalog.sh http://127.0.0.1:<port> > src/admin/authentication/catalog.json
# The listings and config descriptions are kept as the oracle wrote them; each provider's display name, configurable
# flag and requirement choices come from an execution listing of a throwaway realm holding one execution per provider.
# The features name every non-default feature that deploys a factory, so the catalogue is the superset; keycloak-rs
# leaves out what the running profile does not deploy (`FACTORY_FEATURES` in mod.rs).
set -euo pipefail
base=${1:?oracle base url}
# Admin tokens live 60 s; a fresh one per call.
bearer() {
  echo "Authorization: Bearer $(curl -sf "$base/realms/master/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin | jq -r .access_token)"
}
get() { curl -sf -H "$(bearer)" "$base/admin/realms/catalog/authentication/$1"; }
post() { curl -sf -o /dev/null -H "$(bearer)" -H 'Content-Type: application/json' -X POST "$base/admin/realms/$1" -d "$2"; }
curl -s -o /dev/null -H "$(bearer)" -X DELETE "$base/admin/realms/catalog" || true
post "" '{"realm":"catalog","enabled":true}'
work=$(mktemp -d)
trap 'rm -rf "$work"; curl -s -o /dev/null -H "$(bearer)" -X DELETE "$base/admin/realms/catalog" || true' EXIT
for l in authenticator-providers form-providers form-action-providers client-authenticator-providers \
  per-client-config-description; do
  get "$l" > "$work/$l.json"
done
for kind in authenticator:basic-flow:authenticator-providers form-action:form-flow:form-action-providers \
  client:client-flow:client-authenticator-providers; do
  IFS=: read -r name type listing <<< "$kind"
  post catalog/authentication/flows "{\"alias\":\"catalog-$name\",\"providerId\":\"$type\",\"topLevel\":true}"
  for id in $(jq -r '.[].id' "$work/$listing.json"); do
    post "catalog/authentication/flows/catalog-$name/executions/execution" "{\"provider\":\"$id\"}"
  done
  get "flows/catalog-$name/executions" | jq --arg kind "$name" \
    '[.[] | {key: .providerId, value: {kind: $kind, displayName, configurable, requirementChoices,
      requirement, authenticationConfig}}] | from_entries' > "$work/factories-$name.json"
done
ids=$(jq -r '.[].id' "$work/authenticator-providers.json" "$work/form-action-providers.json" \
  "$work/client-authenticator-providers.json" "$work/form-providers.json")
echo '{}' > "$work/descriptions.json"
for id in $ids; do
  if body=$(get "config-description/$id"); then
    jq --arg id "$id" --arg body "$body" '. + {($id): $body}' "$work/descriptions.json" > "$work/d.tmp"
    mv "$work/d.tmp" "$work/descriptions.json"
  fi
done
jq -n --slurpfile fa "$work/factories-authenticator.json" --slurpfile ff "$work/factories-form-action.json" \
  --slurpfile fc "$work/factories-client.json" --slurpfile d "$work/descriptions.json" \
  --rawfile ap "$work/authenticator-providers.json" --rawfile fp "$work/form-providers.json" \
  --rawfile fap "$work/form-action-providers.json" --rawfile cap "$work/client-authenticator-providers.json" \
  --rawfile pc "$work/per-client-config-description.json" \
  '{listings: {"authenticator-providers": $ap, "form-providers": $fp, "form-action-providers": $fap,
     "client-authenticator-providers": $cap, "per-client-config-description": $pc},
    factories: ($fa[0] + $ff[0] + $fc[0]), configDescriptions: $d[0]}'
