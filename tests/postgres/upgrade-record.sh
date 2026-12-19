#!/bin/sh
# upgrade-record.sh <database>: the canonical text of a Keycloak database, run inside a postgres container as the
# `keycloak` role. The probe records the oracle's goldens with it and tests/postgres_upgrade.rs runs the
# same script on keyclaw's result, so the two texts come from one definition.
db=$1
q() { psql -U keycloak -d "$db" -X -q -At -F '|' -c "$1"; }
echo "-- schema"
pg_dump -U keycloak --schema-only --no-owner --no-privileges "$db" | grep -v -e '^\\restrict ' -e '^\\unrestrict '
echo "-- DATABASECHANGELOG"
q "SELECT id,author,filename,orderexecuted,md5sum,description,comments,exectype,coalesce(contexts,'NULL'),coalesce(labels,'NULL'),liquibase,coalesce(tag,'NULL') FROM databasechangelog ORDER BY orderexecuted"
echo "-- DATABASECHANGELOGLOCK"
q "SELECT id,locked FROM databasechangeloglock ORDER BY id"
echo "-- MIGRATION_MODEL"
q "SELECT version FROM migration_model ORDER BY version"
# server_config holds the JGroups certificate and address sequence, which keyclaw (no JGroups) never writes
echo "-- counts"
for t in $(q "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name NOT IN ('databasechangelog','databasechangeloglock','migration_model','server_config') ORDER BY table_name"); do
  echo "$t|$(q "SELECT count(*) FROM $t")"
done
echo "-- scopes"
q "SELECT r.name, s.name, s.protocol, coalesce(s.description,'NULL') FROM client_scope s JOIN realm r ON r.id = s.realm_id ORDER BY 1,2"
echo "-- scope attributes"
q "SELECT r.name, s.name, a.name, a.value FROM client_scope_attributes a JOIN client_scope s ON s.id = a.scope_id JOIN realm r ON r.id = s.realm_id ORDER BY 1,2,3"
echo "-- scope mappers"
q "SELECT r.name, s.name, m.name, m.protocol, m.protocol_mapper_name, c.name, c.value FROM protocol_mapper m JOIN client_scope s ON s.id = m.client_scope_id JOIN realm r ON r.id = s.realm_id LEFT JOIN protocol_mapper_config c ON c.protocol_mapper_id = m.id ORDER BY 1,2,3,6"
echo "-- default scopes"
q "SELECT r.name, coalesce(c.client_id,'<realm>'), s.name, d.default_scope FROM (SELECT realm_id AS rid, NULL AS cid, scope_id, default_scope FROM default_client_scope UNION ALL SELECT NULL, client_id, scope_id, default_scope FROM client_scope_client) d JOIN client_scope s ON s.id = d.scope_id JOIN realm r ON r.id = s.realm_id LEFT JOIN client c ON c.id = d.cid ORDER BY 1,2,3,4"
echo "-- required actions"
q "SELECT r.name, a.alias, a.name, a.enabled, a.default_action, a.provider_id, a.priority FROM required_action_provider a JOIN realm r ON r.id = a.realm_id ORDER BY 1,2"
echo "-- clients"
q "SELECT r.name, c.client_id, c.protocol, c.full_scope_allowed, c.enabled, c.bearer_only, c.public_client FROM client c JOIN realm r ON r.id = c.realm_id ORDER BY 1,2"
echo "-- client attributes"
q "SELECT r.name, c.client_id, a.name, a.value FROM client_attributes a JOIN client c ON c.id = a.client_id JOIN realm r ON r.id = c.realm_id ORDER BY 1,2,3"
echo "-- realm attributes"
q "SELECT r.name, a.name, a.value FROM realm_attribute a JOIN realm r ON r.id = a.realm_id ORDER BY 1,2"
echo "-- components"
q "SELECT r.name, c.name, c.provider_type, c.provider_id FROM component c JOIN realm r ON r.id = c.realm_id ORDER BY 1,2,3,4"
echo "-- identity providers"
q "SELECT r.name, i.provider_alias, i.provider_id, i.enabled, coalesce(i.organization_id,'NULL'), coalesce(i.hide_on_login::text,'NULL'), coalesce(i.link_only::text,'NULL') FROM identity_provider i JOIN realm r ON r.id = i.realm_id ORDER BY 1,2"
