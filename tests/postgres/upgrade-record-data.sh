#!/bin/sh
# upgrade-record-data.sh <database>: data sections of the canonical text for the 23.x-25.x fixtures, after
# upgrade-record.sh: what the custom changes of the change sets act on (consents, identity provider config, groups).
db=$1
q() { psql -U keycloak -d "$db" -X -q -At -F '|' -c "$1"; }
echo "-- user consents"
q "SELECT id,client_id,coalesce(client_storage_provider,'NULL'),coalesce(external_client_id,'NULL'),user_id FROM user_consent ORDER BY id"
echo "-- user consent constraints"
q "SELECT conname, contype FROM pg_constraint WHERE conrelid = 'user_consent'::regclass AND contype = 'u' ORDER BY 1"
echo "-- federated required actions"
q "SELECT user_id,required_action FROM fed_user_required_action ORDER BY 1,2"
echo "-- identity provider config"
q "SELECT identity_provider_id,name,value FROM identity_provider_config ORDER BY 1,2"
echo "-- groups"
q "SELECT g.id,g.name,coalesce(to_jsonb(g)->>'type','-') FROM keycloak_group g ORDER BY g.id"
echo "-- identity provider columns"
q "SELECT i.internal_id,coalesce(to_jsonb(i)->>'organization_id','NULL'),coalesce(to_jsonb(i)->>'hide_on_login','-') FROM identity_provider i ORDER BY 1"
