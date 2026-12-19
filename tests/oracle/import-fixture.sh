#!/bin/sh
# Loads a fixture of tests/oracle (a Data Pump export written by record-upgrade.sh) into an existing Oracle user, on the stand
# that runs the Oracle Database container. Usage:  import-fixture.sh <version> <user>
# Environment: KEYCLOAK_RS_ORACLE_SSH  the ssh command that reaches the stand (default: run docker here);
#              KEYCLOAK_RS_ORACLE_CONTAINER  the container (default kc1274-oracledb, record-failures.py --servers);
#              KEYCLOAK_RS_ORACLE_SYSTEM_PASSWORD  (default Kc_Passw0rd1).
set -eu
v=${1:?version}; user=${2:?user}
here=$(cd "$(dirname "$0")" && pwd)
c=${KEYCLOAK_RS_ORACLE_CONTAINER:-kc1274-oracledb}
pw=${KEYCLOAK_RS_ORACLE_SYSTEM_PASSWORD:-Kc_Passw0rd1}
t=$(echo "$v" | tr -d .)
remote() { if [ -n "${KEYCLOAK_RS_ORACLE_SSH:-}" ]; then $KEYCLOAK_RS_ORACLE_SSH "$@"; else sh -c "$*"; fi; }
dir=$(remote "docker exec -i $c sh -c \"echo \\\"SELECT directory_path FROM dba_directories WHERE directory_name='DATA_PUMP_DIR';\\\" | sqlplus -s -L \\\"sys/$pw@//localhost:1521/FREEPDB1 as sysdba\\\"\"" | grep '^/' | tr -d ' \r')
gzip -dc "$here/old-$v.dmp.gz" | remote "docker exec -i $c sh -c 'cat > $dir/old-$v.dmp'"
remote "docker exec $c impdp system/$pw@//localhost:1521/FREEPDB1 directory=DATA_PUMP_DIR dumpfile=old-$v.dmp logfile=imp-$user.log remap_schema=OLD$t:$user table_exists_action=replace exclude=user" >&2
