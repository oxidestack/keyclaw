#!/bin/sh
# Re-records schema-<vendor>.txt from the oracle: start the oracle on an empty database, then
#   record.sh <container> <mariadb|mysql> <database>   (user and password `kc`)
c=$1; cl=$2; db=$3
q() { docker exec "$c" $cl -ukc -pkc -h127.0.0.1 -N -B "$db" -e "$1" 2>/dev/null; }
for t in $(q "SHOW TABLES" | LC_ALL=C sort); do
  echo "-- $t"
  q "SHOW CREATE TABLE \`$t\`" | cut -f2- | sed 's/\\n/\n/g; s/ AUTO_INCREMENT=[0-9]*//'
  echo
done
echo "-- DATABASECHANGELOG"
q "SELECT ID,AUTHOR,FILENAME,ORDEREXECUTED,MD5SUM,DESCRIPTION,COMMENTS,EXECTYPE,IFNULL(CONTEXTS,'NULL'),IFNULL(LABELS,'NULL'),LIQUIBASE,IFNULL(TAG,'NULL') FROM DATABASECHANGELOG ORDER BY ORDEREXECUTED"
echo "-- DATABASECHANGELOGLOCK"
q "SELECT ID,LOCKED,IFNULL(LOCKEDBY,'NULL') FROM DATABASECHANGELOGLOCK ORDER BY ID"
echo "-- MIGRATION_MODEL"
q "SELECT ID,VERSION FROM MIGRATION_MODEL"
