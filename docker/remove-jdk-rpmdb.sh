#!/bin/sh
# Deletes the rows of the JDK's RPM packages (java-21-openjdk-headless, javapackages-filesystem, tzdata-java) from an
# RPM database in sqlite format, as `rpm -e --justdb` would, for the Dockerfile's `rpmdb` stage:
# the oracle image carries the database but no `rpm` to edit it. Usage: remove-jdk-rpmdb.sh <rpmdb.sqlite>
set -eu
db=$1
tables=$(sqlite3 "$db" "SELECT name FROM sqlite_master WHERE type = 'table'")
{
    echo "CREATE TEMP TABLE gone AS SELECT hnum FROM Name WHERE key IN \
('java-21-openjdk-headless', 'javapackages-filesystem', 'tzdata-java');"
    for t in $tables; do
        if sqlite3 "$db" "SELECT 1 FROM pragma_table_info('$t') WHERE name = 'hnum'" | grep -q 1; then
            echo "DELETE FROM \"$t\" WHERE hnum IN (SELECT hnum FROM gone);"
        fi
    done
    echo "VACUUM;"
} | sqlite3 "$db"
left=$(sqlite3 "$db" "SELECT count(*) FROM Name WHERE key IN \
('java-21-openjdk-headless', 'javapackages-filesystem', 'tzdata-java') OR key LIKE '%openjdk%'")
[ "$left" = 0 ] || { echo "remove-jdk-rpmdb.sh: $left JDK package rows are left" >&2; exit 1; }
