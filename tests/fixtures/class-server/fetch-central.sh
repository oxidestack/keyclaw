#!/bin/sh
# Fetches the class-server JARs that come from Maven Central and are not copied by `make old-suite-fixtures`
#  into this directory, each checked against Central's published sha1 and stored with a .sha1 of its bytes:
#   - keycloak-tests-utils-shared-26.5.3.jar: org.keycloak.testsuite.util.oauth.* (the old suite's OAuth client), the
#     unmodified upstream 26.5.3 build of upstream/keycloak/tests/utils-shared;
#   - commons-configuration 1.10 and commons-lang 2.6: what LDAPTestConfiguration (tests/base, loaded by
#     LDAPTestContext.init) needs and the server does not ship; versions as in testsuite/integration-arquillian/tests/base/pom.xml.
set -eu
cd "$(dirname "$0")"
base=https://repo1.maven.org/maven2
for gav in org/keycloak/tests/keycloak-tests-utils-shared/26.5.3 commons-configuration/commons-configuration/1.10 \
	commons-lang/commons-lang/2.6; do
	art=$(basename "$(dirname "$gav")")
	jar=$art-$(basename "$gav").jar
	curl -fsSo "$jar" "$base/$gav/$jar"
	want=$(curl -fsS "$base/$gav/$jar.sha1" | cut -d' ' -f1)
	got=$(shasum -a 1 "$jar" | cut -d' ' -f1)
	[ "$want" = "$got" ] || { echo "sha1 mismatch for $jar: central $want, got $got" >&2; rm -f "$jar"; exit 1; }
	printf %s "$got" > "$jar.sha1"
done
