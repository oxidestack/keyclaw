# LDAP fixtures: provenance

Directories the `ldap` scenario field loads into the sidecar (upstream's embedded ApacheDS, see `Dockerfile`).

| File | Source |
|---|---|
| `default-users.ldif` | **Verbatim** copy of `upstream/keycloak/util/embedded-ldap/src/main/resources/ldap/default-users.ldif` (26.5.3), the embedded server's own default tree. Byte-identical; do not edit. It carries `jbrown`, `bwilson` and the roles OUs, as upstream's does. |
| `testing-ldap.ldif` | **Our own fixture**, not upstream's `LDAPRule` `users.ldif`: `default-users.ldif` plus an `ou=Groups` entry (the only difference), so the `testsuite_providers_ldap_*` scenarios have both `ou=People` users and a groups container. Upstream's `LDAPRule` loads `testsuite/.../test/resources/ldap/users.ldif` (organisational units only, no users); the scenarios here were recorded against this richer tree and their goldens depend on its users. |
| `fed-provider-export.json` | **Verbatim** copy of `upstream/keycloak/testsuite/integration-arquillian/tests/base/src/test/resources/ldap/fed-provider-export.json` (26.5.3), the realm `LDAPLegacyImportTest` imports. Byte-identical; its `ldap://localhost:10389` is replaced at send time by the scenario's `fixture_replace` body piece. |
| all others (`case-duplicate`, `group-join`, `mapper-*`, `multi-names`, `no-uid`, `sync-*`) | Our own, written for the scenario named by their commit; none is copied from upstream. |
| `Dockerfile`, `pom.xml`, `settings-mirror.xml` | Ours: build the sidecar image (the settings send the build's retries to a mirror of Central). |
