# Third-party and generated binary files

Every tracked binary file over 100 KB, outside the documentation trees, with where it came from, under what licence,
and why it is in the repository. Sizes are in bytes. Hashes of the JARs under `tests/fixtures/` sit beside them as
`<name>.sha1`. The reference oracle is the unmodified `quay.io/keycloak/keycloak:26.5.3` image.

Keycloak, the code and the artifacts it builds, is licensed under the Apache License 2.0 (see `NOTICE`). Files
copied verbatim from it stay byte for byte as the oracle ships them.

## Why these stay in the repository

OpenSSF Scorecard's Binary-Artifacts check counts every tracked JAR. They stay, on purpose, to keep the build and the
test run offline-capable and byte-reproducible:

- the four theme archives are compile-time inputs (`include_bytes!`), copied from the oracle image rather than
  published as one set anywhere else; fetching them at build time would make `cargo build` depend on the network
  and on an image pull;
- the test archives are either built from the pinned `upstream/keycloak` submodule (not published on Maven Central),
  or Central artifacts at a fixed version, each with a `.sha1` of its bytes that `class-server/fetch-central.sh` and
  the old-suite fixtures target check. Moving only the Central ones out would remove a minority of the files
  and leave the check's result unchanged while making the offline test run depend on the network.

## Keycloak theme archives (`src/theme/jars/`)

Copied unmodified from the oracle image's `lib/lib/main`. They are embedded in the binary with `include_bytes!`
(`src/theme/mod.rs`) and read the way the JVM reads a theme: the Freemarker templates, message bundles, CSS and scripts
of the login, account, admin and email themes are the contract, and the server answers with them byte for byte.

| File | Size | Contents | Licence |
|---|---:|---|---|
| `org.keycloak.keycloak-themes-vendor-26.5.3.jar` | 15412415 | `keycloak-themes-vendor`: PatternFly 3, 4 and 5, React, React DOM, rfc4648 and a web-crypto shim, as Keycloak bundles them | Apache-2.0 (Keycloak); the bundled libraries keep their own permissive licences (PatternFly MIT, React MIT) |
| `org.keycloak.keycloak-admin-ui-26.5.3.jar` | 5467642 | `keycloak.v2` admin theme: `index.ftl`, the Vite build and its manifest | Apache-2.0 |
| `org.keycloak.keycloak-account-ui-26.5.3.jar` | 1651040 | `keycloak.v3` account theme: message bundles, `index.ftl`, `content.json`, the Vite build | Apache-2.0 |
| `org.keycloak.keycloak-themes-26.5.3.jar` | 1042400 | `keycloak-themes`: base, login, email and account themes | Apache-2.0 |

## Keycloak test-suite archives (`tests/fixtures/class-server/`, `tests/fixtures/providers/`)

Used by oracle scenarios that deploy Java test classes and test providers into the server under test, so that
the same scenario can be recorded on the oracle and replayed against keyclaw (the `class_server` scenario option,
and the `providers` fixtures). The archives are Java bytecode; keyclaw does not execute them, it reads the class
files and the service and script descriptors they carry.

Two origins, both Apache-2.0, each file with a `.sha1` of its bytes:

- the `integration-arquillian-*` archives are built from the read-only submodule `upstream/keycloak` at tag 26.5.3
  (the old Arquillian test suite) and copied unmodified by `make old-suite-fixtures` (`mk/old-suite-fixtures.mk`);
- the `keycloak-*` archives are Keycloak's own 26.5.3 test artifacts as published on Maven Central
  (`org.keycloak`, `org.keycloak.tests`), unmodified.

| File | Size |
|---|---:|
| `class-server/integration-arquillian-tests-base-26.5.3-tests.jar` | 4966678 |
| `class-server/keycloak-tests-base-26.5.3-tests.jar` | 1347918 |
| `class-server/integration-arquillian-tests-base-26.5.3.jar` | 681805 |
| `class-server/keycloak-test-framework-core-26.5.3.jar` | 235286 |
| `providers/integration-arquillian-testsuite-providers-26.5.3.jar` | 311285 |

Third-party libraries the test classes need that the server image does not ship. Fetched from Maven Central
(`https://repo1.maven.org/maven2`) at the version named, unmodified, each with a `.sha1` of its bytes
(`class-server/fetch-central.sh` fetches the ones it lists and checks them against Central's published sha1).

| File | Size | Licence |
|---|---:|---|
| `class-server/junit-4.13.2.jar` | 384581 | Eclipse Public License 1.0 |
| `class-server/commons-configuration-1.10.jar` | 362679 | Apache-2.0 |
| `class-server/commons-lang-2.6.jar` | 284220 | Apache-2.0 |
| `class-server/junit-jupiter-api-5.13.4.jar` | 240237 | Eclipse Public License 2.0 |
| `class-server/junit-platform-commons-1.13.4.jar` | 158512 | Eclipse Public License 2.0 |
| `class-server/hamcrest-2.2.jar` | 123360 | BSD-3-Clause |

The smaller archives in the same two directories (under 100 KB) follow the same rules; `providers/script-*.jar`
are keyclaw's own minimal script-provider probes, not upstream artifacts.

## Recorded database files

Written by real Keycloak, never by hand. They hold Keycloak's own default schema and master-realm rows (Apache-2.0
output of Keycloak) in the storage format of the database that produced them; the database engines are not
redistributed.

| File | Size | Source | Why it is here |
|---|---:|---|---|
| `tests/fixtures/user_storage_sync/keycloakdb.mv.db` | 1118208 | H2 dev-file database written by the 26.5.3 oracle (`start-dev`, test providers deployed, one realm imported over the admin REST API) | scenario `user_storage_sync_restart`: after a restart the sync tasks of existing user storage providers are rescheduled |
| `tests/fixtures/dev-file-lock/keycloakdb.mv.db` | 753664 | H2 dev-file database from the oracle's first `start-dev`, then its Liquibase lock rows set to `LOCKED=TRUE` with the H2 2.3.230 shell from the oracle image | process scenario `dev_file_liquibase_lock`: a stale lock must not stop start-up |
| `tests/mssql/old-{23.0.7,24.0.5,25.0.6,26.0.8,26.2.5}.bak` | 809984 to 892416 each | compressed SQL Server 2022 backups of the schema a real Keycloak of that old version created; recorded by `tests/mssql/record-upgrade.sh` on a native amd64 host | upgrade test: the 26.5.3 oracle and keyclaw each update the old schema, and the results are compared |
| `tests/oracle/old-{23.0.7,24.0.5,25.0.6,26.0.8,26.2.5}.dmp.gz` | 417615 to 431827 each | Oracle Data Pump exports of the same old schemas on Oracle Database Free; recorded by `tests/oracle/record-upgrade.sh` on a native amd64 host | same upgrade test for Oracle |
| `tests/mysql/old-23.0.7-mysql.sql` | 200867 | `mysqldump` (8.4.13) of the old 23.0.7 schema (MariaDB counterpart alongside), recorded by the scripts in `tests/mysql/` | same upgrade test for MySQL |

The `.bak` and `.dmp.gz` files are marked `-text -diff` in `.gitattributes`.

## Other

| File | Size | Source and licence | Why it is here |
|---|---:|---|---|
| `src/admin/components/class_path.zip` | 460662 | Generated by keyclaw's own script from probes of a fresh `start-dev` oracle: two sorted, front-coded lists of class names the oracle's `Class.forName` accepts and rejects. Data about Keycloak's class path, no code. | `ComponentResource.getSubcomponentConfig` answers by that table (`src/admin/components/class_path.rs`) |
| `tests/fixtures/truststore/keycloak-truststore.p12` | 237610 | Upstream test resource of `TruststoreDistTest` (`upstream/keycloak/quarkus/tests/integration`), verbatim. Apache-2.0. | process scenario `truststore_pkcs12_unprotected`: a PKCS12 truststore is loaded with a null password |
| `third_party/oracledb/doc/images/rust-oracledb-arch.png` | 1015794 | Image of the vendored `oracledb` crate's documentation (rust-oracledb, Oracle). Dual-licensed UPL-1.0 or Apache-2.0, see `third_party/oracledb/LICENSE.txt` and `NOTICE.txt`. | referenced by that crate's `doc/introduction.md`; the crate is vendored whole |

## Text files that tools report as binary

These are tracked as text but exceed 100 KB; listed so the inventory is complete. Recorded scenario goldens
(`tests/scenarios/*.golden.json`, `tests/process/*.golden.json`) are the oracle's own answers, recorded with
`make record`. Others:

- `src/theme/sanitize/vectors.json` (253081), `inputs.json` (125041): inputs and the oracle's
  `KeycloakSanitizerMethod` outputs for them, recorded by `src/theme/sanitize/record.sh`.
- `src/management/openapi/ui/swagger-ui-bundle.js`, `swagger-ui-standalone-preset.js`, their `.map` files and
  `swagger-ui.css`(`.map`): the Swagger UI that the oracle serves at `/openapi/ui`, copied verbatim from
  `META-INF/resources/openapi-ui/` of the oracle's `lib/quarkus/generated-bytecode.jar` (io.smallrye:smallrye-open-api-ui
  with Swagger UI). Apache-2.0; the bundle's own licence notices are in its comments. The served files must match the
  oracle's byte for byte.
