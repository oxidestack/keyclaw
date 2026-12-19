# Staging

The staging vocabulary behind the `M0` to `M8` labels used in `docs/divergences.md`, in code comments and in test
names. Oracle: `quay.io/keycloak/keycloak:26.5.3`. Order follows what typical Keycloak deployments need first; every
milestone ends with the oracle and keycloak-rs giving the same result on the suites it names. Divergences and skip
lists are to-do lists, never accepted state.

## M0 - Harness, image and oracle

- Oracle scenario harness: JSON scenarios, goldens recorded from the oracle, normalisation of what is random or
  time-based by design (`kid`, signatures, `iat`/`exp`, `jti`, session ids, UUIDs).
- The image shape: `/opt/keycloak` layout, `kc.sh` (`start`, `start-dev`, `build`, `show-config`), `conf/keycloak.conf`,
  options from CLI / `KC_*` env / conf file, startup log lines, management interface on 9000 (`/health/*`, `/metrics`).
- Upstream harness: `keycloak-tests-base:26.5.3` from Maven Central with our own server plug-in
  (`kc.test.server=rs`), skip lists; upstream's test providers recognised natively.
- Exit: `testcontainers-keycloak` 4.1.1 starts the image and reaches `/health/started`.

## M1 - Headless OIDC and the core admin API

- Persistence on PostgreSQL: golden-snapshot initialisation of an empty database, read-only fingerprint check of an
  existing one, master realm and bootstrap admin, realm defaults on create, generated keys.
- Token endpoint: password, refresh, client credentials grants; token formats, default client scopes and protocol
  mappers; JWKS, discovery, realm info, introspection, revocation, userinfo, backchannel logout.
- Hostname v2 and proxy headers, TLS (PEM, PKCS12, JKS), brute-force detection, user profile, required actions.
- `start-dev` on the dev-file store: Keycloak's own H2 2.3.230 files under `data/h2`, through an H2 port.
- Admin REST core: realms, users, credentials, groups, roles, clients, client scopes, protocol mappers, attack detection.
- Exit: the T1 tranche of `keycloak-tests-base` (`oauth/*`, `keys/*`, admin core), keycloak-admin-client's mocha suite,
  keycloak-client's admin tests; image swap on an existing 26.5.3 database and back.

## M2 - Browser login, themes and consoles

- Authorization endpoint, authentication flows and executions, cookies and sessions, PKCE, consent, front-channel
  logout, required-action pages, OTP and WebAuthn, email (SMTP and templates).
- FreeMarker 2.3.32 port rendering upstream's themes verbatim, custom themes from `themes/` and JARs.
- Account REST API; admin and account console bundles served as upstream builds them.
- Error pages: a request outside every resource with `Accept: text/html` gets the login theme's error page, not the
  JSON 404.
- Exit: browser-driven upstream tests, keycloak-js's suite, admin-ui and account-ui Playwright suites.

## M3 - The rest of the admin API, events, import and export

- Remaining admin REST resources, partial import/export, `kc.sh export`/`import`, `--import-realm`, events and admin
  events, required-action and flow configuration through the API.
- Exit: keycloak-config-cli, terraform-provider-keycloak, gocloak and python-keycloak suites.

## M4 - Other databases

MySQL, MariaDB, SQL Server and Oracle, each with its golden schema snapshot.

## M5 - Federation and brokering

LDAP and Kerberos user federation, identity brokering (OIDC, SAML, social), the SAML protocol, organizations.

## M6 - Advanced OAuth

Token exchange, device authorization, CIBA, PAR, DPoP, client policies and FAPI, authorization services (UMA).

## M7 - Clustering

Infinispan 15.0.19 port, JGroups 5.3.16, JDBC_PING2 discovery, Keycloak's ProtoStream schema; keycloak-rs clusters
with itself and with real Keycloak nodes during a rolling swap.

## M8 - Custom provider JARs

The foreign runtime for arbitrary provider JARs, after measuring published third-party providers.

## After parity - performance beyond the oracle

Until every upstream suite passes, a path is optimised only when keycloak-rs is measurably slower than the oracle on
it. Targets past the oracle (writes <= 10 ms at any realm count, reads many times faster, 100k+ rps) wait for full
parity.
