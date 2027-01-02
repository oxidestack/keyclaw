# Upgrading

What an existing installation may have to change when it moves to a newer keyclaw.

## Connections to the database over TLS

keyclaw checks the database server as the JDBC drivers of Keycloak 26.5.3 do, with the same settings of `db-url`. An
installation that Keycloak connects with the same URL needs no change. These refuse to start, as Keycloak does:

- **Oracle, `jdbc:oracle:thin:@tcps://...`**: the server's certificate must name the host of the URL, in an alternative
  name or in its common name. Otherwise the start fails with `ORA-17965: Host name(s): "..." does not match the CN`. Give the
  server a certificate for that name, connect by a name the certificate has, or set
  `?oracle.net.ssl_server_dn_match=false` in the URL to leave the name unchecked. A connect descriptor
  (`(DESCRIPTION=...)`) is checked only when it or the URL asks for it (`SSL_SERVER_DN_MATCH`, `SSL_SERVER_CERT_DN`).
- **Oracle with `javax.net.ssl.trustStore` in the URL**: only the certificates of that store are trusted. A server whose
  certificate comes from a public authority needs that authority in the store, or a URL that names none.
- **MySQL and MariaDB without TLS, a user of `caching_sha2_password` or `sha256_password`**: the URL says which key encrypts the
  password, `serverRSAPublicKeyFile=<file>`, or allows asking the server for it, `allowPublicKeyRetrieval=true`. Otherwise the
  start fails with `Public Key Retrieval is not allowed`, unless the server has the login in its cache. A connection over TLS needs neither.
- **MariaDB with `sslMode=verify-ca` or `verify-full` and a certificate outside the trust store**: the database user
  needs a password and the plugin `mysql_native_password` or `ed25519`, which prove the certificate. With another plugin the start
  fails with `Cannot use authentication plugin ... with a Self signed certificates`.

### Options of the URL that ask for TLS

The options of `db-url` select what the JDBC drivers select, in every spelling the drivers have for them. A start that
worked with an earlier keyclaw may be refused now, in most cases by the driver as well:

- **MySQL**: `sslMode` decides when it is given. Without it `verifyServerCertificate=true` checks the certificate
  (`VERIFY_CA`), `requireSSL=true` needs TLS (`REQUIRED`), and `useSSL=true` alone uses TLS when the server has it. These options
  take `true`, `false`, `yes` and `no`; another value, and an `sslMode` without one, refuses the start.
- **MariaDB**: `useSSL=true` checks the certificate and the host name as `sslMode=verify-full` does, and goes before
  `sslMode`. Add `disableSslHostnameVerification=true` to leave the name unchecked, or `trustServerCertificate=true` to leave the
  certificate unchecked. `sslMode` also takes `required`, `verify_identity`, `disabled`, `true` and `false`.
- **MySQL and MariaDB**: an option that asks for TLS and that the driver would pass over (`usessl=true`, `sslmode=VERIFY_CA` for
  MySQL, `useSSL=yes` or `requireSSL=true` for MariaDB) refuses the start, and so does a trust store in an option of another
  name. The message names the mode that was asked for and the one that was selected. `fallbackToSystemTrustStore=false` needs a
  trust store in the URL. `tlsVersions`, `tlsCiphersuites`, `enabledSslProtocolSuites` and `enabledSslCipherSuites` limit
  what is offered.
- **Oracle**: a connect descriptor is read with any spaces, letter case and nesting, and every address of it counts. An
  address needs a `PROTOCOL`. Of a repeated option of the URL the last one counts. A `javax.net.ssl.trustStore` without a value,
  or with its name in another letter case, refuses a connection over TLS.
- **SQL Server**: `encrypt=strict` checks the certificate whatever `trustServerCertificate` says. `encrypt` also takes
  `mandatory`, `optional` and `no`; `trustServerCertificate` takes `true` and `false` only. Of a repeated property the last one counts.
  A property without `=` refuses the start, and so do `trustManagerClass` and `socketFactoryClass`, which name Java
  classes. `sslProtocol` limits the TLS version.
