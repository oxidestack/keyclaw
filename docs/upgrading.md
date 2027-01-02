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
