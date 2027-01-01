Test-only TLS material for the `ldap` scenario sidecar; never a real key. Generated 2026-11-09 with
JDK `keytool` (RSA 2048, validity 100 years, password `changeit` everywhere):

    keytool -genkeypair -alias ldap -keyalg RSA -keysize 2048 -validity 36500 -dname CN=localhost \
      -ext SAN=dns:localhost,dns:host.docker.internal,ip:127.0.0.1 -keystore ldap-server.jks -storepass changeit -keypass changeit
    keytool -exportcert -rfc -alias ldap -keystore ldap-server.jks -storepass changeit -file ldap-server.pem
    keytool -importcert -noprompt -alias ldap -file ldap-server.pem -keystore ldap-truststore.jks -storepass changeit
    keytool -genkeypair -alias other -keyalg RSA -keysize 2048 -validity 36500 -dname CN=other -keystore ldap-untrusting-truststore.jks -storepass changeit -keypass changeit

- `ldap-server.jks`: the sidecar's key store (ApacheDS `keystoreFile`, `certificatePassword`).
- `ldap-truststore.jks`: trusts the sidecar's certificate (the Keycloak truststore SPI file in scenarios).
- `ldap-untrusting-truststore.jks`: holds an unrelated self-signed entry only: the `SSLHandshakeFailed` case.
- `ldap-ca.pem`, `ldap-server-expired.jks`, `ldap-server-wronghost.jks`: a throwaway CA (2027-01-01, its private key
  not kept) and two server certificates it issued, one valid from 2000-01-01 for one day, one for `ldap.example.org`
  only. Each key store holds the single entry `ldap` with its chain (ApacheDS refuses a second entry). A scenario
  trusts the CA and picks the key store with `ldap_key_store`.
