# The `ldap` scenario sidecar: upstream's embedded ApacheDS (`org.keycloak.util.ldap.LDAPEmbeddedServer`,
# util/embedded-ldap at 26.5.3), the directory upstream's own LDAP tests run against, so its default tree, its users
# and its bind DN (`uid=admin,ou=system` / `secret`, ldap-connection.properties) carry over unchanged. Built by
# tests/common/ldap.rs on first use as keycloak-rs-ldap:26.5.3; the image Makefile's upstream jobs already use.
FROM maven:3.9.16-eclipse-temurin-21-noble@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320
WORKDIR /ldap
COPY pom.xml .
COPY settings-mirror.xml .
# Maven Central is reached from CI runners that now and then answer slowly or not at all (a GitHub runner once spent
# 452 s failing to resolve the `dependency` prefix). So the plugin is named by its full coordinates (no prefix lookup
# in plugin-group metadata), every request is bounded, the resolver retries each one, and attempts 2 and 3 go to
# Google's mirror of Central (settings-mirror.xml) instead of Central itself.
RUN ok=0; \
    for attempt in 1 2 3; do \
      settings=; [ "$attempt" -gt 1 ] && settings="-s settings-mirror.xml"; \
      mvn -q -B $settings \
        org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies \
        -DincludeScope=runtime -DoutputDirectory=/ldap/lib \
        -Daether.connector.connectTimeout=20000 -Daether.connector.requestTimeout=60000 \
        -Daether.connector.http.retryHandler.count=5 \
        && ok=1 && break; \
      echo "mvn attempt $attempt failed" >&2; sleep $((attempt * 10)); \
    done; \
    [ "$ok" = 1 ] && rm -rf /root/.m2
COPY default-users.ldif /ldif/default-users.ldif
EXPOSE 10389
# The scenario's LDIF is copied to /ldif/scenario.ldif before the container starts; LDAP_LDIF names another one.
ENV LDAP_LDIF=/ldif/scenario.ldif
ENTRYPOINT ["sh", "-c", "exec java -Dldap.host=0.0.0.0 -Dldap.port=10389 -Dldap.ldif=\"$LDAP_LDIF\" -cp '/ldap/lib/*' org.keycloak.util.ldap.LDAPEmbeddedServer"]
