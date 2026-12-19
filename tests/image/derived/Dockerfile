# A derived image in the shape of Keycloak's container guide (https://www.keycloak.org/server/containers): a builder
# stage runs `kc.sh build` with build options from the environment, the final stage copies the built home and starts
# with `start --optimized`. tests/image.rs builds it from the oracle image and from keycloak-rs's image.
ARG BASE=quay.io/keycloak/keycloak:26.5.3
FROM ${BASE} AS builder

# Enable health and metrics support
ENV KC_HEALTH_ENABLED=true
ENV KC_METRICS_ENABLED=true

WORKDIR /opt/keycloak
RUN /opt/keycloak/bin/kc.sh build

FROM ${BASE}
COPY --from=builder /opt/keycloak/ /opt/keycloak/

ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
