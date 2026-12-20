# Drop-in for quay.io/keycloak/keycloak:26.5.3: the same base, packages, /opt/keycloak layout, user,
# ports, environment and entrypoint, so the image can replace the oracle in `docker run`, compose files, Helm charts
# and `FROM` Dockerfiles. The final stage follows upstream's recipe, `upstream/keycloak/quarkus/container/Dockerfile`,
# with keycloak-rs's binary standing where the distribution's `bin/kc.sh` stands.

# The oracle image, whose operating system files this image reuses (see the `os` stage).
ARG ORACLE_IMAGE=quay.io/keycloak/keycloak:26.5.3@sha256:5a236ae4dd8ece77490115bace15a11a4d15e9cbcf58a490b95a7da2cd71d32a

# keyclaw, kcadm and kcreg (client-cli-rs) as static binaries, so they run on the ubi9-micro base whatever
# its glibc. The stage runs on the build host's platform and cross-compiles for the target's (`make image PLATFORMS=linux/amd64,linux/arm64`):
# compiling under emulation would take hours. Cross builds compile `ring`'s C code with zig (`target-cc`), which
# carries the target's musl headers, and link with Rust's own rust-lld against its self-contained musl, which makes a
# static-pie binary. zig links a static binary at a fixed address (0x1000000), and QEMU 7.0's user-mode emulator (the
# binfmt handler of a macOS Docker VM, where the amd64 image runs on Apple silicon) crashed while mapping it in ~1 % of
# starts, before the binary ran; a position-independent binary does not trip it. A build for the host's
# own architecture uses plain cargo.
FROM --platform=$BUILDPLATFORM rust:1-alpine@sha256:68c96a48cf7f805dc474b7f73379b03b79753d9894bf35d2fbdfa5c59b06e8b0 AS build
ARG BUILDARCH
ARG TARGETARCH
RUN apk add --no-cache musl-dev \
    && if [ "$TARGETARCH" != "$BUILDARCH" ]; then apk add --no-cache zig; fi
# `target-cc` drops cc-rs's `--target=<rust triple>`, which zig does not parse, and passes zig's own.
RUN case "$TARGETARCH" in amd64) t=x86_64 ;; arm64) t=aarch64 ;; *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1 ;; \
    esac && rustup target add $t-unknown-linux-musl && echo $t-unknown-linux-musl > /target-triple \
    && printf '#!/bin/sh\nfor a; do shift; case "$a" in --target=*) ;; *) set -- "$@" "$a" ;; esac; done\nexec zig cc -target %s-linux-musl "$@"\n' \
        $t > /usr/local/bin/target-cc \
    && printf '#!/bin/sh\nexec zig ar "$@"\n' > /usr/local/bin/target-ar \
    && chmod +x /usr/local/bin/target-cc /usr/local/bin/target-ar
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
# Vendored crates that Cargo.toml's [patch.crates-io] points at (third_party/mysql_async).
COPY third_party ./third_party
# The target cache mount is one per Docker host, shared by every checkout and worktree that builds this image, and
# cargo judges a workspace crate fresh when its sources are older than the cached build output. COPY keeps the
# context's mtimes, so a tree edited before another tree's last build would ship that other tree's binary. Touching the copied sources makes cargo rebuild the workspace crates from this tree (dependencies stay
# cached, and an unchanged tree never gets here: the layer cache answers). `sharing=locked` holds the mount from the
# touch to the copy, so a concurrent build can neither outdate the touch nor replace the binary before it is copied.
# Each target triple has its own directory under the mount. The linker strips the binary (`strip` on the build host
# reads its own architecture only).
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    t=$(cat /target-triple) \
    && find Cargo.toml Cargo.lock src crates third_party -exec touch {} + \
    && if [ "$TARGETARCH" != "$BUILDARCH" ]; then export TARGET_CC=target-cc TARGET_AR=target-ar \
        RUSTFLAGS="-Clinker=rust-lld -Clinker-flavor=ld.lld"; fi \
    && CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --locked -p keyclaw -p client-cli --target $t \
    && cp target/$t/release/keyclaw target/$t/release/kcadm target/$t/release/kcreg /

# The oracle's RPM database without the JDK's packages (`oracle` is the oracle image itself): the `os` stage drops the JDK's files, this drops
# their rows, so the image's package list names no JDK either. Alpine's `sqlite` stands in for the `rpm` the oracle
# image does not carry; the database is the oracle's own, edited by `docker/remove-jdk-rpmdb.sh`.
FROM ${ORACLE_IMAGE} AS oracle

FROM --platform=$BUILDPLATFORM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS rpmdb
RUN apk add --no-cache sqlite
COPY --from=oracle /var/lib/rpm/rpmdb.sqlite /rpmdb/rpmdb.sqlite
COPY docker/remove-jdk-rpmdb.sh /remove-jdk-rpmdb.sh
RUN sh /remove-jdk-rpmdb.sh /rpmdb/rpmdb.sqlite

# The operating system: the oracle image's own, with its Keycloak distribution removed. Upstream builds it from
# ubi9-micro plus a `ubi-null.sh` rootfs (java-21-openjdk-headless, glibc-langpack-en, findutils), but rebuilding that
# today installs newer packages than the frozen oracle carries (RHEL 9.8, another JDK), which `FROM` Dockerfiles see
# (`/etc/os-release`). Taking the oracle's files keeps every byte of them identical, except the JDK: no JDK or JRE is
# in this image (user 2026-10-17), so `docker/remove-jdk.sh` removes it and the `rpmdb` stage's database
# replaces the oracle's. Nothing in keycloak-rs, kcadm or kcreg runs `java`.
FROM ${ORACLE_IMAGE} AS os
USER root
COPY docker/remove-jdk.sh /remove-jdk.sh
RUN rm -rf /opt/keycloak && sh /remove-jdk.sh && rm /remove-jdk.sh
COPY --from=rpmdb /rpmdb/rpmdb.sqlite /var/lib/rpm/rpmdb.sqlite

# The distribution directory, as upstream's `quarkus/dist/assembly.xml` lays it out, minus what keycloak-rs has no
# counterpart for yet (the JVM application under `lib/`; docs/divergences.md).
FROM os AS dist
ARG KEYCLOAK_VERSION=26.5.3
ARG DIST=upstream/keycloak/quarkus/dist/src/main
COPY ${DIST}/content/bin/kc.bat ${DIST}/content/bin/federation-sssd-setup.sh /opt/keycloak/bin/
COPY --from=build /keyclaw /opt/keycloak/bin/kc.sh
# The admin and registration CLIs at the oracle's paths (`bin/kcadm.sh`, `bin/kcreg.sh`): client-cli-rs's binaries
# stand where the oracle's scripts stand. `bin/client/` (the JARs) and the `.bat` files are gone.
COPY --from=build /kcadm /opt/keycloak/bin/kcadm.sh
COPY --from=build /kcreg /opt/keycloak/bin/kcreg.sh
COPY ${DIST}/content/conf/ /opt/keycloak/conf/
COPY upstream/keycloak/quarkus/runtime/src/main/resources/cache-ispn.xml /opt/keycloak/conf/
COPY ${DIST}/content/providers/ /opt/keycloak/providers/
COPY ${DIST}/content/themes/ /opt/keycloak/themes/
COPY ${DIST}/README.md ${DIST}/version.txt upstream/keycloak/LICENSE.txt /opt/keycloak/
# Maven-filtered files (`<filtered>true</filtered>` in assembly.xml) get the values Maven gives them.
RUN sed -i -e 's/${project.build-name}/Keycloak/' -e "s/\${project.version}/${KEYCLOAK_VERSION}/" \
        /opt/keycloak/version.txt /opt/keycloak/themes/README.md \
    && mkdir -p /opt/keycloak/conf/truststores /opt/keycloak/data \
        /opt/keycloak/lib/app /opt/keycloak/lib/lib/boot /opt/keycloak/lib/lib/deployment \
        /opt/keycloak/lib/lib/main /opt/keycloak/lib/quarkus \
    && chmod 0755 /opt/keycloak/bin/kc.sh /opt/keycloak/bin/kcadm.sh /opt/keycloak/bin/kcreg.sh \
        /opt/keycloak/bin/kc.bat /opt/keycloak/bin/federation-sssd-setup.sh \
    && chmod -R g+rwX /opt/keycloak

# The labels the oracle inherits from its ubi9-micro base, whose files the `os` stage carries unchanged: the same on
# every platform except `architecture` and `build-date`, which the oracle's variants have per platform.
# A stage per architecture holds those two; `FROM base-$TARGETARCH` picks the target's.
FROM scratch AS base-amd64
LABEL architecture=x86_64 \
      build-date=2025-12-18T09:11:38Z

FROM scratch AS base-arm64
LABEL architecture=aarch64 \
      build-date=2025-12-18T09:14:06Z

# From here on, upstream's `quarkus/container/Dockerfile` (the `keycloak` passwd and group lines come with the OS).
FROM base-${TARGETARCH}
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV LANG=en_US.UTF-8

# Flag for determining app is running in container
ENV KC_RUN_IN_CONTAINER=true

COPY --from=os / /
COPY --from=dist --chown=1000:0 /opt/keycloak /opt/keycloak

USER 1000

EXPOSE 8080
EXPOSE 8443
EXPOSE 9000

ENTRYPOINT [ "/opt/keycloak/bin/kc.sh" ]

# ubi9-micro's own labels (see `base-amd64`)
LABEL cpe=cpe:/a:redhat:enterprise_linux:9::appstream \
      distribution-scope=public \
      io.buildah.version=1.41.4 \
      io.openshift.expose-services="" \
      vcs-type=git

# common labels
ARG KEYCLOAK_VERSION=26.5.3
ARG KEYCLOAK_URL="https://www.keycloak.org/"
ARG KEYCLOAK_TAGS="keycloak security identity"
ARG KEYCLOAK_MAINTAINER=${KEYCLOAK_URL}
ARG KEYCLOAK_VENDOR=${KEYCLOAK_MAINTAINER}

LABEL maintainer=${KEYCLOAK_MAINTAINER} \
      vendor=${KEYCLOAK_VENDOR} \
      version=${KEYCLOAK_VERSION} \
      url=${KEYCLOAK_URL} \
      io.openshift.tags=${KEYCLOAK_TAGS} \
      release="" \
      vcs-ref="" \
      com.redhat.build-host="" \
      com.redhat.component="" \
      com.redhat.license_terms=""

# server specific
ARG KEYCLOAK_SERVER_DISPLAY_NAME="Keycloak Server"
ARG KEYCLOAK_SERVER_IMAGE_NAME="keycloak"
ARG KEYCLOAK_SERVER_DESCRIPTION="${KEYCLOAK_SERVER_DISPLAY_NAME} Image"

LABEL name=${KEYCLOAK_SERVER_IMAGE_NAME} \
      description=${KEYCLOAK_SERVER_DESCRIPTION} \
      summary=${KEYCLOAK_SERVER_DESCRIPTION} \
      io.k8s.display-name=${KEYCLOAK_SERVER_DISPLAY_NAME} \
      io.k8s.description=${KEYCLOAK_SERVER_DESCRIPTION}

# oci (upstream's `title`, `url`, `source` and `description` give way to the provenance labels below)
ARG KEYCLOAK_DOCS=${KEYCLOAK_URL}documentation

LABEL org.opencontainers.image.documentation=${KEYCLOAK_DOCS} \
      org.opencontainers.image.version=${KEYCLOAK_VERSION}

# Build provenance: as the oracle's `title`, `source`, `url`, `revision`, `created` and `licenses` name
# the build that made it (`keycloak-rel`), these name keycloak-rs's: its repository, commit and build time, which
# `make image` passes in from git (empty in a plain `docker build`). `description` is the repository's description,
# empty as the oracle's. They come last, so a new commit or build time
# changes no layer above. The interface labels above stay the oracle's (`COMPARED_LABELS` in tests/image.rs).
ARG IMAGE_TITLE=keycloak-rs
ARG IMAGE_SOURCE=""
ARG IMAGE_REVISION=""
ARG IMAGE_CREATED=""
ARG IMAGE_DESCRIPTION=""

LABEL org.opencontainers.image.title=${IMAGE_TITLE} \
      org.opencontainers.image.source=${IMAGE_SOURCE} \
      org.opencontainers.image.url=${IMAGE_SOURCE} \
      org.opencontainers.image.revision=${IMAGE_REVISION} \
      org.opencontainers.image.created=${IMAGE_CREATED} \
      org.opencontainers.image.description=${IMAGE_DESCRIPTION} \
      org.opencontainers.image.licenses=Apache-2.0
