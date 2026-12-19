#!/bin/sh
# Removes the oracle image's JDK from the operating system layer: the files of the RPM packages
# java-21-openjdk-headless, javapackages-filesystem and tzdata-java, and what the `alternatives` tool and `/usr/lib/.build-id`
# made out of them. Run as root in the Dockerfile's `os` stage. `rmdir` for javapackages-filesystem's directories, so a
# directory that is not empty (another package's file in it) fails the build instead of being deleted.
set -eu

# `/etc/.java` is javapackages-filesystem's directory, with the JVM's own preferences store in it.
rm -rf /etc/.java /usr/lib/jvm /usr/share/javazi /usr/share/javazi-1.8 /etc/java /var/lib/alternatives/java \
    /var/lib/alternatives/jre_21 /var/lib/alternatives/jre_openjdk /var/lib/alternatives/jre_21_openjdk \
    /usr/lib/rpm/macros.d/macros.javapackages-filesystem
rmdir /usr/lib/jvm-common /usr/lib/jvm-private /usr/lib/java /usr/share/java /usr/share/jvm /usr/share/jvm-common \
    /usr/share/maven-metadata /etc/jvm /etc/jvm-common
# The alternatives symlinks (java, keytool, jcmd, rmiregistry, alt-java, jre*, their man pages) and the man pages
# the JDK installed under its own name.
find /etc/alternatives /usr/bin /usr/share/man -lname '*jvm*' -delete
find /usr/bin /usr/share/man -lname '/etc/alternatives/*' ! -exec test -e {} \; -delete
find /usr/share/man -name '*openjdk*' -delete
# The JDK trust store ca-certificates generates for `java` (`cacerts`, a JKS bundle) and the link the JDK read it by:
# keycloak-rs and the Rust CLIs read the PEM bundles beside it (`/etc/pki/tls/certs`).
rm -rf /etc/pki/java /etc/pki/ca-trust/extracted/java
# Links left dangling by the deletions above, and the empty documentation directory of javapackages-filesystem.
find /etc/alternatives -type l ! -exec test -e {} \; -delete
rmdir /usr/share/javadoc
# Build-id links into the JDK's binaries. (The directories they leave empty stay: the image's package list names no
# JDK, but an RPM-owned directory is not the JDK's. Other build-id links dangle in the oracle already and stay too.)
find /usr/lib/.build-id -type l -lname '*/jvm/*' -delete
