#!/usr/bin/env bash
# Assembles keycloak-rs's Keycloak home directory without Docker, for upstream-tests/run.sh and
# distribution/run.sh with RUNNER=local (CI jobs have no Docker socket, so they cannot build the image or copy
# /opt/keycloak out of it).
#
#   upstream-tests/rs-home.sh BINARY DIR                  the home, laid out as the Dockerfile's `dist` stage lays out
#                                                         /opt/keycloak, with BINARY (a Linux keycloak-rs) as bin/kc.sh
#   upstream-tests/rs-home.sh --admin-cli DIST_ZIP DIR    adds the oracle's admin and registration CLIs (bin/kcadm.*,
#                                                         bin/kcreg.*, bin/client/) from upstream's distribution zip
#                                                         (org.keycloak:keycloak-quarkus-dist:26.5.3:zip): byte for byte
#                                                         the files the image takes from the oracle image (
#                                                         interim until 405). Both steps together give the image's layout.
#
# Keep it in step with the Dockerfile's `dist` stage: what the image carries in /opt/keycloak is what the tests in CI
# must see. `upstream-tests/rs-home.sh --compare IMAGE DIR` lists every difference from an image's /opt/keycloak
# (needs Docker; a local check, not a CI one), apart from bin/kc.sh's bytes and file owners; run it on a home that
# also had `--admin-cli`.
set -euo pipefail

VERSION=26.5.3
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
DIST=$REPO/upstream/keycloak/quarkus/dist/src/main

usage() { sed -n '6,12p' "$0" >&2; exit 2; }

case ${1:-} in
    --admin-cli)
        [[ $# -eq 3 ]] || usage
        zip=$2 dir=$3
        [[ -x $dir/bin/kc.sh ]] || { echo "$dir is not a home (no bin/kc.sh)" >&2; exit 2; }
        # Extracted with Python's zipfile: the CI image has no unzip, and `jar` drops the exec bits.
        python3 - "$zip" "$dir" "$VERSION" <<'EOF'
import os, sys, zipfile
zip_path, home, version = sys.argv[1:]
prefix = f"keycloak-{version}/bin/"
wanted = ("kcadm.sh", "kcadm.bat", "kcreg.sh", "kcreg.bat", "client/")
n = 0
with zipfile.ZipFile(zip_path) as z:
    for info in z.infolist():
        rel = info.filename[len(prefix):] if info.filename.startswith(prefix) else None
        if not rel or not rel.startswith(wanted):
            continue
        target = os.path.join(home, "bin", rel)
        if info.is_dir():
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with z.open(info) as src, open(target, "wb") as dst:
            dst.write(src.read())
        mode = (info.external_attr >> 16) & 0o777
        os.chmod(target, mode or 0o644)
        n += 1
if not n:
    sys.exit(f"no admin CLI files under {prefix} in {zip_path}")
print(f"admin CLIs: {n} files from {zip_path}", file=sys.stderr)
EOF
        # The Dockerfile's `chmod -R g+rwX /opt/keycloak` runs after its COPY of these files.
        chmod -R g+rwX "$dir/bin"
        ;;
    --compare)
        [[ $# -eq 3 ]] || usage
        image=$2 dir=$(cd "$3" && pwd)
        # name, mode and, for regular files, sha256: one line per path, bin/kc.sh's hash left out (it is a build).
        listing='cd "$0" && find . -mindepth 1 | LC_ALL=C sort | while read -r p; do
            m=$(stat -c %a "$p"); h=-
            if [ -f "$p" ] && [ "$p" != ./bin/kc.sh ]; then h=$(sha256sum "$p" | cut -c1-16); fi
            echo "$p $m $h"; done'
        diff <(docker run --rm --user 0 --entrypoint /bin/bash "$image" -c "$listing" /opt/keycloak) \
            <(docker run --rm --user 0 --entrypoint /bin/bash -v "$dir":/home-under-test:ro "$image" -c "$listing" \
                /home-under-test) \
            && echo "no difference from $image:/opt/keycloak besides bin/kc.sh's bytes" >&2
        ;;
    -*) usage ;;
    *)
        [[ $# -eq 2 ]] || usage
        binary=$1 dir=$2
        [[ -f $binary ]] || { echo "no binary $binary" >&2; exit 2; }
        [[ -d $DIST/content ]] || { echo "$DIST is not checked out (git submodule update --init upstream/keycloak)" >&2; exit 2; }
        rm -rf "$dir"
        mkdir -p "$dir/bin"
        # The Dockerfile's `dist` stage, line for line (its COPYs, then its RUN).
        cp "$DIST/content/bin/kc.bat" "$DIST/content/bin/federation-sssd-setup.sh" "$dir/bin/"
        cp "$binary" "$dir/bin/kc.sh"
        cp -R "$DIST/content/conf" "$dir/conf"
        cp "$REPO/upstream/keycloak/quarkus/runtime/src/main/resources/cache-ispn.xml" "$dir/conf/"
        cp -R "$DIST/content/providers" "$dir/providers"
        cp -R "$DIST/content/themes" "$dir/themes"
        cp "$DIST/README.md" "$DIST/version.txt" "$REPO/upstream/keycloak/LICENSE.txt" "$dir/"
        sed -i.orig -e 's/${project.build-name}/Keycloak/' -e "s/\${project.version}/$VERSION/" \
            "$dir/version.txt" "$dir/themes/README.md"
        rm -f "$dir/version.txt.orig" "$dir/themes/README.md.orig"
        # sed -i writes a new file, whose mode is not the original's on every filesystem (a macOS bind mount gave 0600).
        chmod 0644 "$dir/version.txt" "$dir/themes/README.md"
        mkdir -p "$dir/conf/truststores" "$dir/data" "$dir/lib/app" "$dir/lib/lib/boot" "$dir/lib/lib/deployment" \
            "$dir/lib/lib/main" "$dir/lib/quarkus"
        chmod 0755 "$dir/bin/kc.sh" "$dir/bin/kc.bat" "$dir/bin/federation-sssd-setup.sh"
        chmod -R g+rwX "$dir"
        echo "home: $dir (bin/kc.sh = $binary)" >&2
        ;;
esac
