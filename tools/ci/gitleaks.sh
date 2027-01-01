#!/bin/sh
# The credential gate (the `gitleaks` job of .github/workflows/ci.yml): gitleaks' default rules plus .gitleaks.toml's
# allowlist, over every commit reachable from the checked-out head (git mode) and over the tree as the next commit would
# take it, tracked and new files, the submodules' content left out (dir mode). Another branch's commits are that
# branch's to answer for; a pull request's checkout is the merge commit, so its head's and its base's histories are
# both scanned. Private names are `make public-check`'s, not this gate's.
# The binary is the one pinned in tools/lint/tools.txt, so this runs on Linux: a runner, or a container of the rust
# image (`docker run --rm -v "$PWD:/src" -w /src rust:1.98.0-bookworm sh tools/ci/gitleaks.sh`).
# Exit 0: clean; 1: findings.
set -eu
cd "$(dirname "$0")/../.."
git() { command git -c safe.directory="$PWD" "$@"; }
git rev-parse -q --verify HEAD > /dev/null || {
	echo "gitleaks: no commit to scan: not a git checkout" >&2
	exit 1
}
gitleaks=$(sh tools/lint/fetch-tool.sh gitleaks)
rc=0
root=$PWD
# --log-opts replaces gitleaks' own `git log` arguments: these are those (8.30.1), with HEAD in the place of --all.
"$gitleaks" git --no-banner --no-color --redact --config .gitleaks.toml \
	--log-opts='--full-history --diff-filter=tuxdb HEAD --' . || rc=1
tree=target/lint/gitleaks-tree
rm -rf "$tree"
mkdir -p "$tree"
# --no-recursion: a submodule's entry is a directory, and its content is not ours.
git ls-files -z --cached --others --exclude-standard |
	tar --null --no-recursion --ignore-failed-read -T - -cf - 2> /dev/null | tar -xf - -C "$tree"
# Scanned from inside the tree, so a path reads as the repository path .gitleaks.toml's allowlist names.
(cd "$tree" && "$gitleaks" dir --no-banner --no-color --redact --config "$root/.gitleaks.toml" .) || rc=1
rm -rf "$tree"
exit $rc
