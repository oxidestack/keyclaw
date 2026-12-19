#!/usr/bin/env bash
# Fetches one submodule at its pinned commit, depth 1, and retries a failed fetch with backoff.
#
# Pipeline 01a20bba lost 12 jobs to one transient failure of the upstream/keycloak clone from github.com (curl 92, then
# 16: HTTP/2 framing errors), because `git submodule update` retries a failed clone once and then aborts the job. Here
# a failed fetch is tried again SUBMODULE_ATTEMPTS times in all, sleeping SUBMODULE_BACKOFF seconds after the first
# failure and twice as long after each next one, over HTTP/1.1 (the failures were in the HTTP/2 layer). What a failed
# attempt left behind (the half-filled work tree and its git dir under .git/modules/) is removed first, so the next
# attempt starts clean.
#
#   bash ci/lib/submodule-retry.sh <submodule-path>     from the repository root,
#
# Environment: SUBMODULE_ATTEMPTS (default 5), SUBMODULE_BACKOFF (default 10, seconds), GIT (default git; the test's stub).
set -u

path="${1:?usage: submodule-retry.sh <submodule-path>}"
attempts="${SUBMODULE_ATTEMPTS:-5}"
delay="${SUBMODULE_BACKOFF:-10}"
git_bin="${GIT:-git}"

attempt=1
while :; do
    "$git_bin" -c http.version=HTTP/1.1 submodule update --init --depth 1 -- "$path"
    status=$?
    if [[ $status -eq 0 ]]; then
        [[ $attempt -gt 1 ]] && echo "submodule $path fetched on attempt $attempt of $attempts"
        exit 0
    fi
    if [[ $attempt -ge $attempts ]]; then
        echo "submodule $path: fetch failed $attempts times, giving up (last exit $status)" >&2
        exit "$status"
    fi
    echo "submodule $path: fetch attempt $attempt of $attempts failed (exit $status); retrying in ${delay}s" >&2
    # A clone that died half-way leaves a work tree without a checked-out commit and a git dir that makes the next
    # `submodule update` fail differently; drop both. A submodule that did get checked out is never removed.
    if ! [[ -e "$path/.git" ]] || ! "$git_bin" -C "$path" rev-parse --verify -q HEAD > /dev/null 2>&1; then
        gitdir="$("$git_bin" rev-parse --git-path "modules/$path" 2> /dev/null || true)"
        rm -rf -- "$path"
        [[ -n $gitdir ]] && rm -rf -- "$gitdir"
    fi
    sleep "$delay"
    delay=$((delay * 2))
    attempt=$((attempt + 1))
done
