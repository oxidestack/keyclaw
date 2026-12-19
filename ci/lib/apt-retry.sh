#!/usr/bin/env bash
# `apt-get update` then `apt-get install` of the given packages, the pair retried with backoff.
#
# Pipeline 01a214ea: postgres-swap died in 82 s before any test, because deb.debian.org timed out. `apt-get update`
# only warns about an index it could not fetch (W: Failed to fetch ..., exit 0), so the next line failed instead
# ("E: Unable to locate package docker.io", exit 100) and the job ended. Here the pair is tried again APT_ATTEMPTS times
# in all, sleeping APT_BACKOFF seconds after the first failure and twice as long after each next one; the install is
# what decides, since it fails exactly when the index is missing. Each fetch also retries and times out on its own
# (Acquire::Retries, Acquire::http::Timeout), so one dead connection does not hold an attempt for minutes.
#
#   bash ci/lib/apt-retry.sh <package>...
#
# Environment: APT_ATTEMPTS (default 5), APT_BACKOFF (default 10, seconds), APT_GET (default apt-get; the test's stub).
set -u

(($# > 0)) || { echo "usage: apt-retry.sh <package>..." >&2; exit 2; }
attempts="${APT_ATTEMPTS:-5}"
delay="${APT_BACKOFF:-10}"
apt_bin="${APT_GET:-apt-get}"
opts=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30)

attempt=1
while :; do
    "$apt_bin" "${opts[@]}" update -qq
    "$apt_bin" "${opts[@]}" install -y -qq --no-install-recommends "$@" > /dev/null
    status=$?
    if [[ $status -eq 0 ]]; then
        [[ $attempt -gt 1 ]] && echo "apt: $* installed on attempt $attempt of $attempts"
        exit 0
    fi
    if [[ $attempt -ge $attempts ]]; then
        echo "apt: installing $* failed $attempts times, giving up (last exit $status)" >&2
        exit "$status"
    fi
    echo "apt: install of $* failed on attempt $attempt of $attempts (exit $status); retrying in ${delay}s" >&2
    sleep "$delay"
    delay=$((delay * 2))
    attempt=$((attempt + 1))
done
