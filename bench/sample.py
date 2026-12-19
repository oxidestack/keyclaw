#!/usr/bin/env python3
"""sample.py <container> <out.json> [interval-seconds]: sample a container's memory and CPU from the Docker Engine
stats API until SIGTERM/SIGINT, then write a summary.

- RSS is the cgroup's anonymous memory (`memory_stats.stats.anon`, cgroup v2; `rss` on v1): the process heap and
  stacks, without the page cache a file-backed store or a JAR mapping adds. `usage` (what `docker stats` shows, minus
  inactive file pages) is recorded beside it.
- CPU is the cgroup's total CPU time (`cpu_stats.cpu_usage.total_usage`, ns) between the first and last sample.

The socket is DOCKER_SOCK, else the current Docker context's unix endpoint, so the same sampler runs on a Linux host
and under a macOS Docker VM or Docker Desktop.
"""
import http.client
import json
import signal
import socket
import subprocess
import sys
import time


def docker_socket():
    import os
    if os.environ.get("DOCKER_SOCK"):
        return os.environ["DOCKER_SOCK"]
    host = subprocess.run(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
                          capture_output=True, text=True).stdout.strip()
    return host.removeprefix("unix://") if host.startswith("unix://") else "/var/run/docker.sock"


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=30)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self.path)


def stats(sock, container):
    c = UnixConnection(sock)
    c.request("GET", f"/containers/{container}/stats?stream=false&one-shot=true")
    r = c.getresponse()
    body = r.read()
    c.close()
    if r.status != 200:
        return None
    s = json.loads(body)
    mem = s.get("memory_stats", {})
    st = mem.get("stats", {})
    anon = st.get("anon", st.get("rss"))
    usage = mem.get("usage", 0) - st.get("inactive_file", st.get("total_inactive_file", 0))
    cpu = s.get("cpu_stats", {}).get("cpu_usage", {}).get("total_usage")
    if anon is None or cpu is None:
        return None
    return time.monotonic(), anon, usage, cpu


def main():
    container, out = sys.argv[1], sys.argv[2]
    interval = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0
    sock = docker_socket()
    samples = []
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    while not stop:
        s = stats(sock, container)
        if s:
            samples.append(s)
        end = time.monotonic() + interval
        while not stop and time.monotonic() < end:
            time.sleep(0.05)
    s = stats(sock, container)
    if s:
        samples.append(s)
    mib = 1024 * 1024
    if len(samples) < 2:
        summary = {"samples": len(samples)}
    else:
        span = samples[-1][0] - samples[0][0]
        cpu = (samples[-1][3] - samples[0][3]) / 1e9
        summary = {
            "samples": len(samples),
            "seconds": round(span, 2),
            "cpu_seconds": round(cpu, 3),
            "cpu_cores_avg": round(cpu / span, 3) if span else None,
            "rss_avg_mib": round(sum(x[1] for x in samples) / len(samples) / mib, 1),
            "rss_peak_mib": round(max(x[1] for x in samples) / mib, 1),
            "rss_last_mib": round(samples[-1][1] / mib, 1),
            "usage_peak_mib": round(max(x[2] for x in samples) / mib, 1),
        }
    with open(out, "w") as f:
        json.dump(summary, f)


if __name__ == "__main__":
    main()
