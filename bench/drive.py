#!/usr/bin/env python3
"""drive.py <base-url> <flow> [--threads N] [--seconds S] [--pid PID | --container NAME] [--user-id ID] [--app-id ID]

A narrow closed-loop driver for one flow of bench/flows.js, for profiling one target without the whole `make bench`
matrix (ticket perf-a): N threads, each with its own keep-alive connection, send the flow's requests for S seconds.
Prints one JSON line: operations, errors, throughput, p50/p99 (ms) and, with --pid (a local process) or --container
(the Docker Engine stats API, as bench/sample.py reads it), CPU milliseconds per operation.

Flows: admin_write, admin_read, refresh, client_credentials, introspect, password, auth_code. The target must hold
bench/fixture.py's realm. Python's GIL caps the driver at a few thousand requests a second; use it where the target is
slower than that, and compare two targets through the same driver.
"""
import argparse
import http.client
import json
import os
import random
import re
import subprocess
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

APP = {"client_id": "bench-app", "client_secret": "bench-secret"}


class Client:
    def __init__(self, base):
        self.base = base
        self.conn = None

    def call(self, method, path, body=None, headers=None):
        headers = dict(headers or {})
        for attempt in range(2):
            if self.conn is None:
                self.conn = http.client.HTTPConnection(self.base.hostname, self.base.port, timeout=60)
            try:
                self.conn.request(method, path, body=body, headers=headers)
                r = self.conn.getresponse()
                data = r.read()
                if r.getheader("Connection", "").lower() == "close":
                    self.conn.close()
                    self.conn = None
                return r.status, r, data
            except (http.client.HTTPException, OSError):
                self.conn.close()
                self.conn = None
                if attempt:
                    raise

    def form(self, path, fields, headers=None):
        h = {"Content-Type": "application/x-www-form-urlencoded"}
        h.update(headers or {})
        return self.call("POST", path, urllib.parse.urlencode(fields), h)


def token(c, fields):
    s, _, d = c.form("/realms/bench/protocol/openid-connect/token", {**APP, **fields})
    return s, (json.loads(d) if s == 200 else None)


def cpu_ms(args):
    if args.pid:
        out = subprocess.run(["ps", "-o", "time=", "-p", str(args.pid)], capture_output=True, text=True).stdout.strip()
        if not out:
            return None
        parts = out.replace("-", ":").split(":")
        secs = 0.0
        for p in parts:
            secs = secs * 60 + float(p)
        return secs * 1000
    if args.container:
        import sample
        s = sample.stats(sample.docker_socket(), args.container)
        return s[3] / 1e6 if s else None
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("flow")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--seconds", type=float, default=20)
    ap.add_argument("--pid", type=int)
    ap.add_argument("--container")
    ap.add_argument("--users", type=int, default=50)
    ap.add_argument("--user-id")
    ap.add_argument("--app-id")
    args = ap.parse_args()
    base = urllib.parse.urlsplit(args.base)
    run = f"d{random.randrange(1 << 30):x}"

    setup = Client(base)
    s, admin = token(setup, {"grant_type": "client_credentials", "client_id": "bench-admin",
                             "client_secret": "bench-admin-secret"})
    s2, cc = token(setup, {"grant_type": "client_credentials"})
    if s != 200 or s2 != 200:
        sys.exit(f"drive: setup tokens {s} {s2}")
    admin_h = {"Authorization": "Bearer " + admin["access_token"]}
    json_h = {**admin_h, "Content-Type": "application/json"}
    if args.flow == "admin_read" and not (args.user_id and args.app_id):
        _, _, d = setup.call("GET", "/admin/realms/bench/users?username=bench-user-0&exact=true", headers=admin_h)
        args.user_id = json.loads(d)[0]["id"]
        _, _, d = setup.call("GET", "/admin/realms/bench/clients?clientId=bench-app", headers=admin_h)
        args.app_id = json.loads(d)[0]["id"]

    lat = []
    errors = [0]
    lock = threading.Lock()
    counter = [0]
    stop_at = [0.0]

    def user():
        return f"bench-user-{random.randrange(args.users)}"

    def one(c, state):
        with lock:
            n = counter[0]
            counter[0] += 1
        f = args.flow
        if f == "admin_write":
            name = f"{run}-{n}"
            k = n % 3
            if k == 0:
                s, _, _ = c.call("POST", "/admin/realms/bench/users",
                                 json.dumps({"username": f"w-{name}", "enabled": True, "lastName": "x"}), json_h)
                return s == 201, f"user_post"
            if k == 1:
                s, _, _ = c.call("POST", "/admin/realms/bench/clients",
                                 json.dumps({"clientId": f"w-{name}", "enabled": True}), json_h)
                return s == 201, "client_post"
            s, _, _ = c.call("PUT", "/admin/realms/bench", json.dumps({"displayName": f"d-{name}"}), json_h)
            return s == 204, "realm_put"
        if f == "admin_read":
            k = n % 3
            path = ["/admin/realms/bench", f"/admin/realms/bench/users/{args.user_id}",
                    f"/admin/realms/bench/clients/{args.app_id}"][k]
            s, _, _ = c.call("GET", path, headers=admin_h)
            return s == 200, ["realm_get", "user_get", "client_get"][k]
        if f == "client_credentials":
            s, _ = token(c, {"grant_type": "client_credentials"})
            return s == 200, f
        if f == "password":
            s, _ = token(c, {"grant_type": "password", "username": user(), "password": "bench-pass", "scope": "openid"})
            return s == 200, f
        if f == "introspect":
            s, _, d = c.form("/realms/bench/protocol/openid-connect/token/introspect",
                             {**APP, "token": cc["access_token"]})
            return s == 200 and json.loads(d).get("active") is True, f
        if f == "refresh":
            if not state.get("rt"):
                s, b = token(c, {"grant_type": "password", "username": user(), "password": "bench-pass"})
                state["rt"] = b and b["refresh_token"]
                return None, f
            s, b = token(c, {"grant_type": "refresh_token", "refresh_token": state["rt"]})
            state["rt"] = b and b["refresh_token"]
            return s == 200, f
        if f == "auth_code":
            c.cookies = {}
            q = urllib.parse.urlencode({"client_id": "bench-app", "response_type": "code", "scope": "openid",
                                        "redirect_uri": "http://localhost/cb", "state": "s"})
            s, r, d = c.call("GET", "/realms/bench/protocol/openid-connect/auth?" + q)
            if s != 200:
                return False, f
            cookies = "; ".join(h.split(";", 1)[0] for k, h in r.getheaders() if k.lower() == "set-cookie")
            m = re.search(rb'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', d)
            if not m:
                return False, f
            action = urllib.parse.urlsplit(m.group(1).decode().replace("&amp;", "&"))
            s, r, _ = c.form(action.path + "?" + action.query,
                             {"username": user(), "password": "bench-pass", "credentialId": ""}, {"Cookie": cookies})
            if s != 302:
                return False, f
            code = re.search(r"[?&]code=([^&]+)", r.getheader("Location") or "")
            if not code:
                return False, f
            s, _ = token(c, {"grant_type": "authorization_code", "code": urllib.parse.unquote(code.group(1)),
                             "redirect_uri": "http://localhost/cb"})
            return s == 200, f
        sys.exit(f"drive: unknown flow {f}")

    def worker():
        c = Client(base)
        state = {}
        mine = []
        errs = 0
        while time.monotonic() < stop_at[0]:
            t0 = time.perf_counter()
            try:
                ok, op = one(c, state)
            except Exception:
                ok, op = False, args.flow
            dt = (time.perf_counter() - t0) * 1000
            if ok is None:
                continue
            if not ok:
                errs += 1
            mine.append((op, dt))
        with lock:
            lat.extend(mine)
            errors[0] += errs

    c0 = cpu_ms(args)
    t0 = time.monotonic()
    stop_at[0] = t0 + args.seconds
    threads = [threading.Thread(target=worker) for _ in range(args.threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.monotonic() - t0
    c1 = cpu_ms(args)

    def pct(xs, p):
        xs = sorted(xs)
        return round(xs[min(len(xs) - 1, int(p * len(xs)))], 2) if xs else None

    by_op = {}
    for op, dt in lat:
        by_op.setdefault(op, []).append(dt)
    out = {
        "flow": args.flow, "threads": args.threads, "seconds": round(elapsed, 1), "ops": len(lat), "errors": errors[0],
        "throughput": round(len(lat) / elapsed, 1), "p50": pct([d for _, d in lat], 0.5),
        "p99": pct([d for _, d in lat], 0.99),
        "cpu_ms_per_op": round((c1 - c0) / len(lat), 2) if c0 is not None and c1 is not None and lat else None,
        "by_op": {k: {"n": len(v), "p50": pct(v, 0.5), "p99": pct(v, 0.99)} for k, v in sorted(by_op.items())},
    }
    print(json.dumps(out))


if __name__ == "__main__":
    main()
