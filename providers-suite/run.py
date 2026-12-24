#!/usr/bin/env python3
"""The published-providers suite: real third-party provider JARs on the oracle and on keycloak-rs.

  run.py fetch                     download every JAR of jars.tsv into .jars/ and verify its SHA-256
  run.py run TARGET [ID...]        TARGET oracle ($ORACLE_IMAGE) | rs ($IMAGE); for each JAR: `build` with it in
                                   providers/, then a start-dev server with it, then the probes; writes
                                   target/<TARGET>/<id>.json (target/<TARGET>/baseline.json is the server without JARs)
  run.py gate TARGET               exit 1 when the oracle run of any JAR is not green, or when the TARGET run differs
                                   from the oracle's for a JAR that expected-red.txt does not list, or matches it for
                                   one it does list

A JAR's record: the exit code and error line of `build`, whether the server started, the providers it adds to
`/admin/serverinfo` (per SPI, against the baseline), and the probes' answers (the behaviour the JAR adds, driven over
HTTP). "Green" is: build exit 0, started, at least one provider added. Two records are the same when all of that is
equal; `/admin/serverinfo`'s provider ids are compared as sets (collection order is not contract).
"""
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import hashlib

HERE = os.path.dirname(os.path.abspath(__file__))
JARS = os.path.join(HERE, ".jars")
SUFFIX = os.environ.get("NAME_SUFFIX", "")
START_TIMEOUT = int(os.environ.get("PROVIDERS_START_TIMEOUT", "240"))
BUILD_TIMEOUT = int(os.environ.get("PROVIDERS_BUILD_TIMEOUT", "300"))


def table():
    rows = []
    for line in open(os.path.join(HERE, "jars.tsv")):
        if line.startswith("#") or not line.strip():
            continue
        jid, spis, lic, sha, url = line.rstrip("\n").split("\t")
        rows.append({"id": jid, "spis": spis, "licence": lic, "sha256": sha, "url": url})
    return rows


def jar_path(row):
    return os.path.join(JARS, row["id"] + ".jar")


def fetch():
    os.makedirs(JARS, exist_ok=True)
    for row in table():
        path = jar_path(row)
        if not os.path.exists(path) or sha(path) != row["sha256"]:
            subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", path, row["url"]], check=True)
        if sha(path) != row["sha256"]:
            sys.exit(f"{row['id']}: SHA-256 {sha(path)} differs from the recorded {row['sha256']}")
        print(f"{row['id']}: {row['sha256']} ok")


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def docker(*args, timeout=None, check=False):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=check)


def image_for(target):
    if target == "oracle":
        return os.environ.get("ORACLE_IMAGE", "quay.io/keycloak/keycloak:26.5.3")
    return os.environ.get("IMAGE", "keycloak-rs:26.5.3")


def http(method, url, data=None, headers=None, timeout=30):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def build(image, jar, name):
    cmd = ["run", "--rm", "--name", name]
    if jar:
        cmd += ["-v", f"{jar}:/opt/keycloak/providers/{os.path.basename(jar)}:ro"]
    cmd += [image, "build"]
    try:
        p = docker(*cmd, timeout=BUILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        docker("rm", "-f", "-v", name)
        return {"exit": "timeout", "error": ""}
    out = p.stdout + p.stderr
    err = [l for l in out.splitlines() if l.startswith("ERROR")]
    return {"exit": p.returncode, "error": err[1] if len(err) > 1 else (err[0] if err else "")}


def start(image, jar, name):
    cmd = ["run", "-d", "--name", name, "-p", "127.0.0.1::8080",
           "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin"]
    if jar:
        cmd += ["-v", f"{jar}:/opt/keycloak/providers/{os.path.basename(jar)}:ro"]
    cmd += [image, "start-dev"]
    docker(*cmd, check=True)
    port = None
    deadline = time.time() + START_TIMEOUT
    while time.time() < deadline:
        state = docker("inspect", "-f", "{{.State.Running}}", name).stdout.strip()
        if state != "true":
            return None, "exited"
        if port is None:
            out = docker("port", name, "8080/tcp").stdout.strip().splitlines()
            if out:
                port = out[0].rsplit(":", 1)[1]
        if port:
            try:
                status, _, _ = http("GET", f"http://127.0.0.1:{port}/realms/master", timeout=5)
                if status == 200:
                    return port, "started"
            except (OSError, urllib.error.URLError):
                pass
        time.sleep(2)
    return None, "timeout"


def token(port):
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                   "username": "admin", "password": "admin"}).encode()
    status, _, data = http("POST", f"http://127.0.0.1:{port}/realms/master/protocol/openid-connect/token", body,
                           {"Content-Type": "application/x-www-form-urlencoded"})
    return json.loads(data)["access_token"] if status == 200 else None


def providers(port, tok):
    status, _, data = http("GET", f"http://127.0.0.1:{port}/admin/serverinfo",
                           headers={"Authorization": f"Bearer {tok}"})
    if status != 200:
        return None
    info = json.loads(data)["providers"]
    return {spi: sorted(v["providers"]) for spi, v in info.items()}


def delta(base, now):
    out = {}
    for spi, ids in now.items():
        extra = sorted(set(ids) - set(base.get(spi, [])))
        if extra:
            out[spi] = extra
    return out


# Probes: the behaviour a JAR adds, driven over HTTP and reduced to what is contract (status, content type, a body
# fingerprint where the body is stable). Each is (name, method, path, expect-body-substring or None).
PROBES = {
    "metrics-spi": [("metrics", "GET", "/realms/master/metrics", "keycloak_", False)],
    "protocol-cas": [
        ("cas-validate-no-service", "GET", "/realms/master/protocol/cas/serviceValidate", None, True),
        ("cas-validate-unknown-service", "GET",
         "/realms/master/protocol/cas/serviceValidate?service=http://a&ticket=ST-1", None, True),
        ("cas-validate-plain", "GET", "/realms/master/protocol/cas/validate", None, True),
    ],
    "multi-tenancy": [("tenants", "GET", "/realms/master/tenants", None, True)],
    "home-idp-discovery": [("login", "GET", "/realms/master/account", None, False)],
}


def probe(port, tok, jid):
    out = {}
    for name, method, path, needle, exact in PROBES.get(jid, []):
        try:
            status, headers, body = http(method, f"http://127.0.0.1:{port}{path}",
                                         headers={"Authorization": f"Bearer {tok}"})
        except (OSError, urllib.error.URLError) as e:
            out[name] = {"error": type(e).__name__}
            continue
        entry = {"status": status, "content-type": headers.get("Content-Type", "").split(";")[0]}
        if needle is not None:
            entry["has"] = needle.encode() in body
        if exact:
            entry["body"] = body.decode("utf-8", "replace").strip()
        out[name] = entry
    return out


def run_one(target, row, base):
    image = image_for(target)
    jar = os.path.abspath(jar_path(row)) if row else None
    jid = row["id"] if row else "baseline"
    rec = {"id": jid}
    rec["build"] = build(image, jar, f"keycloak-rs-provsuite-build-{target}-{jid}{SUFFIX}")
    name = f"keycloak-rs-provsuite-{target}-{jid}{SUFFIX}"
    try:
        port, state = start(image, jar, name)
        rec["start"] = state
        if port:
            tok = token(port)
            rec["admin-login"] = tok is not None
            now = providers(port, tok) if tok else None
            if row:
                rec["added"] = delta(base, now) if now is not None and base is not None else None
                rec["probes"] = probe(port, tok, jid) if tok else {}
            else:
                rec["providers"] = now
        else:
            logs = docker("logs", "--tail", "40", name)
            lines = [l for l in (logs.stdout + logs.stderr).splitlines() if "ERROR" in l]
            rec["start-error"] = lines[-1] if lines else ""
    finally:
        docker("rm", "-f", "-v", name)
    return rec


def run(target, ids):
    out = os.path.join(HERE, "target", target)
    os.makedirs(out, exist_ok=True)
    rows = [r for r in table() if not ids or r["id"] in ids]
    for r in rows:
        if not os.path.exists(jar_path(r)):
            sys.exit(f"{jar_path(r)} is missing: run.py fetch")
    bpath = os.path.join(out, "baseline.json")
    if os.path.exists(bpath):
        base = json.load(open(bpath))["providers"]
    else:
        brec = run_one(target, None, None)
        json.dump(brec, open(bpath, "w"), indent=2, sort_keys=True)
        base = brec["providers"]
        print("baseline:", brec["start"], sum(len(v) for v in base.values()), "providers", flush=True)
    for r in rows:
        t0 = time.time()
        rec = run_one(target, r, base)
        json.dump(rec, open(os.path.join(out, r["id"] + ".json"), "w"), indent=2, sort_keys=True)
        print(f"{r['id']}: build {rec['build']['exit']}, {rec['start']}, added "
              f"{sum(len(v) for v in (rec.get('added') or {}).values())} ({time.time() - t0:.0f} s)", flush=True)


def green(rec):
    return (rec["build"]["exit"] == 0 and rec["start"] == "started" and rec.get("added") is not None
            and any(rec["added"].values()))


def expected_red():
    path = os.path.join(HERE, "expected-red.txt")
    ids = {}
    for line in open(path):
        if line.startswith("#") or not line.strip():
            continue
        jid, _, why = line.rstrip("\n").partition(" · ")
        ids[jid.strip()] = why
    return ids


def load(target, jid):
    p = os.path.join(HERE, "target", target, jid + ".json")
    return json.load(open(p)) if os.path.exists(p) else None


def gate(target):
    red = expected_red()
    bad = []
    for r in table():
        jid = r["id"]
        o = load("oracle", jid)
        if o is None or not green(o):
            bad.append(f"{jid}: the oracle run is not green: {o and {k: o.get(k) for k in ('build', 'start')}}")
            continue
        t = load(target, jid) if target != "oracle" else o
        if t is None:
            bad.append(f"{jid}: no {target} record")
            continue
        same = t == o
        if same and jid in red:
            bad.append(f"{jid}: matches the oracle but is listed in expected-red.txt: delete the entry")
        elif not same and jid not in red:
            bad.append(f"{jid}: differs from the oracle and is not in expected-red.txt: build {t['build']}, "
                       f"start {t['start']}, added {t.get('added')}")
        print(f"{jid}: {'same as the oracle' if same else 'differs (expected red)' if jid in red else 'DIFFERS'}")
    for jid in red:
        if jid not in {r['id'] for r in table()}:
            bad.append(f"expected-red.txt names {jid}, which jars.tsv does not")
    for b in bad:
        print("FAIL", b, file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "fetch":
        fetch()
    elif cmd == "run" and len(sys.argv) > 2:
        run(sys.argv[2], sys.argv[3:])
    elif cmd == "gate" and len(sys.argv) > 2:
        sys.exit(gate(sys.argv[2]))
    else:
        sys.exit(__doc__)
