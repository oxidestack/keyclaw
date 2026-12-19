#!/usr/bin/env python3
"""Records tests/mssql/duplicates.golden.json: the oracle (Keycloak 26.5.3, start-dev) on SQL Server 2022
answers duplicate creates and partial imports with duplicates. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never
emulated; needs docker and python3. Writes duplicates.raw.json (answers and the oracle's log) and, from it, the golden.
Starts containers kc1294-mssql and kc1294-oracle and removes both at the end."""
import json, re, subprocess, time, urllib.request, urllib.parse, sys

PW = "Kc_Passw0rd!x"
SQL = "mcr.microsoft.com/mssql/server:2022-latest"
KC = "quay.io/keycloak/keycloak:26.5.3"
N = "kc1294-mssql"
O = "kc1294-oracle"

def sh(*a, check=True):
    return subprocess.run(a, capture_output=True, text=True, check=check).stdout

def http(method, path, body=None, token=None, form=None):
    data = None
    h = {}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = "Bearer " + token
    req = urllib.request.Request("http://127.0.0.1:8081" + path, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

try:
    sh("docker", "rm", "-f", "-v", N, O, check=False)
    sh("docker", "run", "-d", "--name", N, "-p", "127.0.0.1:1433:1433", "-p", "127.0.0.1:8081:8081",
       "-e", "ACCEPT_EULA=Y", "-e", "MSSQL_PID=Developer", "-e", "MSSQL_SA_PASSWORD=" + PW, SQL)
    sq = ["docker", "exec", N, "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-P", PW, "-h", "-1", "-W", "-b"]
    for _ in range(60):
        if subprocess.run(sq + ["-Q", "SELECT 1"], capture_output=True).returncode == 0:
            break
        time.sleep(3)
    sh(*sq, "-Q", "CREATE DATABASE oracle1294")
    sh("docker", "run", "-d", "--name", O, "--network", "container:" + N, "-e", "KC_DB=mssql",
       "-e", "KC_DB_URL=jdbc:sqlserver://localhost:1433;databaseName=oracle1294;encrypt=false",
       "-e", "KC_DB_USERNAME=sa", "-e", "KC_DB_PASSWORD=" + PW,
       "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
       KC, "start-dev", "--db=mssql", "--http-port=8081")
    for _ in range(150):
        if "Listening on" in sh("docker", "logs", O, check=False) + subprocess.run(["docker", "logs", O], capture_output=True, text=True).stderr:
            break
        time.sleep(3)
    code, body = http("POST", "/realms/master/protocol/openid-connect/token",
                      form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin"})
    token = json.loads(body)["access_token"]
    creates = [
        ("/admin/realms/master/clients", {"clientId": "dup1"}),
        ("/admin/realms/master/groups", {"name": "g1"}),
        ("/admin/realms/master/roles", {"name": "r1"}),
    ]
    out = {"creates": [], "partial_import": {"bodies": {}}}
    for path, body in creates:
        first = http("POST", path, body, token)
        second = http("POST", path, body, token)
        out["creates"].append({"path": path, "body": body, "first": first[0], "second": {"status": second[0], "answer": json.loads(second[1] or "{}")}})
    s, a = http("POST", "/admin/realms", {"realm": "master"}, token)
    out["realm"] = {"status": s, "answer": json.loads(a or "{}")}
    bodies = {
        "client": {"ifResourceExists": "FAIL", "clients": [{"clientId": "dupc"}, {"clientId": "dupc"}]},
        "identity_provider": {"ifResourceExists": "FAIL", "identityProviders": [{"alias": "dupi", "providerId": "oidc"}, {"alias": "dupi", "providerId": "oidc"}]},
        "user": {"ifResourceExists": "FAIL", "users": [{"username": "DupUser"}, {"username": "dupuser"}]},
    }
    answers = {}
    for kind, b in bodies.items():
        s, a = http("POST", "/admin/realms/master/partialImport", b, token)
        answers[kind] = (s, json.loads(a or "{}"))
        out["partial_import"]["bodies"][kind] = b
    out["partial_import"]["status"] = answers["client"][0]
    out["partial_import"]["answer"] = answers["client"][1]
    out["realm_id"] = sh(*sq, "-d", "oracle1294", "-Q", "SET NOCOUNT ON; SELECT ID FROM REALM WHERE NAME='master'").strip()
    log = subprocess.run(["docker", "logs", O], capture_output=True, text=True)
    out["log"] = (log.stdout + log.stderr)
    json.dump(out, open("duplicates.raw.json", "w"), indent=1)
finally:
    sh("docker", "rm", "-f", "-v", N, O, check=False)
