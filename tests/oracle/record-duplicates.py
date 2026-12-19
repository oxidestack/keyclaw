#!/usr/bin/env python3
"""Records tests/oracle/duplicates.raw.json: the oracle (Keycloak 26.5.3, start-dev) on Oracle Database Free
answers duplicate creates and partial imports with duplicates. RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated;
needs docker, python3, curl. Starts containers kc1320-oracledb and kc1320-oracle (ojdbc17 and orai18n fetched from Maven
Central into a temporary providers dir, never kept) and removes both at the end. The golden is derived from the raw file."""
import json, os, subprocess, tempfile, time, urllib.request, urllib.parse, urllib.error

PW = "Kc_Passw0rd1"
DB = os.environ.get("DB_IMG", "gvenzl/oracle-free:23-slim")
KC = "quay.io/keycloak/keycloak:26.5.3"
MVN = "https://repo1.maven.org/maven2/com/oracle/database"
V = "23.26.4.0.0"
N = "kc1320-oracledb"
O = "kc1320-oracle"
USER = "ORACLE1320"

def sh(*a, check=True, inp=None):
    return subprocess.run(a, capture_output=True, text=True, check=check, input=inp)

def http(method, path, body=None, token=None, form=None):
    data, h = None, {}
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

prov = tempfile.mkdtemp()
try:
    for a in ("jdbc/ojdbc17", "nls/orai18n"):
        f = os.path.basename(a) + "-" + V + ".jar"
        sh("curl", "-fsS", "-o", prov + "/" + f, f"{MVN}/{a}/{V}/{f}")
    os.chmod(prov, 0o755)
    for f in os.listdir(prov):
        os.chmod(prov + "/" + f, 0o644)
    sh("docker", "rm", "-f", "-v", N, O, check=False)
    sh("docker", "run", "-d", "--name", N, "-p", "127.0.0.1:1521:1521", "-p", "127.0.0.1:8081:8081",
       "-e", "ORACLE_PASSWORD=" + PW, DB)
    for _ in range(120):
        if "DATABASE IS READY TO USE" in (lambda r: r.stdout + r.stderr)(sh("docker", "logs", N, check=False)):
            break
        time.sleep(5)
    sh("docker", "exec", "-i", N, "sqlplus", "-s", "-L", f"sys/{PW}@//localhost:1521/FREEPDB1 as sysdba",
       inp=f"CREATE USER {USER} IDENTIFIED BY kc;\nGRANT CONNECT, RESOURCE, UNLIMITED TABLESPACE TO {USER};\n")
    sh("docker", "run", "-d", "--name", O, "--network", "container:" + N, "-v", prov + ":/opt/keycloak/providers:ro",
       "-e", "KC_DB=oracle", "-e", "KC_DB_URL=jdbc:oracle:thin:@//localhost:1521/FREEPDB1",
       "-e", "KC_DB_USERNAME=" + USER, "-e", "KC_DB_PASSWORD=kc",
       "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
       KC, "start-dev", "--db=oracle", "--http-port=8081")
    for _ in range(150):
        r = sh("docker", "logs", O, check=False)
        if "Listening on" in r.stdout + r.stderr:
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
        out["creates"].append({"path": path, "body": body, "first": first[0],
                               "second": {"status": second[0], "answer": json.loads(second[1] or "{}")}})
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
    out["partial_import"]["all_answers"] = answers
    r = sh("docker", "exec", "-i", N, "sqlplus", "-s", "-L", f"{USER}/kc@//localhost:1521/FREEPDB1",
           inp="SET HEADING OFF FEEDBACK OFF PAGESIZE 0\nSELECT ID FROM REALM WHERE NAME='master';\n")
    out["realm_id"] = r.stdout.strip()
    log = sh("docker", "logs", O, check=False)
    out["log"] = log.stdout + log.stderr
    json.dump(out, open("duplicates.raw.json", "w"), indent=1)
finally:
    sh("docker", "rm", "-f", "-v", N, O, check=False)
