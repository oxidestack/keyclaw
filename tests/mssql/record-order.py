#!/usr/bin/env python3
"""Records tests/mssql/order.golden.json: the oracle (Keycloak 26.5.3, start-dev) on SQL Server 2022
answers the realm list and the sorted, paged user, group and client lists for names that differ by case or accent.
RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated; needs docker and python3. Starts containers
kc1295-mssql and kc1295-oracle and removes both at the end. Writes order.golden.json next to the script's cwd.
The scenario (realms with fixed ids, users, groups, clients, queries) is the table below; the test replays it."""
import json, subprocess, time, urllib.request, urllib.parse

PW = "Kc_Passw0rd!x"
SQL = "mcr.microsoft.com/mssql/server:2022-latest"
KC = "quay.io/keycloak/keycloak:26.5.3"
N = "kc1295-mssql"
O = "kc1295-oracle"
ID = "ffffffff-ffff-4fff-bfff-%012x"

# Realm names differing by case and accent (a name differing only by case is a duplicate on SQL Server: the unique
# indexes are case-insensitive, so none here); ids chosen so that id order differs from name order.
REALMS = [(ID % (i + 1), n) for i, n in enumerate(["zeta", "Alpha", "álpha", "beta", "Gamma", "alphb"])]
SORTING = (ID % 0x100, "sorting")
USERS = ["bob", "alice", "álice", "alicf", "carol", "zed", "Alice2"]
GROUPS = ["a", "B", "c", "A2", "á", "bb"]
CLIENTS = ["ca", "CB", "cc", "Cd", "cá"]
QUERIES = [
    ("/admin/realms", "realm"),
    ("/admin/realms/sorting/users", "username"),
    ("/admin/realms/sorting/users?first=0&max=3", "username"),
    ("/admin/realms/sorting/users?first=3&max=3", "username"),
    ("/admin/realms/sorting/users?first=6&max=5", "username"),
    ("/admin/realms/sorting/users?first=7&max=5", "username"),
    ("/admin/realms/sorting/users?first=20&max=5", "username"),
    ("/admin/realms/sorting/users?first=2&max=0", "username"),
    ("/admin/realms/sorting/users?first=1", "username"),
    ("/admin/realms/sorting/users?max=2", "username"),
    ("/admin/realms/sorting/users?search=ali", "username"),
    ("/admin/realms/sorting/users?search=%C3%A1li", "username"),
    ("/admin/realms/sorting/groups", "name"),
    ("/admin/realms/sorting/groups?first=1&max=2", "name"),
    ("/admin/realms/sorting/groups?first=5&max=10", "name"),
    ("/admin/realms/sorting/groups?first=9&max=10", "name"),
    ("/admin/realms/sorting/groups?search=a", "name"),
    ("/admin/realms/sorting/clients", "clientId"),
    ("/admin/realms/sorting/clients?first=2&max=3", "clientId"),
    ("/admin/realms/sorting/clients?first=40&max=3", "clientId"),
    ("/admin/realms/sorting/clients?clientId=c&search=true", "clientId"),
    ("/admin/realms/sorting/clients?clientId=%C3%A1&search=true", "clientId"),
]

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
    sh(*sq, "-Q", "CREATE DATABASE oracle1295")
    sh("docker", "run", "-d", "--name", O, "--network", "container:" + N, "-e", "KC_DB=mssql",
       "-e", "KC_DB_URL=jdbc:sqlserver://localhost:1433;databaseName=oracle1295;encrypt=false",
       "-e", "KC_DB_USERNAME=sa", "-e", "KC_DB_PASSWORD=" + PW,
       "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
       KC, "start-dev", "--db=mssql", "--http-port=8081", "--log-level=INFO,org.hibernate.SQL:debug")
    for _ in range(150):
        l = subprocess.run(["docker", "logs", O], capture_output=True, text=True)
        if "Listening on" in l.stdout + l.stderr:
            break
        time.sleep(3)
    code, body = http("POST", "/realms/master/protocol/openid-connect/token",
                      form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin"})
    token = json.loads(body)["access_token"]
    for rid, name in REALMS + [SORTING]:
        s, a = http("POST", "/admin/realms", {"id": rid, "realm": name, "enabled": True}, token)
        assert s == 201, (name, s, a)
    for u in USERS:
        s, a = http("POST", "/admin/realms/sorting/users", {"username": u, "enabled": True}, token)
        assert s == 201, (u, s, a)
    for g in GROUPS:
        s, a = http("POST", "/admin/realms/sorting/groups", {"name": g}, token)
        assert s == 201, (g, s, a)
    for c in CLIENTS:
        s, a = http("POST", "/admin/realms/sorting/clients", {"clientId": c}, token)
        assert s == 201, (c, s, a)
    out = {"realms": [{"id": i, "realm": n} for i, n in REALMS], "sorting": {"id": SORTING[0], "realm": SORTING[1]},
           "users": USERS, "groups": GROUPS, "clients": CLIENTS, "queries": []}
    for path, key in QUERIES:
        s, a = http("GET", path, token=token)
        out["queries"].append({"path": path, "key": key, "status": s,
                               "names": [x.get(key) for x in json.loads(a)] if s == 200 else json.loads(a or "{}")})
    def rows(sql):
        r = sh(*sq, "-d", "oracle1295", "-s", "|", "-Q", "SET NOCOUNT ON; " + sql)
        return [x for x in r.split("\n") if x]
    # `getRealmsStream` runs `select realm.id from RealmEntity realm`, no ORDER BY: the engine answers it from the
    # narrowest index holding the id, here the nonclustered one on MASTER_ADMIN_CLIENT (a random id per realm), so the
    # order differs from run to run and equals what `SELECT ID FROM REALM` returns on the same database.
    names = {}
    for line in rows("SELECT ID + '|' + NAME FROM REALM"):
        i, n = line.split("|", 1)
        names[i] = n
    out["id_scan"] = [names[i] for i in rows("SELECT ID FROM REALM")]
    out["indexes"] = rows("SELECT i.name, i.type_desc, i.is_unique, c.name FROM sys.indexes i JOIN sys.index_columns ic ON ic.object_id=i.object_id AND ic.index_id=i.index_id JOIN sys.columns c ON c.object_id=ic.object_id AND c.column_id=ic.column_id WHERE i.object_id=OBJECT_ID('REALM') ORDER BY i.index_id, ic.key_ordinal")
    out["database_collation"] = rows("SELECT CONVERT(varchar, DATABASEPROPERTYEX('oracle1295','Collation'))")
    listed = out["queries"][0]["names"]
    assert listed == out["id_scan"], (listed, out["id_scan"])
    out["queries"][0]["order"] = "database"
    out["queries"][0]["names"] = sorted(listed)
    log = subprocess.run(["docker", "logs", O], capture_output=True, text=True)
    out["realm_ids_select"] = sorted({l.split("] ")[-1] for l in (log.stdout + log.stderr).splitlines()
                                      if "select" in l.lower() and "from REALM " in l and "where" not in l.lower()})
    json.dump(out, open("order.golden.json", "w"), indent=1, ensure_ascii=False)
finally:
    sh("docker", "rm", "-f", "-v", N, O, check=False)
