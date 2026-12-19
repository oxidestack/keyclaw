#!/usr/bin/env python3
"""Records tests/oracle/order.golden.json: the oracle (Keycloak 26.5.3, start-dev) on Oracle Database Free
answers the realm list and the sorted, paged user, group and client lists for names that differ by case or accent.
RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated; needs docker, python3, curl. Starts containers kc1322-oracledb
and kc1322-oracle (ojdbc17 and orai18n fetched from Maven Central into a temporary providers dir, never kept) and removes
both at the end. Writes order.golden.json into the working directory. The scenario below is replayed by
tests/oracle_store.rs `lists_answer_in_the_oracles_order`."""
import json, os, subprocess, tempfile, time, urllib.request, urllib.parse, urllib.error

PW = "Kc_Passw0rd1"
DB = os.environ.get("DB_IMG", "gvenzl/oracle-free:23-slim")
KC = "quay.io/keycloak/keycloak:26.5.3"
MVN = "https://repo1.maven.org/maven2/com/oracle/database"
V = "23.26.4.0.0"
N = "kc1322-oracledb"
O = "kc1322-oracle"
USER = "ORACLE1322"
ID = "ffffffff-ffff-4fff-bfff-%012x"

# Names differing by case and accent (Oracle's unique indexes are case-sensitive, so case pairs may coexist); ids chosen so
# that id order differs from name order.
REALMS = [(ID % (i + 1), n) for i, n in enumerate(["zeta", "Alpha", "alpha", "álpha", "beta", "Gamma", "alphb"])]
SORTING = (ID % 0x100, "sorting")
USERS = ["bob", "alice", "álice", "alicf", "carol", "zed", "Alice2", "ALICE3", "Bob2"]
GROUPS = ["a", "B", "c", "A2", "á", "bb", "A", "b"]
CLIENTS = ["ca", "CB", "cc", "Cd", "cá", "CA", "cb"]
QUERIES = [
    ("/admin/realms", "realm"),
    ("/admin/realms/sorting/users", "username"),
    ("/admin/realms/sorting/users?first=0&max=3", "username"),
    ("/admin/realms/sorting/users?first=3&max=3", "username"),
    ("/admin/realms/sorting/users?first=6&max=5", "username"),
    ("/admin/realms/sorting/users?first=8&max=5", "username"),
    ("/admin/realms/sorting/users?first=20&max=5", "username"),
    ("/admin/realms/sorting/users?first=2&max=0", "username"),
    ("/admin/realms/sorting/users?first=1", "username"),
    ("/admin/realms/sorting/users?max=2", "username"),
    ("/admin/realms/sorting/users?search=ali", "username"),
    ("/admin/realms/sorting/users?search=ALI", "username"),
    ("/admin/realms/sorting/users?search=%C3%A1li", "username"),
    ("/admin/realms/sorting/users?search=%C3%81li", "username"),
    ("/admin/realms/sorting/groups", "name"),
    ("/admin/realms/sorting/groups?first=1&max=2", "name"),
    ("/admin/realms/sorting/groups?first=5&max=10", "name"),
    ("/admin/realms/sorting/groups?first=9&max=10", "name"),
    ("/admin/realms/sorting/groups?search=a", "name"),
    ("/admin/realms/sorting/groups?search=A", "name"),
    ("/admin/realms/sorting/clients", "clientId"),
    ("/admin/realms/sorting/clients?first=2&max=3", "clientId"),
    ("/admin/realms/sorting/clients?first=40&max=3", "clientId"),
    ("/admin/realms/sorting/clients?clientId=c&search=true", "clientId"),
    ("/admin/realms/sorting/clients?clientId=C&search=true", "clientId"),
    ("/admin/realms/sorting/clients?clientId=%C3%A1&search=true", "clientId"),
]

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

def sql(user, text, sysdba=False):
    login = f"sys/{PW}@//localhost:1521/FREEPDB1 as sysdba" if sysdba else f"{user}/kc@//localhost:1521/FREEPDB1"
    r = sh("docker", "exec", "-i", "-e", "NLS_LANG=AMERICAN_AMERICA.AL32UTF8", N, "sqlplus", "-s", "-L", login,
           inp="SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 2000 TRIMSPOOL ON\n" + text + "\n")
    return [x for x in r.stdout.split("\n") if x.strip()]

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
        r = sh("docker", "logs", N, check=False)
        if "DATABASE IS READY TO USE" in r.stdout + r.stderr:
            break
        time.sleep(5)
    sql(None, f"CREATE USER {USER} IDENTIFIED BY kc;\nGRANT CONNECT, RESOURCE, UNLIMITED TABLESPACE TO {USER};", sysdba=True)
    sh("docker", "run", "-d", "--name", O, "--network", "container:" + N, "-v", prov + ":/opt/keycloak/providers:ro",
       "-e", "KC_DB=oracle", "-e", "KC_DB_URL=jdbc:oracle:thin:@//localhost:1521/FREEPDB1",
       "-e", "KC_DB_USERNAME=" + USER, "-e", "KC_DB_PASSWORD=kc",
       "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin",
       KC, "start-dev", "--db=oracle", "--http-port=8081", "--log-level=INFO,org.hibernate.SQL:debug")
    for _ in range(200):
        l = sh("docker", "logs", O, check=False)
        if "Listening on" in l.stdout + l.stderr:
            break
        time.sleep(3)
    code, body = http("POST", "/realms/master/protocol/openid-connect/token",
                      form={"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin"})
    token = json.loads(body)["access_token"]
    creates = []
    def create(path, body):
        s, a = http("POST", path, body, token)
        creates.append({"path": path, "status": s})
    for rid, name in REALMS + [SORTING]:
        create("/admin/realms", {"id": rid, "realm": name, "enabled": True})
    for u in USERS:
        create("/admin/realms/sorting/users", {"username": u, "enabled": True})
    for g in GROUPS:
        create("/admin/realms/sorting/groups", {"name": g})
    for c in CLIENTS:
        create("/admin/realms/sorting/clients", {"clientId": c})
    out = {"realms": [{"id": i, "realm": n} for i, n in REALMS], "sorting": {"id": SORTING[0], "realm": SORTING[1]},
           "users": USERS, "groups": GROUPS, "clients": CLIENTS, "creates": creates, "queries": []}
    for path, key in QUERIES:
        s, a = http("GET", path, token=token)
        out["queries"].append({"path": path, "key": key, "status": s,
                               "names": [x.get(key) for x in json.loads(a)] if s == 200 else json.loads(a or "{}")})
    # `getRealmsStream` runs `select realm.id from RealmEntity realm`, no ORDER BY: Oracle answers it by its plan
    # (a full scan or an index fast full scan); the order equals what `SELECT ID FROM REALM` returns on the same database.
    names = {}
    for line in sql(USER, "SELECT ID || '|' || NAME FROM REALM;"):
        i, n = line.split("|", 1)
        names[i.strip()] = n.strip()
    out["id_scan"] = [names[i.strip()] for i in sql(USER, "SELECT ID FROM REALM;")]
    out["indexes"] = sql(USER, "SELECT i.index_name || '|' || i.uniqueness || '|' || c.column_name FROM user_indexes i JOIN user_ind_columns c ON c.index_name = i.index_name WHERE i.table_name = 'REALM' ORDER BY i.index_name, c.column_position;")
    out["nls"] = sql(USER, "SELECT parameter || '=' || value FROM nls_session_parameters WHERE parameter IN ('NLS_SORT','NLS_COMP','NLS_LANGUAGE','NLS_TERRITORY') ORDER BY 1;") + \
        sql(None, "SELECT parameter || '=' || value FROM nls_database_parameters WHERE parameter IN ('NLS_CHARACTERSET','NLS_NCHAR_CHARACTERSET') ORDER BY 1;", sysdba=True)
    listed = out["queries"][0]["names"]
    out["realm_list_matches_id_scan"] = listed == out["id_scan"]
    out["queries"][0]["order"] = "database"
    out["queries"][0]["names"] = sorted(listed)
    log = sh("docker", "logs", O, check=False)
    lines = (log.stdout + log.stderr).splitlines()
    out["select_ids"] = sorted({l.split("] ")[-1] for l in lines if "org.hibernate.SQL" in l and "from REALM " in l and " where " not in l.lower()})
    out["paging_sql"] = sorted({l.split("] ")[-1] for l in lines if "org.hibernate.SQL" in l and ("fetch" in l.lower() or "rownum" in l.lower())})[:20]
    out["order_by_sql"] = sorted({l.split("] ")[-1] for l in lines if "org.hibernate.SQL" in l and "order by" in l.lower()})[:20]
    json.dump(out, open("order.golden.json", "w"), indent=1, ensure_ascii=False)
finally:
    sh("docker", "rm", "-f", "-v", N, O, check=False)
    sh("rm", "-rf", prov, check=False)
