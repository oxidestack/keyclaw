#!/usr/bin/env python3
"""Records tests/oracle/failures.golden.json from the oracle.

Runs on a native amd64 or arm64 host (the images have both), never emulated. Needs docker and curl.
  sudo python3 record-failures.py <outdir>            run the oracle once per case of failure-cases.json, write the golden
  sudo python3 record-failures.py --tls <outdir>      as the first form, but only the `tcps_*` cases, against the TCPS
                                                      listeners tls-setup.sh adds (run it after --servers; the oracle sees the
                                                      truststores in /tmp/kc1290-tls as /tls); merges them into the golden
  python3 record-failures.py --from-raw <outdir>      re-derive the golden from <outdir>/raw (no docker)
  sudo python3 record-failures.py --servers <outdir>  only start the Oracle Database (published on 127.0.0.1:11521) and
                                                      leave it running for `KEYCLOAK_RS_ORACLE=1 cargo test --test
                                                      oracle_failures`; remove it with `docker rm -f -v kc1274-oracledb`

Starts gvenzl/oracle-free:23-slim (users `keycloak`/`kc` with the rights Keycloak needs, `kc_locked` with a locked account,
`kc_nosession` without CREATE SESSION), builds the oracle for `--db=oracle` with ojdbc17 and orai18n from Maven Central in
a providers dir (as tests/../src/storage/oracle/golden/record.sh does; the jars are never kept in the repository), runs
`start --optimized` with `validate`/`initialize-empty=false` once per case and keeps what `ExecutionExceptionHandler` printed.
Masks: the host in the error lines (`{{host}}`), the ports (`{{port}}`, `{{unused}}`). Raw logs, exit codes and hosts go to
<outdir>/raw/.
"""
import json, os, re, subprocess, sys, time

from_raw = sys.argv[1] == "--from-raw"
servers_only = sys.argv[1] == "--servers"
tls_only = sys.argv[1] == "--tls"
out = os.path.abspath(sys.argv[2] if (from_raw or servers_only or tls_only) else sys.argv[1])
here = os.path.dirname(os.path.abspath(__file__))
DB_IMG = "gvenzl/oracle-free:23-slim"
KC_IMG = "quay.io/keycloak/keycloak:26.5.3"
MVN = "https://repo1.maven.org/maven2/com/oracle/database"
JDBC_VERSION = "23.26.4.0.0"
PW = "Kc_Passw0rd1"
NET = "kc1274-net"
UNUSED = 14999
cases = json.load(open(here + "/failure-cases.json"))
TLS_PORTS = {"ss": 2484, "ca": 2485, "exp": 2486, "mm": 2487}
if tls_only:
    cases = [c for c in cases if c["name"].startswith("tcps_")]


def sh(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit("%s: %s" % (a, r.stderr))
    return r


def cleanup():
    for n in ("kc1274-oracledb", "kc1274-build"):
        sh("docker", "rm", "-f", "-v", n, check=False)
    sh("docker", "network", "rm", NET, check=False)


def sysdba(sql):
    return subprocess.run(["docker", "exec", "-i", "kc1274-oracledb", "sqlplus", "-s", "-L",
                           "sys/%s@//localhost:1521/FREEPDB1 as sysdba" % PW],
                          input=sql, capture_output=True, text=True)


def record_raw():
    if not tls_only:
        cleanup()
    prov = out + "/providers"
    os.makedirs(prov, exist_ok=True)
    for a in ("jdbc/ojdbc17", "nls/orai18n"):
        f = "%s-%s.jar" % (os.path.basename(a), JDBC_VERSION)
        if not os.path.exists("%s/%s" % (prov, f)):
            sh("curl", "-fsS", "-o", "%s/%s" % (prov, f), "%s/%s/%s/%s" % (MVN, a, JDBC_VERSION, f))
    os.chmod(prov, 0o755)
    for f in os.listdir(prov):
        os.chmod(prov + "/" + f, 0o644)
    if tls_only:
        build_and_run()
        return
    sh("docker", "network", "create", NET)
    try:
        sh("docker", "run", "-d", "--name", "kc1274-oracledb", "--network", NET, "--network-alias", "oracledb",
           "-p", "127.0.0.1:11521:1521", "-e", "ORACLE_PASSWORD=" + PW, "-e", "APP_USER=keycloak",
           "-e", "APP_USER_PASSWORD=kc", DB_IMG)
        for _ in range(120):
            if "DATABASE IS READY TO USE" in sh("docker", "logs", "kc1274-oracledb", check=False).stdout:
                break
            time.sleep(5)
        sysdba("CREATE USER kc_locked IDENTIFIED BY kc;\nGRANT CREATE SESSION TO kc_locked;\nALTER USER kc_locked ACCOUNT LOCK;\n"
               "CREATE USER kc_nosession IDENTIFIED BY kc;\n")
        open(out + "/server-version.txt", "w").write(sysdba("SELECT banner_full FROM v$version;\n").stdout)
        if servers_only:
            return
        build_and_run()
    except BaseException:
        cleanup()
        raise
    if not servers_only:
        cleanup()


def build_and_run():
    prov = out + "/providers"
    try:
        vol = ["-v", prov + ":/opt/keycloak/providers:ro"]
        if os.path.isdir("/tmp/kc1290-tls"):
            vol += ["-v", "/tmp/kc1290-tls:/tls:ro"]
        sh("docker", "run", "--name", "kc1274-build", *vol, KC_IMG, "build", "--db=oracle")
        sh("docker", "commit", "-c", 'CMD ["start","--optimized"]', "kc1274-build", "kc1274-oracle:26.5.3")
        sh("docker", "rm", "-f", "-v", "kc1274-build")
        for c in cases:
            url = c["url"].replace("{host}", "oracledb").replace("{port}", "1521").replace("{unused}", str(UNUSED))
            for k, v in TLS_PORTS.items():
                url = url.replace("{port-%s}" % k, str(v))
            env = ["-e", "JAVA_OPTS_APPEND=" + c["java_opts"]] if c.get("java_opts") else []
            r = sh("docker", "run", "--rm", "--network", NET, *vol, *env, "kc1274-oracle:26.5.3", "start", "--optimized",
                   "--http-enabled=true", "--hostname-strict=false", "--db-url=" + url, "--db-username=" + c["user"],
                   "--db-password=" + c["password"],
                   "--spi-connections-jpa--quarkus--migration-strategy=validate",
                   "--spi-connections-jpa--quarkus--initialize-empty=false", check=False)
            open("%s/raw/%s.log" % (out, c["name"]), "w").write(r.stdout + "\n" + r.stderr)
            open("%s/raw/%s.exit" % (out, c["name"]), "w").write("%d oracledb\n" % r.returncode)
    except BaseException:
        if not tls_only:
            cleanup()
        raise


PREFIX = "ERROR [org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler] (main) "
record = re.compile(r"^(ERROR|WARN|INFO|DEBUG|TRACE)\s+\[")
ts = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ")


def derive():
    result = {}
    for c in cases:
        raw = open("%s/raw/%s.log" % (out, c["name"])).read()
        code, host = open("%s/raw/%s.exit" % (out, c["name"])).read().split()
        errs, inside = [], False
        for l in (ts.sub("", l) for l in raw.splitlines()):
            if l.startswith(PREFIX):
                errs.append(l[len(PREFIX):]); inside = True
            elif record.match(l):
                inside = False
            elif inside and errs:
                errs[-1] += "\n" + l

        def mask(s):
            s = re.sub(r"\b%s\b" % host, "{{host}}", s)
            s = s.replace(str(UNUSED), "{{unused}}")
            for k, v in TLS_PORTS.items():
                s = re.sub(r"\b%d\b" % v, "{{port-%s}}" % k, s)
            return re.sub(r"\b1521\b", "{{port}}", s)
        result[c["name"]] = {"started": " started in " in raw, "exit": int(code), "errors": [mask(e) for e in errs]}
    if tls_only:
        merged = json.load(open(here + "/failures.golden.json"))
        merged.update(result)
        result = merged
    with open(out + "/failures.golden.json", "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")


os.makedirs(out + "/raw", exist_ok=True)
if not from_raw:
    record_raw()
if not servers_only:
    derive()
