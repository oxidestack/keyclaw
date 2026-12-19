#!/usr/bin/env python3
"""Records tests/mssql/failures.golden.json from the oracle.

RUN ON A NATIVE amd64 HOST (a dc-pool stand), never emulated: mssql/server has no arm64 image. Needs docker (root).
  sudo python3 record-failures.py <outdir>          run the oracle once per case of failure-cases.json, write the golden
  python3 record-failures.py --from-raw <outdir>    re-derive the golden from <outdir>/raw (no docker)
  sudo python3 record-failures.py --servers <outdir>  only start the two servers (ports published on 127.0.0.1: 11433
                                                    `mssql`, 11434 `mssql-fe`) and leave them running for
                                                    `KEYCLOAK_RS_MSSQL=1 cargo test --test mssql_failures`; remove them with
                                                    `docker rm -f -v kc1267-mssql kc1267-mssql-fe`

Starts SQL Server 2022 twice (`mssql`: databases `keycloak` with the default isolation and `keycloak_rcsi` with
READ_COMMITTED_SNAPSHOT ON, a login `kc_nodb` with no access; `mssql-fe`: `forceencryption = 1`), builds the oracle for
`--db=mssql`, runs `start --optimized` with `validate`/`initialize-empty=false` once per case and keeps what
`ExecutionExceptionHandler` printed and the `isolation level` warnings of `checkMSSQLIsolationLevel`. Masks: the host
in "the host <h>," (`{{host}}`), the ports (`port {{port}}`, `{{unused}}`) and `ClientConnectionId`. Raw logs, exit codes and hosts go to
<outdir>/raw/.
"""
import json, os, re, subprocess, sys, time

from_raw = sys.argv[1] == "--from-raw"
servers_only = sys.argv[1] == "--servers"
out = sys.argv[2] if (from_raw or servers_only) else sys.argv[1]
here = os.path.dirname(os.path.abspath(__file__))
SQL_IMG = "mcr.microsoft.com/mssql/server:2022-latest"
KC_IMG = "quay.io/keycloak/keycloak:26.5.3"
SA = "Kc_Passw0rd!x"
NET = "kc1267-net"
UNUSED = 14999
cases = json.load(open(here + "/failure-cases.json"))


def sh(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True)
    if check and r.returncode:
        raise SystemExit("%s: %s" % (a, r.stderr))
    return r


def cleanup():
    for n in ("kc1267-mssql", "kc1267-mssql-fe", "kc1267-build"):
        sh("docker", "rm", "-f", "-v", n, check=False)
    sh("docker", "network", "rm", NET, check=False)


def sq(name, q):
    return sh("docker", "exec", name, "/opt/mssql-tools18/bin/sqlcmd", "-C", "-S", "localhost", "-U", "sa", "-P", SA,
              "-b", "-Q", q, check=False)


def record_raw():
    cleanup()
    sh("docker", "network", "create", NET)
    conf = out + "/mssql-fe.conf"
    open(conf, "w").write("[network]\nforceencryption = 1\n")
    try:
        for name, extra in (("kc1267-mssql", ["-p", "127.0.0.1:11433:1433"]),
                            ("kc1267-mssql-fe", ["-p", "127.0.0.1:11434:1433", "-v", conf + ":/var/opt/mssql/mssql.conf"])):
            sh("docker", "run", "-d", "--name", name, "--network", NET, "--network-alias", name.replace("kc1267-", ""),
               "-e", "ACCEPT_EULA=Y", "-e", "MSSQL_PID=Developer", "-e", "MSSQL_SA_PASSWORD=" + SA, *extra, SQL_IMG)
        for name in ("kc1267-mssql", "kc1267-mssql-fe"):
            for _ in range(60):
                if sq(name, "SELECT 1").returncode == 0:
                    break
                time.sleep(3)
        sq("kc1267-mssql", "CREATE DATABASE keycloak; CREATE DATABASE keycloak_rcsi; "
           "ALTER DATABASE keycloak_rcsi SET READ_COMMITTED_SNAPSHOT ON; "
           "CREATE LOGIN kc_nodb WITH PASSWORD = '%s', CHECK_POLICY = OFF, DEFAULT_DATABASE = master" % SA)
        sq("kc1267-mssql-fe", "CREATE DATABASE keycloak")
        open(out + "/server-version.txt", "w").write(sq("kc1267-mssql", "SELECT @@VERSION").stdout)
        if servers_only:
            return
        sh("docker", "run", "--name", "kc1267-build", KC_IMG, "build", "--db=mssql")
        sh("docker", "commit", "-c", 'CMD ["start","--optimized"]', "kc1267-build", "kc1267-oracle-mssql:26.5.3")
        sh("docker", "rm", "-f", "-v", "kc1267-build")
        for c in cases:
            host = "mssql-fe" if c.get("server") == "force_encryption" else "mssql"
            url = c["url"].replace("{host}", host).replace("{port}", "1433").replace("{unused}", str(UNUSED))
            r = sh("docker", "run", "--rm", "--network", NET, "kc1267-oracle-mssql:26.5.3", "start", "--optimized",
                   "--http-enabled=true", "--hostname-strict=false", "--db-url=" + url, "--db-username=" + c["user"],
                   "--db-password=" + c["password"].replace("{sa}", SA),
                   "--spi-connections-jpa--quarkus--migration-strategy=validate",
                   "--spi-connections-jpa--quarkus--initialize-empty=false", check=False)
            open("%s/raw/%s.log" % (out, c["name"]), "w").write(r.stdout + "\n" + r.stderr)
            open("%s/raw/%s.exit" % (out, c["name"]), "w").write("%d %s\n" % (r.returncode, host))
    except BaseException:
        cleanup()
        raise
    if not servers_only:
        cleanup()


PREFIX = "ERROR [org.keycloak.quarkus.runtime.cli.ExecutionExceptionHandler] (main) "
record = re.compile(r"^(ERROR|WARN|INFO|DEBUG|TRACE)\s+\[")
ts = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ")


def derive():
    result = {}
    for c in cases:
        raw = open("%s/raw/%s.log" % (out, c["name"])).read()
        code, host = open("%s/raw/%s.exit" % (out, c["name"])).read().split()
        errs, inside, warns = [], False, []
        for l in (ts.sub("", l) for l in raw.splitlines()):
            if l.startswith(PREFIX):
                errs.append(l[len(PREFIX):]); inside = True
            elif record.match(l):
                inside = False
                if l.startswith("WARN") and "isolation level" in l:
                    warns.append(l.split(") ", 1)[1])
            elif inside and errs:
                errs[-1] += "\n" + l

        def mask(s):
            s = re.sub(r"ClientConnectionId:[0-9a-fA-F-]+", "ClientConnectionId:{{id}}", s)
            s = re.sub(r"the host %s," % host, "the host {{host}},", s, flags=re.I)
            return s.replace(str(UNUSED), "{{unused}}").replace("port 1433", "port {{port}}")
        result[c["name"]] = {"started": " started in " in raw, "exit": int(code),
                             "errors": [mask(e) for e in errs], "warnings": warns}
    with open(out + "/failures.golden.json", "w") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")


os.makedirs(out + "/raw", exist_ok=True)
if not from_raw:
    record_raw()
if not servers_only:
    derive()
