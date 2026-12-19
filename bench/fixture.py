#!/usr/bin/env python3
"""fixture.py <base-url> <users>: create the bench realm on a fresh server, through the admin REST API only, so the
oracle and keyclaw get byte-for-byte the same requests.

The realm `bench` holds:
- `bench-app`: a confidential client with the standard flow (redirect http://localhost/cb), direct access grants and
  a service account; secret `bench-secret`. The OIDC flows use it.
- `bench-admin`: a confidential client whose service account holds realm-management's `realm-admin`; secret
  `bench-admin-secret`. The admin flows use its client-credentials token.
- users `bench-user-<i>` (password `bench-pass`, profile complete, so no required action interrupts a login).
- an access token lifespan of one hour, so one admin token serves a whole run.

Prints a JSON line with the realm's ids the load script needs (a user id, the app client's id).
"""
import http.client
import json
import sys
import urllib.parse

base = urllib.parse.urlsplit(sys.argv[1])
users = int(sys.argv[2]) if len(sys.argv) > 2 else 50


def call(method, path, body=None, token=None, form=False, ok=(200, 201, 204)):
    conn = http.client.HTTPConnection(base.hostname, base.port, timeout=300)
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        if form:
            body = urllib.parse.urlencode(body)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(body)
            headers["Content-Type"] = "application/json"
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    if resp.status not in ok:
        sys.exit(f"fixture: {method} {path} answered {resp.status}: {data[:300]!r}")
    location = resp.getheader("Location")
    conn.close()
    return data, location


def master_token():
    data, _ = call("POST", "/realms/master/protocol/openid-connect/token",
                   {"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": "admin"},
                   form=True)
    return json.loads(data)["access_token"]


tok = master_token()
call("POST", "/admin/realms", {"realm": "bench", "enabled": True, "accessTokenLifespan": 3600}, tok)

call("POST", "/admin/realms/bench/clients", {
    "clientId": "bench-app", "enabled": True, "publicClient": False, "secret": "bench-secret",
    "standardFlowEnabled": True, "directAccessGrantsEnabled": True, "serviceAccountsEnabled": True,
    "redirectUris": ["http://localhost/cb"],
}, tok)
_, loc = call("POST", "/admin/realms/bench/clients", {
    "clientId": "bench-admin", "enabled": True, "publicClient": False, "secret": "bench-admin-secret",
    "standardFlowEnabled": False, "serviceAccountsEnabled": True,
}, tok)
admin_client = loc.rsplit("/", 1)[1]

sa = json.loads(call("GET", f"/admin/realms/bench/clients/{admin_client}/service-account-user", token=tok)[0])
rm = json.loads(call("GET", "/admin/realms/bench/clients?clientId=realm-management", token=tok)[0])[0]["id"]
role = json.loads(call("GET", f"/admin/realms/bench/clients/{rm}/roles/realm-admin", token=tok)[0])
call("POST", f"/admin/realms/bench/users/{sa['id']}/role-mappings/clients/{rm}", [role], tok)

user_id = None
for i in range(users):
    if i % 20 == 0:
        tok = master_token()  # the master access token lives 60 s; hashing 50 passwords can outlast it
    _, loc = call("POST", "/admin/realms/bench/users", {
        "username": f"bench-user-{i}", "enabled": True, "emailVerified": True, "email": f"bench-user-{i}@example.org",
        "firstName": "Bench", "lastName": f"User{i}",
        "credentials": [{"type": "password", "value": "bench-pass", "temporary": False}],
    }, tok)
    user_id = user_id or loc.rsplit("/", 1)[1]

app = json.loads(call("GET", "/admin/realms/bench/clients?clientId=bench-app", token=tok)[0])[0]["id"]
print(json.dumps({"user_id": user_id, "app_client_id": app, "users": users}))
