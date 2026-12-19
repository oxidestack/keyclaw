// k6 load script for bench/run.sh: one flow per run, selected by FLOW.
//
// FLOW: password | client_credentials | refresh | introspect | auth_code | admin_read | admin_write | mix
// MODE: closed (VUS virtual users, as fast as the server answers, for DURATION) or rate (RATE iterations per second,
//       constant arrival, for DURATION; the fixed load under which resources are measured)
// BASE: the server's URL; USERS, USER_ID, APP_ID: what bench/fixture.py printed; RUN: a nonce for unique names.
//
// Every flow records one Trend per operation, `op_<name>` (one iteration of a multi-request flow such as auth_code is
// one sample: the user-visible latency of the whole flow), and a Counter `op_errors` of answers that were not the
// expected status. handleSummary prints the end-of-test summary as JSON on stdout (med, p(99) and count per Trend,
// the run's duration), which bench/run.sh keeps; logs go to stderr.
import http from 'k6/http';
import { Trend, Counter } from 'k6/metrics';
import exec from 'k6/execution';

const BASE = __ENV.BASE;
const FLOW = __ENV.FLOW;
const USERS = parseInt(__ENV.USERS || '50');
const RUN = __ENV.RUN || 'r';
const REALM = `${BASE}/realms/bench/protocol/openid-connect`;
const ADMIN = `${BASE}/admin/realms/bench`;
const APP = { client_id: 'bench-app', client_secret: 'bench-secret' };

const DURATION = __ENV.DURATION || '30s';
export const options = {
  discardResponseBodies: false,
  summaryTrendStats: ['avg', 'med', 'p(90)', 'p(99)', 'max', 'count'],
  scenarios: {
    main: __ENV.MODE === 'rate'
      ? { executor: 'constant-arrival-rate', rate: parseInt(__ENV.RATE || '20'), timeUnit: '1s', duration: DURATION,
          preAllocatedVUs: parseInt(__ENV.VUS || '16'), maxVUs: 4 * parseInt(__ENV.VUS || '16') }
      : { executor: 'constant-vus', vus: parseInt(__ENV.VUS || '8'), duration: DURATION },
  },
};

const ops = {};
for (const name of ['password', 'client_credentials', 'refresh', 'introspect', 'auth_code',
  'admin_realm_get', 'admin_user_get', 'admin_client_get', 'admin_user_post', 'admin_client_post',
  'admin_realm_put']) {
  ops[name] = new Trend(`op_${name}`, true);
}
const errors = new Counter('op_errors');

function check(res, want, what) {
  if (res.status !== want) {
    errors.add(1);
    if (Math.random() < 0.01) console.warn(`${what}: ${res.status} ${String(res.body).slice(0, 200)}`);
    return false;
  }
  return true;
}

function user() {
  return `bench-user-${Math.floor(Math.random() * USERS)}`;
}

function tokenRequest(fields, what) {
  const res = http.post(`${REALM}/token`, Object.assign({}, APP, fields));
  check(res, 200, what);
  return res;
}

export function setup() {
  const cc = http.post(`${REALM}/token`, Object.assign({ grant_type: 'client_credentials' }, APP));
  const admin = http.post(`${REALM}/token`,
    { grant_type: 'client_credentials', client_id: 'bench-admin', client_secret: 'bench-admin-secret' });
  if (cc.status !== 200 || admin.status !== 200) throw new Error(`setup tokens: ${cc.status} ${admin.status}`);
  return { access: cc.json('access_token'), admin: admin.json('access_token') };
}

function password() {
  const res = tokenRequest({ grant_type: 'password', username: user(), password: 'bench-pass', scope: 'openid' },
    'password');
  ops.password.add(res.timings.duration);
}

function clientCredentials() {
  const res = tokenRequest({ grant_type: 'client_credentials' }, 'client_credentials');
  ops.client_credentials.add(res.timings.duration);
}

// Each VU logs in once and then refreshes with the refresh token the previous refresh returned.
let refreshToken = null;
function refresh() {
  if (!refreshToken) {
    const res = tokenRequest({ grant_type: 'password', username: user(), password: 'bench-pass' }, 'refresh-login');
    refreshToken = res.status === 200 ? res.json('refresh_token') : null;
    return;
  }
  const res = tokenRequest({ grant_type: 'refresh_token', refresh_token: refreshToken }, 'refresh');
  ops.refresh.add(res.timings.duration);
  refreshToken = res.status === 200 ? res.json('refresh_token') : null;
}

function introspect(data) {
  const res = http.post(`${REALM}/token/introspect`, Object.assign({ token: data.access }, APP));
  if (check(res, 200, 'introspect') && res.json('active') !== true) errors.add(1);
  ops.introspect.add(res.timings.duration);
}

// Authorization code with a login: the login page, the credentials POST (302 to the redirect URI with the code),
// the code exchange. A fresh cookie jar per iteration, so every iteration is a new browser login.
function authCode() {
  const jar = http.cookieJar();
  jar.clear(BASE);
  let total = 0;
  const page = http.get(`${REALM}/auth?client_id=bench-app&response_type=code&scope=openid` +
    `&redirect_uri=${encodeURIComponent('http://localhost/cb')}&state=s${exec.vu.idInTest}`);
  total += page.timings.duration;
  if (!check(page, 200, 'auth page')) return;
  const m = /<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/.exec(page.body)
    || /action="([^"]*login-actions\/authenticate[^"]*)"/.exec(page.body);
  if (!m) { errors.add(1); return; }
  const action = m[1].replace(/&amp;/g, '&');
  const login = http.post(action, { username: user(), password: 'bench-pass', credentialId: '' }, { redirects: 0 });
  total += login.timings.duration;
  if (!check(login, 302, 'login')) return;
  const code = /[?&]code=([^&]+)/.exec(login.headers['Location'] || '');
  if (!code) { errors.add(1); return; }
  const tok = tokenRequest({ grant_type: 'authorization_code', code: decodeURIComponent(code[1]),
    redirect_uri: 'http://localhost/cb' }, 'code exchange');
  total += tok.timings.duration;
  ops.auth_code.add(total);
}

function adminRead(data) {
  const h = { headers: { Authorization: `Bearer ${data.admin}` } };
  const i = exec.scenario.iterationInTest % 3;
  const [op, url] = [['admin_realm_get', ADMIN], ['admin_user_get', `${ADMIN}/users/${__ENV.USER_ID}`],
    ['admin_client_get', `${ADMIN}/clients/${__ENV.APP_ID}`]][i];
  const res = http.get(url, h);
  check(res, 200, op);
  ops[op].add(res.timings.duration);
}

function adminWrite(data) {
  const h = { headers: { Authorization: `Bearer ${data.admin}`, 'Content-Type': 'application/json' } };
  const n = exec.scenario.iterationInTest;
  const name = `${RUN}-${n}`;
  let op, res;
  switch (n % 3) {
    case 0:
      op = 'admin_user_post';
      res = http.post(`${ADMIN}/users`, JSON.stringify({ username: `w-${name}`, enabled: true, lastName: 'x' }), h);
      check(res, 201, op);
      break;
    case 1:
      op = 'admin_client_post';
      res = http.post(`${ADMIN}/clients`, JSON.stringify({ clientId: `w-${name}`, enabled: true }), h);
      check(res, 201, op);
      break;
    default:
      op = 'admin_realm_put';
      res = http.put(ADMIN, JSON.stringify({ displayName: `d-${name}` }), h);
      check(res, 204, op);
  }
  ops[op].add(res.timings.duration);
}

// The fixed-load mix: what an application fleet sends a Keycloak most of the time.
function mix(data) {
  const r = Math.random();
  if (r < 0.4) clientCredentials();
  else if (r < 0.7) introspect(data);
  else if (r < 0.9) refresh();
  else password();
}

const flows = {
  password, client_credentials: clientCredentials, refresh, introspect, auth_code: authCode,
  admin_read: adminRead, admin_write: adminWrite, mix,
};

export default function (data) {
  const f = flows[FLOW];
  if (!f) throw new Error(`unknown FLOW ${FLOW}`);
  f(data);
}

export function handleSummary(data) {
  return { stdout: JSON.stringify(data) };
}
