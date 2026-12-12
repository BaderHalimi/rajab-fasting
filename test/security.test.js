'use strict';
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const V = require('../lib/validate');

// ---- endpoint allow-list (SSRF) ----
const good = [
  'https://fcm.googleapis.com/fcm/send/abc',
  'https://updates.push.services.mozilla.com/wpush/v2/abc',
  'https://web.push.apple.com/QAbc',
  'https://wns2-par02p.notify.windows.com/w/?token=x',
];
const bad = [
  'http://fcm.googleapis.com/fcm/send/abc',          // not https
  'https://127.0.0.1/x', 'https://localhost/x', 'https://[::1]/x',
  'https://169.254.169.254/latest/meta-data',        // cloud metadata
  'https://10.0.0.5/x', 'https://internal.example.com/x',
  'https://fcm.googleapis.com.evil.com/x',           // suffix trick
  'https://evilfcm.googleapis.com.attacker.net/x',
  'https://notfcm.googleapis.com@evil.com/x',        // userinfo trick
  'https://user:pw@fcm.googleapis.com/x',
  'https://fcm.googleapis.com:8443/x',               // other port
  'https://xpush.apple.com/x',                       // not a subdomain boundary
  'javascript:alert(1)', 'file:///etc/passwd', '', null, 42, 'https://' + 'a'.repeat(1100) + '.push.apple.com/',
];
for (const e of good) assert.ok(V.isAllowedPushEndpoint(e), 'should allow ' + e);
for (const e of bad) assert.ok(!V.isAllowedPushEndpoint(e), 'should reject ' + String(e).slice(0, 60));

const keys = { p256dh: 'B' + 'a'.repeat(86), auth: 'a'.repeat(22) };
assert.ok(V.cleanSubscription({ endpoint: good[0], keys }));
assert.equal(V.cleanSubscription({ endpoint: bad[1], keys }), null);
assert.equal(V.cleanSubscription({ endpoint: good[0], keys: { p256dh: '<script>', auth: 'x' } }), null);
assert.equal(V.cleanSubscription({ endpoint: good[0], keys: { p256dh: 'a'.repeat(300), auth: 'x' } }), null);

// ---- client IP: left-most X-Forwarded-For is attacker-controlled ----
const req = (xff, remote = '127.0.0.1') => ({ headers: xff ? { 'x-forwarded-for': xff } : {}, socket: { remoteAddress: remote } });
assert.equal(V.clientIp(req('1.2.3.4, 9.9.9.9'), true), '9.9.9.9');   // proxy-appended value wins
assert.equal(V.clientIp(req('6.6.6.6'), false), '127.0.0.1');          // header ignored when not behind a proxy
assert.equal(V.clientIp(req(null), true), '127.0.0.1');

// ---- HTTP level ----
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rajab-test-'));
process.env.DATA_DIR = dir; process.env.MAX_DEVICES = '2';
const { server, store } = require('../server');

function call(port, method, url, body) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : (typeof body === 'string' ? body : JSON.stringify(body));
    const r = http.request({ host: '127.0.0.1', port, method, path: url, headers: data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {} }, (res) => {
      let t = ''; res.on('data', (c) => t += c); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: t }));
    });
    r.on('error', reject); if (data) r.write(data); r.end();
  });
}

(async () => {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const id = (n) => String(n).padStart(20, 'x');
  const dev = (n, endpoint) => ({ deviceId: id(n), subscription: { endpoint, keys }, lat: 31.5, lon: 34.4, tz: 'Asia/Gaza' });

  // SSRF endpoint rejected, nothing stored
  let r = await call(port, 'POST', '/api/device', dev(1, 'https://169.254.169.254/latest'));
  assert.equal(r.status, 400); assert.equal(store.devices.size, 0);
  // valid push endpoint accepted
  r = await call(port, 'POST', '/api/device', dev(1, good[0])); assert.equal(r.status, 200);
  r = await call(port, 'POST', '/api/device', dev(2, good[1])); assert.equal(r.status, 200);
  // device cap (MAX_DEVICES=2): a third new device is refused, an existing one can still update
  r = await call(port, 'POST', '/api/device', dev(3, good[2])); assert.equal(r.status, 503);
  r = await call(port, 'POST', '/api/device', dev(1, good[0])); assert.equal(r.status, 200);

  // bodies: oversized and malformed are rejected, never crash the server
  r = await call(port, 'POST', '/api/vote', 'x'.repeat(20000)).catch(() => ({ status: 0 }));
  assert.ok([400, 0].includes(r.status));
  r = await call(port, 'POST', '/api/vote', '{not json'); assert.equal(r.status, 400);
  r = await call(port, 'POST', '/api/vote', { deviceId: '__proto__', day: '2026-12-14', status: 'fast' }); assert.equal(r.status, 400);
  r = await call(port, 'POST', '/api/adhkar', { deviceId: id(1), date: '2026-12-12', total: -5 }); assert.equal(r.status, 400);
  r = await call(port, 'POST', '/api/adhkar', { deviceId: id(1), date: '2026-12-12', total: 1e9 }); assert.equal(r.status, 400);

  // path traversal on static files
  for (const p of ['/../server.js', '/%2e%2e/server.js', '/..%2fserver.js', '/%2e%2e%2f%2e%2e%2fetc/passwd', '/data/vapid.json', '/lib/store.js']) {
    r = await call(port, 'GET', p);
    assert.ok(r.status !== 200 || !/require\(|publicKey/.test(r.body), 'leak via ' + p);
  }
  r = await call(port, 'GET', '/'); assert.equal(r.status, 200);
  assert.ok(/default-src 'self'/.test(r.headers['content-security-policy']));
  // other methods on static/api
  r = await call(port, 'DELETE', '/api/vote'); assert.equal(r.status, 404);
  r = await call(port, 'PUT', '/index.html'); assert.equal(r.status, 405);

  // sensitive files are written owner-only
  store.flush();
  const mode = fs.statSync(path.join(dir, 'devices.json')).mode & 0o777;
  assert.equal(mode, 0o600);
  assert.equal(fs.statSync(path.join(dir, 'vapid.json')).mode & 0o777, 0o600);

  console.log('security tests passed');
  server.close(); fs.rmSync(dir, { recursive: true, force: true }); process.exit(0);
})().catch((e) => { console.error(e); try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} process.exit(1); });
