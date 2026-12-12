'use strict';
// Input validation shared by the server and the tests.

// Web Push endpoints always live on the browser vendors' push services. Accepting any https URL
// would let a client make the server send POST requests to arbitrary hosts (SSRF), so only
// these host suffixes are allowed.
const PUSH_HOST_SUFFIXES = [
  'fcm.googleapis.com',             // Chrome / Edge / Android (FCM)
  'push.services.mozilla.com',      // Firefox (autopush)
  'push.apple.com',                 // Safari / iOS (web.push.apple.com)
  'notify.windows.com',             // legacy Edge (WNS)
];

function isAllowedPushEndpoint(endpoint) {
  if (typeof endpoint !== 'string' || endpoint.length > 1000) return false;
  let u;
  try { u = new URL(endpoint); } catch { return false; }
  if (u.protocol !== 'https:') return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== '443') return false;
  const host = u.hostname.toLowerCase();
  if (host.startsWith('.') || host.endsWith('.')) return false;
  return PUSH_HOST_SUFFIXES.some((s) => host === s || host.endsWith('.' + s));
}

const B64URL = /^[A-Za-z0-9_-]+={0,2}$/;

function cleanSubscription(s) {
  if (!s || typeof s !== 'object') return null;
  const { endpoint, keys } = s;
  if (!isAllowedPushEndpoint(endpoint)) return null;
  if (!keys || typeof keys.p256dh !== 'string' || typeof keys.auth !== 'string') return null;
  if (keys.p256dh.length > 200 || keys.auth.length > 100) return null;
  if (!B64URL.test(keys.p256dh) || !B64URL.test(keys.auth)) return null;
  return { endpoint, keys: { p256dh: keys.p256dh, auth: keys.auth } };
}

/** Client address. Behind a reverse proxy the proxy APPENDS the real peer to X-Forwarded-For, so the
 *  last entry is the trustworthy one; anything to its left was supplied by the client and is ignored. */
function clientIp(req, trustProxy) {
  if (trustProxy) {
    const x = req.headers['x-forwarded-for'];
    if (x) {
      const parts = String(x).split(',').map((p) => p.trim()).filter(Boolean);
      if (parts.length) return parts[parts.length - 1].slice(0, 64);
    }
  }
  return req.socket.remoteAddress || '?';
}

module.exports = { isAllowedPushEndpoint, cleanSubscription, clientIp, PUSH_HOST_SUFFIXES };
