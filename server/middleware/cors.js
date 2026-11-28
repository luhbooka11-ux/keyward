// CORS. Runs before routing so it can (1) answer OPTIONS preflights itself and
// (2) stamp the CORS headers on every response — including 404s, errors, rate
// limits and static files — for origins on the allowlist (CORS_ALLOWED_ORIGINS).
//
// Deliberately stricter than "reflect the origin":
//  * only allowlisted origins are ever echoed; "*" and "null" are refused at startup
//  * credentials are never allowed cross-origin, so no other site can ride the
//    dashboard session cookie (which is SameSite=Strict as well)
//  * `Vary: Origin` is always set so caches cannot serve one origin's answer to another
//  * preflights from unknown origins get a plain 403 with no CORS headers
import { config } from '../config.js';

const METHODS = 'GET, POST, PUT, PATCH, DELETE, OPTIONS';
const ALLOWED_HEADERS = ['content-type', 'authorization', 'x-csrf-token', 'x-requested-with'];
// Browser-based SDKs need to read the response signature and request id.
const EXPOSED = 'X-Signature, X-Key-Id, X-Request-Id, Retry-After';
const MAX_AGE = '600';

const exact = new Set(config.corsOrigins.filter((o) => !o.includes('*')));
const wildcards = config.corsOrigins.filter((o) => o.includes('*')).map((o) => {
  const [scheme, rest] = o.split('://*.');
  return { scheme, suffix: `.${rest}` };
});

export function originAllowed(origin) {
  if (typeof origin !== 'string' || !origin || origin === 'null') return false;
  const o = origin.toLowerCase();
  if (exact.has(o)) return true;
  return wildcards.some((w) => {
    if (!o.startsWith(`${w.scheme}://`) || !o.endsWith(w.suffix)) return false;
    const label = o.slice(w.scheme.length + 3, o.length - w.suffix.length);
    return /^[a-z0-9-]+$/.test(label); // exactly one subdomain level, nothing sneaky like "evil.com/.example.com"
  });
}

export function cors(req, res, next) {
  const origin = req.headers.origin;
  const allowed = originAllowed(origin);
  // Every response: caches must key on Origin, and allowed origins get their headers.
  res.vary('Origin');
  if (allowed) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Expose-Headers', EXPOSED);
  }
  // Preflight: answered here, before any route, auth or rate-limit logic runs.
  if (req.method === 'OPTIONS' && req.headers['access-control-request-method']) {
    if (!allowed) return res.status(403).json({ error: { code: 'CORS_ORIGIN_DENIED', message: 'This origin is not allowed to call the API.' } });
    const requested = String(req.headers['access-control-request-headers'] || '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
    res.vary('Access-Control-Request-Headers');
    res.setHeader('Access-Control-Allow-Methods', METHODS);
    res.setHeader('Access-Control-Allow-Headers', requested.filter((h) => ALLOWED_HEADERS.includes(h)).join(', ') || ALLOWED_HEADERS.join(', '));
    res.setHeader('Access-Control-Max-Age', MAX_AGE);
    return res.status(204).end();
  }
  next();
}
