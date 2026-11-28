// Owner login security: records every owner login attempt (and other
// owner-security events) in an append-only table, flags unfamiliar IPs /
// devices / locations, and queues a private Discord alert to the primary owner.
//
// Order of operations is deliberate: 1) the event is written to the database,
// 2) the audit log + in-app notification are written, 3) the Discord alert is
// queued. A Discord outage can therefore never lose an event.
import { get, all, run, insert, now } from '../db.js';
import { config } from '../config.js';
import { seal, unseal, hmac, randomToken } from '../lib/crypto.js';
import { hit } from '../lib/ratelimit.js';
import { getSetting } from './settings.js';
import { emit, SYSTEM } from './events.js';

/** The primary owner is the original (first-created) owner account. */
export const primaryOwnerId = () => get('SELECT id FROM users WHERE role_id = 1 ORDER BY id LIMIT 1')?.id ?? null;
export const isPrimaryOwner = (userId) => userId !== null && userId !== undefined && userId === primaryOwnerId();
const isOwnerId = (id) => Boolean(id && get('SELECT 1 AS x FROM users WHERE id = ? AND role_id = 1', id));

// ───────── Request context: IP, browser, device, location ─────────
const DEVICE_COOKIE = config.isProd ? '__Host-did' : 'did';

function readCookie(req, name) {
  for (const part of String(req.headers?.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

/** Stable per-browser identifier (random cookie). Only its keyed hash is stored. */
export function deviceHash(req, res) {
  if (req._deviceHash) return req._deviceHash;
  let id = readCookie(req, DEVICE_COOKIE);
  if (!id || !/^[\w-]{20,64}$/.test(id)) {
    id = randomToken(24);
    res?.append('Set-Cookie', `${DEVICE_COOKIE}=${id}; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000${config.isProd ? '; Secure' : ''}`);
  }
  req._deviceHash = hmac(`device:${id}`);
  return req._deviceHash;
}

export function parseUserAgent(ua = '') {
  const m = (re) => re.exec(ua)?.[1];
  let browser = 'Unknown browser';
  if (/Edg\//.test(ua)) browser = `Edge ${m(/Edg\/(\d+)/)}`;
  else if (/OPR\//.test(ua)) browser = `Opera ${m(/OPR\/(\d+)/)}`;
  else if (/Firefox\//.test(ua)) browser = `Firefox ${m(/Firefox\/(\d+)/)}`;
  else if (/Chrome\//.test(ua)) browser = `Chrome ${m(/Chrome\/(\d+)/)}`;
  else if (/Safari\//.test(ua) && /Version\//.test(ua)) browser = `Safari ${m(/Version\/(\d+)/)}`;
  else if (/^curl\//i.test(ua)) browser = 'curl (command line)';
  else if (/python|node|undici|okhttp|java|go-http|wget|postman|insomnia/i.test(ua)) browser = 'Script / HTTP client';
  else if (!ua) browser = 'No user agent sent';
  let os = 'Unknown OS';
  if (/Windows NT 10/.test(ua)) os = 'Windows 10/11';
  else if (/Windows NT/.test(ua)) os = 'Windows';
  else if (/Android/.test(ua)) os = `Android ${m(/Android (\d+)/) || ''}`.trim();
  else if (/iPhone|iPad|iPod/.test(ua)) os = 'iOS';
  else if (/Mac OS X/.test(ua)) os = 'macOS';
  else if (/CrOS/.test(ua)) os = 'ChromeOS';
  else if (/Linux/.test(ua)) os = 'Linux';
  const kind = /iPad|Tablet/.test(ua) ? 'Tablet' : /Mobi|iPhone|Android/.test(ua) ? 'Phone' : /Mozilla\//.test(ua) ? 'Computer' : 'Unknown device';
  return { browser, device: `${kind} · ${os}` };
}

function localNetwork(ip = '') {
  const v = ip.replace(/^::ffff:/, '');
  if (v === '127.0.0.1' || v === '::1' || v.startsWith('127.')) return 'This server (loopback)';
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(v) || /^(fc|fd|fe80)/i.test(v)) return 'Private network';
  return null;
}

/** Location without contacting anyone: local ranges, CDN headers (behind a trusted proxy), cache. */
function locationNow(ip, headers) {
  if (!ip) return { location: null, country: null };
  const local = localNetwork(ip);
  if (local) return { location: local, country: 'LOCAL' };
  if (config.trustProxy && headers) {
    const country = headers['cf-ipcountry'] || headers['x-vercel-ip-country'] || headers['cloudfront-viewer-country'];
    if (country && country !== 'XX') {
      const city = headers['cf-ipcity'] || headers['x-vercel-ip-city'] || headers['cloudfront-viewer-city'];
      const safe = (s) => decodeURIComponent(String(s)).replace(/[^\p{L}\p{N} .,'-]/gu, '').slice(0, 60);
      return { location: [city ? safe(city) : null, safe(country)].filter(Boolean).join(', '), country: safe(country) };
    }
  }
  const cached = get('SELECT location, country FROM ip_locations WHERE ip_hash = ?', hmac(`ip:${ip}`));
  return cached ? { location: cached.location, country: cached.country } : { location: null, country: null };
}

let geoLookup = async (ip) => {
  const res = await fetch(config.geoipLookupUrl.replace('{ip}', encodeURIComponent(ip)), { signal: AbortSignal.timeout(2500), headers: { accept: 'application/json' } });
  return res.ok ? res.json() : null;
};
let geoEnabled = () => Boolean(config.geoipLookupUrl);
/** Tests (or alternative providers) can replace the lookup. */
export function setGeoLookup(fn) { geoLookup = fn; geoEnabled = () => Boolean(fn); }

/** Resolve and cache a location through the optional, operator-configured lookup service. */
async function resolveLocation(ip) {
  if (!ip || !geoEnabled() || localNetwork(ip)) return;
  const key = hmac(`ip:${ip}`);
  if (get('SELECT 1 AS x FROM ip_locations WHERE ip_hash = ?', key)) return;
  let loc = null;
  let country = null;
  try {
    const d = await geoLookup(ip);
    if (d && typeof d === 'object') {
      const clean = (s) => (typeof s === 'string' ? s.replace(/[^\p{L}\p{N} .,'-]/gu, '').slice(0, 60) : null);
      country = clean(d.country_name || d.countryName || d.country) || null;
      loc = [clean(d.city), clean(d.region || d.regionName), country].filter(Boolean).join(', ') || null;
    }
  } catch { /* lookup is best-effort */ }
  run('INSERT OR REPLACE INTO ip_locations (ip_hash, location, country, looked_up_at) VALUES (?,?,?,?)', key, loc, country, now());
}

/** Everything observable about the request, gathered once. */
export function requestContext(req, res) {
  const ua = String(req.headers['user-agent'] || '').slice(0, 300);
  return { ip: req.ip || null, headers: req.headers, userAgent: ua, deviceHash: deviceHash(req, res), sessionId: req.session?.id ?? null, requestId: req.id };
}

// ───────── Recording ─────────
const FAILURES = {
  bad_password: 'Incorrect password',
  bad_2fa: 'Incorrect two-factor code',
  two_factor_not_completed: 'Password was correct, but two-factor verification was never completed',
  account_locked: 'Account temporarily locked after repeated failures',
  account_suspended: 'Account is suspended',
  email_unverified: 'Email address not verified',
  rate_limited: 'Too many attempts from this address',
};
const TWO_FACTOR = { verified: 'Verified', failed: 'Failed', not_completed: 'Not completed', not_enrolled: 'Not enrolled yet (enrolment required before access)' };
const FLAGS = {
  new_ip: 'Unfamiliar IP address', new_device: 'Unfamiliar device', new_location: 'Unusual location', first_login: 'First recorded login',
  repeated_failures: 'Repeated failures', recovery_code: 'Recovery code used', enrollment_required: 'Two-factor enrolment pending',
};
export const labels = { FAILURES, TWO_FACTOR, FLAGS };
const COLORS = { info: 0x3b82f6, success: 0x22a06b, warning: 0xf59e0b, critical: 0xdc2626 };

/** Compare this attempt with the owner's previous successful logins. Signals, not proof. */
function loginFlags(userId, ctx, loc, result) {
  const flags = [];
  const prior = get("SELECT COUNT(*) AS n FROM owner_security_events WHERE user_id = ? AND type = 'login' AND result = 'success'", userId).n;
  const seen = (col, value) => Boolean(value && get(`SELECT 1 AS x FROM owner_security_events WHERE user_id = ? AND type = 'login' AND result = 'success' AND ${col} = ? LIMIT 1`, userId, value));
  if (!prior) {
    if (result === 'success') flags.push('first_login');
  } else {
    const ipHash = ctx.ip ? hmac(`ip:${ctx.ip}`) : null;
    if (ipHash && !seen('ip_hash', ipHash)) flags.push('new_ip');
    if (ctx.deviceHash && !seen('device_hash', ctx.deviceHash)) flags.push('new_device');
    if (loc.country && loc.country !== 'LOCAL' && !seen('country', loc.country)) flags.push('new_location');
  }
  return flags;
}

function embedFor(e) {
  const f = [];
  const add = (name, value, inline = true) => { if (value) f.push({ name, value: String(value).slice(0, 1000), inline }); };
  const flags = JSON.parse(e.flags || '[]');
  if (e.username) add('Account', `${e.is_primary ? 'Primary Owner' : 'Owner'} (${e.username})`);
  if (e.result) add('Status', e.result === 'success' ? 'Successful' : 'Failed');
  if (e.actor) add('Triggered by', e.actor);
  const ip = unseal(e.ip_enc);
  if (ip || e.type === 'login') add('IP Address', ip || 'Not recorded');
  if (ip || e.type === 'login') add('Location', e.location || 'Unavailable');
  if (e.browser) add('Browser', e.browser);
  if (e.device) add('Device', e.device);
  if (e.failure) add('Reason', FAILURES[e.failure] || e.failure, false);
  if (e.two_factor) add('2FA', TWO_FACTOR[e.two_factor] || e.two_factor);
  if (e.session_id) add('Session', `#${e.session_id}`);
  if (e.detail) add('Details', e.detail, false);
  if (flags.length) add('Flags', flags.map((x) => `⚠ ${FLAGS[x] || x}`).join('\n'), false);
  add('Time', `<t:${Math.floor(e.created_at / 1000)}:F> (${new Date(e.created_at).toISOString()})`, false);
  return {
    username: `${config.appName} Security`,
    allowed_mentions: { parse: [] },
    embeds: [{ title: e.title, color: COLORS[e.severity] || COLORS.info, fields: f.slice(0, 20), footer: { text: `Owner security · event #${e.id}` }, timestamp: new Date(e.created_at).toISOString() }],
  };
}

/**
 * Queue Discord alerts for every recent owner-security event that has none yet.
 * Idempotent, so it doubles as a reconciliation pass: events recorded while no
 * webhook existed (or during a crash) are picked up on the next run.
 */
export function flushOwnerAlerts() {
  const pid = primaryOwnerId();
  const hook = pid && get("SELECT id FROM discord_webhooks WHERE user_id = ? AND scope = 'owner'", pid);
  if (!hook) return 0;
  const rows = all(
    `SELECT e.* FROM owner_security_events e LEFT JOIN webhook_deliveries d ON d.owner_event_id = e.id
     WHERE d.id IS NULL AND e.created_at > ? ORDER BY e.id LIMIT 200`, now() - 86400_000);
  for (const e of rows) {
    if (!e.location && e.ip_hash) e.location = get('SELECT location FROM ip_locations WHERE ip_hash = ?', e.ip_hash)?.location || null;
    const ts = now();
    run('INSERT INTO webhook_deliveries (webhook_id, event_type, payload, next_attempt_at, created_at, owner_event_id) VALUES (?,?,?,?,?,?)',
      hook.id, `owner.${e.type}`, JSON.stringify(embedFor(e)), ts, ts, e.id);
  }
  return rows.length;
}

/**
 * Record one owner-security event.
 *   ctx: { ip, headers, userAgent, deviceHash, sessionId, requestId }
 *   e:   { type, title, severity, userId, result, method, twoFactor, failure, detail, actor, flags, at }
 */
export function recordOwnerEvent(ctx, e) {
  const ts = e.at || now();
  const user = e.userId ? get('SELECT id, username FROM users WHERE id = ?', e.userId) : null;
  const loc = locationNow(ctx.ip, ctx.headers);
  const ua = parseUserAgent(ctx.userAgent || '');
  const flags = [...(e.flags || [])];
  if (e.type === 'login' && user) flags.push(...loginFlags(user.id, ctx, loc, e.result));
  const ipOk = ctx.ip && getSetting('privacy').storeIp;

  // 1) The event itself — written first, synchronously.
  const id = insert(
    `INSERT INTO owner_security_events (type, title, severity, user_id, username, is_primary, result, method, two_factor, failure, detail, actor,
       ip_enc, ip_hash, location, country, user_agent, browser, device, device_hash, session_id, flags, created_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    e.type, e.title, e.severity || 'info', user?.id ?? null, user?.username ?? e.username ?? null, user ? isPrimaryOwner(user.id) : false,
    e.result ?? null, e.method ?? null, e.twoFactor ?? null, e.failure ?? null, String(e.detail || '').slice(0, 500), e.actor ?? null,
    ipOk ? seal(ctx.ip) : null, ipOk ? hmac(`ip:${ctx.ip}`) : null, loc.location, loc.country, ctx.userAgent || null, ua.browser, ua.device,
    ctx.deviceHash ?? null, e.sessionId ?? ctx.sessionId ?? null, JSON.stringify([...new Set(flags)]), ts);

  // 2) Hash-chained audit log + in-app notification for owners (never resellers or staff).
  const parts = [e.failure ? FAILURES[e.failure] : null, e.detail, ctx.ip ? `IP ${ctx.ip}` : null, loc.location, ua.browser, flags.length ? flags.map((x) => FLAGS[x] || x).join(', ') : null].filter(Boolean);
  const auditActor = e.self && user
    ? { userId: user.id, name: user.username, role: 'owner', ip: ctx.ip, requestId: ctx.requestId }
    : { userId: null, name: e.actor || (e.result === 'failed' ? 'unauthenticated' : user?.username) || 'system', role: 'security', ip: ctx.ip, requestId: ctx.requestId };
  emit(auditActor, {
    type: `owner.${e.type}${e.result ? `.${e.result}` : ''}`, category: 'security', severity: e.severity || 'info',
    title: `${e.title}${user ? ` — ${user.username}` : ''}`, body: parts.join(' · '), ownerOnly: true, webhook: false,
    targetType: 'owner_security_event', targetId: id, meta: { eventId: id, result: e.result, twoFactor: e.twoFactor, failure: e.failure, flags, sessionId: e.sessionId ?? ctx.sessionId ?? null },
  });

  // 3) Discord alert to the primary owner's private webhook (after an optional location lookup).
  if (geoEnabled() && ctx.ip && !loc.location) resolveLocation(ctx.ip).finally(() => { try { flushOwnerAlerts(); } catch (err) { console.error('[owner-security] alert queue failed:', err.message); } });
  else flushOwnerAlerts();
  return { id, flags };
}

// ───────── Convenience recorders ─────────
/** One owner login attempt (final outcome). Also raises a "repeated failures" alert at the threshold. */
export function recordOwnerLogin(ctx, { userId, result, method = 'password', twoFactor, failure, sessionId, flags = [] }) {
  if (!isOwnerId(userId)) return null;
  const cfg = getSetting('owner_security');
  const windowMs = cfg.repeatedFailureWindowMinutes * 60_000;
  let failures = 0;
  if (result === 'failed') {
    failures = get("SELECT COUNT(*) AS n FROM owner_security_events WHERE user_id = ? AND type = 'login' AND result = 'failed' AND created_at > ?", userId, now() - windowMs).n + 1;
    if (failures >= cfg.repeatedFailureThreshold) flags = [...flags, 'repeated_failures'];
  }
  const out = recordOwnerEvent(ctx, {
    type: 'login', title: result === 'success' ? 'OWNER LOGIN SUCCESS' : 'OWNER LOGIN FAILED',
    severity: result === 'success' ? (twoFactor === 'verified' ? 'success' : 'warning') : 'warning',
    userId, result, method, twoFactor, failure, sessionId, flags, self: result === 'success',
  });
  if (result === 'failed' && failures === cfg.repeatedFailureThreshold) {
    recordOwnerEvent(ctx, {
      type: 'repeated_failures', title: 'REPEATED OWNER LOGIN FAILURES', severity: 'critical', userId,
      detail: `${failures} failed login attempts for this owner account within ${cfg.repeatedFailureWindowMinutes} minutes.`,
    });
  }
  return out;
}

/** A non-login owner-security event about an owner account (password, 2FA, sessions, recovery …). */
export function ownerAlert(ctx, userId, e) {
  if (userId && !isOwnerId(userId)) return null;
  return recordOwnerEvent(ctx, { severity: 'warning', ...e, userId: userId || null });
}

/** An authenticated non-owner asked for an owner-only API. The dashboard never does this on its own. */
export function reportRestrictedAccess(req, res) {
  const u = req.user;
  if (!u || u.role === 'owner') return;
  const cfg = getSetting('owner_security');
  if (!cfg.alertRestrictedAccess) return;
  if (hit(`owner-access:${u.id}`, cfg.restrictedAccessCooldownMinutes * 60_000) !== 1) return;
  recordOwnerEvent(requestContext(req, res), {
    type: 'access', title: 'RESTRICTED OWNER RESOURCE ACCESS ATTEMPT', severity: 'warning',
    actor: `${u.username} (${u.role === 'staff' ? (u.resellerId ? 'reseller staff' : 'staff') : u.role})`,
    detail: `${req.method} ${req.baseUrl}${req.path} was refused. The dashboard never sends this request for a non-owner, so it was made deliberately.`,
  });
}

/**
 * Pending 2FA challenges that expired without a code: the password was right
 * but the login never finished — exactly what a stolen password looks like.
 */
export function sweepPendingTwoFactor() {
  const rows = all(
    `SELECT s.* FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.mfa_pending = 1 AND s.revoked_at IS NULL AND s.expires_at < ? AND u.role_id = 1`, now());
  for (const s of rows) {
    run("UPDATE sessions SET revoked_at = ?, revoke_reason = 'two_factor_not_completed' WHERE id = ?", now(), s.id);
    recordOwnerLogin({ ip: unseal(s.ip_enc), userAgent: s.user_agent, deviceHash: s.device_hash, sessionId: s.id }, {
      userId: s.user_id, result: 'failed', twoFactor: 'not_completed', failure: 'two_factor_not_completed', sessionId: s.id,
    });
  }
  return rows.length;
}

export { SYSTEM };
