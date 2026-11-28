// Client authentication API (v1) — what licensed applications talk to.
//
// Trust model:
//  * The client holds only PUBLIC values: the application id and the Ed25519
//    public key. No secret is ever embedded in a distributed binary.
//  * Every request carries a timestamp + single-use nonce (replay protection).
//  * Every response is signed with the application's private key and echoes the
//    nonce, so a patched hosts file / fake server cannot forge "success".
//  * All licence, expiry, device and permission decisions are made here,
//    server-side. Nothing the client claims about its own status is trusted.
import { Router } from 'express';
import express from 'express';
import { get, all, run, insert, now, tx } from '../db.js';
import { hashPassword, verifyPassword, needsRehash, randomToken, sha256, hmac, keyHash, signPayload, seal } from '../lib/crypto.js';
import { hit, bump, peek } from '../lib/ratelimit.js';
import { getSetting } from '../services/settings.js';
import { securityEvent, ipFields } from '../services/security.js';
import { projectSettings } from '../services/keys.js';
import { versionPolicy } from './projects.js';

export const router = Router();
router.use(express.json({ limit: '16kb', type: () => true }));

class ClientError extends Error {
  constructor(code, message, data) {
    super(message);
    this.code = code;
    this.data = data;
  }
}

export const ERROR_CODES = {
  OK: [200, 'Success'],
  INVALID_REQUEST: [400, 'The request body is missing a field or has an invalid value'],
  APP_NOT_FOUND: [404, 'Unknown application id'],
  APP_DISABLED: [403, 'The application (or its project) has been disabled by the owner'],
  VERSION_UNSUPPORTED: [426, 'This client version is not allowed; update the application'],
  INTEGRITY_MISMATCH: [403, 'The reported integrity hash is not recognised for this application'],
  TIMESTAMP_INVALID: [400, 'Request timestamp is outside the allowed clock skew'],
  REPLAY_DETECTED: [409, 'This nonce was already used'],
  SESSION_INVALID: [401, 'Unknown or revoked session token; call init again'],
  SESSION_EXPIRED: [401, 'The session has expired; call init again'],
  SEQUENCE_INVALID: [409, 'Endpoint called out of order (e.g. check before login)'],
  KEY_INVALID: [401, 'License key not found for this application'],
  KEY_EXPIRED: [403, 'License key has expired'],
  KEY_PAUSED: [403, 'License key is paused'],
  KEY_BANNED: [403, 'License key is banned'],
  KEY_REVOKED: [403, 'License key has been permanently revoked'],
  KEY_IN_USE: [409, 'License key is already attached to another account'],
  HWID_REQUIRED: [400, 'A device identifier (hwid) is required'],
  HWID_MISMATCH: [403, 'This license is bound to a different device; ask for an HWID reset'],
  REGISTRATION_DISABLED: [403, 'Account registration is disabled for this application'],
  USERNAME_TAKEN: [409, 'Username is already registered'],
  CREDENTIALS_INVALID: [401, 'Invalid username or password'],
  ACCOUNT_BANNED: [403, 'This account is banned'],
  RATE_LIMITED: [429, 'Too many requests; slow down and retry later'],
  INTERNAL_ERROR: [500, 'Unexpected server error'],
};
// Failures that look like probing/abuse (legitimate "expired"/"paused" outcomes are excluded).
const ABUSE = new Set(['INVALID_REQUEST', 'APP_NOT_FOUND', 'TIMESTAMP_INVALID', 'REPLAY_DETECTED', 'SESSION_INVALID', 'SEQUENCE_INVALID', 'KEY_INVALID', 'CREDENTIALS_INVALID', 'HWID_MISMATCH', 'INTEGRITY_MISMATCH']);

const str = (v, min, max, re) => typeof v === 'string' && v.length >= min && v.length <= max && (!re || re.test(v));
const fail = (code, message, data) => { throw new ClientError(code, message || ERROR_CODES[code][1], data); };

function send(res, ctx, payload) {
  const body = JSON.stringify({ ...payload, nonce: ctx.nonce ?? null, timestamp: Math.floor(Date.now() / 1000) });
  if (ctx.app) {
    const cred = get("SELECT key_id, private_key_enc FROM application_credentials WHERE application_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1", ctx.app.id);
    if (cred) {
      res.setHeader('X-Signature', signPayload(cred.private_key_enc, body));
      res.setHeader('X-Key-Id', cred.key_id);
    }
  }
  res.status(ERROR_CODES[payload.code]?.[0] || 400).type('application/json').send(body);
}

function logAuth(ctx, success, code) {
  if (!ctx.app) return;
  const ip = ipFields(ctx.ip);
  run(
    'INSERT INTO auth_events (project_id, application_id, key_id, app_user_id, type, success, code, hwid_hash, client_version, ip_enc, ip_hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
    ctx.project.id, ctx.app.id, ctx.keyId ?? null, ctx.appUserId ?? null, ctx.op, success, code, ctx.hwidHash ?? null, ctx.version ?? null, ip.enc, ip.hash, now(),
  );
}

/** Common request checks: rate limits, application lookup, timestamp, nonce. */
async function begin(ctx, body) {
  const rl = getSetting('rate_limits');
  if ((await peek(`cf:${ctx.ip}`, rl.client_failures.windowSec * 1000)) >= rl.client_failures.max) fail('RATE_LIMITED', 'Too many failed attempts. Try again later.');
  if ((await bump(`cl:${ctx.ip}:${typeof body.app_id === 'string' ? body.app_id.slice(0, 40) : ''}`, rl.client.windowSec * 1000)) > rl.client.max) fail('RATE_LIMITED');
  if (!str(body.app_id, 4, 64)) fail('INVALID_REQUEST', 'app_id is required');
  const app = get('SELECT * FROM applications WHERE app_id = ?', body.app_id);
  if (!app) {
    securityEvent({ type: 'auth.unknown_app', severity: 'info', ip: ctx.ip, summary: 'A client presented an application id that does not exist (stale build, or someone probing the API).', details: { appId: body.app_id.slice(0, 40) }, dedupeKey: ctx.ip });
    fail('APP_NOT_FOUND');
  }
  ctx.app = app;
  ctx.project = get('SELECT * FROM projects WHERE id = ?', app.project_id);
  ctx.settings = projectSettings(ctx.project);
  if (str(body.nonce, 16, 64, /^[A-Za-z0-9_-]+$/)) ctx.nonce = body.nonce;
  else fail('INVALID_REQUEST', 'nonce must be 16-64 url-safe characters');
  if (app.status !== 'active' || ctx.project.status !== 'active') fail('APP_DISABLED');
  const skew = getSetting('client').timestampSkewSec;
  if (!Number.isInteger(body.timestamp) || Math.abs(Date.now() / 1000 - body.timestamp) > skew) {
    securityEvent({ type: 'auth.timestamp', severity: 'info', projectId: ctx.project.id, applicationId: app.id, ip: ctx.ip, summary: `Request timestamp outside the ±${skew}s window (wrong clock, or a replayed/forged request).`, dedupeKey: `${app.id}:${ctx.ip}` });
    fail('TIMESTAMP_INVALID');
  }
  try {
    run('INSERT INTO auth_nonces (application_id, nonce, expires_at) VALUES (?,?,?)', app.id, body.nonce, now() + skew * 2000);
  } catch {
    securityEvent({ type: 'auth.replay', severity: 'warning', projectId: ctx.project.id, applicationId: app.id, ip: ctx.ip, summary: 'A request nonce was reused — a captured request is being replayed.', dedupeKey: `${app.id}:${ctx.ip}` });
    fail('REPLAY_DETECTED');
  }
}

function sessionFor(ctx, body, stage) {
  if (!str(body.session_token, 20, 100)) fail('INVALID_REQUEST', 'session_token is required (call init first)');
  const s = get('SELECT * FROM auth_sessions WHERE token_hash = ? AND application_id = ?', sha256(body.session_token), ctx.app.id);
  if (!s) fail('SESSION_INVALID');
  ctx.keyId = s.key_id;
  ctx.appUserId = s.app_user_id;
  if (s.revoked_at) {
    if (hit(`reuse:${s.id}`, 3600_000) >= 3) {
      securityEvent({ type: 'auth.token_reuse', severity: 'warning', projectId: ctx.project.id, applicationId: ctx.app.id, keyId: s.key_id, ip: ctx.ip, summary: `A revoked session token keeps being presented (revoked: ${s.revoke_reason || 'n/a'}).`, dedupeKey: String(s.id) });
    }
    fail('SESSION_INVALID', `Session was revoked (${s.revoke_reason || 'revoked'})`);
  }
  if (s.expires_at < now()) fail('SESSION_EXPIRED');
  if (s.stage !== stage) {
    securityEvent({ type: 'auth.sequence', severity: 'warning', projectId: ctx.project.id, applicationId: ctx.app.id, keyId: s.key_id, ip: ctx.ip, summary: `Endpoint "${ctx.op}" was called on a session in the "${s.stage}" stage — not something the official SDK flow does.`, dedupeKey: `${ctx.app.id}:${ctx.ip}` });
    fail('SEQUENCE_INVALID');
  }
  return s;
}

function keyProblem(k) {
  if (k.status === 'banned') return 'KEY_BANNED';
  if (k.status === 'paused') return 'KEY_PAUSED';
  if (k.status === 'revoked') return 'KEY_REVOKED';
  if (k.expires_at !== null && k.expires_at < now()) return 'KEY_EXPIRED';
  return null;
}

function findKey(ctx, licenseKey) {
  if (!str(licenseKey, 8, 80)) fail('INVALID_REQUEST', 'license_key is required');
  // Scoped to this application's project: a key from another project is simply "not found".
  const k = get('SELECT * FROM license_keys WHERE key_hash = ? AND project_id = ?', keyHash(licenseKey), ctx.project.id);
  if (!k) fail('KEY_INVALID');
  ctx.keyId = k.id;
  const problem = keyProblem(k);
  if (problem) fail(problem, k.status_reason && problem !== 'KEY_EXPIRED' ? `${ERROR_CODES[problem][1]}: ${k.status_reason}` : undefined);
  return k;
}

function readHwid(ctx, body) {
  if (body.hwid === undefined || body.hwid === null || body.hwid === '') {
    if (ctx.settings.hwidLock) fail('HWID_REQUIRED');
    return null;
  }
  if (!str(body.hwid, 8, 256)) fail('INVALID_REQUEST', 'hwid must be 8-256 characters');
  ctx.hwidHash = hmac(`hwid:${ctx.project.id}:${body.hwid}`);
  return body.hwid;
}

/** Bind or verify the device, start the licence clock on first use, and upgrade the session. */
function grant(ctx, session, key, hwid, appUserId = null) {
  tx(() => {
    const ts = now();
    if (hwid) {
      const mine = get('SELECT id FROM device_bindings WHERE key_id = ? AND hwid_hash = ? AND active = 1', key.id, ctx.hwidHash);
      if (mine) run('UPDATE device_bindings SET last_seen_at = ? WHERE id = ?', ts, mine.id);
      else if (!ctx.settings.hwidLock || get('SELECT COUNT(*) AS n FROM device_bindings WHERE key_id = ? AND active = 1', key.id).n < key.max_devices) {
        run('INSERT INTO device_bindings (key_id, project_id, hwid_hash, hwid_enc, first_seen_at, last_seen_at) VALUES (?,?,?,?,?,?)', key.id, key.project_id, ctx.hwidHash, seal(hwid), ts, ts);
      } else {
        ctx.hwidRejected = true;
      }
    }
    if (ctx.hwidRejected) return;
    let expiresAt = key.expires_at;
    if (!key.activated_at) {
      if (expiresAt === null && key.duration_seconds) expiresAt = ts + key.duration_seconds * 1000;
      run('UPDATE license_keys SET activated_at = ?, expires_at = ? WHERE id = ?', ts, expiresAt, key.id);
      run("INSERT INTO key_history (key_id, project_id, actor_type, action, new_value, created_at) VALUES (?,?,'client','activated',?,?)", key.id, key.project_id, expiresAt ? new Date(expiresAt).toISOString() : 'lifetime', ts);
      key.expires_at = expiresAt;
    }
    const ip = ipFields(ctx.ip);
    run('UPDATE license_keys SET last_auth_at = ?, last_ip_enc = ? WHERE id = ?', ts, ip.enc, key.id);
    let sessionEnd = ts + ctx.settings.sessionTtlMinutes * 60_000;
    if (expiresAt !== null) sessionEnd = Math.min(sessionEnd, expiresAt);
    run("UPDATE auth_sessions SET stage = 'authenticated', key_id = ?, app_user_id = ?, hwid_hash = ?, last_seen_at = ?, expires_at = ? WHERE id = ?", key.id, appUserId, ctx.hwidHash ?? null, ts, sessionEnd, session.id);
    if (appUserId) run('UPDATE app_users SET last_login_at = ? WHERE id = ?', ts, appUserId);
    ctx.sessionEnd = sessionEnd;
  });
  if (ctx.hwidRejected) {
    if (hit(`hw:${key.id}`, 3600_000) >= 3) {
      securityEvent({ type: 'auth.hwid_mismatch', severity: 'warning', projectId: ctx.project.id, applicationId: ctx.app.id, keyId: key.id, ip: ctx.ip, summary: `Key ${key.key_hint} was presented from several devices it is not bound to (possible key sharing).`, dedupeKey: String(key.id) });
    }
    fail('HWID_MISMATCH');
  }
  // Many different networks on one key in a day is a sharing / resale indicator (not proof).
  if (ipFields(ctx.ip).hash) {
    const nets = get('SELECT COUNT(DISTINCT ip_hash) AS n FROM auth_events WHERE key_id = ? AND success = 1 AND created_at > ?', key.id, now() - 86400_000).n;
    if (nets >= 6) securityEvent({ type: 'auth.ip_churn', severity: 'info', projectId: ctx.project.id, applicationId: ctx.app.id, keyId: key.id, ip: ctx.ip, summary: `Key ${key.key_hint} authenticated from ${nets} different networks in 24 hours.`, dedupeKey: String(key.id), dedupeMs: 86400_000 });
  }
  return licenseInfo(ctx, key);
}

const licenseInfo = (ctx, key) => ({
  license: { plan: key.plan, expires_at: key.expires_at ? Math.floor(key.expires_at / 1000) : null, lifetime: key.expires_at === null, max_devices: key.max_devices },
  session: { expires_at: Math.floor((ctx.sessionEnd || 0) / 1000) },
});

const OPS = {
  // 1) Handshake. Validates the application, version policy and reported integrity.
  async init(ctx, body) {
    if (!str(body.version, 1, 40)) fail('INVALID_REQUEST', 'version is required');
    ctx.version = body.version;
    const policy = versionPolicy(ctx.app);
    const info = { latest_version: policy.latestVersion || null, download_url: policy.downloadUrl || null };
    if (policy.allowedVersions.length && !policy.allowedVersions.includes(body.version)) {
      securityEvent({ type: 'auth.version_unsupported', severity: 'info', projectId: ctx.project.id, applicationId: ctx.app.id, ip: ctx.ip, summary: `A client reported version "${body.version.slice(0, 40)}", which is not on the allowed list for ${ctx.project.name}.`, dedupeKey: `${ctx.app.id}:${body.version}` });
      if (policy.enforce) fail('VERSION_UNSUPPORTED', undefined, info);
    }
    if (policy.integrityHashes.length) {
      const reported = typeof body.integrity === 'string' ? body.integrity.toLowerCase() : '';
      if (!policy.integrityHashes.includes(reported)) {
        // An indicator, not proof: a modified client can report any hash it likes.
        securityEvent({ type: 'auth.integrity_mismatch', severity: 'warning', projectId: ctx.project.id, applicationId: ctx.app.id, ip: ctx.ip, summary: `A ${ctx.project.name} client reported ${reported ? 'an unrecognised' : 'no'} integrity hash (version ${body.version.slice(0, 40)}). The binary may have been modified.`, details: { reported: reported.slice(0, 128), version: body.version }, dedupeKey: `${ctx.app.id}:${reported.slice(0, 32)}:${ctx.ip}` });
        if (policy.enforceIntegrity) fail('INTEGRITY_MISMATCH');
      }
    }
    const token = randomToken(32);
    const ts = now();
    const ip = ipFields(ctx.ip);
    const ttl = getSetting('client').initTtlMinutes * 60_000;
    insert('INSERT INTO auth_sessions (project_id, application_id, token_hash, client_version, ip_enc, ip_hash, created_at, last_seen_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)',
      ctx.project.id, ctx.app.id, sha256(token), body.version, ip.enc, ip.hash, ts, ts, ts + ttl);
    return { session_token: token, expires_in: Math.floor(ttl / 1000), app: { name: ctx.app.name, ...info, registration_enabled: ctx.settings.allowRegistration, hwid_required: ctx.settings.hwidLock } };
  },

  // 2a) Authenticate with a license key only.
  async license(ctx, body) {
    const s = sessionFor(ctx, body, 'init');
    const hwid = readHwid(ctx, body);
    const key = findKey(ctx, body.license_key);
    return grant(ctx, s, key, hwid);
  },

  // 2b) Create an end-user account bound to a license key.
  async register(ctx, body) {
    const s = sessionFor(ctx, body, 'init');
    if (!ctx.settings.allowRegistration) fail('REGISTRATION_DISABLED');
    if (!str(body.username, 3, 32, /^[A-Za-z0-9_.-]+$/)) fail('INVALID_REQUEST', 'username must be 3-32 letters, digits, dot, dash or underscore');
    if (!str(body.password, 8, 128)) fail('INVALID_REQUEST', 'password must be 8-128 characters');
    const hwid = readHwid(ctx, body);
    const key = findKey(ctx, body.license_key);
    if (get('SELECT 1 AS x FROM app_users WHERE key_id = ?', key.id)) fail('KEY_IN_USE');
    if (get('SELECT 1 AS x FROM app_users WHERE project_id = ? AND username = ?', ctx.project.id, body.username)) fail('USERNAME_TAKEN');
    const hash = await hashPassword(body.password);
    let userId;
    try {
      userId = insert('INSERT INTO app_users (project_id, username, password_hash, key_id, created_at) VALUES (?,?,?,?,?)', ctx.project.id, body.username, hash, key.id, now());
    } catch {
      fail('USERNAME_TAKEN');
    }
    ctx.appUserId = userId;
    try {
      return { user: { username: body.username }, ...grant(ctx, s, key, hwid, userId) };
    } catch (err) {
      run('DELETE FROM app_users WHERE id = ?', userId); // registration must not half-succeed
      throw err;
    }
  },

  // 2c) Sign in to an existing account.
  async login(ctx, body) {
    const s = sessionFor(ctx, body, 'init');
    if (!str(body.username, 1, 64) || !str(body.password, 1, 128)) fail('INVALID_REQUEST', 'username and password are required');
    const hwid = readHwid(ctx, body);
    const user = get('SELECT * FROM app_users WHERE project_id = ? AND username = ?', ctx.project.id, body.username);
    const ok = await verifyPassword(body.password, user?.password_hash);
    if (!user || !ok) fail('CREDENTIALS_INVALID');
    ctx.appUserId = user.id;
    if (needsRehash(user.password_hash)) run('UPDATE app_users SET password_hash = ? WHERE id = ?', await hashPassword(body.password), user.id);
    if (user.status === 'banned') fail('ACCOUNT_BANNED', user.status_reason ? `This account is banned: ${user.status_reason}` : undefined);
    const key = user.key_id ? get('SELECT * FROM license_keys WHERE id = ?', user.key_id) : null;
    if (!key) fail('KEY_INVALID', 'This account has no license. Redeem a new key.');
    ctx.keyId = key.id;
    const problem = keyProblem(key);
    if (problem) fail(problem);
    return { user: { username: user.username }, ...grant(ctx, s, key, hwid, user.id) };
  },

  // Attach a new (unused) key to an existing account, e.g. after the old one expired.
  async redeem(ctx, body) {
    sessionFor(ctx, body, 'init');
    if (!str(body.username, 1, 64) || !str(body.password, 1, 128)) fail('INVALID_REQUEST', 'username and password are required');
    const user = get('SELECT * FROM app_users WHERE project_id = ? AND username = ?', ctx.project.id, body.username);
    const ok = await verifyPassword(body.password, user?.password_hash);
    if (!user || !ok) fail('CREDENTIALS_INVALID');
    ctx.appUserId = user.id;
    if (user.status === 'banned') fail('ACCOUNT_BANNED');
    const key = findKey(ctx, body.license_key);
    if (get('SELECT 1 AS x FROM app_users WHERE key_id = ? AND id != ?', key.id, user.id)) fail('KEY_IN_USE');
    run('UPDATE app_users SET key_id = ? WHERE id = ?', key.id, user.id);
    run("INSERT INTO key_history (key_id, project_id, actor_type, action, new_value, created_at) VALUES (?,?,'client','redeemed',?,?)", key.id, key.project_id, user.username, now());
    return { user: { username: user.username }, redeemed: true };
  },

  // 3) Heartbeat: re-validates key, account and session on the server every time.
  async check(ctx, body) {
    const s = sessionFor(ctx, body, 'authenticated');
    const key = get('SELECT * FROM license_keys WHERE id = ?', s.key_id);
    const end = (reason, code) => {
      run('UPDATE auth_sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ?', now(), reason, s.id);
      fail(code);
    };
    if (!key) end('key_deleted', 'KEY_INVALID');
    const problem = keyProblem(key);
    if (problem) end(problem.toLowerCase(), problem);
    if (s.app_user_id) {
      const user = get('SELECT status FROM app_users WHERE id = ?', s.app_user_id);
      if (!user || user.status === 'banned') end('account_banned', 'ACCOUNT_BANNED');
    }
    const ts = now();
    let sessionEnd = ts + ctx.settings.sessionTtlMinutes * 60_000;
    if (key.expires_at !== null) sessionEnd = Math.min(sessionEnd, key.expires_at);
    run('UPDATE auth_sessions SET last_seen_at = ?, expires_at = ? WHERE id = ?', ts, sessionEnd, s.id);
    ctx.sessionEnd = sessionEnd;
    return licenseInfo(ctx, key);
  },

  // 4) End the session.
  async logout(ctx, body) {
    const s = sessionFor(ctx, body, 'authenticated');
    run("UPDATE auth_sessions SET revoked_at = ?, revoke_reason = 'logout' WHERE id = ?", now(), s.id);
    return {};
  },
};

router.post('/:op', async (req, res) => {
  const op = String(req.params.op);
  const ctx = { op, ip: req.ip };
  if (!Object.hasOwn(OPS, op)) return send(res, ctx, { success: false, code: 'INVALID_REQUEST', message: 'Unknown endpoint', data: null });
  const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
  try {
    await begin(ctx, body);
    const data = await OPS[op](ctx, body);
    logAuth(ctx, true, 'OK');
    send(res, ctx, { success: true, code: 'OK', message: 'Success', data });
  } catch (err) {
    if (!(err instanceof ClientError)) {
      console.error(`[client-api] ${op} failed:`, err);
      return send(res, ctx, { success: false, code: 'INTERNAL_ERROR', message: ERROR_CODES.INTERNAL_ERROR[1], data: null });
    }
    if (err.code !== 'RATE_LIMITED') logAuth(ctx, false, err.code);
    if (ABUSE.has(err.code)) {
      const cfg = getSetting('rate_limits').client_failures;
      if ((await bump(`cf:${ctx.ip}`, cfg.windowSec * 1000)) === cfg.max) {
        securityEvent({
          type: 'auth.repeated_failures', severity: 'critical', projectId: ctx.project?.id, applicationId: ctx.app?.id, ip: ctx.ip,
          summary: `${cfg.max} failed authentication requests in ${Math.round(cfg.windowSec / 60)} minutes from one address (last error: ${err.code}). The address is temporarily blocked — this pattern is typical of key guessing or cracking attempts.`,
          dedupeKey: ctx.ip,
        });
      }
    }
    send(res, ctx, { success: false, code: err.code, message: err.message, data: err.data ?? null });
  }
});

export { all };
