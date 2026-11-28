// Server-to-server key management API (v1). Authenticated with a private,
// project-scoped API key ("ska_…") — for the developer's own backend only,
// never for distributed client applications.
import { Router } from 'express';
import express from 'express';
import { get, run, now } from '../db.js';
import { sha256, keyHash } from '../lib/crypto.js';
import { HttpError, notFound, check, z, zText } from '../lib/errors.js';
import { enforce, hit } from '../lib/ratelimit.js';
import { securityEvent } from '../services/security.js';
import { listKeys, keyView, performKeyAction, generateKeys, EFF } from '../services/keys.js';

export const router = Router();
router.use(express.json({ limit: '32kb' }));

// A pseudo-principal confined to one project. Never treated as a dashboard user.
const principal = { role: 'owner', isOwnerStaff: false, perms: new Set(), resellerId: null };

router.use(async (req, res, next) => {
  const m = /^Bearer (ska_[\w-]{20,80})$/.exec(String(req.headers.authorization || ''));
  const cred = m ? get('SELECT * FROM api_credentials WHERE key_hash = ?', sha256(m[1])) : null;
  if (!cred || cred.revoked_at) {
    if (hit(`api-bad:${req.ip}`, 600_000) >= 5) {
      securityEvent({ type: 'api.invalid_credential', severity: 'warning', ip: req.ip, projectId: cred?.project_id, summary: cred ? 'A revoked server API key is still being used.' : 'Repeated server API requests with invalid credentials.', dedupeKey: req.ip });
    }
    throw new HttpError(401, 'UNAUTHENTICATED', 'Invalid or revoked API key');
  }
  await enforce('server_api', `cred:${cred.id}`);
  if (!cred.last_used_at || cred.last_used_at < now() - 60_000) run('UPDATE api_credentials SET last_used_at = ? WHERE id = ?', now(), cred.id);
  req.api = { id: cred.id, name: cred.name, projectId: cred.project_id, scopes: JSON.parse(cred.scopes || '[]') };
  req.actor = { userId: null, name: `api:${cred.name}`, role: 'api', ip: req.ip, requestId: req.id };
  next();
});

const scope = (s) => (req, res, next) => {
  if (!req.api.scopes.includes(s)) throw new HttpError(403, 'FORBIDDEN', `This API key lacks the ${s} scope`);
  next();
};

const out = (k) => {
  const v = keyView(k, principal);
  return {
    key: v.key, status: v.status, plan: v.plan, note: v.note, created_at: v.createdAt, activated_at: v.activatedAt, expires_at: v.expiresAt,
    lifetime: v.lifetime, max_devices: v.maxDevices, devices: v.devices, account: v.account?.username ?? null, last_auth_at: v.lastAuthAt,
  };
};

/** Find a key by its value — always inside this credential's project. */
function findKey(req, value) {
  const ts = now();
  const k = get(
    `SELECT k.*, ${EFF} AS eff_status, p.name AS project_name, NULL AS creator_name, NULL AS reseller_name, au.username AS account_name, au.id AS account_id, au.status AS account_status,
            (SELECT COUNT(*) FROM device_bindings d WHERE d.key_id = k.id AND d.active = 1) AS devices
     FROM license_keys k JOIN projects p ON p.id = k.project_id LEFT JOIN app_users au ON au.key_id = k.id
     WHERE k.key_hash = ? AND k.project_id = ?`, ts, keyHash(String(value || '')), req.api.projectId);
  if (!k) throw notFound('Key not found');
  return k;
}

router.get('/keys', scope('keys:read'), (req, res) => {
  const f = check(z.object({ status: z.enum(['active', 'paused', 'banned', 'expired', 'revoked']).optional(), page: z.coerce.number().int().min(1).default(1), page_size: z.coerce.number().int().min(1).max(100).default(50) }), req.query);
  const r = listKeys(principal, { projectId: req.api.projectId, status: f.status, page: f.page, pageSize: f.page_size });
  res.json({
    total: r.total, page: r.page, page_size: r.pageSize,
    keys: r.keys.map((v) => ({ key: v.key, status: v.status, plan: v.plan, note: v.note, created_at: v.createdAt, expires_at: v.expiresAt, lifetime: v.lifetime, account: v.account?.username ?? null })),
  });
});

router.get('/keys/lookup', scope('keys:read'), (req, res) => res.json({ key: out(findKey(req, req.query.key)) }));

router.post('/keys', scope('keys:write'), (req, res) => {
  const b = check(z.object({
    quantity: z.number().int().min(1).max(500).default(1), days: z.number().min(1 / 24).max(36500).optional(), lifetime: z.boolean().default(false),
    starts_on_first_use: z.boolean().default(true), plan: z.string().trim().regex(/^[\w .-]{1,40}$/).default('default'), note: zText(200).default(''), max_devices: z.number().int().min(1).max(100).optional(),
  }), req.body);
  if (!b.lifetime && !b.days) throw new HttpError(400, 'VALIDATION_ERROR', 'Provide "days" or set "lifetime": true');
  const keys = generateKeys(req.actor, null, {
    projectId: req.api.projectId, quantity: b.quantity, plan: b.plan, note: b.note, maxDevices: b.max_devices,
    durationSeconds: b.lifetime ? null : Math.round(b.days * 86400), startsOnFirstUse: b.starts_on_first_use,
  });
  res.status(201).json({ keys: keys.map((k) => k.key) });
});

router.post('/keys/action', scope('keys:write'), (req, res) => {
  const b = check(z.object({
    key: z.string().min(8).max(80), action: z.enum(['pause', 'reactivate', 'ban', 'unban', 'revoke', 'reset_hwid', 'extend', 'set_lifetime', 'revoke_sessions', 'delete']),
    days: z.number().optional(), reason: zText(200).optional(),
  }), req.body);
  const k = findKey(req, b.key);
  performKeyAction(req.actor, null, k, b.action, b, { preauthorized: true });
  res.json({ ok: true, key: b.action === 'delete' ? null : out(findKey(req, b.key)) });
});
