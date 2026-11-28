// License key management endpoints. Authorisation lives in services/keys.js.
import { Router } from 'express';
import { get, all, run, now } from '../db.js';
import { badRequest, forbidden, notFound, check, z, zId, zText } from '../lib/errors.js';
import { can } from '../services/accounts.js';
import { emit, actorOf } from '../services/events.js';
import { listKeys, keyDetail, getKeyFor, performKeyAction, generateKeys, purchaseKeys, keyScope, visibleProjectIds } from '../services/keys.js';
import { requireAuth, requirePerm } from '../middleware/auth.js';

export const router = Router();
router.use(requireAuth);

const zFilter = z.object({
  projectId: zId.optional(), resellerId: zId.optional(),
  status: z.enum(['active', 'paused', 'banned', 'expired', 'revoked']).optional(),
  q: z.string().trim().max(100).optional(),
  sort: z.enum(['created', 'expires', 'lastAuth', 'status', 'plan']).optional(),
  dir: z.enum(['asc', 'desc']).optional(),
  page: z.coerce.number().int().min(1).optional(), pageSize: z.coerce.number().int().min(1).max(100).optional(),
});

router.get('/', (req, res) => res.json(listKeys(req.user, check(zFilter, req.query))));

// CSV export of the keys the caller is allowed to see (audited).
router.get('/export', requirePerm('keys.view'), (req, res) => {
  const f = check(zFilter, req.query);
  const { keys, total } = listKeys(req.user, { ...f, page: 1, pageSize: 5000, max: 5000 });
  const esc = (v) => {
    let s = v === null || v === undefined ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // neutralise spreadsheet formulas
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const iso = (t) => (t ? new Date(t).toISOString() : '');
  const lines = ['key,project,status,plan,created,expires,account,devices,reseller,note'];
  for (const k of keys) lines.push([k.key, k.projectName, k.status, k.plan, iso(k.createdAt), k.lifetime ? 'lifetime' : iso(k.expiresAt), k.account?.username, k.devices, k.reseller, k.note].map(esc).join(','));
  emit(actorOf(req), { type: 'key.exported', category: 'keys', severity: 'warning', title: `${keys.length} key record(s) exported`, projectId: f.projectId, resellerId: req.user.resellerId, new: { count: keys.length, total, filter: f } });
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="keys-${new Date().toISOString().slice(0, 10)}.csv"`);
  res.send(lines.join('\r\n'));
});

// Owner-side generation (free). Resellers buy through /purchase instead.
router.post('/', (req, res) => {
  const b = check(z.object({
    projectId: zId,
    quantity: z.number().int().min(1).max(5000),
    duration: z.discriminatedUnion('type', [
      z.object({ type: z.literal('days'), days: z.number().min(1 / 24).max(36500) }),
      z.object({ type: z.literal('lifetime') }),
      z.object({ type: z.literal('date'), expiresAt: z.number().int() }),
    ]),
    startsOnFirstUse: z.boolean().default(false),
    plan: z.string().trim().regex(/^[\w .-]{1,40}$/, 'Invalid plan name').default('default'),
    note: zText(200).default(''),
    maxDevices: z.number().int().min(1).max(100).optional(),
    resellerId: zId.nullable().optional(),
  }), req.body);
  if (b.duration.type === 'date' && b.duration.expiresAt <= now()) throw badRequest('Expiration date must be in the future');
  const keys = generateKeys(actorOf(req), req.user, {
    projectId: b.projectId, quantity: b.quantity, plan: b.plan, note: b.note, maxDevices: b.maxDevices, resellerId: b.resellerId || null,
    durationSeconds: b.duration.type === 'days' ? Math.round(b.duration.days * 86400) : null,
    expiresAt: b.duration.type === 'date' ? b.duration.expiresAt : null,
    startsOnFirstUse: b.startsOnFirstUse,
  });
  res.status(201).json({ keys });
});

// Reseller purchase with balance.
router.post('/purchase', (req, res) => {
  const b = check(z.object({ packageId: zId, quantity: z.number().int().min(1).max(5000), note: zText(200).default('') }), req.body);
  res.status(201).json(purchaseKeys(actorOf(req), req.user, b));
});

const zAction = z.object({
  action: z.enum(['pause', 'reactivate', 'ban', 'unban', 'revoke', 'reset_hwid', 'extend', 'set_expiry', 'set_lifetime', 'set_plan', 'update', 'revoke_sessions', 'ban_account', 'unban_account', 'delete']),
  reason: zText(200).optional(), days: z.number().optional(), expiresAt: z.number().optional(), plan: z.string().optional(),
  note: z.string().optional(), maxDevices: z.number().optional(),
});

router.post('/bulk', (req, res) => {
  const b = check(zAction.extend({ ids: z.array(zId).min(1).max(500) }), req.body);
  const results = { ok: 0, failed: [] };
  for (const id of b.ids) {
    try {
      performKeyAction(actorOf(req), req.user, getKeyFor(req.user, id), b.action, b);
      results.ok++;
    } catch (err) {
      results.failed.push({ id, error: err.message });
    }
  }
  res.json(results);
});

router.get('/:id', (req, res) => res.json(keyDetail(req.user, check(zId, req.params.id))));

router.post('/:id/action', (req, res) => {
  const b = check(zAction, req.body);
  const key = getKeyFor(req.user, check(zId, req.params.id));
  res.json(performKeyAction(actorOf(req), req.user, key, b.action, b));
});

router.delete('/:id', (req, res) => {
  const key = getKeyFor(req.user, check(zId, req.params.id));
  res.json(performKeyAction(actorOf(req), req.user, key, 'delete'));
});

// ───────────── End-user accounts (registered through the client API) ─────────────
export const appUsers = Router();
appUsers.use(requireAuth);

appUsers.get('/', requirePerm('keys.view'), (req, res) => {
  const f = check(z.object({ projectId: zId.optional(), q: z.string().trim().max(60).optional(), page: z.coerce.number().int().min(1).default(1) }), req.query);
  const scope = keyScope(req.user);
  const tenant = req.user.role === 'owner' || req.user.isOwnerStaff;
  // Reseller tenants only see accounts bound to their own keys.
  const where = [tenant ? '1=1' : `EXISTS (SELECT 1 FROM license_keys k WHERE k.id = au.key_id AND ${scope.sql})`];
  const params = [...(tenant ? [] : scope.params)];
  const ids = visibleProjectIds(req.user);
  if (ids) { where.push(ids.length ? `au.project_id IN (${ids.map(() => '?').join(',')})` : '1=0'); params.push(...ids); }
  if (f.projectId) { where.push('au.project_id = ?'); params.push(f.projectId); }
  if (f.q) { where.push("au.username LIKE ? ESCAPE '\\'"); params.push(`%${f.q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`); }
  const total = get(`SELECT COUNT(*) AS n FROM app_users au WHERE ${where.join(' AND ')}`, ...params).n;
  const rows = all(
    `SELECT au.id, au.username, au.status, au.status_reason AS statusReason, au.created_at AS createdAt, au.last_login_at AS lastLoginAt,
            au.key_id AS keyId, p.name AS projectName, au.project_id AS projectId, lk.key_hint AS keyHint
     FROM app_users au JOIN projects p ON p.id = au.project_id LEFT JOIN license_keys lk ON lk.id = au.key_id
     WHERE ${where.join(' AND ')} ORDER BY au.id DESC LIMIT 50 OFFSET ?`, ...params, (f.page - 1) * 50);
  res.json({ total, page: f.page, pageSize: 50, users: rows });
});

// Banning or deleting accounts globally is an owner-side power (owner, or owner staff with keys.ban).
appUsers.post('/:id/status', (req, res) => {
  if (!(req.user.role === 'owner' || (req.user.isOwnerStaff && can(req.user, 'keys.ban')))) throw forbidden();
  const b = check(z.object({ status: z.enum(['active', 'banned']), reason: zText(200).optional() }), req.body);
  const u = get('SELECT * FROM app_users WHERE id = ?', check(zId, req.params.id));
  if (!u) throw notFound('Account not found');
  run('UPDATE app_users SET status = ?, status_reason = ? WHERE id = ?', b.status, b.status === 'banned' ? b.reason || null : null, u.id);
  if (b.status === 'banned') run("UPDATE auth_sessions SET revoked_at = ?, revoke_reason = 'account_banned' WHERE app_user_id = ? AND revoked_at IS NULL", now(), u.id);
  const key = u.key_id ? get('SELECT reseller_id, key_hint FROM license_keys WHERE id = ?', u.key_id) : null;
  emit(actorOf(req), { type: b.status === 'banned' ? 'account.banned' : 'account.unbanned', category: 'users', severity: b.status === 'banned' ? 'warning' : 'success', title: `Account ${u.username} ${b.status === 'banned' ? 'banned' : 'unbanned'}`, body: b.reason || '', projectId: u.project_id, keyId: u.key_id, keyHint: key?.key_hint, resellerId: key?.reseller_id, targetType: 'app_user', targetId: u.id, old: u.status, new: b.status });
  res.json({ ok: true });
});

appUsers.delete('/:id', (req, res) => {
  if (req.user.role !== 'owner') throw forbidden();
  const u = get('SELECT * FROM app_users WHERE id = ?', check(zId, req.params.id));
  if (!u) throw notFound('Account not found');
  run('DELETE FROM app_users WHERE id = ?', u.id);
  emit(actorOf(req), { type: 'account.deleted', category: 'users', severity: 'warning', title: `Account ${u.username} deleted`, projectId: u.project_id, targetType: 'app_user', targetId: u.id });
  res.json({ ok: true });
});
