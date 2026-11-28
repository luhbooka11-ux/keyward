// Projects, their application, signing credentials, API keys, packages and reseller access.
import { Router } from 'express';
import { get, all, run, insert, now, tx, parse } from '../db.js';
import { generateSigningKey, appId, randomToken, sha256 } from '../lib/crypto.js';
import { HttpError, badRequest, conflict, notFound, check, z, zId, zText } from '../lib/errors.js';
import { getSetting } from '../services/settings.js';
import { emit, actorOf } from '../services/events.js';
import { projectFor, visibleProjectIds, projectSettings, PROJECT_DEFAULTS, EFF } from '../services/keys.js';
import { requireAuth, requireOwner, requireSudo } from '../middleware/auth.js';

export const router = Router();
router.use(requireAuth);

const zSettings = z.object({
  keyPrefix: z.string().trim().toUpperCase().regex(/^[A-Z0-9]{0,8}$/, 'Up to 8 letters or digits'),
  defaultDurationDays: z.number().int().min(1).max(36500),
  defaultMaxDevices: z.number().int().min(1).max(100),
  hwidLock: z.boolean(),
  startOnFirstUse: z.boolean(),
  allowRegistration: z.boolean(),
  sessionTtlMinutes: z.number().int().min(5).max(43200),
}).partial();

const zVersionPolicy = z.object({
  enforce: z.boolean(), // block clients whose version is not allowed
  allowedVersions: z.array(z.string().trim().min(1).max(40)).max(50),
  latestVersion: z.string().trim().max(40),
  downloadUrl: z.string().trim().max(300).refine((v) => v === '' || /^https:\/\//.test(v), 'Must be an https:// URL'),
  enforceIntegrity: z.boolean(), // block (rather than just flag) unknown integrity hashes
  integrityHashes: z.array(z.string().trim().toLowerCase().regex(/^[a-f0-9]{32,128}$/, 'Hex hash expected')).max(50),
}).partial();

export const VERSION_DEFAULTS = { enforce: false, allowedVersions: [], latestVersion: '', downloadUrl: '', enforceIntegrity: false, integrityHashes: [] };
export const versionPolicy = (app) => ({ ...VERSION_DEFAULTS, ...parse(app.version_policy, {}) });

function stats(projectId) {
  const ts = now();
  const k = get(
    `SELECT COUNT(*) AS total,
       SUM(CASE WHEN ${EFF} = 'active' THEN 1 ELSE 0 END) AS active,
       SUM(CASE WHEN ${EFF} = 'expired' THEN 1 ELSE 0 END) AS expired,
       SUM(CASE WHEN k.status = 'banned' THEN 1 ELSE 0 END) AS banned,
       SUM(CASE WHEN k.status = 'paused' THEN 1 ELSE 0 END) AS paused
     FROM license_keys k WHERE k.project_id = ?`,
    ts, ts, projectId,
  );
  return {
    keys: k.total, active: k.active || 0, expired: k.expired || 0, banned: k.banned || 0, paused: k.paused || 0,
    users: get('SELECT COUNT(*) AS n FROM app_users WHERE project_id = ?', projectId).n,
    activeSessions: get("SELECT COUNT(*) AS n FROM auth_sessions WHERE project_id = ? AND stage = 'authenticated' AND revoked_at IS NULL AND expires_at > ?", projectId, ts).n,
    auth24h: get('SELECT COUNT(*) AS n FROM auth_events WHERE project_id = ? AND created_at > ?', projectId, ts - 86400_000).n,
  };
}

/** What each role may see of a project. Credentials and policies are owner-only. */
function view(p, user) {
  const app = get('SELECT * FROM applications WHERE project_id = ?', p.id);
  const base = { id: p.id, name: p.name, description: p.description, status: p.status, applicationName: app.name, createdAt: p.created_at };
  if (user.role !== 'owner') return base;
  const cred = get("SELECT key_id, public_key, created_at FROM application_credentials WHERE application_id = ? AND status = 'active' ORDER BY id DESC LIMIT 1", app.id);
  return {
    ...base,
    settings: projectSettings(p),
    application: { id: app.id, name: app.name, appId: app.app_id, status: app.status, versionPolicy: versionPolicy(app) },
    credential: cred ? { keyId: cred.key_id, publicKey: cred.public_key, createdAt: cred.created_at } : null,
    stats: stats(p.id),
  };
}

router.get('/', (req, res) => {
  const ids = visibleProjectIds(req.user);
  const rows = ids === null ? all('SELECT * FROM projects ORDER BY name') : ids.length ? all(`SELECT * FROM projects WHERE id IN (${ids.map(() => '?').join(',')}) ORDER BY name`, ...ids) : [];
  res.json({ projects: rows.map((p) => view(p, req.user)), limits: req.user.role === 'owner' ? getSetting('limits') : undefined });
});

router.post('/', requireOwner, (req, res) => {
  const body = check(z.object({ name: z.string().trim().min(2).max(60), applicationName: z.string().trim().min(2).max(60).optional(), description: zText(300).default('') }), req.body);
  const limits = getSetting('limits');
  if (get('SELECT COUNT(*) AS n FROM projects').n >= limits.maxProjects) throw new HttpError(409, 'LIMIT_REACHED', `Project limit reached (${limits.maxProjects}). Raise it in Settings → Platform.`);
  if (get('SELECT 1 AS x FROM projects WHERE name = ?', body.name)) throw conflict('A project with that name already exists');
  const id = tx(() => {
    const pid = insert('INSERT INTO projects (name, description, settings, created_by, created_at) VALUES (?,?,?,?,?)', body.name, body.description, JSON.stringify(PROJECT_DEFAULTS), req.user.id, now());
    const aid = insert('INSERT INTO applications (project_id, name, app_id, created_at) VALUES (?,?,?,?)', pid, body.applicationName || body.name, appId(), now());
    const k = generateSigningKey();
    run('INSERT INTO application_credentials (application_id, key_id, public_key, private_key_enc, created_by, created_at) VALUES (?,?,?,?,?,?)', aid, k.keyId, k.publicKey, k.privateKeyEnc, req.user.id, now());
    emit(actorOf(req), { type: 'project.created', category: 'projects', severity: 'success', title: `Project ${body.name} created`, projectId: pid, targetType: 'project', targetId: pid });
    return pid;
  });
  res.status(201).json({ project: view(get('SELECT * FROM projects WHERE id = ?', id), req.user) });
});

router.get('/:id', (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  res.json({ project: view(p, req.user) });
});

router.patch('/:id', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const body = check(z.object({
    name: z.string().trim().min(2).max(60).optional(), description: zText(300).optional(), status: z.enum(['active', 'disabled']).optional(),
    applicationName: z.string().trim().min(2).max(60).optional(), settings: zSettings.optional(), versionPolicy: zVersionPolicy.optional(),
  }), req.body);
  if (body.name && body.name.toLowerCase() !== p.name.toLowerCase() && get('SELECT 1 AS x FROM projects WHERE name = ?', body.name)) throw conflict('A project with that name already exists');
  const app = get('SELECT * FROM applications WHERE project_id = ?', p.id);
  const before = { name: p.name, status: p.status, settings: projectSettings(p), versionPolicy: versionPolicy(app) };
  tx(() => {
    const settings = { ...projectSettings(p), ...(body.settings || {}) };
    run('UPDATE projects SET name = ?, description = ?, status = ?, settings = ? WHERE id = ?', body.name ?? p.name, body.description ?? p.description, body.status ?? p.status, JSON.stringify(settings), p.id);
    const vp = { ...versionPolicy(app), ...(body.versionPolicy || {}) };
    run('UPDATE applications SET name = ?, status = ?, version_policy = ? WHERE id = ?', body.applicationName ?? app.name, body.status ?? app.status, JSON.stringify(vp), app.id);
    emit(actorOf(req), {
      type: body.versionPolicy ? 'project.version_policy_changed' : 'project.updated', category: 'projects', title: `Project ${body.name ?? p.name} updated`,
      projectId: p.id, targetType: 'project', targetId: p.id, old: before, new: body, severity: body.status === 'disabled' ? 'warning' : 'info',
    });
  });
  res.json({ project: view(get('SELECT * FROM projects WHERE id = ?', p.id), req.user) });
});

router.delete('/:id', requireOwner, requireSudo, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const { confirm } = check(z.object({ confirm: z.string() }), req.body);
  if (confirm !== p.name) throw badRequest('Type the project name exactly to confirm deletion');
  tx(() => {
    const keys = get('SELECT COUNT(*) AS n FROM license_keys WHERE project_id = ?', p.id).n;
    emit(actorOf(req), { type: 'project.deleted', category: 'projects', severity: 'critical', title: `Project ${p.name} deleted`, body: `${keys} key(s) were removed with it.`, targetType: 'project', targetId: p.id, old: { name: p.name, keys } });
    run('DELETE FROM projects WHERE id = ?', p.id);
  });
  res.json({ ok: true });
});

// ───────────── Signing credentials (rotation / revocation) ─────────────
router.get('/:id/credentials', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const rows = all(
    `SELECT c.id, c.key_id AS keyId, c.public_key AS publicKey, c.status, c.created_at AS createdAt, c.revoked_at AS revokedAt
     FROM application_credentials c JOIN applications a ON a.id = c.application_id WHERE a.project_id = ? ORDER BY c.id DESC`, p.id);
  res.json({ credentials: rows });
});

router.post('/:id/credentials/rotate', requireOwner, requireSudo, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  // keepPrevious: old key keeps verifying nothing new — it is only kept so you can see which builds used it.
  const { revokePrevious } = check(z.object({ revokePrevious: z.boolean().default(true) }), req.body);
  const app = get('SELECT * FROM applications WHERE project_id = ?', p.id);
  const k = generateSigningKey();
  tx(() => {
    run(`UPDATE application_credentials SET status = ?, revoked_at = ? WHERE application_id = ? AND status = 'active'`, revokePrevious ? 'revoked' : 'retired', now(), app.id);
    run('INSERT INTO application_credentials (application_id, key_id, public_key, private_key_enc, created_by, created_at) VALUES (?,?,?,?,?,?)', app.id, k.keyId, k.publicKey, k.privateKeyEnc, req.user.id, now());
    emit(actorOf(req), { type: 'project.credentials_rotated', category: 'security', severity: 'warning', title: `Signing key rotated for ${p.name}`, body: 'Client builds must ship the new public key to verify server responses.', projectId: p.id, targetType: 'credential', targetId: k.keyId });
  });
  res.json({ credential: { keyId: k.keyId, publicKey: k.publicKey } });
});

router.post('/:id/app-id/rotate', requireOwner, requireSudo, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const next = appId();
  tx(() => {
    const app = get('SELECT * FROM applications WHERE project_id = ?', p.id);
    run('UPDATE applications SET app_id = ? WHERE id = ?', next, app.id);
    run("UPDATE auth_sessions SET revoked_at = ?, revoke_reason = 'app_id_rotated' WHERE application_id = ? AND revoked_at IS NULL", now(), app.id);
    emit(actorOf(req), { type: 'project.app_id_rotated', category: 'security', severity: 'warning', title: `Application ID rotated for ${p.name}`, body: 'Existing client builds stop working until updated.', projectId: p.id, targetType: 'application', targetId: app.id, old: app.app_id, new: next });
  });
  res.json({ appId: next });
});

// ───────────── Server-to-server API keys ─────────────
const SCOPES = ['keys:read', 'keys:write'];
router.get('/:id/api-keys', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const rows = all('SELECT id, name, key_prefix AS prefix, scopes, created_at AS createdAt, last_used_at AS lastUsedAt, revoked_at AS revokedAt FROM api_credentials WHERE project_id = ? ORDER BY id DESC', p.id);
  res.json({ apiKeys: rows.map((r) => ({ ...r, scopes: parse(r.scopes, []) })) });
});

router.post('/:id/api-keys', requireOwner, requireSudo, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const body = check(z.object({ name: z.string().trim().min(2).max(60), scopes: z.array(z.enum(SCOPES)).min(1) }), req.body);
  const secret = `ska_${randomToken(30)}`;
  const id = insert('INSERT INTO api_credentials (project_id, name, key_prefix, key_hash, scopes, created_by, created_at) VALUES (?,?,?,?,?,?,?)',
    p.id, body.name, secret.slice(0, 10), sha256(secret), JSON.stringify(body.scopes), req.user.id, now());
  emit(actorOf(req), { type: 'project.api_key_created', category: 'security', severity: 'warning', title: `Server API key "${body.name}" created for ${p.name}`, projectId: p.id, targetType: 'api_credential', targetId: id, new: { scopes: body.scopes } });
  res.status(201).json({ id, secret }); // shown exactly once; only a hash is stored
});

router.delete('/:id/api-keys/:keyId', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const k = get('SELECT * FROM api_credentials WHERE id = ? AND project_id = ?', check(zId, req.params.keyId), p.id);
  if (!k) throw notFound('API key not found');
  run('UPDATE api_credentials SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', now(), k.id);
  emit(actorOf(req), { type: 'project.api_key_revoked', category: 'security', severity: 'warning', title: `Server API key "${k.name}" revoked`, projectId: p.id, targetType: 'api_credential', targetId: k.id });
  res.json({ ok: true });
});

// ───────────── Key packages (owner-controlled pricing) ─────────────
const zPackage = z.object({
  name: z.string().trim().min(2).max(60),
  durationDays: z.number().int().min(1).max(36500).nullable(), // null = lifetime
  plan: z.string().trim().regex(/^[\w .-]{1,40}$/).default('default'),
  priceCents: z.number().int().min(0).max(100_000_00),
  enabled: z.boolean().default(true),
});
const pkgView = (r) => ({ id: r.id, projectId: r.project_id, name: r.name, durationDays: r.duration_days, plan: r.plan, priceCents: r.price_cents, enabled: Boolean(r.enabled) });

router.get('/:id/packages', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  res.json({ packages: all('SELECT * FROM key_packages WHERE project_id = ? ORDER BY price_cents', p.id).map(pkgView) });
});

router.post('/:id/packages', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const b = check(zPackage, req.body);
  const id = insert('INSERT INTO key_packages (project_id, name, duration_days, plan, price_cents, enabled, created_at) VALUES (?,?,?,?,?,?,?)', p.id, b.name, b.durationDays, b.plan, b.priceCents, b.enabled, now());
  emit(actorOf(req), { type: 'pricing.package_created', category: 'resellers', title: `Package "${b.name}" added to ${p.name}`, body: `$${(b.priceCents / 100).toFixed(2)} per key`, projectId: p.id, targetType: 'package', targetId: id, new: b });
  res.status(201).json({ package: pkgView(get('SELECT * FROM key_packages WHERE id = ?', id)) });
});

router.patch('/:id/packages/:pkgId', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const old = get('SELECT * FROM key_packages WHERE id = ? AND project_id = ?', check(zId, req.params.pkgId), p.id);
  if (!old) throw notFound('Package not found');
  const b = check(zPackage, req.body);
  run('UPDATE key_packages SET name = ?, duration_days = ?, plan = ?, price_cents = ?, enabled = ? WHERE id = ?', b.name, b.durationDays, b.plan, b.priceCents, b.enabled, old.id);
  emit(actorOf(req), { type: 'pricing.package_updated', category: 'resellers', title: `Package "${b.name}" updated in ${p.name}`, projectId: p.id, targetType: 'package', targetId: old.id, old: pkgView(old), new: b });
  res.json({ package: pkgView(get('SELECT * FROM key_packages WHERE id = ?', old.id)) });
});

router.delete('/:id/packages/:pkgId', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const old = get('SELECT * FROM key_packages WHERE id = ? AND project_id = ?', check(zId, req.params.pkgId), p.id);
  if (!old) throw notFound('Package not found');
  run('DELETE FROM key_packages WHERE id = ?', old.id);
  emit(actorOf(req), { type: 'pricing.package_deleted', category: 'resellers', title: `Package "${old.name}" removed from ${p.name}`, projectId: p.id, targetType: 'package', targetId: old.id, old: pkgView(old) });
  res.json({ ok: true });
});

// ───────────── Per-project reseller permissions ─────────────
router.get('/:id/resellers', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const rows = all(
    `SELECT r.id, r.display_name AS name, r.status, pr.project_id IS NOT NULL AS enabled,
            COALESCE(pr.can_generate, 0) AS canGenerate, COALESCE(pr.can_delete, 0) AS canDelete, COALESCE(pr.can_reset_hwid, 0) AS canResetHwid,
            (SELECT COUNT(*) FROM license_keys k WHERE k.reseller_id = r.id AND k.project_id = ?) AS keys
     FROM resellers r LEFT JOIN project_resellers pr ON pr.reseller_id = r.id AND pr.project_id = ? ORDER BY r.display_name`, p.id, p.id);
  res.json({ resellers: rows.map((r) => ({ ...r, enabled: Boolean(r.enabled), canGenerate: Boolean(r.canGenerate), canDelete: Boolean(r.canDelete), canResetHwid: Boolean(r.canResetHwid) })) });
});

router.put('/:id/resellers/:resellerId', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const r = get('SELECT * FROM resellers WHERE id = ?', check(zId, req.params.resellerId));
  if (!r) throw notFound('Reseller not found');
  const b = check(z.object({ enabled: z.boolean(), canGenerate: z.boolean().default(true), canDelete: z.boolean().default(true), canResetHwid: z.boolean().default(true) }), req.body);
  const old = get('SELECT * FROM project_resellers WHERE project_id = ? AND reseller_id = ?', p.id, r.id);
  if (!b.enabled) run('DELETE FROM project_resellers WHERE project_id = ? AND reseller_id = ?', p.id, r.id);
  else {
    run(
      `INSERT INTO project_resellers (project_id, reseller_id, can_generate, can_delete, can_reset_hwid, created_at) VALUES (?,?,?,?,?,?)
       ON CONFLICT(project_id, reseller_id) DO UPDATE SET can_generate = excluded.can_generate, can_delete = excluded.can_delete, can_reset_hwid = excluded.can_reset_hwid`,
      p.id, r.id, b.canGenerate, b.canDelete, b.canResetHwid, now());
  }
  emit(actorOf(req), { type: 'permissions.reseller_project', category: 'permissions', title: `Reseller access ${b.enabled ? 'updated' : 'removed'}: ${r.display_name} on ${p.name}`, projectId: p.id, resellerId: r.id, targetType: 'reseller', targetId: r.id, old: old || null, new: b });
  res.json({ ok: true });
});

router.get('/:id/activity', requireOwner, (req, res) => {
  const p = projectFor(req.user, check(zId, req.params.id));
  const rows = all('SELECT id, actor_name AS actor, actor_role AS role, action, summary, key_hint AS keyHint, created_at AS createdAt FROM audit_logs WHERE project_id = ? ORDER BY id DESC LIMIT 50', p.id);
  res.json({ activity: rows });
});
