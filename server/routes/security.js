// Notifications, security events, audit log, platform settings and backups.
import { Router } from 'express';
import { get, all, run, now } from '../db.js';
import { config } from '../config.js';
import { unseal } from '../lib/crypto.js';
import { forbidden, notFound, check, z, zId } from '../lib/errors.js';
import { can } from '../services/accounts.js';
import { emit, actorOf, verifyAuditChain } from '../services/events.js';
import { allSettings, setSetting, SCHEMAS } from '../services/settings.js';
import { SECURITY_TYPES } from '../services/security.js';
import { runBackup, backupStatus } from '../services/backup.js';
import { mailConfigured } from '../lib/mailer.js';
import { paymentsReady } from '../services/payments.js';
import { requireAuth, requireOwner, requireSudo } from '../middleware/auth.js';
import { requestContext, ownerAlert, primaryOwnerId, parseUserAgent, labels, flushOwnerAlerts } from '../services/ownerSecurity.js';
import { hmac } from '../lib/crypto.js';
import { revokeSession, revokeUserSessions } from '../services/accounts.js';
import { badRequest } from '../lib/errors.js';
import { rateLimitBackend } from '../lib/ratelimit.js';
import { keyring } from '../lib/jwt.js';

const like = (s) => `%${s.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;

// ───────────── Notifications (strictly per recipient) ─────────────
export const notifications = Router();
notifications.use(requireAuth);

notifications.get('/', (req, res) => {
  const f = check(z.object({
    category: z.string().max(30).optional(), severity: z.enum(['info', 'success', 'warning', 'critical']).optional(),
    unread: z.enum(['1']).optional(), q: z.string().trim().max(80).optional(), page: z.coerce.number().int().min(1).default(1),
  }), req.query);
  const where = ['user_id = ?'];
  const params = [req.user.id];
  if (f.category) { where.push('category = ?'); params.push(f.category); }
  if (f.severity) { where.push('severity = ?'); params.push(f.severity); }
  if (f.unread) where.push('read_at IS NULL');
  if (f.q) { where.push("(title LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')"); params.push(like(f.q), like(f.q)); }
  const total = get(`SELECT COUNT(*) AS n FROM notifications WHERE ${where.join(' AND ')}`, ...params).n;
  const rows = all(
    `SELECT id, category, severity, event_type AS eventType, title, body, project_id AS projectId, read_at AS readAt, created_at AS createdAt
     FROM notifications WHERE ${where.join(' AND ')} ORDER BY id DESC LIMIT 40 OFFSET ?`, ...params, (f.page - 1) * 40);
  res.json({
    total, page: f.page, pageSize: 40, notifications: rows,
    unread: get('SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND read_at IS NULL', req.user.id).n,
    categories: all('SELECT category, COUNT(*) AS n FROM notifications WHERE user_id = ? GROUP BY category ORDER BY category', req.user.id),
  });
});

notifications.get('/unread-count', (req, res) => {
  res.json({
    unread: get('SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND read_at IS NULL', req.user.id).n,
    latest: all('SELECT id, severity, category, title, created_at AS createdAt, read_at AS readAt FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 6', req.user.id),
  });
});

notifications.post('/read-all', (req, res) => {
  res.json({ updated: run('UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL', now(), req.user.id).changes });
});

notifications.post('/:id/read', (req, res) => {
  const { read } = check(z.object({ read: z.boolean().default(true) }), req.body);
  const r = run('UPDATE notifications SET read_at = ? WHERE id = ? AND user_id = ?', read ? now() : null, check(zId, req.params.id), req.user.id);
  if (!r.changes) throw notFound('Notification not found');
  res.json({ ok: true });
});

// ───────────── Security centre ─────────────
export const router = Router();
router.use(requireAuth);

router.get('/summary', requireOwner, (req, res) => {
  const ts = now();
  const n = (sql, ...p) => get(sql, ...p).n;
  res.json({
    events24h: n('SELECT COUNT(*) AS n FROM security_events WHERE created_at > ?', ts - 86400_000),
    critical7d: n("SELECT COUNT(*) AS n FROM security_events WHERE severity = 'critical' AND created_at > ?", ts - 7 * 86400_000),
    failedLogins24h: n('SELECT COUNT(*) AS n FROM login_history WHERE success = 0 AND created_at > ?', ts - 86400_000),
    dashboardSessions: n('SELECT COUNT(*) AS n FROM sessions WHERE revoked_at IS NULL AND mfa_pending = 0 AND expires_at > ?', ts),
    clientSessions: n("SELECT COUNT(*) AS n FROM auth_sessions WHERE stage = 'authenticated' AND revoked_at IS NULL AND expires_at > ?", ts),
    accountsWithout2fa: n("SELECT COUNT(*) AS n FROM users WHERE status = 'active' AND totp_enabled = 0"),
    ownersWithout2fa: n("SELECT COUNT(*) AS n FROM users WHERE status = 'active' AND role_id = 1 AND totp_enabled = 0"),
    webhookFailures24h: n("SELECT COUNT(*) AS n FROM webhook_deliveries WHERE status = 'failed' AND created_at > ?", ts - 86400_000),
    environment: {
      production: config.isProd, httpsEnforced: config.forceHttps, mailConfigured: mailConfigured(), paymentsReady: paymentsReady(),
      rateLimit: rateLimitBackend(), corsOrigins: config.corsOrigins, jwtKeys: keyring().map((k) => k.kid),
      passwordHashing: `Argon2id · ${Math.round(config.argon2.memory / 1024)} MiB · ${config.argon2.passes} passes · ${config.argon2.parallelism} threads`,
      paymentProvider: config.payments.provider, emailVerificationRequired: config.requireEmailVerification,
    },
  });
});

router.get('/events', requireOwner, (req, res) => {
  const f = check(z.object({ type: z.string().max(40).optional(), severity: z.enum(['info', 'warning', 'critical']).optional(), page: z.coerce.number().int().min(1).default(1) }), req.query);
  const where = ['1=1'];
  const params = [];
  if (f.type) { where.push('e.type = ?'); params.push(f.type); }
  if (f.severity) { where.push('e.severity = ?'); params.push(f.severity); }
  const total = get(`SELECT COUNT(*) AS n FROM security_events e WHERE ${where.join(' AND ')}`, ...params).n;
  const rows = all(
    `SELECT e.id, e.type, e.severity, e.summary, e.ip_enc, e.details, e.created_at AS createdAt, p.name AS project, k.key_hint AS keyHint, e.key_id AS keyId, u.username AS user
     FROM security_events e LEFT JOIN projects p ON p.id = e.project_id LEFT JOIN license_keys k ON k.id = e.key_id LEFT JOIN users u ON u.id = e.user_id
     WHERE ${where.join(' AND ')} ORDER BY e.created_at DESC, e.id DESC LIMIT 40 OFFSET ?`, ...params, (f.page - 1) * 40);
  res.json({
    total, page: f.page, pageSize: 40, types: SECURITY_TYPES,
    events: rows.map(({ ip_enc, details, ...r }) => ({ ...r, label: SECURITY_TYPES[r.type] || r.type, ip: unseal(ip_enc), details: JSON.parse(details || '{}') })),
  });
});

// Audit log: owners see everything; resellers their tenant; staff what they were granted.
router.get('/audit', (req, res) => {
  const u = req.user;
  const f = check(z.object({ q: z.string().trim().max(80).optional(), action: z.string().max(60).optional(), projectId: zId.optional(), page: z.coerce.number().int().min(1).default(1) }), req.query);
  const where = [];
  const params = [];
  if (u.role === 'owner') where.push('1=1');
  else if (u.role === 'reseller') { where.push('reseller_id = ?'); params.push(u.resellerId); }
  else if (can(u, 'audit.view')) {
    // Staff with audit access: key activity inside their tenant only — never financial or security records.
    where.push("action LIKE 'key.%'");
    if (u.resellerId) { where.push('reseller_id = ?'); params.push(u.resellerId); }
  } else { where.push('actor_user_id = ?'); params.push(u.id); }
  if (f.q) { where.push("(summary LIKE ? ESCAPE '\\' OR actor_name LIKE ? ESCAPE '\\' OR key_hint LIKE ? ESCAPE '\\')"); params.push(like(f.q), like(f.q), like(f.q)); }
  if (f.action) { where.push("action LIKE ? ESCAPE '\\'"); params.push(`${f.action.replace(/[\\%_]/g, (c) => `\\${c}`)}%`); }
  if (f.projectId) { where.push('project_id = ?'); params.push(f.projectId); }
  const total = get(`SELECT COUNT(*) AS n FROM audit_logs WHERE ${where.join(' AND ')}`, ...params).n;
  const rows = all(
    `SELECT a.id, a.actor_name AS actor, a.actor_role AS actorRole, a.action, a.summary, a.project_id AS projectId, p.name AS project, a.key_hint AS keyHint,
            a.target_type AS targetType, a.target_id AS targetId, a.old_value AS oldValue, a.new_value AS newValue, a.request_id AS requestId, a.ip_enc, a.created_at AS createdAt
     FROM (SELECT * FROM audit_logs WHERE ${where.join(' AND ')} ORDER BY id DESC LIMIT 40 OFFSET ?) a LEFT JOIN projects p ON p.id = a.project_id ORDER BY a.id DESC`,
    ...params, (f.page - 1) * 40);
  res.json({ total, page: f.page, pageSize: 40, entries: rows.map(({ ip_enc, ...r }) => ({ ...r, ip: u.role === 'owner' ? unseal(ip_enc) : undefined })) });
});

router.get('/audit/verify', requireOwner, (req, res) => res.json(verifyAuditChain()));

// Platform settings: rate limits, sessions, privacy/retention, resource limits, client policy, payments, backups.
router.get('/settings', requireOwner, (req, res) => res.json({ settings: allSettings() }));

router.put('/settings/:name', requireOwner, requireSudo, (req, res) => {
  const name = String(req.params.name);
  if (!SCHEMAS[name]) throw notFound('Unknown setting');
  const { previous, current } = setSetting(name, req.body, req.user.id);
  if (['owner_security', 'sessions', 'rate_limits', 'privacy'].includes(name)) {
    ownerAlert(requestContext(req, res), req.user.id, { type: 'settings', title: 'OWNER SECURITY SETTINGS CHANGED', severity: 'warning', detail: `Platform setting "${name.replace(/_/g, ' ')}" was changed.` });
  }
  emit(actorOf(req), { type: 'settings.updated', category: 'security', severity: 'warning', title: `Platform setting changed: ${name.replace(/_/g, ' ')}`, targetType: 'setting', targetId: name, old: previous, new: current });
  res.json({ value: current });
});

router.get('/backups', requireOwner, (req, res) => res.json(backupStatus()));

router.post('/backups', requireOwner, requireSudo, (req, res) => {
  if (config.dbPath === ':memory:') throw forbidden('Backups are unavailable for in-memory databases');
  const r = runBackup('manual');
  emit(actorOf(req), { type: 'system.backup_created', category: 'system', severity: r.ok ? 'success' : 'critical', title: r.ok ? 'Manual backup created' : 'Manual backup failed', body: r.ok ? r.file : r.error, targetType: 'backup', targetId: r.file || '' });
  res.status(r.ok ? 201 : 500).json(r);
});

// ───────── Owner login activity (owners only; refusals are reported to the primary owner) ─────────
router.get('/owner-logins', requireOwner, (req, res) => {
  const f = check(z.object({
    kind: z.enum(['logins', 'all']).default('logins'), result: z.enum(['success', 'failed']).optional(), ip: z.string().trim().max(60).optional(),
    userId: zId.optional(), flagged: z.enum(['1']).optional(), page: z.coerce.number().int().min(1).default(1),
  }), req.query);
  const where = ['1=1'];
  const params = [];
  if (f.kind === 'logins') where.push("e.type = 'login'");
  if (f.result) { where.push('e.result = ?'); params.push(f.result); }
  if (f.ip) { where.push('e.ip_hash = ?'); params.push(hmac(`ip:${f.ip}`)); } // IPs are encrypted at rest: search is an exact match on a keyed hash
  if (f.userId) { where.push('e.user_id = ?'); params.push(f.userId); }
  if (f.flagged) where.push("e.flags != '[]'");
  const total = get(`SELECT COUNT(*) AS n FROM owner_security_events e WHERE ${where.join(' AND ')}`, ...params).n;
  const rows = all(
    `SELECT e.*, COALESCE(e.location, l.location) AS loc,
            (SELECT d.status FROM webhook_deliveries d WHERE d.owner_event_id = e.id ORDER BY d.id DESC LIMIT 1) AS delivery,
            (SELECT d.attempts FROM webhook_deliveries d WHERE d.owner_event_id = e.id ORDER BY d.id DESC LIMIT 1) AS attempts,
            (SELECT d.last_error FROM webhook_deliveries d WHERE d.owner_event_id = e.id ORDER BY d.id DESC LIMIT 1) AS deliveryError
     FROM owner_security_events e LEFT JOIN ip_locations l ON l.ip_hash = e.ip_hash
     WHERE ${where.join(' AND ')} ORDER BY e.id DESC LIMIT 40 OFFSET ?`, ...params, (f.page - 1) * 40);
  const ts = now();
  const n = (sql, ...p) => get(sql, ...p).n;
  const pid = primaryOwnerId();
  const hook = pid ? get("SELECT enabled, disabled_reason, url_hint FROM discord_webhooks WHERE user_id = ? AND scope = 'owner'", pid) : null;
  res.json({
    total, page: f.page, pageSize: 40, labels,
    events: rows.map((e) => ({
      id: e.id, type: e.type, title: e.title, severity: e.severity, userId: e.user_id, username: e.username, isPrimary: Boolean(e.is_primary), result: e.result,
      method: e.method, twoFactor: e.two_factor, failure: e.failure, detail: e.detail, actor: e.actor, ip: unseal(e.ip_enc), location: e.loc, browser: e.browser,
      device: e.device, deviceId: e.device_hash ? e.device_hash.slice(0, 8) : null, sessionId: e.session_id, flags: JSON.parse(e.flags || '[]'), createdAt: e.created_at,
      alert: e.delivery || 'not_sent', alertAttempts: e.attempts || 0, alertError: e.deliveryError,
    })),
    summary: {
      success24h: n("SELECT COUNT(*) AS n FROM owner_security_events WHERE type = 'login' AND result = 'success' AND created_at > ?", ts - 86400_000),
      failed24h: n("SELECT COUNT(*) AS n FROM owner_security_events WHERE type = 'login' AND result = 'failed' AND created_at > ?", ts - 86400_000),
      flagged7d: n("SELECT COUNT(*) AS n FROM owner_security_events WHERE flags != '[]' AND created_at > ?", ts - 7 * 86400_000),
      undelivered: n("SELECT COUNT(*) AS n FROM owner_security_events e WHERE e.created_at > ? AND NOT EXISTS (SELECT 1 FROM webhook_deliveries d WHERE d.owner_event_id = e.id AND d.status = 'delivered')", ts - 7 * 86400_000),
    },
    alerts: {
      primaryOwner: pid ? get('SELECT username FROM users WHERE id = ?', pid).username : null,
      youArePrimary: pid === req.user.id,
      webhook: hook ? (hook.enabled ? 'active' : 'disabled') : 'missing', // the URL itself is never returned
      webhookProblem: hook?.disabled_reason || null,
      locationSource: config.geoipLookupUrl ? 'lookup service' : config.trustProxy ? 'proxy headers' : 'none',
    },
    owners: all('SELECT id, username FROM users WHERE role_id = 1 ORDER BY id'),
  });
});

router.get('/owner-sessions', requireOwner, (req, res) => {
  const ts = now();
  const rows = all(
    `SELECT s.*, u.username FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE u.role_id = 1 ORDER BY (s.revoked_at IS NULL AND s.expires_at > ?) DESC, s.last_seen_at DESC LIMIT 100`, ts);
  const pid = primaryOwnerId();
  res.json({
    sessions: rows.map((s) => {
      const ua = parseUserAgent(s.user_agent || '');
      const state = s.revoked_at ? 'revoked' : s.expires_at < ts ? 'expired' : s.mfa_pending ? 'awaiting_2fa' : 'active';
      return {
        id: s.id, userId: s.user_id, username: s.username, isPrimary: s.user_id === pid, current: s.id === req.session.id, state, revokeReason: s.revoke_reason,
        ip: unseal(s.ip_enc), browser: ua.browser, device: ua.device, deviceId: s.device_hash ? s.device_hash.slice(0, 8) : null,
        createdAt: s.created_at, lastSeenAt: s.last_seen_at, expiresAt: s.expires_at, revokedAt: s.revoked_at,
      };
    }),
  });
});

// Revoke one owner session (any owner's). Sensitive: requires re-authentication, and is always alerted.
router.post('/owner-sessions/:id/revoke', requireOwner, requireSudo, (req, res) => {
  const s = get('SELECT s.*, u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND u.role_id = 1', check(zId, req.params.id));
  if (!s) throw notFound('Session not found');
  if (s.revoked_at || s.expires_at < now()) throw badRequest('That session has already ended');
  revokeSession(s.id, s.user_id === req.user.id ? 'revoked_by_account_owner' : `revoked_by_${req.user.username}`);
  ownerAlert(requestContext(req, res), s.user_id, { type: 'session', title: 'OWNER SESSION REVOKED', severity: 'warning', actor: `${req.user.username} (owner)`, detail: `Session #${s.id} of ${s.username} was signed out${s.id === req.session.id ? ' (their own current session)' : ''}.` });
  res.json({ ok: true, signedOut: s.id === req.session.id });
});

// Force re-authentication: sign out every session of one owner, or of all owners.
router.post('/owner-sessions/revoke-all', requireOwner, requireSudo, (req, res) => {
  const b = check(z.object({ userId: zId.nullable().default(null), includeCurrent: z.boolean().default(false) }), req.body);
  const owners = b.userId ? all('SELECT id, username FROM users WHERE id = ? AND role_id = 1', b.userId) : all('SELECT id, username FROM users WHERE role_id = 1');
  if (!owners.length) throw notFound('Owner not found');
  let total = 0;
  for (const o of owners) {
    const count = revokeUserSessions(o.id, b.includeCurrent ? 0 : req.session.id, `reauthentication_required_by_${req.user.username}`);
    total += count;
    if (count) ownerAlert(requestContext(req, res), o.id, { type: 'session', title: 'OWNER SESSIONS REVOKED', severity: 'critical', actor: `${req.user.username} (owner)`, detail: `${count} session(s) of ${o.username} were signed out; the account must authenticate again (password + two-factor).` });
  }
  res.json({ revoked: total, signedOut: b.includeCurrent });
});

// Re-queue Discord alerts that never arrived (events themselves are never lost).
router.post('/owner-logins/resend-alerts', requireOwner, (req, res) => {
  const pid = primaryOwnerId();
  const requeued = run(
    "UPDATE webhook_deliveries SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error = NULL WHERE status = 'failed' AND owner_event_id IS NOT NULL AND created_at > ? AND webhook_id IN (SELECT id FROM discord_webhooks WHERE user_id = ?)",
    now(), now() - 7 * 86400_000, pid).changes;
  res.json({ requeued, queued: flushOwnerAlerts() });
});
