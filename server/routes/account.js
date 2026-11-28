// Self-service: profile, password, two-factor, sessions, login history, own Discord webhook.
import { Router } from 'express';
import QRCode from 'qrcode';
import { get, all, run, now, tx } from '../db.js';
import { config } from '../config.js';
import { hashPassword, verifyPassword, totpSecret, totpVerify, seal, unseal, hmac, randomToken } from '../lib/crypto.js';
import { HttpError, badRequest, conflict, forbidden, notFound, check, z, zEmail, zUsername, zPassword, zId } from '../lib/errors.js';
import { revokeSession, revokeUserSessions, sendVerification, loadUser, publicUser, can } from '../services/accounts.js';
import { emit, actorOf } from '../services/events.js';
import { webhookView, saveWebhook, queueTest, deliveryLog, sendNow } from '../services/webhooks.js';
import { requestContext, ownerAlert, isPrimaryOwner } from '../services/ownerSecurity.js';
import { requireAuth, requireSudo, wrap } from '../middleware/auth.js';

export const router = Router();
router.use(requireAuth);

const scopeReseller = (u) => (u.role === 'reseller' ? u.resellerId : null);
/** Changes to an owner's own security settings are always reported to the primary owner. */
const ownerChange = (req, res, title, detail, severity = 'warning', type = 'account') => {
  if (req.user.role === 'owner') ownerAlert(requestContext(req, res), req.user.id, { type, title, detail, severity });
};
const sudoActive = (req) => Boolean(req.session.sudo_until && req.session.sudo_until > now());
const securityEmbed = (title, description) => ({ username: `${config.appName} Security`, allowed_mentions: { parse: [] }, embeds: [{ title, description, color: 0xdc2626, timestamp: new Date().toISOString() }] });

router.patch('/profile', wrap(async (req, res) => {
  const body = check(z.object({ username: zUsername.optional(), email: zEmail.optional() }), req.body);
  const row = get('SELECT * FROM users WHERE id = ?', req.user.id);
  if (body.email && body.email !== row.email.toLowerCase()) {
    // Changing the recovery address is sensitive.
    if (!req.session.sudo_until || req.session.sudo_until < now()) throw new HttpError(403, 'SUDO_REQUIRED', 'Please confirm your password to continue.');
    if (get('SELECT 1 AS x FROM users WHERE email = ? AND id != ?', body.email, row.id)) throw conflict('That email address is already in use');
    run('UPDATE users SET email = ?, email_verified_at = NULL WHERE id = ?', body.email, row.id);
    await sendVerification({ ...req.user, email: body.email });
    emit(actorOf(req), { type: 'account.email_changed', category: 'users', severity: 'warning', title: `${row.username} changed their email address`, targetType: 'user', targetId: row.id, old: row.email, new: body.email, resellerId: scopeReseller(req.user) });
    ownerChange(req, res, 'OWNER EMAIL ADDRESS CHANGED', 'The sign-in and recovery email of this owner account was changed and must be verified again.', 'critical');
  }
  if (body.username && body.username !== row.username) {
    if (get('SELECT 1 AS x FROM users WHERE username = ? AND id != ?', body.username, row.id)) throw conflict('That username is taken');
    run('UPDATE users SET username = ? WHERE id = ?', body.username, row.id);
  }
  res.json({ user: publicUser(loadUser(row.id)) });
}));

router.post('/resend-verification', wrap(async (req, res) => {
  if (!req.user.emailVerified) await sendVerification(req.user);
  res.json({ ok: true });
}));

router.post('/password', wrap(async (req, res) => {
  const body = check(z.object({ current: z.string().min(1).max(200), next: zPassword }), req.body);
  const row = get('SELECT password_hash FROM users WHERE id = ?', req.user.id);
  if (!(await verifyPassword(body.current, row.password_hash))) throw new HttpError(401, 'LOGIN_FAILED', 'Current password is incorrect');
  run('UPDATE users SET password_hash = ? WHERE id = ?', await hashPassword(body.next), req.user.id);
  const revoked = revokeUserSessions(req.user.id, req.session.id, 'password_changed');
  ownerChange(req, res, 'OWNER PASSWORD CHANGED', `The password was changed from a signed-in session and ${revoked} other session(s) were signed out.`, 'critical', 'password');
  emit(actorOf(req), { type: 'account.password_changed', category: 'users', title: `${req.user.username} changed their password`, targetType: 'user', targetId: req.user.id, notify: false, webhook: false });
  res.json({ ok: true, sessionsRevoked: revoked });
}));

// ───────────── Two-factor authentication ─────────────
router.post('/2fa/setup', wrap(async (req, res) => {
  const secret = totpSecret();
  if (req.user.totpEnabled) {
    // Replacing an authenticator: the current one stays active until the new one is proven.
    if (!sudoActive(req)) throw new HttpError(403, 'SUDO_REQUIRED', 'Please confirm your password to continue.');
    run('UPDATE users SET totp_pending_enc = ? WHERE id = ?', seal(secret), req.user.id);
  } else {
    run('UPDATE users SET totp_secret_enc = ?, totp_pending_enc = NULL WHERE id = ?', seal(secret), req.user.id);
  }
  const uri = `otpauth://totp/${encodeURIComponent(config.appName)}:${encodeURIComponent(req.user.email)}?secret=${secret}&issuer=${encodeURIComponent(config.appName)}&algorithm=SHA1&digits=6&period=30`;
  res.json({ secret, uri, qr: await QRCode.toDataURL(uri, { margin: 1, width: 220 }) });
}));

function issueRecoveryCodes(userId) {
  const codes = Array.from({ length: 10 }, () => randomToken(6).replace(/[-_]/g, 'x').slice(0, 8).toLowerCase());
  run('DELETE FROM recovery_codes WHERE user_id = ?', userId);
  for (const c of codes) run('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)', userId, hmac(`rc:${c}`));
  return codes.map((c) => `${c.slice(0, 4)}-${c.slice(4)}`);
}

router.post('/2fa/enable', (req, res) => {
  const { code } = check(z.object({ code: z.string().trim().regex(/^\d{6}$/, 'Enter the 6-digit code') }), req.body);
  const row = get('SELECT * FROM users WHERE id = ?', req.user.id);
  const replacing = Boolean(row.totp_enabled);
  if (replacing && !row.totp_pending_enc) throw badRequest('Two-factor authentication is already enabled');
  const step = totpVerify(unseal(replacing ? row.totp_pending_enc : row.totp_secret_enc) || '', code, 0);
  if (!step) throw badRequest('That code is not valid. Check the time on your device and try again.', 'BAD_2FA');
  const codes = tx(() => {
    if (replacing) run('UPDATE users SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL, totp_last_step = ? WHERE id = ?', step, row.id);
    else run('UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?', step, row.id);
    return issueRecoveryCodes(row.id);
  });
  ownerChange(req, res, replacing ? 'OWNER 2FA CHANGED' : 'OWNER 2FA ENABLED', replacing ? 'The authenticator for this owner account was replaced and new recovery codes were issued.' : 'Two-factor authentication was enrolled for this owner account.', replacing ? 'critical' : 'success', 'two_factor');
  emit(actorOf(req), { type: 'account.2fa_enabled', category: 'security', severity: 'success', title: `${row.username} enabled two-factor authentication`, targetType: 'user', targetId: row.id, notify: false, webhook: false });
  res.json({ recoveryCodes: codes });
});

router.post('/2fa/disable', requireSudo, (req, res) => {
  if (req.user.role === 'owner') {
    // Owners can never drop to password-only sign-in. They can replace the authenticator instead.
    ownerChange(req, res, 'OWNER 2FA DISABLE ATTEMPT BLOCKED', 'A request to turn off two-factor authentication for this owner account was refused.', 'critical', 'two_factor');
    throw forbidden('Owner accounts must keep two-factor authentication on. Use Replace authenticator to move to a new device.');
  }
  tx(() => {
    run('UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = 0 WHERE id = ?', req.user.id);
    run('DELETE FROM recovery_codes WHERE user_id = ?', req.user.id);
  });
  emit(actorOf(req), { type: 'account.2fa_disabled', category: 'security', severity: 'warning', title: `${req.user.username} disabled two-factor authentication`, targetType: 'user', targetId: req.user.id, resellerId: scopeReseller(req.user) });
  res.json({ ok: true });
});

router.post('/2fa/recovery-codes', requireSudo, (req, res) => {
  if (!req.user.totpEnabled) throw badRequest('Enable two-factor authentication first');
  const recoveryCodes = tx(() => issueRecoveryCodes(req.user.id));
  ownerChange(req, res, 'OWNER RECOVERY CODES REGENERATED', 'New two-factor recovery codes were issued; the old ones no longer work.', 'warning', 'two_factor');
  res.json({ recoveryCodes });
});

router.get('/2fa', (req, res) => {
  const left = get('SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL', req.user.id).n;
  res.json({ enabled: req.user.totpEnabled, recoveryCodesLeft: left });
});

// ───────────── Sessions & login history ─────────────
router.get('/sessions', (req, res) => {
  const rows = all(
    'SELECT id, ip_enc, user_agent, created_at, last_seen_at, expires_at FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND mfa_pending = 0 AND expires_at > ? ORDER BY last_seen_at DESC',
    req.user.id, now(),
  );
  res.json({
    sessions: rows.map((s) => ({
      id: s.id, current: s.id === req.session.id, ip: unseal(s.ip_enc), userAgent: s.user_agent,
      createdAt: s.created_at, lastSeenAt: s.last_seen_at, expiresAt: s.expires_at,
    })),
  });
});

router.delete('/sessions/:id', (req, res) => {
  const id = check(zId, req.params.id);
  const s = get('SELECT id FROM sessions WHERE id = ? AND user_id = ?', id, req.user.id);
  if (!s) throw notFound('Session not found');
  revokeSession(id, 'revoked_by_account_owner');
  ownerChange(req, res, 'OWNER SESSION REVOKED', `Session #${id} of this owner account was signed out.`, 'warning', 'session');
  res.json({ ok: true });
});

router.post('/sessions/revoke-others', (req, res) => {
  const revoked = revokeUserSessions(req.user.id, req.session.id, 'revoked_by_account_owner');
  if (revoked) ownerChange(req, res, 'OWNER SESSIONS REVOKED', `${revoked} other session(s) of this owner account were signed out.`, 'warning', 'session');
  res.json({ revoked });
});

router.get('/logins', (req, res) => {
  const rows = all('SELECT id, success, reason, ip_enc, user_agent, created_at FROM login_history WHERE user_id = ? ORDER BY id DESC LIMIT 50', req.user.id);
  res.json({ logins: rows.map((l) => ({ id: l.id, success: Boolean(l.success), reason: l.reason, ip: unseal(l.ip_enc), userAgent: l.user_agent, createdAt: l.created_at })) });
});

// ───────────── Own Discord webhook (owners and resellers only) ─────────────
function requireWebhookAccess(req, res, next) {
  // Staff can never configure or view webhooks, whatever was granted to them.
  if (!['owner', 'reseller'].includes(req.user.role) || !can(req.user, 'webhook.manage')) return next(forbidden());
  next();
}

router.get('/webhook', requireWebhookAccess, (req, res) => res.json({ webhook: webhookView(req.user.id), deliveries: deliveryLog(req.user.id, 30) }));

router.put('/webhook', requireWebhookAccess, requireSudo, async (req, res) => {
  const body = check(z.object({
    url: z.string().trim().max(400).optional(),
    enabled: z.boolean().default(true),
    mutedCategories: z.array(z.string().max(30)).max(20).default([]),
  }), req.body);
  const primary = isPrimaryOwner(req.user.id);
  const had = webhookView(req.user.id);
  if (primary && had.configured && body.url) {
    // Tell the CURRENT channel before alerts start going somewhere else.
    await sendNow(req.user.id, securityEmbed('OWNER SECURITY WEBHOOK REPLACED', `The primary owner's alert webhook was replaced by ${req.user.username}. This channel will stop receiving owner security alerts. If you did not do this, sign in and review Security, Owner login activity now.`));
  }
  const view = saveWebhook(req.user, body);
  if (primary) ownerChange(req, res, !had.configured ? 'OWNER SECURITY WEBHOOK CONFIGURED' : body.url ? 'OWNER SECURITY WEBHOOK REPLACED' : 'OWNER SECURITY WEBHOOK SETTINGS CHANGED', `Alert webhook is now ${view.hint} (${view.enabled ? 'enabled' : 'DISABLED: alerts are not being delivered'}).`, view.enabled ? 'warning' : 'critical', 'webhook');
  emit(actorOf(req), { type: 'webhook.updated', category: 'system', title: `${req.user.username} updated their Discord webhook`, targetType: 'webhook', targetId: req.user.id, new: { hint: view.hint, enabled: view.enabled }, resellerId: scopeReseller(req.user), webhook: false, notify: req.user.role !== 'owner' });
  res.json({ webhook: view });
});

router.delete('/webhook', requireWebhookAccess, requireSudo, async (req, res) => {
  const primary = isPrimaryOwner(req.user.id);
  if (primary) await sendNow(req.user.id, securityEmbed('OWNER SECURITY WEBHOOK REMOVED', `The primary owner's alert webhook was removed by ${req.user.username}. Owner login alerts will not reach Discord until a webhook is configured again. Events are still recorded in the dashboard.`));
  run('DELETE FROM discord_webhooks WHERE user_id = ?', req.user.id);
  if (primary) ownerChange(req, res, 'OWNER SECURITY WEBHOOK REMOVED', 'Owner security alerts are no longer delivered to Discord. They are still recorded here.', 'critical', 'webhook');
  emit(actorOf(req), { type: 'webhook.removed', category: 'system', title: `${req.user.username} removed their Discord webhook`, targetType: 'webhook', targetId: req.user.id, resellerId: scopeReseller(req.user), webhook: false, notify: req.user.role !== 'owner' });
  res.json({ ok: true });
});

router.post('/webhook/test', requireWebhookAccess, (req, res) => {
  queueTest(req.user.id, {
    username: config.appName,
    allowed_mentions: { parse: [] },
    embeds: [{ title: 'Webhook connected', description: `Test message requested by ${req.user.username}. ${req.user.role === 'owner' ? 'This channel will receive platform-wide events.' : 'This channel will receive events for your reseller account only.'}`, color: 0x22a06b, timestamp: new Date().toISOString() }],
  });
  res.json({ ok: true });
});
