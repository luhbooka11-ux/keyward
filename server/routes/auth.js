// Sign-in, first-run setup, invitations, password reset, 2FA challenge, sudo.
import { Router } from 'express';
import { get, run, insert, now, tx } from '../db.js';
import { config } from '../config.js';
import { hashPassword, verifyPassword, needsRehash, safeEqual, totpVerify, unseal, hmac } from '../lib/crypto.js';
import { HttpError, badRequest, unauthorized, check, z, zEmail, zUsername, zPassword } from '../lib/errors.js';
import { rateLimit, enforce, hit, clear } from '../lib/ratelimit.js';
import { mailConfigured } from '../lib/mailer.js';
import { getSetting } from '../services/settings.js';
import {
  loadUser, publicUser, createSession, setSessionCookie, clearSessionCookie, revokeSession, revokeUserSessions,
  recordLogin, findUserToken, consumeUserToken, sendVerification, sendPasswordReset,
} from '../services/accounts.js';
import { emit, actorOf, SYSTEM } from '../services/events.js';
import { securityEvent } from '../services/security.js';
import { requestContext, recordOwnerLogin, ownerAlert, isPrimaryOwner, primaryOwnerId } from '../services/ownerSecurity.js';
import { wrap } from '../middleware/auth.js';

export const router = Router();
const ownersExist = () => Boolean(get('SELECT 1 AS x FROM users WHERE role_id = 1 LIMIT 1'));
const OWNER = 1;

router.get('/state', (req, res) => {
  res.json({
    appName: config.appName,
    setupRequired: !ownersExist(),
    user: req.user ? publicUser(req.user) : null,
    // Owners without two-factor can only enrol; the server enforces this on every route.
    twoFactorRequired: Boolean(req.user && req.user.role === 'owner' && !req.user.totpEnabled),
    primaryOwner: Boolean(req.user && isPrimaryOwner(req.user.id)),
    mfaPending: Boolean(req.pendingUser),
    csrf: req.session?.csrf_token || null,
    sudoActive: Boolean(req.session?.sudo_until && req.session.sudo_until > now()),
    mailConfigured: mailConfigured(),
    paymentProvider: config.payments.provider,
    devMode: !config.isProd,
  });
});

// First-run bootstrap: creates the first owner. Disabled forever once an owner
// exists, and requires the SETUP_TOKEN from the server's .env file.
router.post('/setup', rateLimit('auth_misc'), wrap(async (req, res) => {
  const body = check(z.object({ setupToken: z.string().min(1), email: zEmail, username: zUsername, password: zPassword }), req.body);
  if (ownersExist()) {
    // Someone is trying to mint an owner through the setup route after setup was completed.
    ownerAlert(requestContext(req, res), null, {
      type: 'owner_creation', title: 'OWNER ACCOUNT CREATION ATTEMPT BLOCKED', severity: 'critical',
      detail: `First-run setup was called again (requested username "${body.username}"). Setup is permanently disabled, so nothing was created.`,
    });
    throw new HttpError(403, 'SETUP_DONE', 'Setup has already been completed.');
  }
  if (!config.setupToken || !safeEqual(body.setupToken.trim(), config.setupToken)) {
    throw new HttpError(403, 'BAD_SETUP_TOKEN', 'Invalid setup token. Use SETUP_TOKEN from the server .env file.');
  }
  const hash = await hashPassword(body.password);
  const verified = config.requireEmailVerification ? null : now();
  const id = tx(() => {
    if (ownersExist()) throw new HttpError(403, 'SETUP_DONE', 'Setup has already been completed.');
    return insert(
      "INSERT INTO users (email, username, password_hash, role_id, status, email_verified_at, created_at) VALUES (?,?,?,1,'active',?,?)",
      body.email, body.username, hash, verified, now(),
    );
  });
  emit({ ...actorOf(req), userId: id, name: body.username, role: 'owner' }, {
    type: 'owner.bootstrap', category: 'users', severity: 'warning', title: 'First owner account created',
    targetType: 'user', targetId: id, notify: false,
  });
  if (!verified) await sendVerification(loadUser(id));
  res.status(201).json({ ok: true, verificationRequired: !verified });
}));

/** Complete a sign-in: history, owner login event, new-network signal, cookie. */
async function finalizeLogin(req, res, user, session, { method = 'password', twoFactor = null, recovery = false } = {}) {
  const ipHash = req.ip ? hmac(`ip:${req.ip}`) : null;
  const prior = get('SELECT COUNT(*) AS n FROM login_history WHERE user_id = ? AND success = 1', user.id).n;
  const known = ipHash && get('SELECT 1 AS x FROM login_history WHERE user_id = ? AND success = 1 AND ip_hash = ? LIMIT 1', user.id, ipHash);
  recordLogin(req, { userId: user.id, email: user.email, success: true });
  run('UPDATE users SET last_login_at = ?, failed_logins = 0, locked_until = NULL WHERE id = ?', now(), user.id);
  if (user.role === 'owner') {
    // Every owner login — the primary owner included — is recorded and alerted.
    recordOwnerLogin(requestContext(req, res), {
      userId: user.id, result: 'success', method, sessionId: session.id,
      twoFactor: twoFactor || (user.totpEnabled ? 'verified' : 'not_enrolled'),
      flags: [...(recovery ? ['recovery_code'] : []), ...(user.totpEnabled ? [] : ['enrollment_required'])],
    });
  } else if (prior > 0 && !known && getSetting('privacy').storeIp) {
    securityEvent({
      type: 'login.suspicious', severity: 'warning', userId: user.id, ip: req.ip,
      summary: `${user.username} (${user.role}) signed in from a network not seen before for this account.`,
      dedupeKey: `${user.id}:${ipHash}`,
    });
    emit(SYSTEM, {
      type: 'login.new_network', category: 'security', severity: 'warning', title: 'New sign-in to your account',
      body: 'Your account was used from a network we have not seen before. If this was not you, change your password and revoke other sessions.',
      audit: false, notify: false, webhook: false, userIds: [user.id],
    });
  }
  setSessionCookie(res, session.token);
  const s = get('SELECT csrf_token FROM sessions WHERE id = ?', session.id);
  res.json({ user: publicUser(user), csrf: s.csrf_token, twoFactorRequired: user.role === 'owner' && !user.totpEnabled });
}

router.post('/login', wrap(async (req, res) => {
  const body = check(z.object({ email: z.string().trim().min(1).max(254), password: z.string().min(1).max(200) }), req.body);
  const row = get('SELECT * FROM users WHERE email = ? OR username = ?', body.email, body.email);
  const isOwner = row?.role_id === OWNER;
  const ctx = requestContext(req, res);
  const ownerFailed = (failure) => { if (isOwner) recordOwnerLogin(ctx, { userId: row.id, result: 'failed', twoFactor: 'not_completed', failure }); };

  try {
    await enforce('login', req.ip);
  } catch (err) {
    // Throttled attempts against an owner account are still reported (once per address per 5 minutes).
    if (isOwner && hit(`owner-throttled:${row.id}:${req.ip}`, 300_000) === 1) ownerFailed('rate_limited');
    throw err;
  }
  const fail = (reason, message = 'Invalid email or password', ownerFailure = null) => {
    recordLogin(req, { userId: row?.id ?? null, email: body.email.slice(0, 254), success: false, reason });
    if (ownerFailure) ownerFailed(ownerFailure);
    throw new HttpError(401, 'LOGIN_FAILED', message);
  };
  if (row?.locked_until && row.locked_until > now()) {
    await verifyPassword(body.password, null);
    fail('locked', 'Too many failed attempts. This account is temporarily locked.', 'account_locked');
  }
  const ok = await verifyPassword(body.password, row?.status === 'invited' ? null : row?.password_hash);
  if (!row || !ok) {
    if (row) {
      const cfg = getSetting('sessions');
      const n = row.failed_logins + 1;
      const lock = n >= cfg.lockoutThreshold;
      run('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?', lock ? 0 : n, lock ? now() + cfg.lockoutMinutes * 60_000 : row.locked_until, row.id);
      if (lock) {
        securityEvent({
          type: 'login.bruteforce', severity: 'critical', userId: row.id, ip: req.ip,
          summary: `Account ${row.username} was locked for ${cfg.lockoutMinutes} minutes after ${cfg.lockoutThreshold} failed sign-in attempts.`,
          dedupeKey: String(row.id),
        });
      }
    }
    fail('bad_credentials', undefined, 'bad_password');
  }
  // The password is known to be correct here: upgrade hashes made with older, weaker parameters.
  if (needsRehash(row.password_hash)) run('UPDATE users SET password_hash = ? WHERE id = ?', await hashPassword(body.password), row.id);
  const user = loadUser(row.id);
  if (user.status === 'suspended') fail('suspended', 'This account has been suspended.', 'account_suspended');
  if (config.requireEmailVerification && !user.emailVerified) {
    await sendVerification(user);
    fail('email_unverified', 'Please verify your email address first. We just sent you a new link.', 'email_unverified');
  }
  if (user.totpEnabled) {
    // Password accepted; nothing is granted until the second factor is verified.
    // If it never is, the background sweep reports "2FA not completed".
    const pending = createSession(user.id, req, { mfaPending: true, deviceHash: ctx.deviceHash });
    setSessionCookie(res, pending.token);
    const s = get('SELECT csrf_token FROM sessions WHERE id = ?', pending.id);
    return res.json({ mfaRequired: true, csrf: s.csrf_token });
  }
  // No second factor on file. For owners this session is restricted to enrolling one (see ownerTwoFactorGate).
  await finalizeLogin(req, res, user, createSession(user.id, req, { deviceHash: ctx.deviceHash }));
}));

router.post('/login/2fa', rateLimit('login'), wrap(async (req, res) => {
  const { code } = check(z.object({ code: z.string().trim().min(6).max(20) }), req.body);
  const user = req.pendingUser;
  if (!user) throw unauthorized('Your sign-in expired. Start again.');
  const row = get('SELECT * FROM users WHERE id = ?', user.id);
  const ctx = requestContext(req, res);
  let ok = false;
  let recovery = false;
  const step = totpVerify(unseal(row.totp_secret_enc) || '', code.replace(/\s/g, ''), row.totp_last_step);
  if (step) {
    run('UPDATE users SET totp_last_step = ? WHERE id = ?', step, user.id);
    ok = true;
  } else {
    const rc = get('SELECT id FROM recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL', user.id, hmac(`rc:${code.replace(/[\s-]/g, '').toLowerCase()}`));
    if (rc) {
      run('UPDATE recovery_codes SET used_at = ? WHERE id = ?', now(), rc.id);
      ok = true;
      recovery = true;
    }
  }
  if (!ok) {
    recordLogin(req, { userId: user.id, email: user.email, success: false, reason: 'bad_2fa' });
    const tooMany = hit(`2fa:${user.id}`, 900_000) >= 6;
    if (tooMany) revokeSession(req.session.id, 'two_factor_failed');
    // The password was already correct here, so a wrong code is a strong signal for the owner.
    if (user.role === 'owner') recordOwnerLogin(ctx, { userId: user.id, result: 'failed', method: 'password+totp', twoFactor: 'failed', failure: 'bad_2fa', sessionId: req.session.id });
    if (tooMany) {
      clearSessionCookie(res);
      securityEvent({
        type: 'login.2fa_failed', severity: 'critical', userId: user.id, ip: req.ip,
        summary: `Repeated invalid two-factor codes for ${user.username} after a correct password.`, dedupeKey: String(user.id),
      });
    }
    throw new HttpError(401, 'BAD_2FA', 'Invalid authentication code');
  }
  clear(`2fa:${user.id}`);
  // Swap the short-lived pending session for a full one (new token).
  revokeSession(req.session.id, 'two_factor_completed');
  await finalizeLogin(req, res, user, createSession(user.id, req, { deviceHash: ctx.deviceHash }), {
    method: recovery ? 'password+recovery_code' : 'password+totp', twoFactor: 'verified', recovery,
  });
}));

router.post('/logout', (req, res) => {
  if (req.session) {
    revokeSession(req.session.id, 'logout');
    if (req.user?.role === 'owner') emit(actorOf(req), { type: 'owner.logout', category: 'security', title: `${req.user.username} signed out`, targetType: 'session', targetId: req.session.id, notify: false, webhook: false });
  }
  clearSessionCookie(res);
  res.json({ ok: true });
});

// Always answers the same way so account existence is not revealed.
router.post('/forgot', rateLimit('auth_misc'), wrap(async (req, res) => {
  const { email } = check(z.object({ email: zEmail }), req.body);
  const row = get("SELECT id, role_id FROM users WHERE email = ? AND status = 'active'", email);
  if (row) {
    if (row.role_id === OWNER) {
      ownerAlert(requestContext(req, res), row.id, {
        type: 'recovery', title: 'OWNER PASSWORD RECOVERY REQUESTED', severity: 'warning',
        detail: 'A password reset link was requested for this owner account. If this was not you, no action is needed — the link only goes to the account email — but someone knows the address.',
      });
    }
    await sendPasswordReset(loadUser(row.id));
  }
  res.json({ ok: true });
}));

router.post('/reset', rateLimit('auth_misc'), wrap(async (req, res) => {
  const body = check(z.object({ token: z.string().min(20).max(200), password: zPassword }), req.body);
  const t = findUserToken(body.token, 'reset_password');
  if (!t) throw badRequest('This reset link is invalid or has expired.', 'TOKEN_INVALID');
  const hash = await hashPassword(body.password);
  let revoked = 0;
  tx(() => {
    consumeUserToken(t.id);
    run('UPDATE users SET password_hash = ?, failed_logins = 0, locked_until = NULL WHERE id = ?', hash, t.user_id);
    revoked = revokeUserSessions(t.user_id, 0, 'password_reset');
  });
  const u = loadUser(t.user_id);
  emit({ userId: u.id, name: u.username, role: u.role, ip: req.ip, requestId: req.id }, {
    type: 'account.password_reset', category: 'users', severity: 'warning', title: `Password reset for ${u.username}`,
    targetType: 'user', targetId: u.id, resellerId: u.role === 'reseller' ? u.resellerId : null, notify: u.role === 'owner',
  });
  if (u.role === 'owner') {
    ownerAlert(requestContext(req, res), u.id, {
      type: 'recovery', title: 'OWNER PASSWORD RESET COMPLETED', severity: 'critical',
      detail: `The password was changed through a reset link and ${revoked} session(s) were signed out. Two-factor authentication is unchanged and still required.`,
    });
  }
  res.json({ ok: true });
}));

router.get('/invite/:token', rateLimit('auth_misc'), (req, res) => {
  const t = findUserToken(req.params.token, 'invite');
  if (!t) throw badRequest('This invitation is invalid or has expired.', 'TOKEN_INVALID');
  const u = loadUser(t.user_id);
  res.json({ email: u.email, username: u.username, role: u.role });
});

router.post('/invite/accept', rateLimit('auth_misc'), wrap(async (req, res) => {
  const body = check(z.object({ token: z.string().min(20).max(200), password: zPassword }), req.body);
  const t = findUserToken(body.token, 'invite');
  if (!t) throw badRequest('This invitation is invalid or has expired.', 'TOKEN_INVALID');
  const hash = await hashPassword(body.password);
  tx(() => {
    consumeUserToken(t.id);
    // Receiving the invitation proves control of the mailbox.
    run("UPDATE users SET password_hash = ?, status = 'active', email_verified_at = ? WHERE id = ? AND status = 'invited'", hash, now(), t.user_id);
  });
  const u = loadUser(t.user_id);
  emit({ userId: u.id, name: u.username, role: u.role, ip: req.ip, requestId: req.id }, {
    type: 'account.activated', category: 'users', title: `${u.username} accepted their invitation`,
    targetType: 'user', targetId: u.id, resellerId: u.resellerId,
  });
  if (u.role === 'owner') {
    ownerAlert(requestContext(req, res), u.id, { type: 'owner_creation', title: 'NEW OWNER ACCOUNT ACTIVATED', severity: 'critical', detail: 'An invited owner set their password. They must enrol two-factor authentication before they can use the dashboard.' });
  }
  res.json({ ok: true });
}));

router.post('/verify-email', rateLimit('auth_misc'), (req, res) => {
  const { token } = check(z.object({ token: z.string().min(20).max(200) }), req.body);
  const t = findUserToken(token, 'verify_email');
  if (!t) throw badRequest('This verification link is invalid or has expired.', 'TOKEN_INVALID');
  tx(() => {
    consumeUserToken(t.id);
    run('UPDATE users SET email_verified_at = ? WHERE id = ?', now(), t.user_id);
  });
  res.json({ ok: true });
});

// Re-authenticate for sensitive actions (password, plus the 2FA code when enabled — always for owners).
router.post('/sudo', rateLimit('login'), wrap(async (req, res) => {
  if (!req.user) throw unauthorized();
  const body = check(z.object({ password: z.string().min(1).max(200), code: z.string().trim().max(20).optional() }), req.body);
  const row = get('SELECT * FROM users WHERE id = ?', req.user.id);
  const reauthFailed = (failure, twoFactor) => {
    if (req.user.role !== 'owner') return;
    ownerAlert(requestContext(req, res), row.id, { type: 'reauth', title: 'OWNER RE-AUTHENTICATION FAILED', severity: 'warning', result: 'failed', failure, twoFactor, detail: 'A signed-in owner session failed the confirmation required for a sensitive action.' });
  };
  if (!(await verifyPassword(body.password, row.password_hash))) {
    recordLogin(req, { userId: row.id, email: row.email, success: false, reason: 'sudo_bad_password' });
    reauthFailed('bad_password', 'not_completed');
    throw new HttpError(401, 'LOGIN_FAILED', 'Incorrect password');
  }
  if (row.totp_enabled) {
    const step = totpVerify(unseal(row.totp_secret_enc) || '', body.code || '', row.totp_last_step);
    if (!step) {
      reauthFailed('bad_2fa', 'failed');
      throw new HttpError(401, 'BAD_2FA', 'Enter a current authentication code. Each code works once, so wait for the next one if you just used it.');
    }
    run('UPDATE users SET totp_last_step = ? WHERE id = ?', step, row.id);
  }
  const until = now() + getSetting('sessions').sudoMinutes * 60_000;
  run('UPDATE sessions SET sudo_until = ? WHERE id = ?', until, req.session.id);
  res.json({ ok: true, sudoUntil: until });
}));

export { primaryOwnerId };
