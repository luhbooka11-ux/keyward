// Dashboard accounts: loading users with their effective permissions,
// one-time tokens (invite / verify / reset), sessions.
import { get, all, run, insert, now, tx } from '../db.js';
import { randomToken, sha256, hmac, seal } from '../lib/crypto.js';
import { signJwt } from '../lib/jwt.js';
import { config } from '../config.js';
import { getSetting } from './settings.js';
import { sendMail, mailConfigured } from '../lib/mailer.js';
import { ipFields } from './security.js';

export const ROLE_ID = { owner: 1, reseller: 2, staff: 3 };
const ROLE_NAME = { 1: 'owner', 2: 'reseller', 3: 'staff' };

/** Load a user with role, tenant (reseller) scope and effective permissions. */
export function loadUser(id) {
  const u = get('SELECT * FROM users WHERE id = ?', id);
  if (!u) return null;
  const role = ROLE_NAME[u.role_id];
  let resellerId = null;
  let resellerStatus = null;
  if (role === 'reseller') {
    const r = get('SELECT id, status FROM resellers WHERE user_id = ?', u.id);
    resellerId = r?.id ?? null;
    resellerStatus = r?.status ?? null;
  } else if (role === 'staff') {
    const r = get(
      'SELECT r.id, r.status FROM reseller_staff s JOIN resellers r ON r.id = s.reseller_id WHERE s.user_id = ?',
      u.id,
    );
    resellerId = r?.id ?? null;
    resellerStatus = r?.status ?? null;
  }
  const perms = new Set(
    all(
      `SELECT p.key FROM permissions p JOIN role_permissions rp ON rp.permission_id = p.id WHERE rp.role_id = ?
       UNION SELECT p.key FROM permissions p JOIN user_permissions up ON up.permission_id = p.id WHERE up.user_id = ?`,
      u.role_id, u.id,
    ).map((r) => r.key),
  );
  return {
    id: u.id,
    email: u.email,
    username: u.username,
    role,
    status: resellerStatus === 'suspended' ? 'suspended' : u.status,
    resellerId, // tenant boundary for resellers and reseller staff
    isResellerStaff: role === 'staff' && resellerId !== null,
    isOwnerStaff: role === 'staff' && resellerId === null,
    perms,
    totpEnabled: Boolean(u.totp_enabled),
    emailVerified: Boolean(u.email_verified_at),
  };
}

export const can = (user, perm) => Boolean(user) && (user.role === 'owner' || user.perms.has(perm));

export function publicUser(user) {
  return {
    id: user.id,
    email: user.email,
    username: user.username,
    role: user.role,
    staffOf: user.role === 'staff' ? (user.resellerId ? 'reseller' : 'owner') : null,
    resellerId: user.resellerId,
    permissions: user.role === 'owner' ? ['*'] : [...user.perms],
    totpEnabled: user.totpEnabled,
    emailVerified: user.emailVerified,
  };
}

// ───────────── One-time tokens ─────────────
const TOKEN_TTL = { invite: 7 * 86400_000, verify_email: 2 * 86400_000, reset_password: 3600_000 };

export function createUserToken(userId, type) {
  const token = randomToken(32);
  run('UPDATE user_tokens SET used_at = ? WHERE user_id = ? AND type = ? AND used_at IS NULL', now(), userId, type);
  run(
    'INSERT INTO user_tokens (user_id, type, token_hash, expires_at, created_at) VALUES (?,?,?,?,?)',
    userId, type, sha256(token), now() + TOKEN_TTL[type], now(),
  );
  return token;
}

export function findUserToken(token, type) {
  if (typeof token !== 'string' || token.length < 20) return null;
  return get(
    'SELECT * FROM user_tokens WHERE token_hash = ? AND type = ? AND used_at IS NULL AND expires_at > ?',
    sha256(token), type, now(),
  );
}
export const consumeUserToken = (id) => run('UPDATE user_tokens SET used_at = ? WHERE id = ?', now(), id);

export async function sendInvite(user, inviterName) {
  const token = createUserToken(user.id, 'invite');
  const url = `${config.baseUrl}/#/invite/${token}`;
  await sendMail({
    to: user.email,
    subject: `You have been invited to ${config.appName}`,
    text: `${inviterName} invited you to ${config.appName} as ${user.username}.\n\nSet your password to activate the account (link valid for 7 days):\n${url}\n`,
  });
  // Without SMTP the inviter (who is authorised to create this account) relays the link manually.
  return mailConfigured() ? null : url;
}

export async function sendVerification(user) {
  const token = createUserToken(user.id, 'verify_email');
  await sendMail({
    to: user.email,
    subject: `Verify your ${config.appName} email address`,
    text: `Confirm this email address for ${config.appName}:\n${config.baseUrl}/#/verify/${token}\n\nIf you did not request this, ignore this message.`,
  });
}

export async function sendPasswordReset(user) {
  const token = createUserToken(user.id, 'reset_password');
  await sendMail({
    to: user.email,
    subject: `Reset your ${config.appName} password`,
    text: `A password reset was requested for your account.\n\nReset it here (valid for 1 hour):\n${config.baseUrl}/#/reset/${token}\n\nIf this was not you, you can ignore this email.`,
  });
}

// ───────────── Sessions ─────────────
export const COOKIE = config.isProd ? '__Host-sid' : 'sid';

export const SESSION_AUDIENCE = 'dashboard-session';

/**
 * The session cookie is a JWT signed by the keyring (kid header, rotatable keys).
 * It wraps the random session id, so the session stays server-side and revocable:
 * a valid signature is necessary, never sufficient.
 */
export const sessionJwt = ({ sid, userId, sessionId, expiresAt }) =>
  signJwt({ sid, sub: String(userId), jti: String(sessionId) }, { audience: SESSION_AUDIENCE, expiresAt });

export function createSession(userId, req, { mfaPending = false, deviceHash = null } = {}) {
  const sid = randomToken(32); // only its SHA-256 hash is stored
  const ts = now();
  const ip = ipFields(req.ip);
  const expiresAt = ts + (mfaPending ? getSetting('owner_security').pendingTwoFactorMinutes * 60_000 : getSetting('sessions').ttlHours * 3600_000);
  const id = insert(
    `INSERT INTO sessions (user_id, token_hash, csrf_token, mfa_pending, ip_enc, ip_hash, user_agent, created_at, last_seen_at, expires_at, device_hash)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    userId, sha256(sid), randomToken(24), mfaPending, ip.enc, ip.hash,
    String(req.headers['user-agent'] || '').slice(0, 300), ts, ts, expiresAt, deviceHash,
  );
  return { id, token: sessionJwt({ sid, userId, sessionId: id, expiresAt }) };
}

export function setSessionCookie(res, token) {
  const ttl = getSetting('sessions').ttlHours * 3600;
  res.append(
    'Set-Cookie',
    `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${ttl}${config.isProd ? '; Secure' : ''}`,
  );
}
export function clearSessionCookie(res) {
  res.append('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${config.isProd ? '; Secure' : ''}`);
}

export const revokeSession = (id, reason = 'revoked') => run('UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE id = ? AND revoked_at IS NULL', now(), reason, id);
export function revokeUserSessions(userId, exceptId = 0, reason = 'revoked') {
  return run(
    'UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL',
    now(), reason, userId, exceptId,
  ).changes;
}

export function recordLogin(req, { userId = null, email = null, success, reason = null }) {
  const ip = ipFields(req.ip);
  run(
    'INSERT INTO login_history (user_id, email, success, reason, ip_enc, ip_hash, user_agent, created_at) VALUES (?,?,?,?,?,?,?,?)',
    userId, email, success, reason, ip.enc, ip.hash, String(req.headers['user-agent'] || '').slice(0, 300), now(),
  );
}

/** Create a dashboard account in "invited" state. Caller has already authorised the action. */
export function createInvitedUser({ email, username, role, createdBy, resellerId = null, displayName = null, permissions = [] }) {
  return tx(() => {
    const id = insert(
      "INSERT INTO users (email, username, role_id, status, created_by, created_at) VALUES (?,?,?,'invited',?,?)",
      email, username, ROLE_ID[role], createdBy, now(),
    );
    if (role === 'reseller') {
      const rid = insert('INSERT INTO resellers (user_id, display_name, created_at) VALUES (?,?,?)', id, displayName || username, now());
      run('INSERT INTO reseller_balances (reseller_id, updated_at) VALUES (?,?)', rid, now());
    }
    if (role === 'staff') {
      if (resellerId) run('INSERT INTO reseller_staff (user_id, reseller_id, created_at) VALUES (?,?,?)', id, resellerId, now());
      setUserPermissions(id, permissions, createdBy, resellerId ? 'reseller' : 'owner');
    }
    return id;
  });
}

/** Replace a staff member's individually granted permissions (only grantable ones are accepted). */
export function setUserPermissions(userId, keys, grantedBy, staffOf) {
  const col = staffOf === 'reseller' ? 'grantable_reseller_staff' : 'grantable_owner_staff';
  const allowed = all(`SELECT id, key FROM permissions WHERE ${col} = 1`);
  const wanted = allowed.filter((p) => keys.includes(p.key));
  run('DELETE FROM user_permissions WHERE user_id = ?', userId);
  for (const p of wanted) {
    run('INSERT INTO user_permissions (user_id, permission_id, granted_by, created_at) VALUES (?,?,?,?)', userId, p.id, grantedBy, now());
  }
  return wanted.map((p) => p.key);
}

export { seal, hmac };
