// Authentication, CSRF and authorisation middleware for the dashboard API.
import { get, run, now } from '../db.js';
import { sha256, safeEqual } from '../lib/crypto.js';
import { HttpError, unauthorized, forbidden } from '../lib/errors.js';
import { config } from '../config.js';
import { getSetting } from '../services/settings.js';
import { loadUser, can, COOKIE, clearSessionCookie, setSessionCookie, sessionJwt, SESSION_AUDIENCE } from '../services/accounts.js';
import { verifyJwt } from '../lib/jwt.js';
import { reportRestrictedAccess } from '../services/ownerSecurity.js';

function readCookie(req, name) {
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

/** Attach req.session / req.user when a valid session cookie is present. */
export function sessionLoader(req, res, next) {
  const cookie = readCookie(req, COOKIE);
  if (!cookie) return next();
  // The cookie is a keyring-signed JWT wrapping the session id. Forged or tampered
  // tokens are rejected here, before any database work; a valid signature still
  // has to match a live, unrevoked server-side session.
  const jwt = verifyJwt(cookie, { audience: SESSION_AUDIENCE });
  const s = jwt && typeof jwt.payload.sid === 'string' ? get('SELECT * FROM sessions WHERE token_hash = ?', sha256(jwt.payload.sid)) : null;
  const ts = now();
  const idleMs = getSetting('sessions').idleMinutes * 60_000;
  if (!s || String(s.user_id) !== jwt.payload.sub || s.revoked_at || s.expires_at < ts || s.last_seen_at < ts - idleMs) {
    clearSessionCookie(res);
    return next();
  }
  const user = loadUser(s.user_id);
  if (!user || user.status !== 'active') {
    clearSessionCookie(res);
    return next();
  }
  if (s.last_seen_at < ts - 60_000) run('UPDATE sessions SET last_seen_at = ? WHERE id = ?', ts, s.id);
  // Signed by an older key that is still in the ring: re-issue under the active key,
  // so retired keys can be removed without signing anyone out.
  if (jwt.rotated) setSessionCookie(res, sessionJwt({ sid: jwt.payload.sid, userId: s.user_id, sessionId: s.id, expiresAt: s.expires_at }));
  req.session = s;
  if (s.mfa_pending) req.pendingUser = user;
  else req.user = user;
  next();
}

/**
 * CSRF defence in depth for state-changing dashboard requests:
 *  1. SameSite=Strict session cookie
 *  2. Origin must match this site
 *  3. Per-session token in X-CSRF-Token (or, before login, a custom header that
 *     cross-site forms cannot send)
 */
export function csrfProtection(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.headers.origin;
  if (origin) {
    let ok = false;
    try {
      ok = origin === new URL(config.baseUrl).origin || new URL(origin).host === req.headers.host;
    } catch {
      ok = false;
    }
    if (!ok) return next(new HttpError(403, 'BAD_ORIGIN', 'Cross-site request blocked'));
  }
  if (req.session) {
    const sent = req.headers['x-csrf-token'];
    if (!sent || !safeEqual(sent, req.session.csrf_token)) {
      return next(new HttpError(403, 'CSRF', 'Security token missing or expired. Reload the page and try again.'));
    }
  } else if (req.headers['x-requested-with'] !== 'dashboard') {
    return next(new HttpError(403, 'CSRF', 'Cross-site request blocked'));
  }
  next();
}

export function requireAuth(req, res, next) {
  if (!req.user) return next(unauthorized());
  next();
}

export const requireRole = (...roles) => (req, res, next) => {
  if (!req.user) return next(unauthorized());
  if (!roles.includes(req.user.role)) return next(forbidden());
  next();
};

/** Owners only. A signed-in non-owner asking for an owner-only API is reported to the primary owner. */
export function requireOwner(req, res, next) {
  if (!req.user) return next(unauthorized());
  if (req.user.role !== 'owner') {
    reportRestrictedAccess(req, res);
    return next(forbidden());
  }
  next();
}

/**
 * Owners must have two-factor authentication. Until an owner has enrolled, their
 * session can do exactly one thing: enrol. There is no exemption for any owner.
 */
const ENROL_ONLY = new Set(['/auth/state', '/auth/logout', '/account/2fa', '/account/2fa/setup', '/account/2fa/enable']);
export function ownerTwoFactorGate(req, res, next) {
  if (req.user?.role === 'owner' && !req.user.totpEnabled && !ENROL_ONLY.has(req.path)) {
    return next(new HttpError(403, 'TWO_FACTOR_REQUIRED', 'Owner accounts must set up two-factor authentication before using the dashboard.'));
  }
  next();
}

export const requirePerm = (perm) => (req, res, next) => {
  if (!req.user) return next(unauthorized());
  if (!can(req.user, perm)) return next(forbidden());
  next();
};

/** Highly sensitive actions need a recent re-authentication ("sudo mode"). */
export function requireSudo(req, res, next) {
  if (!req.user) return next(unauthorized());
  if (!req.session.sudo_until || req.session.sudo_until < now()) {
    return next(new HttpError(403, 'SUDO_REQUIRED', 'Please confirm your password to continue.'));
  }
  next();
}

/** Wrap async route handlers so rejections reach the error handler. */
export const wrap = (fn) => (req, res, next) => {
  try {
    const r = fn(req, res, next);
    if (r && typeof r.catch === 'function') r.catch(next);
  } catch (err) {
    next(err);
  }
};
