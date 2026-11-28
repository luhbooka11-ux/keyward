// Dashboard accounts: owners, resellers and staff.
import { Router } from 'express';
import { get, all, run, now, tx } from '../db.js';
import { HttpError, badRequest, conflict, forbidden, notFound, check, z, zId, zEmail, zUsername } from '../lib/errors.js';
import { loadUser, can, createInvitedUser, setUserPermissions, sendInvite, revokeUserSessions } from '../services/accounts.js';
import { emit, actorOf } from '../services/events.js';
import { requireAuth, requireSudo } from '../middleware/auth.js';
import { requestContext, ownerAlert, isPrimaryOwner, primaryOwnerId } from '../services/ownerSecurity.js';

export const router = Router();
router.use(requireAuth);

const sudoActive = (req) => Boolean(req.session.sudo_until && req.session.sudo_until > now());
const needSudo = (req) => {
  if (!sudoActive(req)) throw new HttpError(403, 'SUDO_REQUIRED', 'Please confirm your password to continue.');
};
/** Only owners and resellers (for their own staff) manage accounts. */
function requireManager(req, res, next) {
  if (req.user.role === 'owner' || (req.user.role === 'reseller' && can(req.user, 'staff.manage'))) return next();
  next(forbidden());
}

function row(u) {
  return {
    id: u.id, email: u.email, username: u.username, role: u.role, status: u.status, isPrimary: u.role === 'owner' && u.id === primaryOwnerId(),
    staffOf: u.role === 'staff' ? (u.reseller_id ? 'reseller' : 'owner') : null,
    resellerId: u.reseller_id, resellerName: u.reseller_name,
    totpEnabled: Boolean(u.totp_enabled), lastLoginAt: u.last_login_at, createdAt: u.created_at,
    permissions: u.role === 'staff' ? all('SELECT p.key FROM user_permissions up JOIN permissions p ON p.id = up.permission_id WHERE up.user_id = ?', u.id).map((p) => p.key) : undefined,
  };
}

const LIST = `
  SELECT u.id, u.email, u.username, r.name AS role, u.status, u.totp_enabled, u.last_login_at, u.created_at,
         COALESCE(rs.reseller_id, own.id) AS reseller_id, COALESCE(rr.display_name, own.display_name) AS reseller_name
  FROM users u JOIN roles r ON r.id = u.role_id
  LEFT JOIN reseller_staff rs ON rs.user_id = u.id
  LEFT JOIN resellers rr ON rr.id = rs.reseller_id
  LEFT JOIN resellers own ON own.user_id = u.id`;

router.get('/', requireManager, (req, res) => {
  const rows = req.user.role === 'owner'
    ? all(`${LIST} ORDER BY u.role_id, u.username`)
    : all(`${LIST} WHERE rs.reseller_id = ? ORDER BY u.username`, req.user.resellerId); // a reseller sees only their own staff
  res.json({ users: rows.map(row) });
});

router.get('/permissions', requireManager, (req, res) => {
  const col = req.user.role === 'owner' ? 'grantable_owner_staff' : 'grantable_reseller_staff';
  res.json({
    permissions: all(`SELECT key, description FROM permissions WHERE ${col} = 1 ORDER BY id`),
    base: all('SELECT p.key FROM permissions p JOIN role_permissions rp ON rp.permission_id = p.id WHERE rp.role_id = 3').map((p) => p.key),
  });
});

router.post('/', (req, res, next) => {
  if (req.body?.role === 'owner' && req.user.role !== 'owner') {
    ownerAlert(requestContext(req, res), null, {
      type: 'owner_creation', title: 'PRIVILEGE ESCALATION ATTEMPT BLOCKED', severity: 'critical', actor: `${req.user.username} (${req.user.role})`,
      detail: 'A non-owner account tried to create an owner account. The request was refused.',
    });
  }
  next();
}, requireManager, async (req, res) => {
  const b = check(z.object({
    email: zEmail, username: zUsername, role: z.enum(['owner', 'reseller', 'staff']),
    displayName: z.string().trim().min(2).max(60).optional(), permissions: z.array(z.string().max(40)).max(30).default([]),
  }), req.body);
  // Privilege-escalation guards: resellers create staff only; new owners need re-authentication.
  if (req.user.role === 'reseller' && b.role !== 'staff') throw forbidden('Resellers can only add staff members');
  if (b.role === 'owner') needSudo(req);
  if (get('SELECT 1 AS x FROM users WHERE email = ?', b.email)) throw conflict('An account with that email already exists');
  if (get('SELECT 1 AS x FROM users WHERE username = ?', b.username)) throw conflict('That username is taken');
  const resellerId = req.user.role === 'reseller' ? req.user.resellerId : null;
  const id = createInvitedUser({ ...b, createdBy: req.user.id, resellerId });
  const created = loadUser(id);
  const label = b.role === 'owner' ? 'owner' : b.role === 'reseller' ? 'reseller' : resellerId ? 'reseller staff member' : 'staff member';
  emit(actorOf(req), {
    type: `user.${b.role}_added`, category: 'users', severity: b.role === 'owner' ? 'critical' : 'info',
    title: `New ${label} added: ${b.username}`, body: b.email, targetType: 'user', targetId: id,
    resellerId: created.resellerId, new: { role: b.role, permissions: b.permissions },
  });
  if (b.role === 'owner') {
    ownerAlert(requestContext(req, res), id, { type: 'owner_creation', title: 'NEW OWNER ACCOUNT CREATED', severity: 'critical', actor: `${req.user.username} (owner)`, detail: `An invitation for a new owner account was created (${b.email}). It becomes active when the invitation is accepted.` });
  }
  const inviteUrl = await sendInvite(created, req.user.username);
  res.status(201).json({ id, inviteUrl });
});

/** Resolve a target account the caller is allowed to manage, else 404. */
function target(req, res) {
  const id = check(zId, req.params.id);
  const t = get(`${LIST} WHERE u.id = ?`, id);
  if (!t) throw notFound('User not found');
  if (req.user.role === 'owner' && t.role === 'owner' && t.id !== req.user.id && isPrimaryOwner(t.id) && req.method !== 'GET') {
    ownerAlert(requestContext(req, res), t.id, { type: 'account', title: 'PRIMARY OWNER ACCOUNT CHANGE BLOCKED', severity: 'critical', actor: `${req.user.username} (owner)`, detail: `${req.method} ${req.baseUrl}${req.path} was refused: only the primary owner can change the primary owner account.` });
    throw forbidden('The primary owner account can only be changed by the primary owner.');
  }
  if (req.user.role === 'owner') return t;
  if (t.role === 'staff' && t.reseller_id === req.user.resellerId && get('SELECT 1 AS x FROM reseller_staff WHERE user_id = ? AND reseller_id = ?', id, req.user.resellerId)) return t;
  throw notFound('User not found');
}
const activeOwners = () => get("SELECT COUNT(*) AS n FROM users WHERE role_id = 1 AND status = 'active'").n;

router.patch('/:id', requireManager, (req, res) => {
  const t = target(req, res);
  const b = check(z.object({ status: z.enum(['active', 'suspended']).optional(), permissions: z.array(z.string().max(40)).max(30).optional(), displayName: z.string().trim().min(2).max(60).optional() }), req.body);
  tx(() => {
    if (b.status && b.status !== t.status) {
      if (t.id === req.user.id) throw badRequest('You cannot change your own status');
      if (t.status === 'invited') throw badRequest('This user has not accepted their invitation yet');
      if (t.role === 'owner') {
        needSudo(req);
        if (b.status === 'suspended' && t.status === 'active' && activeOwners() <= 1) throw badRequest('At least one active owner is required');
      }
      run('UPDATE users SET status = ? WHERE id = ?', b.status, t.id);
      if (t.role === 'reseller') run('UPDATE resellers SET status = ? WHERE user_id = ?', b.status, t.id);
      if (b.status === 'suspended') revokeUserSessions(t.id, 0, 'account_suspended');
      if (t.role === 'owner') ownerAlert(requestContext(req, res), t.id, { type: 'account', title: b.status === 'suspended' ? 'OWNER ACCOUNT SUSPENDED' : 'OWNER ACCOUNT REINSTATED', severity: 'critical', actor: `${req.user.username} (owner)`, detail: b.status === 'suspended' ? 'The account was suspended and all of its sessions were signed out.' : 'The account can sign in again.' });
      emit(actorOf(req), { type: b.status === 'suspended' ? 'user.suspended' : 'user.reinstated', category: 'users', severity: 'warning', title: `${t.username} ${b.status === 'suspended' ? 'suspended' : 'reinstated'}`, targetType: 'user', targetId: t.id, resellerId: t.reseller_id, old: t.status, new: b.status });
    }
    if (b.permissions) {
      if (t.role !== 'staff') throw badRequest('Permissions can only be customised for staff');
      const old = all('SELECT p.key FROM user_permissions up JOIN permissions p ON p.id = up.permission_id WHERE up.user_id = ?', t.id).map((p) => p.key);
      const next = setUserPermissions(t.id, b.permissions, req.user.id, t.reseller_id ? 'reseller' : 'owner');
      emit(actorOf(req), { type: 'permissions.changed', category: 'permissions', severity: 'warning', title: `Permissions changed for ${t.username}`, body: next.join(', ') || 'base permissions only', targetType: 'user', targetId: t.id, resellerId: t.reseller_id, old, new: next });
    }
    if (b.displayName && t.role === 'reseller' && req.user.role === 'owner') run('UPDATE resellers SET display_name = ? WHERE user_id = ?', b.displayName, t.id);
  });
  res.json({ user: row(get(`${LIST} WHERE u.id = ?`, t.id)) });
});

router.delete('/:id', requireManager, (req, res) => {
  const t = target(req, res);
  if (t.id === req.user.id) throw badRequest('You cannot remove your own account');
  if (t.role === 'owner') {
    needSudo(req);
    if (t.status === 'active' && activeOwners() <= 1) throw badRequest('At least one active owner is required');
  }
  if (t.role === 'owner') ownerAlert(requestContext(req, res), t.id, { type: 'account', title: 'OWNER ACCOUNT REMOVED', severity: 'critical', actor: `${req.user.username} (owner)`, detail: `Owner account ${t.username} (${t.email}) was deleted.` });
  try {
    tx(() => {
      emit(actorOf(req), { type: 'user.removed', category: 'users', severity: t.role === 'owner' ? 'critical' : 'warning', title: `${t.role === 'staff' ? 'Staff member' : t.role === 'owner' ? 'Owner' : 'Reseller'} removed: ${t.username}`, targetType: 'user', targetId: t.id, resellerId: t.role === 'staff' ? t.reseller_id : null, old: { email: t.email, role: t.role } });
      run('DELETE FROM users WHERE id = ?', t.id);
    });
  } catch (err) {
    // The financial ledger is immutable, so a reseller with transactions cannot be hard-deleted.
    if (/FOREIGN KEY|immutable/i.test(String(err.message))) throw conflict('This reseller has financial history and cannot be deleted. Suspend the account instead.');
    throw err;
  }
  res.json({ ok: true });
});

router.post('/:id/resend-invite', requireManager, async (req, res) => {
  const t = target(req, res);
  if (t.status !== 'invited') throw badRequest('This user has already activated their account');
  res.json({ inviteUrl: await sendInvite(loadUser(t.id), req.user.username) });
});

// Emergency: clear a locked-out user's two-factor so they can sign in and re-enrol.
router.post('/:id/reset-2fa', requireSudo, (req, res) => {
  if (req.user.role !== 'owner') throw forbidden();
  const t = target(req, res);
  if (t.id === req.user.id) throw badRequest('Use Security settings to manage your own two-factor authentication');
  tx(() => {
    run('UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = 0 WHERE id = ?', t.id);
    run('DELETE FROM recovery_codes WHERE user_id = ?', t.id);
    revokeUserSessions(t.id, 0, 'two_factor_reset');
    if (t.role === 'owner') ownerAlert(requestContext(req, res), t.id, { type: 'two_factor', title: 'OWNER 2FA RESET BY ANOTHER OWNER', severity: 'critical', actor: `${req.user.username} (owner)`, detail: 'Two-factor authentication was cleared and all sessions were signed out. The account must enrol again at its next sign-in before it can do anything.' });
    emit(actorOf(req), { type: 'user.2fa_reset', category: 'security', severity: 'critical', title: `Two-factor reset for ${t.username}`, targetType: 'user', targetId: t.id, userIds: [t.id] });
  });
  res.json({ ok: true });
});
