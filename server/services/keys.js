// License key domain logic. Every function takes the acting user and enforces
// tenant (reseller) and project boundaries itself — routes never bypass it.
import { get, all, run, insert, now, tx, parse } from '../db.js';
import { generateLicenseKey, keyHash, keyHint, seal, unseal, publicId } from '../lib/crypto.js';
import { badRequest, forbidden, notFound, HttpError } from '../lib/errors.js';
import { can } from './accounts.js';
import { getSetting } from './settings.js';
import { emit } from './events.js';

export const PROJECT_DEFAULTS = {
  keyPrefix: '',
  defaultDurationDays: 30,
  defaultMaxDevices: 1,
  hwidLock: true,
  startOnFirstUse: true,
  allowRegistration: true,
  sessionTtlMinutes: 360,
};
export const projectSettings = (p) => ({ ...PROJECT_DEFAULTS, ...parse(p.settings, {}) });

/** SQL expression for the effective status (adds the derived "expired"). Needs one `now` param. */
export const EFF = `CASE WHEN k.status = 'active' AND k.expires_at IS NOT NULL AND k.expires_at < ? THEN 'expired' ELSE k.status END`;

/** WHERE fragment restricting license_keys (alias k) to what the user may see. */
export function keyScope(user) {
  if (user.role === 'owner' || user.isOwnerStaff) return { sql: '1=1', params: [] };
  if (user.resellerId) return { sql: 'k.reseller_id = ?', params: [user.resellerId] };
  return { sql: '1=0', params: [] };
}

/** Projects the user may see: null = all, otherwise explicit ids. */
export function visibleProjectIds(user) {
  if (user.role === 'owner' || user.isOwnerStaff) return null;
  if (!user.resellerId) return [];
  return all('SELECT project_id FROM project_resellers WHERE reseller_id = ?', user.resellerId).map((r) => r.project_id);
}

export function projectFor(user, projectId) {
  const p = get('SELECT * FROM projects WHERE id = ?', projectId);
  const ids = visibleProjectIds(user);
  if (!p || (ids && !ids.includes(p.id))) throw notFound('Project not found');
  return p;
}

export const resellerCaps = (resellerId, projectId) =>
  get('SELECT * FROM project_resellers WHERE reseller_id = ? AND project_id = ?', resellerId, projectId);

const SELECT = `
  SELECT k.*, ${EFF} AS eff_status, p.name AS project_name, cu.username AS creator_name,
         r.display_name AS reseller_name, au.username AS account_name, au.id AS account_id, au.status AS account_status,
         (SELECT COUNT(*) FROM device_bindings d WHERE d.key_id = k.id AND d.active = 1) AS devices
  FROM license_keys k
  JOIN projects p ON p.id = k.project_id
  LEFT JOIN users cu ON cu.id = k.created_by
  LEFT JOIN resellers r ON r.id = k.reseller_id
  LEFT JOIN app_users au ON au.key_id = k.id`;

export function keyView(k, user) {
  const owner = user.role === 'owner';
  return {
    id: k.id,
    projectId: k.project_id,
    projectName: k.project_name,
    key: unseal(k.key_enc),
    hint: k.key_hint,
    status: k.eff_status,
    statusReason: k.status_reason,
    plan: k.plan,
    createdAt: k.created_at,
    activatedAt: k.activated_at,
    expiresAt: k.expires_at,
    lifetime: k.expires_at === null && k.duration_seconds === null,
    pendingActivation: k.expires_at === null && k.duration_seconds !== null,
    durationSeconds: k.duration_seconds,
    maxDevices: k.max_devices,
    devices: k.devices,
    note: k.note,
    creator: k.creator_name || (k.creator_type === 'api' ? 'API' : null),
    resellerId: k.reseller_id,
    reseller: k.reseller_name,
    account: k.account_name ? { id: k.account_id, username: k.account_name, status: k.account_status } : null,
    lastAuthAt: k.last_auth_at,
    lastIp: owner ? unseal(k.last_ip_enc) : undefined, // IP data is owner-only
  };
}

const SORTS = { created: 'k.created_at', expires: 'k.expires_at', lastAuth: 'k.last_auth_at', status: 'eff_status', plan: 'k.plan' };
const likeEscape = (s) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

export function listKeys(user, f = {}) {
  if (!can(user, 'keys.view')) throw forbidden();
  const scope = keyScope(user);
  const where = [scope.sql];
  const params = [...scope.params];
  const ts = now();
  if (f.projectId) { where.push('k.project_id = ?'); params.push(f.projectId); }
  if (f.resellerId && (user.role === 'owner' || user.isOwnerStaff)) { where.push('k.reseller_id = ?'); params.push(f.resellerId); }
  if (f.status) { where.push(`${EFF} = ?`); params.push(ts, f.status); }
  if (f.q) {
    const like = `%${likeEscape(f.q)}%`;
    where.push(`(k.key_hash = ? OR k.note LIKE ? ESCAPE '\\' OR k.plan LIKE ? ESCAPE '\\' OR au.username LIKE ? ESCAPE '\\' OR k.key_hint LIKE ? ESCAPE '\\')`);
    params.push(keyHash(f.q), like, like, like, like);
  }
  const order = `${SORTS[f.sort] || SORTS.created} ${f.dir === 'asc' ? 'ASC' : 'DESC'}, k.id DESC`;
  const pageSize = Math.min(Math.max(f.pageSize || 25, 1), f.max || 100);
  const page = Math.max(f.page || 1, 1);
  const total = get(
    `SELECT COUNT(*) AS n FROM license_keys k LEFT JOIN app_users au ON au.key_id = k.id WHERE ${where.join(' AND ')}`,
    ...params,
  ).n;
  const rows = all(`${SELECT} WHERE ${where.join(' AND ')} ORDER BY ${order} LIMIT ? OFFSET ?`, ts, ...params, pageSize, (page - 1) * pageSize);
  return { total, page, pageSize, keys: rows.map((k) => keyView(k, user)) };
}

/** Load one key inside the user's scope, or 404 (never reveals other tenants' keys). */
export function getKeyFor(user, id) {
  if (!can(user, 'keys.view')) throw forbidden();
  const scope = keyScope(user);
  const k = get(`${SELECT} WHERE k.id = ? AND ${scope.sql}`, now(), id, ...scope.params);
  if (!k) throw notFound('Key not found');
  return k;
}

/** Look a key up by its value, inside the user's scope (used by the Discord bot). */
export function findKeyByValue(user, value) {
  if (!can(user, 'keys.view')) throw forbidden();
  const scope = keyScope(user);
  const k = get(`${SELECT} WHERE k.key_hash = ? AND ${scope.sql}`, now(), keyHash(String(value || '')), ...scope.params);
  if (!k) throw notFound('Key not found');
  return k;
}

export function keyDetail(user, id) {
  const k = getKeyFor(user, id);
  const owner = user.role === 'owner';
  const history = all(
    `SELECT h.id, h.action, h.actor_type AS actorType, u.username AS actor, h.old_value AS oldValue, h.new_value AS newValue, h.created_at AS createdAt
     FROM key_history h LEFT JOIN users u ON u.id = h.actor_user_id WHERE h.key_id = ? ORDER BY h.id DESC LIMIT 100`,
    id,
  );
  const devices = all('SELECT * FROM device_bindings WHERE key_id = ? ORDER BY id DESC LIMIT 50', id).map((d) => ({
    id: d.id,
    // Full device identifiers are owner-only; others see a short fingerprint.
    hwid: owner ? unseal(d.hwid_enc) : `${d.hwid_hash.slice(0, 10)}…`,
    active: Boolean(d.active), firstSeenAt: d.first_seen_at, lastSeenAt: d.last_seen_at, resetAt: d.reset_at,
  }));
  const out = { key: keyView(k, user), history, devices };
  if (owner) {
    out.ipHistory = all(
      `SELECT ip_enc, MIN(created_at) AS firstSeenAt, MAX(created_at) AS lastSeenAt, COUNT(*) AS events,
              SUM(CASE WHEN success = 1 THEN 0 ELSE 1 END) AS failures
       FROM auth_events WHERE key_id = ? AND ip_hash IS NOT NULL GROUP BY ip_hash ORDER BY lastSeenAt DESC LIMIT 50`,
      id,
    ).map((r) => ({ ip: unseal(r.ip_enc), firstSeenAt: r.firstSeenAt, lastSeenAt: r.lastSeenAt, events: r.events, failures: r.failures }));
    out.sessions = all(
      'SELECT id, client_version, ip_enc, created_at, last_seen_at, expires_at, revoked_at, revoke_reason FROM auth_sessions WHERE key_id = ? ORDER BY id DESC LIMIT 25',
      id,
    ).map((s) => ({
      id: s.id, version: s.client_version, ip: unseal(s.ip_enc), createdAt: s.created_at, lastSeenAt: s.last_seen_at,
      expiresAt: s.expires_at, revokedAt: s.revoked_at, revokeReason: s.revoke_reason, active: !s.revoked_at && s.expires_at > now(),
    }));
    out.activity = all('SELECT id, type, success, code, client_version AS version, created_at AS createdAt FROM auth_events WHERE key_id = ? ORDER BY id DESC LIMIT 50', id)
      .map((a) => ({ ...a, success: Boolean(a.success) }));
  }
  return out;
}

export function revokeKeySessions(keyId, reason) {
  return run('UPDATE auth_sessions SET revoked_at = ?, revoke_reason = ? WHERE key_id = ? AND revoked_at IS NULL', now(), reason, keyId).changes;
}

const history = (key, actor, action, oldValue = null, newValue = null) =>
  run(
    'INSERT INTO key_history (key_id, project_id, actor_user_id, actor_type, action, old_value, new_value, created_at) VALUES (?,?,?,?,?,?,?,?)',
    key.id, key.project_id, actor.userId ?? null, actor.userId ? 'user' : actor.role, action,
    oldValue === null ? null : String(oldValue), newValue === null ? null : String(newValue), now(),
  );

// Which permission each action needs for owner-side staff.
const ACTION_PERM = {
  reset_hwid: 'keys.reset_hwid', delete: 'keys.delete',
  extend: 'keys.extend', set_expiry: 'keys.extend', set_lifetime: 'keys.extend',
  pause: 'keys.pause', reactivate: 'keys.pause',
  ban: 'keys.ban', unban: 'keys.ban', revoke: 'keys.ban', set_plan: 'keys.ban', update: 'keys.ban',
  revoke_sessions: 'keys.ban', ban_account: 'keys.ban', unban_account: 'keys.ban',
};
// What a reseller tenant can ever do, and the per-project switch the owner controls.
const RESELLER_CAP = { reset_hwid: 'can_reset_hwid', delete: 'can_delete' };

/** Throws unless `user` may perform `action` on `key`. `key` must already be in scope. */
export function authorizeKeyAction(user, key, action) {
  const perm = ACTION_PERM[action];
  if (!perm) throw badRequest('Unknown action');
  if (user.role === 'owner') return;
  if (user.isOwnerStaff) {
    if (!can(user, perm)) throw forbidden('You need approval for this action — submit a request instead.');
    return;
  }
  // Reseller tenant (reseller or their staff)
  if (!user.resellerId || key.reseller_id !== user.resellerId) throw notFound('Key not found');
  const cap = RESELLER_CAP[action];
  if (!cap) throw forbidden('Resellers cannot perform this action.');
  const caps = resellerCaps(user.resellerId, key.project_id);
  if (!caps || !caps[cap]) throw forbidden('The owner has not enabled this action for your reseller account on this project.');
  if (user.role === 'staff' && !can(user, perm)) throw forbidden('You need approval for this action — submit a request instead.');
}

const DAY = 86400_000;

/** Execute a key action atomically: state change + history + audit/notification/webhook. */
export function performKeyAction(actor, user, key, action, p = {}, opts = {}) {
  if (!opts.preauthorized) authorizeKeyAction(user, key, action);
  const base = { projectId: key.project_id, keyId: key.id, keyHint: key.key_hint, resellerId: key.reseller_id, targetType: 'key', targetId: key.id, category: 'keys', meta: opts.meta };
  const setStatus = (status, reason = null) => run('UPDATE license_keys SET status = ?, status_reason = ? WHERE id = ?', status, reason, key.id);
  return tx(() => {
    switch (action) {
      case 'pause':
        if (key.status !== 'active') throw badRequest('Only active keys can be paused');
        setStatus('paused', p.reason || null);
        revokeKeySessions(key.id, 'key_paused');
        history(key, actor, 'paused', key.status, 'paused');
        emit(actor, { ...base, type: 'key.paused', title: `Key ${key.key_hint} paused`, body: p.reason || '', old: key.status, new: 'paused' });
        break;
      case 'reactivate':
        if (key.status !== 'paused') throw badRequest('Only paused keys can be reactivated');
        setStatus('active');
        history(key, actor, 'reactivated', key.status, 'active');
        emit(actor, { ...base, type: 'key.reactivated', severity: 'success', title: `Key ${key.key_hint} reactivated`, old: key.status, new: 'active' });
        break;
      case 'ban':
        if (key.status === 'revoked') throw badRequest('Revoked keys cannot be changed');
        if (key.status === 'banned') throw badRequest('Key is already banned');
        setStatus('banned', p.reason || null);
        revokeKeySessions(key.id, 'key_banned');
        history(key, actor, 'banned', key.status, p.reason ? `banned: ${p.reason}` : 'banned');
        emit(actor, { ...base, type: 'key.banned', severity: 'warning', title: `Key ${key.key_hint} banned`, body: p.reason || '', old: key.status, new: 'banned' });
        break;
      case 'unban':
        if (key.status !== 'banned') throw badRequest('Key is not banned');
        setStatus('active');
        history(key, actor, 'unbanned', 'banned', 'active');
        emit(actor, { ...base, type: 'key.unbanned', severity: 'success', title: `Key ${key.key_hint} unbanned`, old: 'banned', new: 'active' });
        break;
      case 'revoke':
        if (key.status === 'revoked') throw badRequest('Key is already revoked');
        setStatus('revoked', p.reason || null);
        revokeKeySessions(key.id, 'key_revoked');
        history(key, actor, 'revoked', key.status, 'revoked');
        emit(actor, { ...base, type: 'key.revoked', severity: 'warning', title: `Key ${key.key_hint} permanently revoked`, body: p.reason || '', old: key.status, new: 'revoked' });
        break;
      case 'reset_hwid': {
        const n = run('UPDATE device_bindings SET active = 0, reset_at = ?, reset_by = ? WHERE key_id = ? AND active = 1', now(), actor.userId ?? null, key.id).changes;
        revokeKeySessions(key.id, 'hwid_reset');
        history(key, actor, 'hwid_reset', `${n} device(s)`, '0 devices');
        emit(actor, { ...base, type: 'key.hwid_reset', title: `HWID reset on key ${key.key_hint}`, body: `${n} device binding(s) cleared.` });
        break;
      }
      case 'extend': {
        const days = Number(p.days);
        if (!Number.isFinite(days) || days === 0 || Math.abs(days) > 36500) throw badRequest('Enter a number of days (negative to shorten)');
        if (key.expires_at === null && key.duration_seconds === null) throw badRequest('Lifetime keys have no expiration to change');
        if (key.expires_at === null) {
          const d = Math.max(key.duration_seconds + days * 86400, 3600);
          run('UPDATE license_keys SET duration_seconds = ? WHERE id = ?', d, key.id);
          history(key, actor, 'expiration_changed', `${Math.round(key.duration_seconds / 86400)}d duration`, `${Math.round(d / 86400)}d duration`);
        } else {
          const from = days > 0 && key.expires_at < now() ? now() : key.expires_at;
          const next = from + days * DAY;
          run('UPDATE license_keys SET expires_at = ? WHERE id = ?', next, key.id);
          history(key, actor, 'expiration_changed', new Date(key.expires_at).toISOString(), new Date(next).toISOString());
        }
        emit(actor, { ...base, type: 'key.expiration_changed', title: `Expiration ${days > 0 ? 'extended' : 'shortened'} on key ${key.key_hint}`, body: `${days > 0 ? '+' : ''}${days} day(s)`, old: key.expires_at, new: { days } });
        break;
      }
      case 'set_expiry': {
        const at = Number(p.expiresAt);
        if (!Number.isFinite(at) || at < 946684800000 || at > 4102444800000) throw badRequest('Choose a valid expiration date');
        run('UPDATE license_keys SET expires_at = ?, starts_on_first_use = 0 WHERE id = ?', at, key.id);
        history(key, actor, 'expiration_changed', key.expires_at ? new Date(key.expires_at).toISOString() : 'none', new Date(at).toISOString());
        emit(actor, { ...base, type: 'key.expiration_changed', title: `Custom expiration set on key ${key.key_hint}`, body: new Date(at).toISOString(), old: key.expires_at, new: at });
        break;
      }
      case 'set_lifetime':
        run('UPDATE license_keys SET expires_at = NULL, duration_seconds = NULL, starts_on_first_use = 0 WHERE id = ?', key.id);
        history(key, actor, 'expiration_changed', key.expires_at ? new Date(key.expires_at).toISOString() : 'pending', 'lifetime');
        emit(actor, { ...base, type: 'key.expiration_changed', title: `Key ${key.key_hint} set to lifetime`, old: key.expires_at, new: 'lifetime' });
        break;
      case 'set_plan': {
        const plan = String(p.plan || '').trim();
        if (!/^[\w .-]{1,40}$/.test(plan)) throw badRequest('Plan must be 1–40 letters, numbers, spaces, dots or dashes');
        run('UPDATE license_keys SET plan = ? WHERE id = ?', plan, key.id);
        history(key, actor, 'plan_changed', key.plan, plan);
        emit(actor, { ...base, type: 'key.plan_changed', title: `Plan changed on key ${key.key_hint}`, body: `${key.plan} → ${plan}`, old: key.plan, new: plan });
        break;
      }
      case 'update': {
        const note = p.note !== undefined ? String(p.note).slice(0, 200) : key.note;
        const max = p.maxDevices !== undefined ? Number(p.maxDevices) : key.max_devices;
        if (!Number.isInteger(max) || max < 1 || max > 100) throw badRequest('Device limit must be between 1 and 100');
        run('UPDATE license_keys SET note = ?, max_devices = ? WHERE id = ?', note, max, key.id);
        history(key, actor, 'updated', `note=${key.note}; devices=${key.max_devices}`, `note=${note}; devices=${max}`);
        emit(actor, { ...base, type: 'key.updated', title: `Key ${key.key_hint} updated`, old: { note: key.note, maxDevices: key.max_devices }, new: { note, maxDevices: max }, notify: false, webhook: false });
        break;
      }
      case 'revoke_sessions': {
        const n = revokeKeySessions(key.id, 'revoked_by_admin');
        history(key, actor, 'sessions_revoked', null, `${n} session(s)`);
        emit(actor, { ...base, type: 'key.sessions_revoked', title: `Sessions revoked on key ${key.key_hint}`, body: `${n} active session(s) ended.` });
        break;
      }
      case 'ban_account':
      case 'unban_account': {
        const acct = get('SELECT * FROM app_users WHERE key_id = ?', key.id);
        if (!acct) throw badRequest('No account is associated with this key');
        const ban = action === 'ban_account';
        run('UPDATE app_users SET status = ?, status_reason = ? WHERE id = ?', ban ? 'banned' : 'active', ban ? p.reason || null : null, acct.id);
        if (ban) run("UPDATE auth_sessions SET revoked_at = ?, revoke_reason = 'account_banned' WHERE app_user_id = ? AND revoked_at IS NULL", now(), acct.id);
        history(key, actor, ban ? 'account_banned' : 'account_unbanned', acct.status, ban ? 'banned' : 'active');
        emit(actor, { ...base, type: ban ? 'account.banned' : 'account.unbanned', severity: ban ? 'warning' : 'success', title: `Account ${acct.username} ${ban ? 'banned' : 'unbanned'}`, body: p.reason || '', targetType: 'app_user', targetId: acct.id });
        break;
      }
      case 'delete':
        emit(actor, { ...base, type: 'key.deleted', severity: 'warning', title: `Key ${key.key_hint} deleted`, old: { status: key.status, plan: key.plan, expiresAt: key.expires_at } });
        run('DELETE FROM license_keys WHERE id = ?', key.id);
        break;
      default:
        throw badRequest('Unknown action');
    }
    return { ok: true };
  });
}

/** Insert `quantity` fresh keys. Caller has authorised the request. Must run inside tx. */
function insertKeys(actor, project, o) {
  const s = projectSettings(project);
  const limits = getSetting('limits');
  if (o.quantity > limits.maxBulkKeys) throw badRequest(`You can generate at most ${limits.maxBulkKeys} keys at once`);
  const existing = get('SELECT COUNT(*) AS n FROM license_keys WHERE project_id = ?', project.id).n;
  if (existing + o.quantity > limits.maxKeysPerProject) throw new HttpError(409, 'LIMIT_REACHED', `This project has reached its key limit (${limits.maxKeysPerProject})`);
  const ts = now();
  const firstUse = o.durationSeconds ? Boolean(o.startsOnFirstUse) : false;
  const expiresAt = o.expiresAt ?? (o.durationSeconds && !firstUse ? ts + o.durationSeconds * 1000 : null);
  const out = [];
  for (let i = 0; i < o.quantity; i++) {
    const key = generateLicenseKey(s.keyPrefix);
    const id = insert(
      `INSERT INTO license_keys (project_id, key_hash, key_enc, key_hint, plan, duration_seconds, starts_on_first_use, expires_at,
         max_devices, note, created_by, creator_type, reseller_id, batch_id, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      project.id, keyHash(key), seal(key), keyHint(key), o.plan || 'default', o.expiresAt ? null : o.durationSeconds ?? null, firstUse, expiresAt,
      o.maxDevices || s.defaultMaxDevices, o.note || '', actor.userId ?? null, actor.userId ? 'user' : actor.role, o.resellerId ?? null, o.batchId ?? null, ts,
    );
    run('INSERT INTO key_history (key_id, project_id, actor_user_id, actor_type, action, new_value, created_at) VALUES (?,?,?,?,?,?,?)',
      id, project.id, actor.userId ?? null, actor.userId ? 'user' : actor.role, 'created', o.plan || 'default', ts);
    out.push({ id, key });
  }
  emit(actor, {
    type: 'key.created', category: 'keys', severity: 'success', projectId: project.id, resellerId: o.resellerId ?? null,
    title: `${o.quantity} key${o.quantity === 1 ? '' : 's'} created in ${project.name}`,
    body: o.packageName ? `Package: ${o.packageName}` : '', targetType: 'project', targetId: project.id,
    new: { quantity: o.quantity, plan: o.plan || 'default', durationSeconds: o.durationSeconds ?? null, expiresAt: o.expiresAt ?? null },
    keyHint: o.quantity === 1 ? keyHint(out[0].key) : null, keyId: o.quantity === 1 ? out[0].id : null,
  });
  return out;
}

/** Free generation by the owner side (owner, or owner staff holding keys.create) or the server API. */
export function generateKeys(actor, user, o) {
  if (user && !(user.role === 'owner' || (user.isOwnerStaff && can(user, 'keys.create')))) throw forbidden();
  const project = get('SELECT * FROM projects WHERE id = ?', o.projectId);
  if (!project) throw notFound('Project not found');
  if (o.resellerId) {
    if (user && user.role !== 'owner') throw forbidden('Only owners can assign keys to a reseller');
    if (!get('SELECT 1 AS x FROM resellers WHERE id = ?', o.resellerId)) throw badRequest('Reseller not found');
  }
  return tx(() => insertKeys(actor, project, o));
}

/** Reseller purchase: debits the balance, writes the ledger and creates the keys in one transaction. */
export function purchaseKeys(actor, user, { packageId, quantity, note }) {
  if (!user.resellerId || !can(user, 'keys.create')) throw forbidden();
  return tx(() => {
    const pkg = get('SELECT * FROM key_packages WHERE id = ? AND enabled = 1', packageId);
    const caps = pkg && resellerCaps(user.resellerId, pkg.project_id);
    if (!pkg || !caps) throw notFound('Package not found');
    if (!caps.can_generate) throw forbidden('Key generation is not enabled for your account on this project.');
    const project = get('SELECT * FROM projects WHERE id = ?', pkg.project_id);
    if (project.status !== 'active') throw badRequest('This project is disabled');
    const total = pkg.price_cents * quantity;
    const debit = run(
      'UPDATE reseller_balances SET balance_cents = balance_cents - ?, total_spent_cents = total_spent_cents + ?, updated_at = ? WHERE reseller_id = ? AND balance_cents >= ?',
      total, total, now(), user.resellerId, total,
    );
    if (debit.changes !== 1) throw new HttpError(402, 'INSUFFICIENT_BALANCE', 'Your balance is too low for this purchase. Deposit funds first.');
    const balance = get('SELECT balance_cents FROM reseller_balances WHERE reseller_id = ?', user.resellerId).balance_cents;
    const batchId = insert(
      'INSERT INTO key_batches (project_id, reseller_id, package_id, package_name, quantity, unit_price_cents, total_cents, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      project.id, user.resellerId, pkg.id, pkg.name, quantity, pkg.price_cents, total, user.id, now(),
    );
    const txId = publicId('tx');
    run(
      `INSERT INTO financial_transactions (public_id, reseller_id, type, amount_cents, balance_after_cents, batch_id, description, actor_user_id, created_at)
       VALUES (?,?,'purchase',?,?,?,?,?,?)`,
      txId, user.resellerId, -total, balance, batchId, `${quantity} × ${pkg.name} (${project.name})`, user.id, now(),
    );
    const keys = insertKeys(actor, project, {
      quantity, plan: pkg.plan, note, resellerId: user.resellerId, batchId, packageName: pkg.name,
      durationSeconds: pkg.duration_days ? pkg.duration_days * 86400 : null,
      startsOnFirstUse: projectSettings(project).startOnFirstUse,
    });
    emit(actor, {
      type: 'reseller.purchase', category: 'payments', projectId: project.id, resellerId: user.resellerId,
      title: `Reseller purchase: ${quantity} × ${pkg.name}`, body: `$${(total / 100).toFixed(2)} debited from balance.`,
      targetType: 'transaction', targetId: txId, new: { totalCents: total, balanceAfterCents: balance },
    });
    return { keys, totalCents: total, balanceCents: balance, transactionId: txId };
  });
}
