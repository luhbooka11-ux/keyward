// Dashboard statistics. Everything is computed from live database rows.
import { Router } from 'express';
import { get, all, now } from '../db.js';
import { check, z } from '../lib/errors.js';
import { unseal } from '../lib/crypto.js';
import { can } from '../services/accounts.js';
import { keyScope, EFF } from '../services/keys.js';
import { requireAuth } from '../middleware/auth.js';

export const router = Router();
router.use(requireAuth);

const DAY = 86400_000;
const dayKey = (t) => new Date(t).toISOString().slice(0, 10);
const DAY_SQL = (col) => `strftime('%Y-%m-%d', ${col} / 1000, 'unixepoch')`;

function dayList(days) {
  const out = [];
  const end = Date.now();
  for (let i = days - 1; i >= 0; i--) out.push(dayKey(end - i * DAY));
  return out;
}
/** Run a "day, value" grouped query and align it to a continuous list of days. */
function series(dayNames, sql, ...params) {
  const map = new Map(all(sql, ...params).map((r) => [r.d, r.v || 0]));
  return dayNames.map((d) => map.get(d) || 0);
}

export function keyCounts(scope) {
  const ts = now();
  const r = get(
    `SELECT COUNT(*) AS total,
       SUM(CASE WHEN ${EFF} = 'active' THEN 1 ELSE 0 END) AS active,
       SUM(CASE WHEN ${EFF} = 'expired' THEN 1 ELSE 0 END) AS expired,
       SUM(CASE WHEN k.status = 'banned' THEN 1 ELSE 0 END) AS banned,
       SUM(CASE WHEN k.status = 'paused' THEN 1 ELSE 0 END) AS paused,
       SUM(CASE WHEN k.status = 'revoked' THEN 1 ELSE 0 END) AS revoked,
       SUM(CASE WHEN k.created_at > ? THEN 1 ELSE 0 END) AS last30
     FROM license_keys k WHERE ${scope.sql}`,
    ts, ts, ts - 30 * DAY, ...scope.params,
  );
  return { total: r.total, active: r.active || 0, expired: r.expired || 0, banned: r.banned || 0, paused: r.paused || 0, revoked: r.revoked || 0, last30: r.last30 || 0 };
}

export function recentKeyActivity(scope, limit = 8) {
  return all(
    `SELECT h.id, h.action, h.actor_type AS actorType, u.username AS actor, k.key_hint AS keyHint, k.id AS keyId, p.name AS project, h.created_at AS createdAt
     FROM key_history h JOIN license_keys k ON k.id = h.key_id JOIN projects p ON p.id = h.project_id
     LEFT JOIN users u ON u.id = h.actor_user_id
     WHERE ${scope.sql} ORDER BY h.id DESC LIMIT ?`,
    ...scope.params, limit,
  );
}

router.get('/', (req, res) => {
  const { days } = check(z.object({ days: z.coerce.number().int().min(7).max(90).default(30) }), req.query);
  const u = req.user;
  const scope = keyScope(u);
  const ts = now();
  const since = ts - days * DAY;
  const names = dayList(days);

  // Non-owners get a scoped, non-financial summary only.
  if (u.role !== 'owner') {
    const mine = can(u, 'keys.view');
    return res.json({
      limited: true,
      keys: mine ? keyCounts(scope) : null,
      recent: { keyActivity: mine ? recentKeyActivity(scope) : [] },
      myRequests: get("SELECT COUNT(*) AS n FROM requests WHERE requester_id = ? AND status = 'pending'", u.id).n,
      series: { days: names, keysCreated: mine ? series(names, `SELECT ${DAY_SQL('k.created_at')} AS d, COUNT(*) AS v FROM license_keys k WHERE k.created_at > ? AND ${scope.sql} GROUP BY d`, since, ...scope.params) : [] },
    });
  }

  const keys = keyCounts(scope);
  const count = (sql, ...p) => get(sql, ...p).n;
  const totals = {
    projects: count('SELECT COUNT(*) AS n FROM projects'),
    projectsLast30: count('SELECT COUNT(*) AS n FROM projects WHERE created_at > ?', ts - 30 * DAY),
    appUsers: count('SELECT COUNT(*) AS n FROM app_users'),
    appUsersLast30: count('SELECT COUNT(*) AS n FROM app_users WHERE created_at > ?', ts - 30 * DAY),
    owners: count('SELECT COUNT(*) AS n FROM users WHERE role_id = 1'),
    resellers: count('SELECT COUNT(*) AS n FROM users WHERE role_id = 2'),
    staff: count('SELECT COUNT(*) AS n FROM users WHERE role_id = 3'),
    pendingRequests: count("SELECT COUNT(*) AS n FROM requests WHERE status = 'pending'"),
    pendingOwnerRequests: count("SELECT COUNT(*) AS n FROM requests WHERE status = 'pending' AND route_type = 'owner'"),
    activeSessions: count("SELECT COUNT(*) AS n FROM auth_sessions WHERE stage = 'authenticated' AND revoked_at IS NULL AND expires_at > ?", ts),
  };
  const a = get('SELECT COUNT(*) AS total, SUM(success) AS ok FROM auth_events WHERE created_at > ?', ts - DAY);
  const money = get(
    `SELECT COALESCE(SUM(CASE WHEN type = 'deposit' THEN amount_cents END), 0) AS deposits,
            COALESCE(SUM(CASE WHEN type = 'purchase' THEN -amount_cents END), 0) AS purchases
     FROM financial_transactions WHERE created_at > ?`, since);
  const allTime = get(`SELECT COALESCE(SUM(CASE WHEN type = 'deposit' THEN amount_cents END), 0) AS deposits, COALESCE(SUM(CASE WHEN type = 'purchase' THEN -amount_cents END), 0) AS purchases FROM financial_transactions`);
  const pending = get("SELECT COUNT(*) AS n, COALESCE(SUM(amount_cents), 0) AS cents FROM payments WHERE status = 'pending'");

  res.json({
    days,
    keys,
    totals,
    auth: { total24h: a.total, ok24h: a.ok || 0, failed24h: a.total - (a.ok || 0), securityEvents24h: count('SELECT COUNT(*) AS n FROM security_events WHERE created_at > ?', ts - DAY) },
    money: {
      depositsCents: money.deposits, purchasesCents: money.purchases, allTimeDepositsCents: allTime.deposits, allTimePurchasesCents: allTime.purchases,
      pendingCount: pending.n, pendingCents: pending.cents,
      heldBalanceCents: get('SELECT COALESCE(SUM(balance_cents), 0) AS n FROM reseller_balances').n,
    },
    series: {
      days: names,
      keysCreated: series(names, `SELECT ${DAY_SQL('created_at')} AS d, COUNT(*) AS v FROM license_keys WHERE created_at > ? GROUP BY d`, since),
      authOk: series(names, `SELECT ${DAY_SQL('created_at')} AS d, COUNT(*) AS v FROM auth_events WHERE created_at > ? AND success = 1 GROUP BY d`, since),
      authFailed: series(names, `SELECT ${DAY_SQL('created_at')} AS d, COUNT(*) AS v FROM auth_events WHERE created_at > ? AND success = 0 GROUP BY d`, since),
      security: series(names, `SELECT ${DAY_SQL('created_at')} AS d, COUNT(*) AS v FROM security_events WHERE created_at > ? GROUP BY d`, since),
      deposits: series(names, `SELECT ${DAY_SQL('created_at')} AS d, SUM(amount_cents) AS v FROM financial_transactions WHERE created_at > ? AND type = 'deposit' GROUP BY d`, since),
      purchases: series(names, `SELECT ${DAY_SQL('created_at')} AS d, SUM(-amount_cents) AS v FROM financial_transactions WHERE created_at > ? AND type = 'purchase' GROUP BY d`, since),
    },
    recent: {
      keyActivity: recentKeyActivity(scope),
      securityEvents: all('SELECT id, type, severity, summary, created_at AS createdAt FROM security_events ORDER BY created_at DESC, id DESC LIMIT 6'),
      deposits: all(
        `SELECT t.public_id AS id, t.amount_cents AS amountCents, r.display_name AS reseller, t.created_at AS createdAt
         FROM financial_transactions t JOIN resellers r ON r.id = t.reseller_id WHERE t.type = 'deposit' ORDER BY t.id DESC LIMIT 6`),
      purchases: all(
        `SELECT t.public_id AS id, -t.amount_cents AS amountCents, r.display_name AS reseller, t.description, t.created_at AS createdAt
         FROM financial_transactions t JOIN resellers r ON r.id = t.reseller_id WHERE t.type = 'purchase' ORDER BY t.id DESC LIMIT 6`),
    },
    projects: all(
      `SELECT p.id, p.name, p.status, p.created_at AS createdAt, (SELECT COUNT(*) FROM license_keys k WHERE k.project_id = p.id) AS keys,
              (SELECT COUNT(*) FROM app_users a WHERE a.project_id = p.id) AS users
       FROM projects p ORDER BY keys DESC, p.id DESC LIMIT 6`),
    team: all(
      `SELECT u.id, u.username, u.email, r.name AS role, u.status, u.last_login_at AS lastLoginAt,
              CASE WHEN rs.user_id IS NOT NULL THEN 'reseller' WHEN u.role_id = 3 THEN 'owner' END AS staffOf, rr.display_name AS resellerName
       FROM users u JOIN roles r ON r.id = u.role_id LEFT JOIN reseller_staff rs ON rs.user_id = u.id LEFT JOIN resellers rr ON rr.id = rs.reseller_id
       ORDER BY u.role_id, COALESCE(u.last_login_at, 0) DESC LIMIT 8`),
    topResellers: all(
      `SELECT r.id, r.display_name AS name, b.balance_cents AS balanceCents, b.total_deposited_cents AS depositedCents, b.total_spent_cents AS spentCents
       FROM resellers r JOIN reseller_balances b ON b.reseller_id = r.id ORDER BY b.total_deposited_cents DESC LIMIT 5`),
  });
});

// Reseller's own business dashboard — never includes platform-wide data.
router.get('/reseller', (req, res) => {
  const u = req.user;
  if (u.role !== 'reseller') return res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Reseller accounts only' } });
  const { days } = check(z.object({ days: z.coerce.number().int().min(7).max(90).default(30) }), req.query);
  const scope = keyScope(u);
  const rid = u.resellerId;
  const ts = now();
  const since = ts - days * DAY;
  const names = dayList(days);
  const bal = get('SELECT * FROM reseller_balances WHERE reseller_id = ?', rid);
  const pending = get("SELECT COUNT(*) AS n, COALESCE(SUM(amount_cents), 0) AS cents FROM payments WHERE reseller_id = ? AND status = 'pending'", rid);
  res.json({
    days,
    balanceCents: bal.balance_cents, totalDepositedCents: bal.total_deposited_cents, totalSpentCents: bal.total_spent_cents,
    pendingPayments: { count: pending.n, cents: pending.cents },
    keys: keyCounts(scope),
    staff: get('SELECT COUNT(*) AS n FROM reseller_staff WHERE reseller_id = ?', rid).n,
    pendingStaffRequests: get("SELECT COUNT(*) AS n FROM requests WHERE route_type = 'reseller' AND route_reseller_id = ? AND status = 'pending'", rid).n,
    series: {
      days: names,
      deposits: series(names, `SELECT ${DAY_SQL('created_at')} AS d, SUM(amount_cents) AS v FROM financial_transactions WHERE reseller_id = ? AND created_at > ? AND type = 'deposit' GROUP BY d`, rid, since),
      purchases: series(names, `SELECT ${DAY_SQL('created_at')} AS d, SUM(-amount_cents) AS v FROM financial_transactions WHERE reseller_id = ? AND created_at > ? AND type = 'purchase' GROUP BY d`, rid, since),
      keysCreated: series(names, `SELECT ${DAY_SQL('created_at')} AS d, COUNT(*) AS v FROM license_keys WHERE reseller_id = ? AND created_at > ? GROUP BY d`, rid, since),
    },
    recent: {
      keyActivity: recentKeyActivity(scope),
      transactions: all('SELECT public_id AS id, type, amount_cents AS amountCents, balance_after_cents AS balanceAfterCents, description, created_at AS createdAt FROM financial_transactions WHERE reseller_id = ? ORDER BY id DESC LIMIT 8', rid),
      purchases: all(
        `SELECT b.id, b.package_name AS package, b.quantity, b.total_cents AS totalCents, p.name AS project, b.created_at AS createdAt
         FROM key_batches b JOIN projects p ON p.id = b.project_id WHERE b.reseller_id = ? ORDER BY b.id DESC LIMIT 6`, rid),
    },
  });
});

export { unseal };
