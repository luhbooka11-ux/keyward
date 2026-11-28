// Reseller centre: owner-side reseller management + the reseller's own billing.
import { Router } from 'express';
import express from 'express';
import { get, all, now } from '../db.js';
import { config } from '../config.js';
import { HttpError, forbidden, notFound, check, z, zId, zText } from '../lib/errors.js';
import { can } from '../services/accounts.js';
import { getSetting } from '../services/settings.js';
import { actorOf } from '../services/events.js';
import { createDeposit, paymentView, handleCallback, adjustBalance, provider, paymentsReady } from '../services/payments.js';
import { requireAuth, requireOwner, requireSudo, requirePerm } from '../middleware/auth.js';

// ───────────── Provider callbacks (no session; authenticated by signature) ─────────────
export const callbacks = Router();
callbacks.post('/:provider', express.raw({ type: () => true, limit: '64kb' }), async (req, res) => {
  const raw = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '';
  const result = await handleCallback(String(req.params.provider), raw, req.headers, req.ip);
  res.json({ ok: true, ...result });
});

export const router = Router();
router.use(requireAuth);

/** Financial data belongs to the reseller account itself — never to staff. */
function requireReseller(req, res, next) {
  if (req.user.role !== 'reseller' || !req.user.resellerId) return next(forbidden('Reseller accounts only'));
  next();
}
const txView = `public_id AS id, type, amount_cents AS amountCents, balance_after_cents AS balanceAfterCents, description, created_at AS createdAt`;

// ───────────── Reseller self-service ─────────────
router.get('/me/config', requireReseller, (req, res) => {
  const cfg = getSetting('payments');
  res.json({ ready: paymentsReady(), provider: config.payments.provider, currencies: cfg.currencies, minDepositCents: cfg.minDepositCents, maxDepositCents: cfg.maxDepositCents, simulate: config.payments.provider === 'mock' && !config.isProd });
});

// Packages the reseller tenant can buy (reseller, or staff allowed to create keys).
router.get('/me/packages', (req, res) => {
  if (!req.user.resellerId || !can(req.user, 'keys.create')) throw forbidden();
  const rows = all(
    `SELECT kp.id, kp.name, kp.duration_days AS durationDays, kp.plan, kp.price_cents AS priceCents, p.id AS projectId, p.name AS projectName
     FROM key_packages kp JOIN projects p ON p.id = kp.project_id
     JOIN project_resellers pr ON pr.project_id = p.id AND pr.reseller_id = ?
     WHERE kp.enabled = 1 AND p.status = 'active' AND pr.can_generate = 1 ORDER BY p.name, kp.price_cents`, req.user.resellerId);
  res.json({ packages: rows });
});

router.post('/me/deposits', requireReseller, requirePerm('billing.deposit'), async (req, res) => {
  const b = check(z.object({ amountCents: z.number().int().positive(), currency: z.string().trim().toLowerCase().max(12) }), req.body);
  res.status(201).json({ payment: await createDeposit(req.user, b) });
});

router.get('/me/deposits', requireReseller, (req, res) => {
  res.json({ payments: all('SELECT * FROM payments WHERE reseller_id = ? ORDER BY id DESC LIMIT 50', req.user.resellerId).map(paymentView) });
});

router.get('/me/transactions', requireReseller, (req, res) => {
  res.json({ transactions: all(`SELECT ${txView} FROM financial_transactions WHERE reseller_id = ? ORDER BY id DESC LIMIT 100`, req.user.resellerId) });
});

router.get('/me/purchases', requireReseller, (req, res) => {
  res.json({
    purchases: all(
      `SELECT b.id, b.package_name AS package, b.quantity, b.unit_price_cents AS unitPriceCents, b.total_cents AS totalCents, p.name AS project, u.username AS buyer, b.created_at AS createdAt
       FROM key_batches b JOIN projects p ON p.id = b.project_id LEFT JOIN users u ON u.id = b.created_by
       WHERE b.reseller_id = ? ORDER BY b.id DESC LIMIT 100`, req.user.resellerId),
  });
});

// Development helper: emits a *signed* mock-provider callback through the real
// verification path. Unavailable in production or with a real provider.
router.post('/me/deposits/:id/simulate', requireReseller, async (req, res) => {
  const p = provider();
  if (config.isProd || !p || p.name !== 'mock') throw notFound();
  const { status } = check(z.object({ status: z.enum(['confirmed', 'failed', 'expired']).default('confirmed') }), req.body);
  const pay = get('SELECT * FROM payments WHERE public_id = ? AND reseller_id = ?', String(req.params.id), req.user.resellerId);
  if (!pay) throw notFound('Payment not found');
  const raw = JSON.stringify({ payment_id: pay.provider_payment_id, order_id: pay.public_id, status, price_cents: pay.amount_cents, t: now() });
  res.json(await handleCallback('mock', raw, { 'x-mock-signature': p.sign(raw) }, req.ip));
});

// ───────────── Owner: manage resellers ─────────────
router.get('/', requireOwner, (req, res) => {
  const rows = all(
    `SELECT r.id, r.display_name AS name, r.status, u.id AS userId, u.email, u.username, u.status AS userStatus, u.last_login_at AS lastLoginAt,
            b.balance_cents AS balanceCents, b.total_deposited_cents AS depositedCents, b.total_spent_cents AS spentCents,
            (SELECT COUNT(*) FROM license_keys k WHERE k.reseller_id = r.id) AS keys,
            (SELECT COUNT(*) FROM reseller_staff s WHERE s.reseller_id = r.id) AS staff,
            (SELECT COUNT(*) FROM project_resellers pr WHERE pr.reseller_id = r.id) AS projects
     FROM resellers r JOIN users u ON u.id = r.user_id JOIN reseller_balances b ON b.reseller_id = r.id ORDER BY r.display_name`);
  res.json({ resellers: rows, payments: { ready: paymentsReady(), provider: config.payments.provider, ...getSetting('payments') } });
});

router.get('/:id', requireOwner, (req, res) => {
  const id = check(zId, req.params.id);
  const r = get('SELECT r.id, r.display_name AS name, r.status, b.balance_cents AS balanceCents, b.total_deposited_cents AS depositedCents, b.total_spent_cents AS spentCents FROM resellers r JOIN reseller_balances b ON b.reseller_id = r.id WHERE r.id = ?', id);
  if (!r) throw notFound('Reseller not found');
  res.json({
    reseller: r,
    transactions: all(`SELECT ${txView} FROM financial_transactions WHERE reseller_id = ? ORDER BY id DESC LIMIT 50`, id),
    payments: all('SELECT * FROM payments WHERE reseller_id = ? ORDER BY id DESC LIMIT 20', id).map((p) => ({ ...paymentView(p), payAddress: undefined })),
    projects: all('SELECT p.id, p.name, pr.can_generate AS canGenerate, pr.can_delete AS canDelete, pr.can_reset_hwid AS canResetHwid FROM project_resellers pr JOIN projects p ON p.id = pr.project_id WHERE pr.reseller_id = ?', id),
    staff: all('SELECT u.id, u.username, u.email, u.status FROM reseller_staff s JOIN users u ON u.id = s.user_id WHERE s.reseller_id = ?', id),
  });
});

// Manual balance adjustments are sensitive: owner + re-authentication, fully ledgered.
router.post('/:id/adjust', requireOwner, requireSudo, (req, res) => {
  const b = check(z.object({ amountCents: z.number().int().refine((v) => v !== 0 && Math.abs(v) <= 100_000_00, 'Enter a non-zero amount'), reason: zText(200).pipe(z.string().min(3, 'A reason is required')) }), req.body);
  res.json(adjustBalance(actorOf(req), check(zId, req.params.id), b.amountCents, b.reason));
});

export { HttpError };
