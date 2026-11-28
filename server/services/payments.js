// Reseller deposits. A balance is credited only after the payment provider's
// signed callback has been verified (and, for NOWPayments, re-confirmed via the
// provider API). Crediting is idempotent and written to an immutable ledger.
import crypto from 'node:crypto';
import { get, all, run, insert, now, tx } from '../db.js';
import { config } from '../config.js';
import { publicId, sha256, safeEqual } from '../lib/crypto.js';
import { badRequest, HttpError } from '../lib/errors.js';
import { getSetting } from './settings.js';
import { emit, SYSTEM } from './events.js';
import { securityEvent } from './security.js';

// ───────────── Providers ─────────────
// Each provider implements:
//   createPayment({ orderId, amountCents, payCurrency, callbackUrl }) -> { providerPaymentId, payAddress, payAmount, expiresAt }
//   verifyCallback(rawBody, headers) -> { providerPaymentId, orderId, status, priceCents, detail } | null (invalid signature)
//   confirm(providerPaymentId) -> { status, priceCents } | null  (optional second check via provider API)
// `status` is normalised to: pending | confirmed | expired | failed

function sortKeys(v) {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v && typeof v === 'object') return Object.keys(v).sort().reduce((o, k) => ((o[k] = sortKeys(v[k])), o), {});
  return v;
}
const NP_STATUS = {
  waiting: 'pending', confirming: 'pending', confirmed: 'pending', sending: 'pending', partially_paid: 'pending',
  finished: 'confirmed', failed: 'failed', refunded: 'failed', expired: 'expired',
};

const nowpayments = {
  name: 'nowpayments',
  ready: () => Boolean(config.payments.nowpaymentsApiKey && config.payments.nowpaymentsIpnSecret),
  async api(path, init = {}) {
    const res = await fetch(`${config.payments.nowpaymentsApiBase}${path}`, {
      ...init,
      headers: { 'x-api-key': config.payments.nowpaymentsApiKey, 'content-type': 'application/json' },
      signal: AbortSignal.timeout(15_000),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new HttpError(502, 'PROVIDER_ERROR', data.message || `Payment provider error (HTTP ${res.status})`);
    return data;
  },
  async createPayment({ orderId, amountCents, payCurrency, callbackUrl }) {
    const d = await this.api('/payment', {
      method: 'POST',
      body: JSON.stringify({
        price_amount: amountCents / 100, price_currency: 'usd', pay_currency: payCurrency,
        order_id: orderId, order_description: `${config.appName} balance deposit`, ipn_callback_url: callbackUrl,
      }),
    });
    return {
      providerPaymentId: String(d.payment_id), payAddress: d.pay_address, payAmount: String(d.pay_amount),
      expiresAt: d.expiration_estimate_date ? Date.parse(d.expiration_estimate_date) : null,
    };
  },
  verifyCallback(rawBody, headers) {
    const sig = String(headers['x-nowpayments-sig'] || '');
    let body;
    try { body = JSON.parse(rawBody); } catch { return null; }
    const expected = crypto.createHmac('sha512', config.payments.nowpaymentsIpnSecret).update(JSON.stringify(sortKeys(body))).digest('hex');
    if (!sig || !safeEqual(sig.toLowerCase(), expected)) return null;
    return {
      providerPaymentId: String(body.payment_id), orderId: String(body.order_id || ''),
      status: NP_STATUS[body.payment_status] || 'pending', detail: String(body.payment_status || ''),
      priceCents: Math.round(Number(body.price_amount) * 100),
    };
  },
  async confirm(providerPaymentId) {
    const d = await this.api(`/payment/${encodeURIComponent(providerPaymentId)}`);
    return { status: NP_STATUS[d.payment_status] || 'pending', priceCents: Math.round(Number(d.price_amount) * 100), detail: String(d.payment_status || '') };
  },
};

// Development / test provider. It still goes through signature verification so
// the exact production code path is exercised. Disabled in production.
const mock = {
  name: 'mock',
  ready: () => Boolean(config.payments.mockSecret) && !config.isProd,
  async createPayment({ amountCents, payCurrency }) {
    return {
      providerPaymentId: `mock_${crypto.randomBytes(8).toString('hex')}`,
      payAddress: `TEST-${payCurrency.toUpperCase()}-${crypto.randomBytes(12).toString('hex')}`,
      payAmount: (amountCents / 100).toFixed(2), expiresAt: null,
    };
  },
  sign: (rawBody) => crypto.createHmac('sha256', config.payments.mockSecret).update(rawBody).digest('hex'),
  verifyCallback(rawBody, headers) {
    const sig = String(headers['x-mock-signature'] || '');
    if (!sig || !safeEqual(sig, this.sign(rawBody))) return null;
    let body;
    try { body = JSON.parse(rawBody); } catch { return null; }
    return {
      providerPaymentId: String(body.payment_id), orderId: String(body.order_id || ''),
      status: ['pending', 'confirmed', 'expired', 'failed'].includes(body.status) ? body.status : 'pending',
      detail: String(body.status), priceCents: Number(body.price_cents),
    };
  },
};

const PROVIDERS = { nowpayments, mock };
export function provider(name = config.payments.provider) {
  return PROVIDERS[name] || null;
}
export const paymentsReady = () => Boolean(provider()?.ready());

// ───────────── Deposits ─────────────
export async function createDeposit(user, { amountCents, currency }) {
  const cfg = getSetting('payments');
  const p = provider();
  if (!p || !p.ready()) throw new HttpError(503, 'PAYMENTS_UNAVAILABLE', 'Deposits are not configured yet. Ask the platform owner to set up a payment provider.');
  if (!cfg.currencies.includes(currency)) throw badRequest('That currency is not supported');
  if (amountCents < cfg.minDepositCents || amountCents > cfg.maxDepositCents) {
    throw badRequest(`Deposit must be between $${(cfg.minDepositCents / 100).toFixed(2)} and $${(cfg.maxDepositCents / 100).toFixed(2)}`);
  }
  const open = get("SELECT COUNT(*) AS n FROM payments WHERE reseller_id = ? AND status = 'pending'", user.resellerId).n;
  if (open >= 5) throw badRequest('You already have 5 pending payments. Complete or wait for them to expire first.');
  const orderId = publicId('pay');
  const ts = now();
  const id = insert(
    'INSERT INTO payments (public_id, reseller_id, provider, amount_cents, pay_currency, created_by, expires_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)',
    orderId, user.resellerId, p.name, amountCents, currency, user.id, ts + cfg.paymentTtlMinutes * 60_000, ts, ts,
  );
  try {
    const r = await p.createPayment({ orderId, amountCents, payCurrency: currency, callbackUrl: `${config.baseUrl}/api/payments/callback/${p.name}` });
    run('UPDATE payments SET provider_payment_id = ?, pay_address = ?, pay_amount = ?, expires_at = COALESCE(?, expires_at), updated_at = ? WHERE id = ?',
      r.providerPaymentId, r.payAddress, r.payAmount, r.expiresAt, now(), id);
  } catch (err) {
    run("UPDATE payments SET status = 'failed', status_detail = ?, updated_at = ? WHERE id = ?", String(err.message).slice(0, 200), now(), id);
    throw err;
  }
  emit({ userId: user.id, name: user.username, role: user.role }, {
    type: 'payment.created', category: 'payments', resellerId: user.resellerId, title: `Deposit of $${(amountCents / 100).toFixed(2)} started`,
    body: `Awaiting ${currency.toUpperCase()} payment.`, targetType: 'payment', targetId: orderId, notify: false, webhook: false,
  });
  return paymentView(get('SELECT * FROM payments WHERE id = ?', id));
}

export const paymentView = (p) => ({
  id: p.public_id, provider: p.provider, amountCents: p.amount_cents, currency: p.pay_currency, payAmount: p.pay_amount,
  payAddress: p.status === 'pending' ? p.pay_address : null, status: p.status, statusDetail: p.status_detail,
  createdAt: p.created_at, expiresAt: p.expires_at, confirmedAt: p.confirmed_at,
});

/** Credit exactly once. Safe to call repeatedly (replays, duplicate callbacks, polling). */
function settle(payment, status, detail) {
  return tx(() => {
    const p = get('SELECT * FROM payments WHERE id = ?', payment.id);
    if (p.credited) return { credited: false, already: true };
    const ts = now();
    if (status === 'confirmed') {
      run("UPDATE payments SET status = 'confirmed', status_detail = ?, credited = 1, confirmed_at = ?, updated_at = ? WHERE id = ? AND credited = 0", detail, ts, ts, p.id);
      run('UPDATE reseller_balances SET balance_cents = balance_cents + ?, total_deposited_cents = total_deposited_cents + ?, updated_at = ? WHERE reseller_id = ?',
        p.amount_cents, p.amount_cents, ts, p.reseller_id);
      const balance = get('SELECT balance_cents FROM reseller_balances WHERE reseller_id = ?', p.reseller_id).balance_cents;
      // payment_id is UNIQUE in the ledger: a second credit for the same payment cannot be written.
      run(
        `INSERT INTO financial_transactions (public_id, reseller_id, type, amount_cents, balance_after_cents, payment_id, description, created_at)
         VALUES (?,?,'deposit',?,?,?,?,?)`,
        publicId('tx'), p.reseller_id, p.amount_cents, balance, p.id, `Crypto deposit (${p.pay_currency.toUpperCase()}) ${p.public_id}`, ts,
      );
      const r = get('SELECT display_name FROM resellers WHERE id = ?', p.reseller_id);
      emit(SYSTEM, {
        type: 'payment.confirmed', category: 'payments', severity: 'success', resellerId: p.reseller_id,
        title: `Deposit confirmed: $${(p.amount_cents / 100).toFixed(2)}`, body: `${r?.display_name || 'Reseller'} · ${p.pay_currency.toUpperCase()} · new balance $${(balance / 100).toFixed(2)}`,
        targetType: 'payment', targetId: p.public_id, new: { amountCents: p.amount_cents, balanceAfterCents: balance },
      });
      return { credited: true };
    }
    if (status !== p.status || detail !== p.status_detail) {
      run('UPDATE payments SET status = ?, status_detail = ?, updated_at = ? WHERE id = ?', status, detail, ts, p.id);
      if (status === 'failed' || status === 'expired') {
        emit(SYSTEM, {
          type: `payment.${status}`, category: 'payments', severity: 'warning', resellerId: p.reseller_id,
          title: `Deposit ${status}: $${(p.amount_cents / 100).toFixed(2)}`, targetType: 'payment', targetId: p.public_id,
        });
      }
    }
    return { credited: false };
  });
}

/** Handle a provider callback. `rawBody` is the exact bytes received. */
export async function handleCallback(providerName, rawBody, headers, ip) {
  const p = provider(providerName);
  if (!p || p.name !== config.payments.provider || !p.ready()) throw new HttpError(404, 'NOT_FOUND', 'Unknown provider');
  const evt = p.verifyCallback(rawBody, headers);
  if (!evt) {
    securityEvent({ type: 'payment.invalid_callback', severity: 'critical', ip, summary: `A ${providerName} payment callback with an invalid signature was rejected.`, dedupeKey: ip || 'x' });
    throw new HttpError(401, 'BAD_SIGNATURE', 'Invalid signature');
  }
  const payment = get('SELECT * FROM payments WHERE provider = ? AND provider_payment_id = ?', p.name, evt.providerPaymentId);
  if (!payment || (evt.orderId && evt.orderId !== payment.public_id)) throw new HttpError(404, 'NOT_FOUND', 'Unknown payment');

  // Replay protection: the same callback body is recorded (and acted on) once.
  const fingerprint = sha256(`${p.name}:${rawBody}`);
  try {
    run('INSERT INTO payment_events (payment_id, provider, fingerprint, provider_status, payload, received_at) VALUES (?,?,?,?,?,?)',
      payment.id, p.name, fingerprint, evt.detail, rawBody.slice(0, 8000), now());
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) return { duplicate: true };
    throw err;
  }
  let status = evt.status;
  let detail = evt.detail;
  if (status === 'confirmed') {
    if (evt.priceCents !== payment.amount_cents) {
      securityEvent({ type: 'payment.invalid_callback', severity: 'critical', ip, summary: `Payment ${payment.public_id}: callback amount does not match the requested deposit.`, dedupeKey: payment.public_id });
      status = 'pending';
      detail = 'amount_mismatch';
    } else if (p.confirm) {
      // Defence in depth: ask the provider directly before crediting.
      const c = await p.confirm(evt.providerPaymentId);
      if (c.status !== 'confirmed' || c.priceCents !== payment.amount_cents) {
        status = 'pending';
        detail = `unconfirmed:${c.detail}`;
      }
    }
  }
  return settle(payment, status, detail);
}

/** Background: expire stale payments. */
export function expirePayments() {
  const stale = all("SELECT * FROM payments WHERE status = 'pending' AND expires_at IS NOT NULL AND expires_at < ?", now());
  for (const p of stale) settle(p, 'expired', 'timeout');
  return stale.length;
}

/** Owner-initiated manual balance change, recorded in the ledger. */
export function adjustBalance(actor, resellerId, amountCents, reason) {
  return tx(() => {
    const bal = get('SELECT balance_cents FROM reseller_balances WHERE reseller_id = ?', resellerId);
    if (!bal) throw badRequest('Reseller not found');
    const next = bal.balance_cents + amountCents;
    if (next < 0) throw badRequest('Balance cannot go below zero');
    run('UPDATE reseller_balances SET balance_cents = ?, updated_at = ? WHERE reseller_id = ?', next, now(), resellerId);
    const txId = publicId('tx');
    run(
      `INSERT INTO financial_transactions (public_id, reseller_id, type, amount_cents, balance_after_cents, description, actor_user_id, created_at)
       VALUES (?,?,'adjustment',?,?,?,?,?)`,
      txId, resellerId, amountCents, next, reason, actor.userId ?? null, now(),
    );
    emit(actor, {
      type: 'reseller.balance_adjusted', category: 'payments', severity: 'warning', resellerId,
      title: `Balance adjusted by ${amountCents >= 0 ? '+' : '-'}$${(Math.abs(amountCents) / 100).toFixed(2)}`, body: reason,
      targetType: 'transaction', targetId: txId, old: bal.balance_cents, new: next,
    });
    return { balanceCents: next, transactionId: txId };
  });
}
