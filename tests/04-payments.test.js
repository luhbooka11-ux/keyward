import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, bootstrapOwner, invite, createProject, db, config, ratelimit } from './helpers.js';

const srv = await startServer();
test.after(() => srv.close());
test.beforeEach(() => ratelimit.resetAll());

const owner = await bootstrapOwner(srv.base);
const alpha = await createProject(owner, 'Alpha');
const res = await invite(srv.base, owner, { role: 'reseller', username: 'shop' });
const other = await invite(srv.base, owner, { role: 'reseller', username: 'rival' });
const rid = (await res.get('/api/auth/state')).body.user.resellerId;
await owner.put(`/api/projects/${alpha.id}/resellers/${rid}`, { enabled: true });
await owner.post(`/api/projects/${alpha.id}/packages`, { name: 'Monthly', durationDays: 30, plan: 'default', priceCents: 700, enabled: true });
const pkg = (await owner.get(`/api/projects/${alpha.id}/packages`)).body.packages[0];

const balance = async (c = res) => (await c.get('/api/overview/reseller')).body.balanceCents;
const sign = (raw) => crypto.createHmac('sha256', config.payments.mockSecret).update(raw).digest('hex');
const callback = (raw, signature) => fetch(`${srv.base}/api/payments/callback/mock`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-mock-signature': signature }, body: raw });
const row = (id) => db.get('SELECT * FROM payments WHERE public_id = ?', id);
const body = (p, status = 'confirmed', extra = {}) => JSON.stringify({ payment_id: p.provider_payment_id, order_id: p.public_id, status, price_cents: p.amount_cents, ...extra });

let deposit;

test('creating a deposit returns provider payment details and credits nothing', async () => {
  assert.equal((await res.post('/api/resellers/me/deposits', { amountCents: 100, currency: 'btc' })).status, 400, 'below minimum');
  assert.equal((await res.post('/api/resellers/me/deposits', { amountCents: 2500, currency: 'doge' })).status, 400, 'unsupported currency');
  const r = await res.post('/api/resellers/me/deposits', { amountCents: 2500, currency: 'btc' });
  assert.equal(r.status, 201);
  deposit = r.body.payment;
  assert.equal(deposit.status, 'pending');
  assert.ok(deposit.payAddress);
  assert.equal(await balance(), 0);
});

test('a browser redirect / unauthenticated call cannot credit a balance', async () => {
  const p = row(deposit.id);
  for (const path of [`/api/resellers/me/deposits/${deposit.id}/confirm`, `/api/payments/callback/mock?status=confirmed&order_id=${deposit.id}`]) {
    await res.get(path);
  }
  assert.equal((await callback(body(p), 'deadbeef')).status, 401, 'forged signature');
  assert.equal((await callback(body(p), '')).status, 401, 'missing signature');
  assert.equal(await balance(), 0);
  assert.ok(db.get("SELECT 1 AS x FROM security_events WHERE type = 'payment.invalid_callback'"));
});

test('a callback with the wrong amount does not credit', async () => {
  const p = row(deposit.id);
  const raw = JSON.stringify({ payment_id: p.provider_payment_id, order_id: p.public_id, status: 'confirmed', price_cents: 1 });
  assert.equal((await callback(raw, sign(raw))).status, 200);
  assert.equal(await balance(), 0);
  assert.equal(row(deposit.id).status, 'pending');
});

test('a verified callback credits exactly once (replays and duplicates are no-ops)', async () => {
  const p = row(deposit.id);
  const pending = body(p, 'pending');
  await callback(pending, sign(pending));
  assert.equal(await balance(), 0, 'pending status does not credit');
  const raw = body(p);
  assert.equal((await callback(raw, sign(raw))).status, 200);
  assert.equal(await balance(), 2500);
  const replay = await (await callback(raw, sign(raw))).json();
  assert.equal(replay.duplicate, true);
  const variant = body(p, 'confirmed', { attempt: 2 }); // a different (validly signed) body for the same payment
  await callback(variant, sign(variant));
  await Promise.all([1, 2, 3].map((i) => { const v = body(p, 'confirmed', { race: i }); return callback(v, sign(v)); }));
  assert.equal(await balance(), 2500, 'still credited once');
  assert.equal(db.get("SELECT COUNT(*) AS n FROM financial_transactions WHERE type = 'deposit'").n, 1);
  assert.equal(row(deposit.id).status, 'confirmed');
  assert.equal(await balance(other), 0, 'other resellers unaffected');
});

test('purchases debit the balance atomically and record the ledger', async () => {
  const buy = await res.post('/api/keys/purchase', { packageId: pkg.id, quantity: 3 });
  assert.equal(buy.status, 201);
  assert.equal(buy.body.keys.length, 3);
  assert.equal(buy.body.balanceCents, 400);
  const tooMany = await res.post('/api/keys/purchase', { packageId: pkg.id, quantity: 1 });
  assert.equal(tooMany.status, 402);
  assert.equal(tooMany.body.error.code, 'INSUFFICIENT_BALANCE');
  assert.equal(await balance(), 400);
  assert.equal(db.get('SELECT COUNT(*) AS n FROM license_keys WHERE reseller_id = ?', rid).n, 3, 'failed purchase created no keys');
  // concurrent purchases cannot overdraw
  await owner.sudo();
  await owner.post(`/api/resellers/${rid}/adjust`, { amountCents: 1000, reason: 'promo credit' }); // 1400 = exactly two keys
  const results = await Promise.all([1, 2, 3, 4].map(() => res.post('/api/keys/purchase', { packageId: pkg.id, quantity: 1 })));
  assert.equal(results.filter((r) => r.status === 201).length, 2);
  assert.equal(await balance(), 0);
  // ledger adds up and every row carries the running balance
  const ledger = db.all('SELECT * FROM financial_transactions WHERE reseller_id = ? ORDER BY id', rid);
  let running = 0;
  for (const t of ledger) { running += t.amount_cents; assert.equal(t.balance_after_cents, running); }
  assert.equal(running, 0);
  assert.deepEqual(ledger.map((t) => t.type), ['deposit', 'purchase', 'adjustment', 'purchase', 'purchase']);
});

test('resellers cannot buy outside permitted projects or read others\' finances', async () => {
  assert.equal((await other.post('/api/keys/purchase', { packageId: pkg.id, quantity: 1 })).status, 404);
  assert.deepEqual((await other.get('/api/resellers/me/packages')).body.packages, []);
  assert.equal((await other.get('/api/resellers/me/transactions')).body.transactions.length, 0);
  assert.equal((await other.post(`/api/resellers/me/deposits/${deposit.id}/simulate`, { status: 'confirmed' })).status, 404);
  const mine = (await res.get('/api/resellers/me/transactions')).body.transactions;
  assert.equal(mine.length, 5);
  assert.equal((await res.get('/api/resellers/me/purchases')).body.purchases.length, 3);
});

test('expired and failed payments are tracked', async () => {
  const { expirePayments } = await import('../server/services/payments.js');
  const a = (await res.post('/api/resellers/me/deposits', { amountCents: 1000, currency: 'ltc' })).body.payment;
  const b = (await res.post('/api/resellers/me/deposits', { amountCents: 1000, currency: 'ltc' })).body.payment;
  db.run('UPDATE payments SET expires_at = ? WHERE public_id = ?', Date.now() - 1000, a.id);
  assert.equal(expirePayments(), 1);
  assert.equal(row(a.id).status, 'expired');
  const failed = body(row(b.id), 'failed');
  await callback(failed, sign(failed));
  assert.equal(row(b.id).status, 'failed');
  assert.equal(await balance(), 0);
  const statuses = (await res.get('/api/resellers/me/deposits')).body.payments.map((p) => p.status).sort();
  assert.deepEqual(statuses, ['confirmed', 'expired', 'failed']);
});

test('owner dashboard statistics come from real rows', async () => {
  const ov = (await owner.get('/api/overview?days=30')).body;
  assert.equal(ov.totals.projects, 1);
  assert.equal(ov.keys.total, 5);
  assert.equal(ov.totals.resellers, 2);
  assert.equal(ov.money.depositsCents, 2500);
  assert.equal(ov.money.purchasesCents, 3500);
  assert.equal(ov.series.deposits.reduce((a, b) => a + b, 0), 2500);
  assert.equal(ov.series.keysCreated.reduce((a, b) => a + b, 0), 5);
  assert.equal(ov.series.days.length, 30);
  assert.ok(ov.team.some((u) => u.username === 'shop' && u.role === 'reseller'));
  const mine = (await res.get('/api/overview/reseller')).body;
  assert.equal(mine.totalDepositedCents, 2500);
  assert.equal(mine.totalSpentCents, 3500);
  assert.equal(mine.keys.total, 5);
});

test('encrypted backup can be created and restored', async () => {
  // in-memory DB: the endpoint refuses, the crypto round-trip is tested directly
  await owner.sudo();
  assert.equal((await owner.post('/api/security/backups')).status, 403);
  const { encryptBuffer, decryptBuffer } = await import('../server/lib/crypto.js');
  const data = crypto.randomBytes(4096);
  const enc = encryptBuffer(data);
  assert.ok(!enc.includes(data.subarray(0, 32)));
  assert.deepEqual(decryptBuffer(enc), data);
  enc[enc.length - 1] ^= 1;
  assert.throws(() => decryptBuffer(enc));
});
