// Builds a throw-away DEMO database (data/demo.db) with sample projects, keys,
// resellers and activity so the dashboard can be previewed. Never touches the
// real database. Start it with:  npm run demo   (http://localhost:3100)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dbFile = path.join(root, 'data', 'demo.db');
for (const f of [dbFile, `${dbFile}-wal`, `${dbFile}-shm`]) fs.rmSync(f, { force: true });
process.env.DATABASE_PATH = dbFile;

const { get, run, insert, tx } = await import('../server/db.js');
const c = await import('../server/lib/crypto.js');
const { emit, SYSTEM } = await import('../server/services/events.js');
const { securityEvent } = await import('../server/services/security.js');
const { PROJECT_DEFAULTS } = await import('../server/services/keys.js');

const DAY = 86400_000;
const now = Date.now();
let seed = 42;
const rnd = () => ((seed = (seed * 1664525 + 1013904223) % 4294967296) / 4294967296);
const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
const daysAgo = (d) => Math.floor(now - d * DAY - rnd() * DAY * 0.9);

const password = crypto.randomBytes(9).toString('base64url');
const hash = await c.hashPassword(password);
const endUserHash = await c.hashPassword(crypto.randomBytes(12).toString('base64url'));
const ownerTotp = c.totpSecret(); // owners must use two-factor, so the demo owner is enrolled up front

tx(() => {
  const user = (email, username, role, at, login) => insert(
    "INSERT INTO users (email, username, password_hash, role_id, status, email_verified_at, last_login_at, created_at) VALUES (?,?,?,?,'active',?,?,?)",
    email, username, hash, role, at, login, at);
  const owner = user('owner@demo.test', 'demo_owner', 1, daysAgo(60), now - 3600_000);
  run('UPDATE users SET totp_secret_enc = ?, totp_enabled = 1 WHERE id = ?', c.seal(ownerTotp), owner);
  const rUsers = [['northwind', 'Northwind Keys'], ['pixelshop', 'Pixel Shop']].map(([u, name], i) => {
    const uid = user(`${u}@demo.test`, u, 2, daysAgo(40 - i * 8), daysAgo(i));
    const rid = insert('INSERT INTO resellers (user_id, display_name, created_at) VALUES (?,?,?)', uid, name, daysAgo(40));
    run('INSERT INTO reseller_balances (reseller_id, updated_at) VALUES (?,?)', rid, now);
    return { uid, rid, name };
  });
  const staffOwner = user('mia@demo.test', 'mia_support', 3, daysAgo(30), daysAgo(1));
  run('INSERT INTO user_permissions (user_id, permission_id, granted_by, created_at) VALUES (?,3,?,?)', staffOwner, owner, now);
  const staffRes = user('leo@demo.test', 'leo_helper', 3, daysAgo(20), daysAgo(2));
  run('INSERT INTO reseller_staff (user_id, reseller_id, created_at) VALUES (?,?,?)', staffRes, rUsers[0].rid, now);
  const invited = insert("INSERT INTO users (email, username, role_id, status, created_by, created_at) VALUES ('sam@demo.test','sam_new',3,'invited',?,?)", owner, daysAgo(1));
  void invited;

  const projects = ['Aurora Launcher', 'Vertex Tools', 'Nimbus Sync'].map((name, i) => {
    const pid = insert('INSERT INTO projects (name, description, settings, created_by, created_at) VALUES (?,?,?,?,?)', name, ['Desktop launcher', 'Pro plug-in suite', 'Backup client'][i], JSON.stringify(PROJECT_DEFAULTS), owner, daysAgo(50 - i * 12));
    const aid = insert('INSERT INTO applications (project_id, name, app_id, created_at) VALUES (?,?,?,?)', pid, name, c.appId(), now);
    const k = c.generateSigningKey();
    run('INSERT INTO application_credentials (application_id, key_id, public_key, private_key_enc, created_by, created_at) VALUES (?,?,?,?,?,?)', aid, k.keyId, k.publicKey, k.privateKeyEnc, owner, now);
    const pkgs = [['7 days', 7, 300], ['30 days', 30, 900], ['Lifetime', null, 4900]].map(([n, d, p]) => insert('INSERT INTO key_packages (project_id, name, duration_days, plan, price_cents, created_at) VALUES (?,?,?,?,?,?)', pid, n, d, 'default', p, now));
    return { pid, aid, name, pkgs };
  });
  for (const r of rUsers) for (const p of projects.slice(0, 2)) run('INSERT INTO project_resellers (project_id, reseller_id, created_at) VALUES (?,?,?)', p.pid, r.rid, now);

  const keyIds = [];
  const addKey = (p, at, { reseller = null, batch = null, status = 'active', days = 30 } = {}) => {
    const key = c.generateLicenseKey();
    const id = insert(
      `INSERT INTO license_keys (project_id, key_hash, key_enc, key_hint, status, duration_seconds, activated_at, expires_at, created_by, reseller_id, batch_id, last_auth_at, created_at)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      p.pid, c.keyHash(key), c.seal(key), c.keyHint(key), status, days ? days * 86400 : null, at + 3600_000, days ? at + days * DAY : null,
      reseller ? reseller.uid : owner, reseller?.rid ?? null, batch, at + Math.floor(rnd() * 5) * DAY, at);
    run('INSERT INTO key_history (key_id, project_id, actor_user_id, action, new_value, created_at) VALUES (?,?,?,?,?,?)', id, p.pid, reseller ? reseller.uid : owner, 'created', 'default', at);
    if (status !== 'active') run('INSERT INTO key_history (key_id, project_id, actor_user_id, action, old_value, new_value, created_at) VALUES (?,?,?,?,?,?,?)', id, p.pid, owner, status, 'active', status, at + 2 * DAY);
    keyIds.push({ id, pid: p.pid, aid: p.aid, at });
    return id;
  };
  // Owner-generated keys spread over the last 45 days (older ones are now expired).
  for (let i = 0; i < 70; i++) addKey(pick(projects), daysAgo(rnd() * 45), { status: rnd() < 0.06 ? 'banned' : rnd() < 0.05 ? 'paused' : 'active', days: pick([7, 30, 30, 30, 90, null]) });

  // Reseller deposits and purchases, written to the ledger in chronological order.
  const events = [];
  for (const r of rUsers) {
    for (let i = 0; i < 9; i++) events.push({ at: daysAgo(rnd() * 29), r, type: 'deposit', cents: pick([2500, 5000, 5000, 10000, 15000]) });
    for (let i = 0; i < 14; i++) events.push({ at: daysAgo(rnd() * 28), r, type: 'purchase' });
  }
  events.sort((a, b) => a.at - b.at);
  const bal = new Map(rUsers.map((r) => [r.rid, 0]));
  for (const e of events) {
    if (e.type === 'deposit') {
      const pub = c.publicId('pay');
      const pay = insert("INSERT INTO payments (public_id, reseller_id, provider, provider_payment_id, amount_cents, pay_currency, pay_amount, status, credited, created_by, confirmed_at, created_at, updated_at) VALUES (?,?,'mock',?,?,?,?,'confirmed',1,?,?,?,?)",
        pub, e.r.rid, `mock_${crypto.randomBytes(6).toString('hex')}`, e.cents, pick(['btc', 'ltc', 'usdttrc20']), (e.cents / 100).toFixed(2), e.r.uid, e.at, e.at, e.at);
      bal.set(e.r.rid, bal.get(e.r.rid) + e.cents);
      run("INSERT INTO financial_transactions (public_id, reseller_id, type, amount_cents, balance_after_cents, payment_id, description, created_at) VALUES (?,?,'deposit',?,?,?,?,?)", c.publicId('tx'), e.r.rid, e.cents, bal.get(e.r.rid), pay, `Crypto deposit ${pub}`, e.at);
      run('UPDATE reseller_balances SET balance_cents = ?, total_deposited_cents = total_deposited_cents + ? WHERE reseller_id = ?', bal.get(e.r.rid), e.cents, e.r.rid);
    } else {
      const p = pick(projects.slice(0, 2));
      const idx = pick([0, 1, 1, 1, 2]);
      const [name, days, price] = [['7 days', 7, 300], ['30 days', 30, 900], ['Lifetime', null, 4900]][idx];
      const qty = idx === 2 ? 1 : 1 + Math.floor(rnd() * 5);
      const total = qty * price;
      if (bal.get(e.r.rid) < total) continue;
      bal.set(e.r.rid, bal.get(e.r.rid) - total);
      const batch = insert('INSERT INTO key_batches (project_id, reseller_id, package_id, package_name, quantity, unit_price_cents, total_cents, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)', p.pid, e.r.rid, p.pkgs[idx], name, qty, price, total, e.r.uid, e.at);
      run("INSERT INTO financial_transactions (public_id, reseller_id, type, amount_cents, balance_after_cents, batch_id, description, actor_user_id, created_at) VALUES (?,?,'purchase',?,?,?,?,?,?)", c.publicId('tx'), e.r.rid, -total, bal.get(e.r.rid), batch, `${qty} × ${name} (${p.name})`, e.r.uid, e.at);
      run('UPDATE reseller_balances SET balance_cents = ?, total_spent_cents = total_spent_cents + ? WHERE reseller_id = ?', bal.get(e.r.rid), total, e.r.rid);
      for (let i = 0; i < qty; i++) addKey(p, e.at, { reseller: e.r, batch, days });
    }
  }
  run("INSERT INTO payments (public_id, reseller_id, provider, provider_payment_id, amount_cents, pay_currency, pay_amount, pay_address, status, created_by, expires_at, created_at, updated_at) VALUES (?,?,'mock','mock_pending',5000,'btc','50.00','TEST-BTC-demo-address','pending',?,?,?,?)", c.publicId('pay'), rUsers[1].rid, rUsers[1].uid, now + 3600_000, now - 600_000, now);

  // End users + authentication traffic.
  const names = ['kestrel', 'nova', 'orbit', 'tundra', 'ember', 'quartz', 'zephyr', 'lumen', 'atlas', 'rook', 'sable', 'vireo', 'onyx', 'pilot', 'cobalt', 'drift', 'echo', 'fable'];
  names.forEach((n, i) => { const k = keyIds[i * 3]; insert('INSERT INTO app_users (project_id, username, password_hash, key_id, last_login_at, created_at) VALUES (?,?,?,?,?,?)', k.pid, `${n}${10 + i}`, endUserHash, k.id, daysAgo(rnd() * 5), daysAgo(rnd() * 28)); });
  for (let d = 0; d < 30; d++) {
    const n = Math.floor(18 + rnd() * 50 + (d < 7 ? 25 : 0));
    for (let i = 0; i < n; i++) {
      const k = pick(keyIds);
      const ok = rnd() > 0.13;
      const ip = `203.0.113.${Math.floor(rnd() * 200)}`;
      run('INSERT INTO auth_events (project_id, application_id, key_id, type, success, code, client_version, ip_enc, ip_hash, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
        k.pid, k.aid, k.id, pick(['init', 'license', 'check', 'check', 'login']), ok, ok ? 'OK' : pick(['KEY_EXPIRED', 'HWID_MISMATCH', 'KEY_INVALID', 'CREDENTIALS_INVALID']), '1.0.0', c.seal(ip), c.hmac(`ip:${ip}`), daysAgo(d));
    }
  }
  for (const k of keyIds.slice(0, 40)) {
    const hw = `DEMO-${crypto.randomBytes(8).toString('hex')}`;
    run('INSERT INTO device_bindings (key_id, project_id, hwid_hash, hwid_enc, first_seen_at, last_seen_at) VALUES (?,?,?,?,?,?)', k.id, k.pid, c.hmac(`hwid:${k.pid}:${hw}`), c.seal(hw), k.at, now - rnd() * 3 * DAY);
  }

  // A few requests, security events and notifications.
  const reqKey = keyIds[5];
  const hint = get('SELECT key_hint FROM license_keys WHERE id = ?', reqKey.id).key_hint;
  run("INSERT INTO requests (public_id, requester_id, project_id, key_id, key_hint, action, params, reason, route_type, created_at) VALUES (?,?,?,?,?,'reset_hwid','{}','Customer replaced their motherboard','owner',?)", c.publicId('req'), staffOwner, reqKey.pid, reqKey.id, hint, now - 7200_000);
  run("INSERT INTO requests (public_id, requester_id, project_id, key_id, key_hint, action, params, reason, route_type, created_at) VALUES (?,?,?,?,?,'extend_key','{\"days\":14}','Compensation for last week''s outage','owner',?)", c.publicId('req'), staffOwner, reqKey.pid, keyIds[9].id, get('SELECT key_hint FROM license_keys WHERE id = ?', keyIds[9].id).key_hint, now - 3 * 3600_000);
  const sec = [['auth.repeated_failures', 'critical', '15 failed authentication requests in 10 minutes from one address. The address is temporarily blocked.'], ['auth.integrity_mismatch', 'warning', 'A Vertex Tools client reported an unrecognised integrity hash (version 1.0.0). The binary may have been modified.'], ['auth.hwid_mismatch', 'warning', 'A key was presented from several devices it is not bound to (possible key sharing).'], ['login.suspicious', 'warning', 'northwind (reseller) signed in from a network not seen before for this account.'], ['auth.replay', 'warning', 'A request nonce was reused — a captured request is being replayed.'], ['auth.version_unsupported', 'info', 'A client reported version "0.9.1", which is not on the allowed list for Aurora Launcher.']];
  sec.forEach(([type, severity, summary], i) => securityEvent({ type, severity, summary, projectId: projects[i % 3].pid, ip: `198.51.100.${20 + i}` }));
  for (let d = 2; d < 30; d += 1 + Math.floor(rnd() * 3)) run("INSERT INTO security_events (type, severity, summary, project_id, created_at) VALUES ('auth.repeated_failures','warning','Repeated failed validation',?,?)", pick(projects).pid, daysAgo(d));
  emit({ userId: owner, name: 'demo_owner', role: 'owner' }, { type: 'user.reseller_added', category: 'users', title: 'New reseller added: pixelshop', resellerId: rUsers[1].rid, targetType: 'user', targetId: rUsers[1].uid });
  emit(SYSTEM, { type: 'payment.confirmed', category: 'payments', severity: 'success', title: 'Deposit confirmed: $50.00', body: 'Northwind Keys · BTC', resellerId: rUsers[0].rid });
  emit({ userId: staffOwner, name: 'mia_support', role: 'staff' }, { type: 'request.submitted', category: 'requests', title: 'HWID reset requested by mia_support', body: 'Customer replaced their motherboard', ownerOnly: true });
});

fs.writeFileSync(path.join(root, 'data', 'demo-credentials.txt'),
  `Demo database (data/demo.db) — sample data only, safe to delete.\nStart: npm run demo  ->  http://localhost:3100\n\nAll demo accounts share this generated password: ${password}\n  owner            owner@demo.test   (needs a 2FA code: run  npm run demo:code)\n  reseller         northwind@demo.test\n  reseller         pixelshop@demo.test\n  owner staff      mia@demo.test\n  reseller staff   leo@demo.test\n\nDemo owner two-factor key (add it to an authenticator app, or run  npm run demo:code ): ${ownerTotp}\n`, { mode: 0o600 });
console.log('Demo database created: data/demo.db');
console.log('Sign-in details were written to data/demo-credentials.txt');
