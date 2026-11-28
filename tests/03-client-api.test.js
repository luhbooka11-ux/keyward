import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, bootstrapOwner, createProject, genKeys, db, ratelimit } from './helpers.js';
import { KeywardClient, KeywardError } from '../sdk/node/keyward.js';

const srv = await startServer();
test.after(() => srv.close());
test.beforeEach(() => ratelimit.resetAll());

const owner = await bootstrapOwner(srv.base);
const alpha = await createProject(owner, 'Alpha');
const beta = await createProject(owner, 'Beta');
const sdk = (p = alpha, extra = {}) => new KeywardClient({ baseUrl: srv.base, appId: p.application.appId, publicKey: p.credential.publicKey, version: '1.0.0', ...extra });
const code = async (promise) => { try { await promise; return 'OK'; } catch (e) { if (!(e instanceof KeywardError)) throw e; return e.code; } };
const raw = (op, body) => fetch(`${srv.base}/api/v1/client/${op}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
const envelope = (extra = {}) => ({ app_id: alpha.application.appId, timestamp: Math.floor(Date.now() / 1000), nonce: crypto.randomBytes(16).toString('hex'), ...extra });

test('works without any dashboard session: init -> license -> check -> logout', async () => {
  const [k] = await genKeys(owner, alpha.id, 1);
  const c = sdk();
  const init = await c.init();
  assert.equal(init.app.name, 'Alpha');
  const r = await c.license(k.key, 'HWID-AAAA-0001');
  assert.equal(r.license.plan, 'default');
  assert.ok(r.license.expires_at > Date.now() / 1000);
  assert.equal((await c.check()).license.plan, 'default');
  await c.logout();
  c.sessionToken = 'x'.repeat(40);
  assert.equal(await code(c.check()), 'SESSION_INVALID');
});

test('responses are signed; a wrong public key or tampered body is rejected by the SDK', async () => {
  const wrong = crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
  const impostor = new KeywardClient({ baseUrl: srv.base, appId: alpha.application.appId, publicKey: wrong, version: '1.0.0' });
  assert.equal(await code(impostor.init()), 'SIGNATURE_INVALID');
  const res = await raw('init', envelope({ version: '1.0.0' }));
  const text = await res.text();
  const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(alpha.credential.publicKey, 'base64')]), format: 'der', type: 'spki' });
  const sig = Buffer.from(res.headers.get('x-signature'), 'base64');
  assert.ok(crypto.verify(null, Buffer.from(text), key, sig));
  assert.ok(!crypto.verify(null, Buffer.from(text.replace('"success":true', '"success":false')), key, sig));
  assert.equal(res.headers.get('x-key-id'), alpha.credential.keyId);
});

test('replay protection: reused nonce and stale timestamps are refused and reported', async () => {
  const body = envelope({ version: '1.0.0' });
  assert.equal((await raw('init', body)).status, 200);
  const again = await raw('init', body);
  assert.equal((await again.json()).code, 'REPLAY_DETECTED');
  const stale = await raw('init', envelope({ version: '1.0.0', timestamp: Math.floor(Date.now() / 1000) - 3600 }));
  assert.equal((await stale.json()).code, 'TIMESTAMP_INVALID');
  assert.ok(db.get("SELECT 1 AS x FROM security_events WHERE type = 'auth.replay'"));
  assert.ok(db.get("SELECT 1 AS x FROM security_events WHERE type = 'auth.timestamp'"));
});

test('client-supplied status, expiry or permissions are ignored', async () => {
  const [k] = await genKeys(owner, alpha.id, 1);
  await owner.post(`/api/keys/${k.id}/action`, { action: 'ban', reason: 'abuse' });
  const c = sdk();
  await c.init();
  const res = await c.call('license', { license_key: k.key, hwid: 'HWID-FORGED-01', status: 'active', expires_at: 9999999999, lifetime: true, role: 'owner', banned: false }).catch((e) => e);
  assert.equal(res.code, 'KEY_BANNED');
});

test('key status is enforced server-side, including mid-session', async () => {
  const [k] = await genKeys(owner, alpha.id, 1);
  const c = sdk();
  await c.init();
  await c.license(k.key, 'HWID-STATUS-01');
  await owner.post(`/api/keys/${k.id}/action`, { action: 'pause' });
  assert.equal(await code(c.check()), 'SESSION_INVALID', 'pausing a key revokes its sessions');
  const c2 = sdk();
  await c2.init();
  assert.equal(await code(c2.license(k.key, 'HWID-STATUS-01')), 'KEY_PAUSED');
  await owner.post(`/api/keys/${k.id}/action`, { action: 'reactivate' });
  await c2.license(k.key, 'HWID-STATUS-01');
  // expire it
  await owner.post(`/api/keys/${k.id}/action`, { action: 'set_expiry', expiresAt: Date.now() + 1500 });
  const c3 = sdk();
  await c3.init();
  await c3.license(k.key, 'HWID-STATUS-01');
  await new Promise((r) => setTimeout(r, 1700));
  assert.ok(['KEY_EXPIRED', 'SESSION_EXPIRED'].includes(await code(c3.check())));
  const c4 = sdk();
  await c4.init();
  assert.equal(await code(c4.license(k.key, 'HWID-STATUS-01')), 'KEY_EXPIRED');
  await owner.post(`/api/keys/${k.id}/action`, { action: 'revoke' });
  const c5 = sdk();
  await c5.init();
  assert.equal(await code(c5.license(k.key, 'HWID-STATUS-01')), 'KEY_REVOKED');
  assert.equal((await owner.post(`/api/keys/${k.id}/action`, { action: 'unban' })).status, 400, 'revocation is permanent');
});

test('HWID binding, mismatch and reset', async () => {
  const [k] = await genKeys(owner, alpha.id, 1);
  const a = sdk();
  await a.init();
  await a.license(k.key, 'DEVICE-ONE-0001');
  const b = sdk();
  await b.init();
  assert.equal(await code(b.license(k.key, 'DEVICE-TWO-0002')), 'HWID_MISMATCH');
  const noHwid = sdk();
  await noHwid.init();
  assert.equal(await code(noHwid.license(k.key)), 'HWID_REQUIRED');
  await owner.post(`/api/keys/${k.id}/action`, { action: 'reset_hwid' });
  assert.equal(await code(a.check()), 'SESSION_INVALID', 'reset revokes existing sessions');
  const c = sdk();
  await c.init();
  await c.license(k.key, 'DEVICE-TWO-0002');
  const detail = (await owner.get(`/api/keys/${k.id}`)).body;
  assert.equal(detail.devices.filter((d) => d.active).length, 1);
  assert.equal(detail.devices.length, 2, 'binding history is kept');
  assert.ok(detail.history.some((h) => h.action === 'hwid_reset'));
  assert.ok(detail.ipHistory.length >= 1);
  // device ids are stored hashed + encrypted, never in plain text
  const row = db.get('SELECT hwid_hash, hwid_enc FROM device_bindings WHERE key_id = ? LIMIT 1', k.id);
  assert.ok(!row.hwid_hash.includes('DEVICE') && row.hwid_enc.startsWith('v1.'));
});

test('first-use keys start their clock on activation', async () => {
  const [k] = await genKeys(owner, alpha.id, 1, { startsOnFirstUse: true, duration: { type: 'days', days: 7 } });
  assert.equal(db.get('SELECT expires_at FROM license_keys WHERE id = ?', k.id).expires_at, null);
  const c = sdk();
  await c.init();
  const r = await c.license(k.key, 'HWID-FIRSTUSE-1');
  assert.ok(Math.abs(r.license.expires_at - (Date.now() / 1000 + 7 * 86400)) < 10);
});

test('accounts: register, login, wrong password, key reuse, ban', async () => {
  const [k, k2] = await genKeys(owner, alpha.id, 2);
  const c = sdk();
  await c.init();
  const reg = await c.register('player_one', 'hunter2-hunter2', k.key, 'HWID-ACCT-0001');
  assert.equal(reg.user.username, 'player_one');
  assert.match(db.get("SELECT password_hash FROM app_users WHERE username = 'player_one'").password_hash, /^\$argon2id\$/);

  const d = sdk(); await d.init();
  assert.equal(await code(d.register('player_two', 'hunter2-hunter2', k.key, 'HWID-ACCT-0002')), 'KEY_IN_USE');
  assert.equal(await code(d.register('player_one', 'hunter2-hunter2', k2.key, 'HWID-ACCT-0002')), 'USERNAME_TAKEN');
  assert.equal(await code(d.login('player_one', 'wrong-password', 'HWID-ACCT-0001')), 'CREDENTIALS_INVALID');
  assert.equal(await code(d.login('no_such_user', 'wrong-password', 'HWID-ACCT-0001')), 'CREDENTIALS_INVALID', 'no username enumeration');
  await d.login('player_one', 'hunter2-hunter2', 'HWID-ACCT-0001');

  await owner.post(`/api/keys/${k.id}/action`, { action: 'ban_account', reason: 'cheating' });
  assert.equal(await code(d.check()), 'SESSION_INVALID');
  const e = sdk(); await e.init();
  assert.equal(await code(e.login('player_one', 'hunter2-hunter2', 'HWID-ACCT-0001')), 'ACCOUNT_BANNED');
  assert.equal((await owner.get(`/api/keys/${k.id}`)).body.key.account.status, 'banned');
});

test('project isolation: a key or session from one project is useless in another', async () => {
  const [k] = await genKeys(owner, alpha.id, 1);
  const b = sdk(beta);
  await b.init();
  assert.equal(await code(b.license(k.key, 'HWID-ISOLATE-1')), 'KEY_INVALID');
  const a = sdk();
  await a.init();
  await a.license(k.key, 'HWID-ISOLATE-1');
  b.sessionToken = a.sessionToken; // session token replayed against another application
  assert.equal(await code(b.check()), 'SESSION_INVALID');
});

test('out-of-order calls are refused and flagged', async () => {
  const c = sdk();
  await c.init();
  assert.equal(await code(c.check()), 'SEQUENCE_INVALID');
  assert.ok(db.get("SELECT 1 AS x FROM security_events WHERE type = 'auth.sequence'"));
});

test('version policy and integrity reporting', async () => {
  await owner.patch(`/api/projects/${beta.id}`, { versionPolicy: { enforce: true, allowedVersions: ['2.0.0'], latestVersion: '2.0.0', downloadUrl: 'https://example.com/dl', integrityHashes: ['a'.repeat(64)], enforceIntegrity: false } });
  const old = sdk(beta);
  const err = await old.init().catch((e) => e);
  assert.equal(err.code, 'VERSION_UNSUPPORTED');
  assert.equal(err.data.latest_version, '2.0.0');
  // unknown integrity hash: flagged for the owner but (policy = flag only) not blocked
  const modded = sdk(beta, { version: '2.0.0', integrity: 'b'.repeat(64) });
  await modded.init();
  assert.ok(db.get("SELECT 1 AS x FROM security_events WHERE type = 'auth.integrity_mismatch'"));
  await owner.patch(`/api/projects/${beta.id}`, { versionPolicy: { enforceIntegrity: true } });
  assert.equal(await code(sdk(beta, { version: '2.0.0', integrity: 'c'.repeat(64) }).init()), 'INTEGRITY_MISMATCH');
  await sdk(beta, { version: '2.0.0', integrity: 'a'.repeat(64) }).init();
});

test('credential rotation invalidates the old public key; disabled projects stop authenticating', async () => {
  await owner.sudo();
  const stale = sdk();
  const rot = await owner.post(`/api/projects/${alpha.id}/credentials/rotate`, { revokePrevious: true });
  assert.equal(rot.status, 200);
  assert.equal(await code(stale.init()), 'SIGNATURE_INVALID');
  alpha.credential = rot.body.credential;
  await sdk().init();
  await owner.patch(`/api/projects/${alpha.id}`, { status: 'disabled' });
  assert.equal(await code(sdk().init()), 'APP_DISABLED');
  await owner.patch(`/api/projects/${alpha.id}`, { status: 'active' });
  // private key material is encrypted at rest and never returned by the API
  assert.match(db.get('SELECT private_key_enc FROM application_credentials LIMIT 1').private_key_enc, /^v1\./);
  assert.ok(!JSON.stringify((await owner.get(`/api/projects/${alpha.id}/credentials`)).body).includes('PRIVATE'));
});

test('abuse detection: repeated failures block the address and alert owners only', async () => {
  const c = sdk();
  await c.init();
  let last;
  for (let i = 0; i < 16; i++) last = await code(c.license(`AAAAA-BBBBB-CCCCC-${String(i).padStart(5, '0')}`, 'HWID-GUESSER-1'));
  assert.equal(last, 'RATE_LIMITED');
  const ev = db.get("SELECT * FROM security_events WHERE type = 'auth.repeated_failures'");
  assert.ok(ev);
  const note = db.all("SELECT u.role_id FROM notifications n JOIN users u ON u.id = n.user_id WHERE n.event_type = 'security.auth.repeated_failures'");
  assert.ok(note.length >= 1 && note.every((n) => n.role_id === 1));
  assert.equal(await code(sdk().init()), 'RATE_LIMITED', 'address stays blocked for the window');
});

test('unknown application ids are rejected and recorded', async () => {
  const ghost = new KeywardClient({ baseUrl: srv.base, appId: 'app_doesnotexist0000', publicKey: alpha.credential.publicKey, version: '1.0.0' });
  assert.equal(await code(ghost.init()), 'APP_NOT_FOUND');
  assert.ok(db.get("SELECT 1 AS x FROM security_events WHERE type = 'auth.unknown_app'"));
});

test('server API: scoped private keys, project-confined, revocable', async () => {
  await owner.sudo();
  const ro = (await owner.post(`/api/projects/${alpha.id}/api-keys`, { name: 'read only', scopes: ['keys:read'] })).body;
  const rw = (await owner.post(`/api/projects/${alpha.id}/api-keys`, { name: 'backend', scopes: ['keys:read', 'keys:write'] })).body;
  assert.match(rw.secret, /^ska_/);
  assert.ok(!db.all('SELECT key_hash FROM api_credentials').some((r) => r.key_hash.includes(rw.secret.slice(4))), 'only a hash is stored');
  const api = (secret, method, path, body) => fetch(`${srv.base}/api/v1/server${path}`, { method, headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });

  assert.equal((await api('ska_notARealKeyNotARealKeyNotARealKey', 'GET', '/keys')).status, 401);
  assert.equal((await api(ro.secret, 'POST', '/keys', { quantity: 1, days: 30 })).status, 403);
  const made = await (await api(rw.secret, 'POST', '/keys', { quantity: 2, days: 30, plan: 'pro' })).json();
  assert.equal(made.keys.length, 2);
  const looked = await (await api(ro.secret, 'GET', `/keys/lookup?key=${made.keys[0]}`)).json();
  assert.equal(looked.key.plan, 'pro');
  assert.equal((await api(rw.secret, 'POST', '/keys/action', { key: made.keys[0], action: 'ban', reason: 'refund' })).status, 200);
  const c = sdk(); await c.init();
  assert.equal(await code(c.license(made.keys[0], 'HWID-SERVERAPI-1')), 'KEY_BANNED');
  // a key from another project cannot be touched with this credential
  const [bk] = await genKeys(owner, beta.id, 1);
  assert.equal((await api(rw.secret, 'GET', `/keys/lookup?key=${bk.key}`)).status, 404);
  assert.equal((await api(rw.secret, 'POST', '/keys/action', { key: bk.key, action: 'delete' })).status, 404);
  assert.ok(db.get("SELECT 1 AS x FROM audit_logs WHERE actor_role = 'api' AND action = 'key.banned'"), 'API actions are audited');
  await owner.del(`/api/projects/${alpha.id}/api-keys/${rw.id}`);
  assert.equal((await api(rw.secret, 'GET', '/keys')).status, 401);
});

test('retention job strips IP data after the configured period', async () => {
  const { runRetention } = await import('../server/services/backup.js');
  const before = db.get('SELECT COUNT(*) AS n FROM auth_events WHERE ip_hash IS NOT NULL').n;
  assert.ok(before > 0);
  db.run('UPDATE auth_events SET created_at = created_at - ?', 40 * 86400_000);
  const r = runRetention();
  assert.equal(r.authIps, before);
  assert.equal(db.get('SELECT COUNT(*) AS n FROM auth_events WHERE ip_hash IS NOT NULL').n, 0);
});
