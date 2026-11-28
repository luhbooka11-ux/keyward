import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, Client, bootstrapOwner, invite, PASSWORD, db, devOutbox, ratelimit, cryptoLib } from './helpers.js';

const srv = await startServer();
test.after(() => srv.close());
let owner;

test('setup requires the setup token and only works once', async () => {
  const c = new Client(srv.base);
  const bad = await c.post('/api/auth/setup', { setupToken: 'wrong', email: 'x@test.dev', username: 'xuser', password: PASSWORD });
  assert.equal(bad.status, 403);
  owner = await bootstrapOwner(srv.base);
  const again = await c.post('/api/auth/setup', { setupToken: 'test-setup-token', email: 'y@test.dev', username: 'yuser', password: PASSWORD });
  assert.equal(again.status, 403);
  assert.equal(again.body.error.code, 'SETUP_DONE');
});

test('passwords are stored as Argon2id hashes', () => {
  const row = db.get("SELECT password_hash FROM users WHERE username = 'owner'");
  assert.match(row.password_hash, /^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$/);
  assert.ok(!row.password_hash.includes(PASSWORD));
});

test('session cookie is HttpOnly + SameSite=Strict and security headers are set', async () => {
  const c = new Client(srv.base);
  const res = await fetch(`${srv.base}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-requested-with': 'dashboard' }, body: JSON.stringify({ email: 'owner@test.dev', password: PASSWORD }) });
  const cookie = res.headers.getSetCookie().join(';');
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Strict/);
  const page = await fetch(`${srv.base}/`);
  assert.match(page.headers.get('content-security-policy'), /default-src 'self'/);
  assert.match(page.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(page.headers.get('x-powered-by'), null);
  void c;
});

test('unauthenticated API access is rejected', async () => {
  const c = new Client(srv.base);
  for (const p of ['/api/keys', '/api/projects', '/api/users', '/api/security/audit', '/api/notifications', '/api/overview']) {
    assert.equal((await c.get(p)).status, 401, p);
  }
});

test('CSRF: state-changing requests need the session token and a same-site origin', async () => {
  const noToken = await owner.request('POST', '/api/projects', { name: 'Nope' }, { 'x-csrf-token': '' });
  assert.equal(noToken.status, 403);
  assert.equal(noToken.body.error.code, 'CSRF');
  const crossSite = await owner.request('POST', '/api/projects', { name: 'Nope' }, { origin: 'https://evil.example' });
  assert.equal(crossSite.status, 403);
  assert.equal(crossSite.body.error.code, 'BAD_ORIGIN');
  const anon = await fetch(`${srv.base}/api/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.equal(anon.status, 403);
});

test('SQL injection attempts are treated as plain data', async () => {
  const c = new Client(srv.base);
  const r = await c.login("' OR '1'='1' --", "' OR '1'='1");
  assert.equal(r.status, 401);
  const q = await owner.get(`/api/keys?q=${encodeURIComponent("'; DROP TABLE license_keys; --")}`);
  assert.equal(q.status, 200);
  assert.ok(db.get("SELECT name FROM sqlite_master WHERE name = 'license_keys'"));
});

test('brute force: account locks and a security event is raised', async () => {
  const victim = await invite(srv.base, owner, { role: 'staff', username: 'victim' });
  void victim;
  ratelimit.resetAll();
  const c = new Client(srv.base);
  for (let i = 0; i < 8; i++) assert.equal((await c.login('victim@test.dev', 'wrong-password')).status, 401);
  ratelimit.resetAll();
  const locked = await c.login('victim@test.dev', PASSWORD);
  assert.equal(locked.status, 401);
  assert.match(locked.body.error.message, /locked/i);
  assert.ok(db.get("SELECT 1 AS x FROM security_events WHERE type = 'login.bruteforce'"));
  db.run("UPDATE users SET locked_until = NULL WHERE username = 'victim'");
});

test('login rate limit returns 429', async () => {
  ratelimit.resetAll();
  const c = new Client(srv.base);
  let last;
  for (let i = 0; i < 11; i++) last = await c.login('nobody@test.dev', 'x');
  assert.equal(last.status, 429);
  assert.ok(last.headers.get('retry-after'));
  ratelimit.resetAll();
});

test('two-factor: enrol, required at login, recovery codes work once, disable needs sudo', async () => {
  const u = await invite(srv.base, owner, { role: 'staff', username: 'mfa' });
  const setup = await u.post('/api/account/2fa/setup');
  assert.equal(setup.status, 200);
  assert.match(setup.body.qr, /^data:image\/png/);
  const step = Math.floor(Date.now() / 30000);
  const bad = await u.post('/api/account/2fa/enable', { code: '000000' });
  assert.equal(bad.status, 400);
  const en = await u.post('/api/account/2fa/enable', { code: cryptoLib.totpCode(setup.body.secret, step) });
  assert.equal(en.status, 200);
  assert.equal(en.body.recoveryCodes.length, 10);
  // secret is encrypted at rest
  assert.match(db.get("SELECT totp_secret_enc FROM users WHERE username = 'mfa'").totp_secret_enc, /^v1\./);

  const c = new Client(srv.base);
  const l = await c.login('mfa@test.dev');
  assert.equal(l.body.mfaRequired, true);
  assert.equal((await c.get('/api/keys')).status, 401, 'pending 2FA session has no access');
  const wrong = await c.post('/api/auth/login/2fa', { code: '123456' });
  assert.equal(wrong.status, 401);
  const ok = await c.post('/api/auth/login/2fa', { code: en.body.recoveryCodes[0] });
  assert.equal(ok.status, 200);
  assert.equal((await c.get('/api/keys')).status, 200);

  const c2 = new Client(srv.base);
  await c2.login('mfa@test.dev');
  assert.equal((await c2.post('/api/auth/login/2fa', { code: en.body.recoveryCodes[0] })).status, 401, 'recovery code is single use');

  const noSudo = await c.post('/api/account/2fa/disable');
  assert.equal(noSudo.body.error.code, 'SUDO_REQUIRED');
  ratelimit.resetAll();
});

test('sessions: list, revoke others, logout invalidates the cookie', async () => {
  const a = new Client(srv.base);
  await a.login('owner@test.dev');
  const list = await owner.get('/api/account/sessions');
  assert.ok(list.body.sessions.length >= 2);
  assert.equal(list.body.sessions.filter((s) => s.current).length, 1);
  await owner.post('/api/account/sessions/revoke-others');
  assert.equal((await a.get('/api/projects')).status, 401);
  const b = new Client(srv.base);
  await b.login('owner@test.dev');
  const cookie = b.cookie;
  await b.post('/api/auth/logout');
  b.cookie = cookie;
  assert.equal((await b.get('/api/projects')).status, 401);
});

test('password reset: generic response, single-use token, revokes sessions', async () => {
  const u = await invite(srv.base, owner, { role: 'staff', username: 'resetme' });
  const c = new Client(srv.base);
  assert.equal((await c.post('/api/auth/forgot', { email: 'missing@test.dev' })).status, 200);
  devOutbox.length = 0;
  assert.equal((await c.post('/api/auth/forgot', { email: 'resetme@test.dev' })).status, 200);
  const token = /#\/reset\/([\w-]+)/.exec(devOutbox.at(-1).text)[1];
  const done = await c.post('/api/auth/reset', { token, password: 'a brand new password 9' });
  assert.equal(done.status, 200);
  assert.equal((await c.post('/api/auth/reset', { token, password: 'another password 123' })).status, 400);
  assert.equal((await u.get('/api/keys')).status, 401, 'old sessions revoked');
  assert.equal((await c.login('resetme@test.dev', 'a brand new password 9')).status, 200);
});

test('privilege escalation: only owners create owners, and it needs re-authentication', async () => {
  const reseller = await invite(srv.base, owner, { role: 'reseller', username: 'esc_reseller' });
  const staff = await invite(srv.base, owner, { role: 'staff', username: 'esc_staff' });
  assert.equal((await reseller.post('/api/users', { email: 'o2@test.dev', username: 'owner2', role: 'owner' })).status, 403);
  assert.equal((await reseller.post('/api/users', { email: 'r2@test.dev', username: 'resel2', role: 'reseller' })).status, 403);
  assert.equal((await staff.post('/api/users', { email: 's2@test.dev', username: 'staff2', role: 'staff' })).status, 403);
  const noSudo = await owner.post('/api/users', { email: 'o2@test.dev', username: 'owner2', role: 'owner' });
  assert.equal(noSudo.body.error.code, 'SUDO_REQUIRED');
  await owner.sudo();
  assert.equal((await owner.post('/api/users', { email: 'o2@test.dev', username: 'owner2', role: 'owner' })).status, 201);
  // the last active owner cannot be removed or suspended; nobody removes themselves
  const me = (await owner.get('/api/auth/state')).body.user.id;
  assert.equal((await owner.del(`/api/users/${me}`)).status, 400);
  // staff cannot grant themselves permissions
  assert.equal((await staff.patch(`/api/users/${staff.userId}`, { permissions: ['keys.ban'] })).status, 403);
  // reseller cannot manage accounts outside their tenant
  assert.equal((await reseller.patch(`/api/users/${staff.userId}`, { status: 'suspended' })).status, 404);
  assert.equal((await reseller.del(`/api/users/${staff.userId}`)).status, 404);
});

test('suspended accounts lose access immediately', async () => {
  const s = await invite(srv.base, owner, { role: 'staff', username: 'gone' });
  assert.equal((await s.get('/api/keys')).status, 200);
  await owner.patch(`/api/users/${s.userId}`, { status: 'suspended' });
  assert.equal((await s.get('/api/keys')).status, 401);
  assert.equal((await new Client(srv.base).login('gone@test.dev')).status, 401);
});
