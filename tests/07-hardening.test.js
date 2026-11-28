// CORS allowlist + preflight, Redis rate limiting (atomic Lua, fail-open),
// JWT keyring with kid rotation, Argon2id cost.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { promisify } from 'node:util';

process.env.CORS_ALLOWED_ORIGINS = 'https://app.partner.test, https://*.tenant.test/';
const { startServer, Client, bootstrapOwner, createProject, db, ratelimit, config, cryptoLib, PASSWORD } = await import('./helpers.js');
const jwt = await import('../server/lib/jwt.js');
const { originAllowed } = await import('../server/middleware/cors.js');

const srv = await startServer();
test.after(() => srv.close());
test.beforeEach(() => { ratelimit.resetAll(); ratelimit.setRateLimitClient(null); });

const owner = await bootstrapOwner(srv.base);
const project = await createProject(owner, 'Alpha');
const GOOD = 'https://app.partner.test';
const BAD = 'https://evil.example';
const root = path.resolve(import.meta.dirname, '..');
/** Run a snippet in a fresh Node process with a clean environment (to observe real defaults / startup checks). */
function child(code, env = {}) {
  const base = { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, TEMP: process.env.TEMP, ENV_FILE: 'does-not-exist.env', DATABASE_PATH: ':memory:', DATA_ENCRYPTION_KEY: process.env.DATA_ENCRYPTION_KEY, HMAC_PEPPER: process.env.HMAC_PEPPER };
  const merged = Object.fromEntries(Object.entries({ ...base, ...env }).filter(([, v]) => v !== null && v !== undefined)); // null removes a variable
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { cwd: root, env: merged, encoding: 'utf8' });
  return { out: r.stdout.trim(), err: r.stderr, status: r.status };
}

// ───────────────────────── CORS ─────────────────────────
test('CORS: preflight is answered before routing, only for allowlisted origins', async () => {
  const preflight = (origin, url = '/api/keys', method = 'POST', headers = 'content-type, x-csrf-token') =>
    fetch(srv.base + url, { method: 'OPTIONS', headers: { origin, 'access-control-request-method': method, 'access-control-request-headers': headers } });
  for (const url of ['/api/keys', '/api/security/owner-logins', '/api/v1/client/init', '/api/does/not/exist', '/']) {
    const ok = await preflight(GOOD, url);
    assert.equal(ok.status, 204, `${url}: preflight never reaches auth, routing or rate limiting`);
    assert.equal(ok.headers.get('access-control-allow-origin'), GOOD);
    assert.match(ok.headers.get('access-control-allow-methods'), /POST/);
    assert.equal(ok.headers.get('access-control-allow-headers'), 'content-type, x-csrf-token');
    assert.equal(ok.headers.get('access-control-max-age'), '600');
    assert.match(ok.headers.get('vary'), /Origin/);
  }
  // only known request headers are granted
  assert.equal((await preflight(GOOD, '/api/keys', 'POST', 'content-type, x-evil-header')).headers.get('access-control-allow-headers'), 'content-type');
  const denied = await preflight(BAD);
  assert.equal(denied.status, 403);
  assert.equal(denied.headers.get('access-control-allow-origin'), null);
  assert.equal(denied.headers.get('access-control-allow-methods'), null);
  assert.equal((await denied.json()).error.code, 'CORS_ORIGIN_DENIED');
});

test('CORS: headers are stamped on every response for allowed origins and never for others', async () => {
  const init = { app_id: project.application.appId, version: '1.0.0', timestamp: Math.floor(Date.now() / 1000), nonce: crypto.randomBytes(16).toString('hex') };
  const cases = [
    ['GET', '/api/keys', 401], ['GET', '/api/nope', 404], ['GET', '/', 200], ['GET', '/healthz', 200], ['GET', '/api/v1/meta', 200],
    ['POST', '/api/v1/client/init', 200, init], ['POST', '/api/v1/client/bogus', 400, {}], ['POST', '/api/auth/login', 403, {}],
  ];
  for (const [method, url, status, body] of cases) {
    const send = (origin) => fetch(srv.base + url, { method, headers: { origin, 'content-type': 'application/json' }, body: body ? JSON.stringify({ ...body, nonce: crypto.randomBytes(16).toString('hex') }) : undefined });
    const good = await send(GOOD);
    assert.equal(good.status, status, `${method} ${url}`);
    assert.equal(good.headers.get('access-control-allow-origin'), GOOD, `${method} ${url} (${status}) is stamped`);
    assert.match(good.headers.get('access-control-expose-headers'), /X-Signature/);
    assert.match(good.headers.get('vary'), /Origin/);
    assert.equal(good.headers.get('access-control-allow-credentials'), null, 'credentials are never allowed cross-origin');
    const bad = await send(BAD);
    assert.equal(bad.headers.get('access-control-allow-origin'), null, `${method} ${url}: unknown origin gets nothing`);
    assert.match(bad.headers.get('vary'), /Origin/, 'still cache-safe');
  }
  // same-origin requests (no Origin header) are unaffected
  assert.equal((await fetch(`${srv.base}/healthz`)).headers.get('access-control-allow-origin'), null);
});

test('CORS: allowlist comes from the environment; wildcards are one level; "*" and "null" are refused', () => {
  assert.deepEqual(config.corsOrigins, ['https://app.partner.test', 'https://*.tenant.test']);
  for (const o of ['https://app.partner.test', 'HTTPS://APP.PARTNER.TEST', 'https://acme.tenant.test', 'https://a-1.tenant.test']) assert.equal(originAllowed(o), true, o);
  for (const o of ['http://app.partner.test', 'https://app.partner.test:8443', 'https://partner.test', 'https://tenant.test', 'https://a.b.tenant.test', 'https://eviltenant.test',
    'https://acme.tenant.test.evil.com', 'https://evil.com/.tenant.test', 'null', '', undefined, 'https://app.partner.test.evil.com']) assert.equal(originAllowed(o), false, String(o));
  const load = "await import('./server/config.js'); console.log('loaded')";
  assert.match(child(load, { CORS_ALLOWED_ORIGINS: '*' }).err, /"\*" and "null" are not accepted/);
  assert.match(child(load, { CORS_ALLOWED_ORIGINS: 'null' }).err, /not accepted/);
  assert.match(child(load, { CORS_ALLOWED_ORIGINS: 'app.partner.test' }).err, /not a valid origin/);
  assert.equal(child(load, { CORS_ALLOWED_ORIGINS: 'https://ok.example' }).out, 'loaded');
});

// ───────────────────────── Redis rate limiting ─────────────────────────
/** In-process stand-in for a Redis client that runs the limiter script's semantics. */
function fakeRedis() {
  const store = new Map();
  const f = {
    isReady: true, mode: 'ok', store, evalShaCalls: 0, evalCalls: 0, lastScript: null,
    run({ keys, arguments: args }) {
      const now = Date.now();
      const ttl = Number(args[0]);
      let e = store.get(keys[0]);
      if (!e || e.exp <= now) e = { n: 0, exp: 0 };
      e.n += 1; // INCR
      if (e.n === 1) e.exp = now + ttl; // PEXPIRE on first hit — same atomic step
      store.set(keys[0], e);
      return [e.n, e.exp - now];
    },
    async evalSha(sha, opts) {
      f.evalShaCalls++;
      if (f.mode === 'down') throw new Error('connect ECONNREFUSED 127.0.0.1:6379');
      if (f.mode === 'hang') return new Promise(() => {});
      if (f.mode === 'noscript') throw new Error('NOSCRIPT No matching script. Please use EVAL.');
      assert.equal(sha, crypto.createHash('sha1').update(ratelimit.LUA_INCR_EXPIRE).digest('hex'));
      return f.run(opts);
    },
    async eval(script, opts) { f.evalCalls++; f.lastScript = script; f.mode = 'ok'; return f.run(opts); },
    async get(key) { if (f.mode !== 'ok') throw new Error('down'); const e = store.get(key); return e && e.exp > Date.now() ? String(e.n) : null; },
  };
  return f;
}
const badLogin = () => new Client(srv.base).login('nobody@test.dev', 'wrong-password');

test('Redis limiter: one Lua script does INCR + EXPIRE atomically', async () => {
  const lua = ratelimit.LUA_INCR_EXPIRE;
  assert.match(lua, /redis\.call\('INCR', KEYS\[1\]\)/);
  assert.match(lua, /redis\.call\('PEXPIRE', KEYS\[1\], ARGV\[1\]\)/);
  assert.ok(lua.indexOf('INCR') < lua.indexOf('PEXPIRE'), 'expiry is set in the same script, right after the increment');
  const r = fakeRedis();
  ratelimit.setRateLimitClient(r);
  assert.deepEqual(ratelimit.rateLimitBackend(), { backend: 'redis', healthy: true, fallback: null, lastError: null });
  for (let i = 0; i < 10; i++) assert.equal((await badLogin()).status, 401, `attempt ${i + 1} allowed`);
  const blocked = await badLogin();
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get('retry-after')) > 0 && Number(blocked.headers.get('retry-after')) <= 900);
  const [key, entry] = [...r.store].find(([k]) => k.startsWith('kw:rl:login:'));
  assert.equal(entry.n, 11);
  assert.ok(entry.exp > Date.now(), `${key} has a TTL`);
  assert.ok([...r.store.values()].every((e) => e.exp > 0), 'no counter is ever left without an expiry');
  // concurrent increments are never lost
  const counts = await Promise.all(Array.from({ length: 50 }, () => ratelimit.bump('burst', 60_000)));
  assert.deepEqual([...counts].sort((a, b) => a - b), Array.from({ length: 50 }, (_, i) => i + 1));
  assert.equal(await ratelimit.peek('burst', 60_000), 50);
});

test('Redis limiter: recovers from a flushed script cache (NOSCRIPT)', async () => {
  const r = fakeRedis();
  r.mode = 'noscript';
  ratelimit.setRateLimitClient(r);
  assert.equal(await ratelimit.bump('k', 1000), 1);
  assert.equal(r.evalCalls, 1);
  assert.equal(r.lastScript, ratelimit.LUA_INCR_EXPIRE);
  assert.equal(await ratelimit.bump('k', 1000), 2);
  assert.equal(r.evalCalls, 1, 'back on EVALSHA afterwards');
});

test('Redis limiter: fails open when Redis is down — the service keeps answering and still limits locally', async () => {
  const r = fakeRedis();
  r.mode = 'down';
  ratelimit.setRateLimitClient(r);
  const first = await badLogin();
  assert.equal(first.status, 401, 'request handled normally, not 500 / 503');
  const state = ratelimit.rateLimitBackend();
  assert.equal(state.healthy, false);
  assert.equal(state.fallback, 'memory');
  assert.match(state.lastError, /ECONNREFUSED/);
  assert.equal((await owner.get('/api/projects')).status, 200, 'the dashboard API keeps working');
  // better than plain fail-open: the in-memory limiter still caps abuse
  for (let i = 0; i < 9; i++) assert.equal((await badLogin()).status, 401);
  assert.equal((await badLogin()).status, 429);
  // disconnected client (isReady false) is treated the same way
  ratelimit.resetAll();
  r.isReady = false;
  assert.equal((await badLogin()).status, 401);
  // Redis comes back: shared limiting resumes on its own
  r.isReady = true;
  r.mode = 'ok';
  assert.equal((await badLogin()).status, 401);
  assert.equal(ratelimit.rateLimitBackend().healthy, true);
});

test('Redis limiter: a hanging Redis cannot stall requests', async () => {
  const r = fakeRedis();
  r.mode = 'hang';
  ratelimit.setRateLimitClient(r);
  const t = Date.now();
  assert.equal((await badLogin()).status, 401);
  assert.ok(Date.now() - t < 1500, `answered in ${Date.now() - t}ms despite Redis never replying`);
  assert.equal(ratelimit.rateLimitBackend().healthy, false);
});

// ───────────────────────── JWT keyring ─────────────────────────
const decode = (part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
const forge = (header, payload, secret) => {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = secret ? crypto.createHmac('sha256', secret).update(`${h}.${p}`).digest('base64url') : '';
  return `${h}.${p}.${sig}`;
};

test('JWT: the session cookie is an HS256 JWT with a kid header, and is still revocable server-side', async () => {
  const [h, p] = owner.jar.sid.split('.');
  const header = decode(h);
  const payload = decode(p);
  assert.deepEqual(header, { alg: 'HS256', typ: 'JWT', kid: config.jwtKeys[0].kid });
  assert.equal(payload.iss, 'keyward');
  assert.equal(payload.aud, 'dashboard-session');
  assert.ok(payload.exp > Date.now() / 1000 && payload.sid && payload.sub && payload.jti);
  assert.ok(!JSON.stringify(payload).includes('owner@test.dev'), 'no personal data in the token');
  assert.ok(!db.get('SELECT 1 AS x FROM sessions WHERE token_hash = ?', payload.sid), 'the database stores only a hash of the session id');
  const use = async (cookie) => { const c = new Client(srv.base); c.jar = { ...owner.jar, sid: cookie }; return (await c.get('/api/projects')).status; };
  assert.equal(await use(owner.jar.sid), 200);
  // tampering, algorithm tricks and unknown keys are all rejected
  const key = config.jwtKeys[0];
  assert.equal(await use(forge(header, { ...payload, sub: '999' }, null) + owner.jar.sid.split('.')[2]), 401, 'payload changed, old signature');
  assert.equal(await use(forge({ alg: 'none', typ: 'JWT', kid: key.kid }, payload, null)), 401, 'alg none');
  assert.equal(await use(forge({ alg: 'HS512', typ: 'JWT', kid: key.kid }, payload, key.secret)), 401, 'algorithm is pinned');
  assert.equal(await use(forge(header, payload, crypto.randomBytes(32))), 401, 'signed with an unknown secret');
  assert.equal(await use(forge(header, { ...payload, exp: Math.floor(Date.now() / 1000) - 3600 }, key.secret)), 401, 'expired');
  assert.equal(await use(forge(header, { ...payload, aud: 'something-else' }, key.secret)), 401, 'wrong audience');
  assert.equal(await use(forge(header, { ...payload, sid: 'made-up-session-id' }, key.secret)), 401, 'valid signature but no such session');
  assert.equal(await use(forge(header, payload, key.secret)), 200, 'a correctly signed token for a live session works');
  // revocation beats a perfectly valid signature
  const victim = new Client(srv.base);
  await victim.login('owner@test.dev');
  const stolen = victim.jar.sid;
  await victim.post('/api/auth/logout');
  assert.equal(await use(stolen), 401);
});

test('JWT: keys rotate without killing active sessions; retired keys stop working', async () => {
  const original = [...config.jwtKeys];
  const oldCookie = owner.jar.sid;
  const oldKid = decode(oldCookie.split('.')[0]).kid;
  try {
    // rotate: a new key becomes the signer, the old one stays in the ring
    config.jwtKeys.unshift({ kid: 'k-new', secret: crypto.randomBytes(32) });
    const res = await owner.get('/api/projects');
    assert.equal(res.status, 200, 'session signed by the old key is still valid');
    assert.notEqual(owner.jar.sid, oldCookie, 'and was transparently re-issued');
    assert.equal(decode(owner.jar.sid.split('.')[0]).kid, 'k-new');
    const fresh = new Client(srv.base);
    await fresh.login('owner@test.dev');
    assert.equal(decode(fresh.jar.sid.split('.')[0]).kid, 'k-new', 'new sessions are signed with the new key');
    // a token with no kid at all is checked against every key in the ring
    const payload = decode(oldCookie.split('.')[1]);
    const noKid = new Client(srv.base);
    noKid.jar = { ...owner.jar, sid: forge({ alg: 'HS256', typ: 'JWT' }, payload, original[0].secret) };
    assert.equal((await noKid.get('/api/projects')).status, 200);
    assert.equal(jwt.verifyJwt(oldCookie, { audience: 'dashboard-session' }).rotated, true);
    assert.equal(jwt.verifyJwt(owner.jar.sid, { audience: 'dashboard-session' }).rotated, false);
    // retire the old key: tokens it signed die, re-issued ones live on
    config.jwtKeys.splice(1);
    const stale = new Client(srv.base);
    stale.jar = { ...owner.jar, sid: oldCookie };
    assert.equal((await stale.get('/api/projects')).status, 401, `tokens signed by retired key "${oldKid}" are rejected`);
    assert.equal((await owner.get('/api/projects')).status, 200);
  } finally {
    config.jwtKeys.splice(0, config.jwtKeys.length, ...original, { kid: 'k-new', secret: config.jwtKeys[0].secret });
  }
});

test('JWT: the keyring loads several secrets from the environment and the rotate script manages them', () => {
  const k = (n) => crypto.randomBytes(n).toString('base64url');
  const show = "const { config } = await import('./server/config.js'); console.log(config.jwtKeys.map((x) => x.kid + ':' + x.secret.length).join(','))";
  assert.equal(child(show, { JWT_KEYS: `2026b:${k(32)}, 2026a:${k(48)}` }).out, '2026b:32,2026a:48');
  assert.equal(child(show).out, 'default:32', 'without JWT_KEYS a key is derived, so existing installs keep working');
  assert.match(child(show, { JWT_KEYS: `weak:${k(8)}` }).err, /at least 32 random bytes/);
  assert.match(child(show, { JWT_KEYS: `a:${k(32)},a:${k(32)}` }).err, /twice/);
  assert.match(child(show, { JWT_KEYS: k(32) }).err, /kid:base64url-secret/);

  // rotate script against a throw-away env file
  const file = path.join(os.tmpdir(), `kw-jwt-${crypto.randomBytes(4).toString('hex')}.env`);
  fs.writeFileSync(file, `PORT=3000\nHMAC_PEPPER=${process.env.HMAC_PEPPER}\nDATA_ENCRYPTION_KEY=${process.env.DATA_ENCRYPTION_KEY}\n`);
  const rotate = (...args) => spawnSync(process.execPath, ['scripts/jwt-rotate.js', ...args], { cwd: root, env: { ...process.env, ENV_FILE: file }, encoding: 'utf8' });
  try {
    const first = rotate();
    assert.equal(first.status, 0, first.stderr);
    const kids = () => /^JWT_KEYS=(.*)$/m.exec(fs.readFileSync(file, 'utf8'))[1].split(',').map((e) => e.split(':')[0]);
    assert.equal(kids().length, 2);
    assert.match(kids()[0], /^k\d{8}-[0-9a-f]{4}$/);
    assert.equal(kids()[1], 'default', 'the key that was in use is preserved for verification');
    // the preserved "default" secret is exactly the derived one, so existing cookies stay valid
    const loaded = child(show.replace("x.kid + ':' + x.secret.length", "x.kid + ':' + x.secret.toString('base64url')"), { ENV_FILE: file, HMAC_PEPPER: null, DATA_ENCRYPTION_KEY: null });
    const derived = child(show.replace("x.kid + ':' + x.secret.length", "x.secret.toString('base64url')")).out;
    assert.equal(loaded.out.split(',')[1], `default:${derived}`);
    assert.ok(!first.stdout.includes(derived), 'secrets are never printed');
    rotate();
    assert.equal(kids().length, 3);
    assert.match(rotate('--list').stdout, /Signing key: k\d{8}/);
    assert.equal(rotate('--retire', 'default').status, 0);
    assert.ok(!kids().includes('default'));
    assert.equal(rotate('--retire', 'nope').status, 1);
    assert.match(fs.readFileSync(file, 'utf8'), /^PORT=3000$/m, 'other settings untouched');
  } finally {
    fs.rmSync(file, { force: true });
  }
});

// ───────────────────────── Argon2id ─────────────────────────
test('Argon2id: default cost is 256 MiB, 4 iterations, 4 threads — and production cannot go lower', () => {
  const r = child("const c = await import('./server/lib/crypto.js'); const h = await c.hashPassword('correct horse'); console.log(h.split('$').slice(1, 4).join('$'), await c.verifyPassword('correct horse', h), await c.verifyPassword('wrong', h), c.needsRehash(h))");
  assert.equal(r.out, 'argon2id$v=19$m=262144,t=4,p=4 true false false', r.err);
  const prod = { NODE_ENV: 'production', PAYMENT_PROVIDER: 'nowpayments', BASE_URL: 'https://example.test' };
  const load = "await import('./server/config.js'); console.log('ok')";
  assert.match(child(load, { ...prod, ARGON2_MEMORY_KIB: '65536' }).err, /below the required baseline/);
  assert.match(child(load, { ...prod, ARGON2_PASSES: '2' }).err, /below the required baseline/);
  assert.match(child(load, { ...prod, ARGON2_PARALLELISM: '1' }).err, /below the required baseline/);
  assert.equal(child(load, prod).out, 'ok');
  assert.equal(child(load, { ...prod, ARGON2_MEMORY_KIB: '524288', ARGON2_PASSES: '5' }).out, 'ok', 'raising the cost is allowed');
});

test('Argon2id: hashes made with weaker settings are upgraded at the next successful sign-in', async () => {
  const salt = crypto.randomBytes(16);
  const weak = await promisify(crypto.argon2)('argon2id', { message: Buffer.from(PASSWORD), nonce: salt, memory: 1024, passes: 1, parallelism: 1, tagLength: 32 });
  const legacy = `$argon2id$v=19$m=1024,t=1,p=1$${salt.toString('base64url')}$${weak.toString('base64url')}`;
  assert.equal(cryptoLib.needsRehash(legacy), true);
  const { invite } = await import('./helpers.js');
  await owner.sudo();
  const staff = await invite(srv.base, owner, { role: 'staff', username: 'legacy_user' });
  db.run('UPDATE users SET password_hash = ? WHERE id = ?', legacy, staff.userId);
  assert.equal((await new Client(srv.base).login('legacy_user@test.dev', 'not the password')).status, 401);
  assert.equal(db.get('SELECT password_hash FROM users WHERE id = ?', staff.userId).password_hash, legacy, 'a failed attempt changes nothing');
  assert.equal((await new Client(srv.base).login('legacy_user@test.dev')).status, 200);
  const upgraded = db.get('SELECT password_hash FROM users WHERE id = ?', staff.userId).password_hash;
  assert.notEqual(upgraded, legacy);
  assert.equal(cryptoLib.needsRehash(upgraded), false);
  assert.equal(await cryptoLib.verifyPassword(PASSWORD, upgraded), true);
});

test('Argon2id: hashing is queued so a burst of logins cannot exhaust memory', async () => {
  let peak = 0;
  const watch = setInterval(() => { peak = Math.max(peak, cryptoLib.hashQueueDepth().running); }, 1);
  const hashes = await Promise.all(Array.from({ length: 24 }, (_, i) => { const p = cryptoLib.hashPassword(`pw-${i}`); peak = Math.max(peak, cryptoLib.hashQueueDepth().running); return p; }));
  clearInterval(watch);
  assert.equal(new Set(hashes).size, 24);
  assert.ok(peak >= 1 && peak <= config.argon2.concurrency, `at most ${config.argon2.concurrency} hashes ran at once (saw ${peak})`);
  assert.deepEqual(cryptoLib.hashQueueDepth(), { running: 0, waiting: 0 });
});
