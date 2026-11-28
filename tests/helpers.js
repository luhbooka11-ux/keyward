// Test harness: in-memory database, mock payment provider, no network.
import crypto from 'node:crypto';

process.env.NODE_ENV = 'test';
process.env.ENV_FILE = 'does-not-exist.env';
process.env.DATABASE_PATH = ':memory:';
process.env.DATA_ENCRYPTION_KEY = crypto.randomBytes(32).toString('base64url');
process.env.HMAC_PEPPER = crypto.randomBytes(32).toString('base64url');
process.env.SETUP_TOKEN = 'test-setup-token';
process.env.PAYMENT_PROVIDER = 'mock';
process.env.MOCK_PAYMENT_SECRET = crypto.randomBytes(24).toString('base64url');
process.env.SMTP_HOST = '';
// Password hashing at production cost (256 MiB) would make ~500 test logins take minutes.
// The real defaults are asserted in tests/07-hardening.test.js.
process.env.ARGON2_MEMORY_KIB ||= '4096';
process.env.ARGON2_PASSES ||= '1';
process.env.ARGON2_PARALLELISM ||= '1';
process.env.BASE_URL = 'http://localhost';

const { createApp } = await import('../server/app.js');
export const db = await import('../server/db.js');
export const { devOutbox } = await import('../server/lib/mailer.js');
export const ratelimit = await import('../server/lib/ratelimit.js');
export const webhooks = await import('../server/services/webhooks.js');
export const cryptoLib = await import('../server/lib/crypto.js');
export const { config } = await import('../server/config.js');

export const PASSWORD = 'correct horse battery 42';

// Owners must use two-factor authentication. The harness keeps each enrolled
// account's TOTP secret so it can sign in the way a real owner does.
export const totpSecrets = new Map(); // email -> secret
/** A currently valid code. (Codes are single-use per 30s step, so the step counter is rewound for back-to-back test logins.) */
export function totpFor(email) {
  db.run('UPDATE users SET totp_last_step = 0 WHERE email = ?', email);
  return cryptoLib.totpCode(totpSecrets.get(email), Math.floor(Date.now() / 30000));
}

export async function startServer() {
  const server = createApp().listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  return { base: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => server.close(r)) };
}

/** Minimal browser-like client: keeps the session cookie and CSRF token. */
export class Client {
  constructor(base) {
    this.base = base;
    this.jar = {};
    this.csrf = null;
    this.extraHeaders = {}; // e.g. a browser User-Agent or a proxy-supplied client IP
  }
  /** The Cookie header value (settable, so tests can replay an old cookie). */
  get cookie() { return Object.entries(this.jar).map(([k, v]) => `${k}=${v}`).join('; '); }
  set cookie(value) {
    this.jar = {};
    for (const part of String(value || '').split(';')) {
      const i = part.indexOf('=');
      if (i > 0) this.jar[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    }
  }
  async request(method, path, body, headers = {}) {
    const h = { 'x-requested-with': 'dashboard', ...this.extraHeaders, ...headers };
    if (this.cookie) h.cookie = this.cookie;
    if (this.csrf && !('x-csrf-token' in headers)) h['x-csrf-token'] = this.csrf;
    if (body !== undefined) h['content-type'] = 'application/json';
    const res = await fetch(this.base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    // Small cookie jar (session cookie + device cookie).
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i);
      if (pair.slice(i + 1)) this.jar[name] = pair.slice(i + 1);
      else delete this.jar[name];
    }
    const text = await res.text();
    let data;
    try { data = JSON.parse(text); } catch { data = text; }
    if (data && data.csrf) this.csrf = data.csrf;
    return { status: res.status, body: data, headers: res.headers };
  }
  get(p) { return this.request('GET', p); }
  post(p, b = {}) { return this.request('POST', p, b); }
  put(p, b = {}) { return this.request('PUT', p, b); }
  patch(p, b = {}) { return this.request('PATCH', p, b); }
  del(p, b) { return this.request('DELETE', p, b); }
  /** Sign in. Completes the 2FA step automatically for accounts enrolled through enroll2fa() (pass twoFactor: false to stop after the password). */
  async login(email, password = PASSWORD, { twoFactor = true } = {}) {
    this.email = email;
    const r = await this.post('/api/auth/login', { email, password });
    if (twoFactor && r.body?.mfaRequired && totpSecrets.has(email)) return this.post('/api/auth/login/2fa', { code: totpFor(email) });
    return r;
  }
  sudo(password = PASSWORD, code) {
    ratelimit.resetAll();
    return this.post('/api/auth/sudo', { password, code: code ?? (totpSecrets.has(this.email) ? totpFor(this.email) : undefined) });
  }
  /** Enrol two-factor authentication for the signed-in account. */
  async enroll2fa() {
    const s = await this.post('/api/account/2fa/setup');
    if (s.status !== 200) throw new Error(`2FA setup failed: ${JSON.stringify(s.body)}`);
    const e = await this.post('/api/account/2fa/enable', { code: cryptoLib.totpCode(s.body.secret, Math.floor(Date.now() / 30000)) });
    if (e.status !== 200) throw new Error(`2FA enable failed: ${JSON.stringify(e.body)}`);
    totpSecrets.set(this.email, s.body.secret);
    this.recoveryCodes = e.body.recoveryCodes;
    return e.body;
  }
}

/** Create the first owner and return a signed-in client. */
export async function bootstrapOwner(base) {
  const c = new Client(base);
  const r = await c.post('/api/auth/setup', { setupToken: 'test-setup-token', email: 'owner@test.dev', username: 'owner', password: PASSWORD });
  if (r.status !== 201) throw new Error(`setup failed: ${JSON.stringify(r.body)}`);
  ratelimit.resetAll();
  await c.login('owner@test.dev'); // password only: this session can do nothing except enrol 2FA
  await c.enroll2fa();
  return c;
}

/** Invite an account through `inviter`, accept the invitation and sign in. */
export async function invite(base, inviter, { role, username, permissions = [] }) {
  const r = await inviter.post('/api/users', { email: `${username}@test.dev`, username, role, permissions });
  if (r.status !== 201) throw new Error(`invite failed (${r.status}): ${JSON.stringify(r.body)}`);
  const token = r.body.inviteUrl.split('/invite/')[1];
  const c = new Client(base);
  const a = await c.post('/api/auth/invite/accept', { token, password: PASSWORD });
  if (a.status !== 200) throw new Error(`accept failed: ${JSON.stringify(a.body)}`);
  ratelimit.resetAll();
  await c.login(`${username}@test.dev`);
  if (role === 'owner') await c.enroll2fa(); // owners cannot use the dashboard without it
  c.userId = r.body.id;
  return c;
}

export async function createProject(owner, name = 'Alpha') {
  const r = await owner.post('/api/projects', { name });
  if (r.status !== 201) throw new Error(`project failed: ${JSON.stringify(r.body)}`);
  return r.body.project;
}

export async function genKeys(owner, projectId, quantity = 1, extra = {}) {
  const r = await owner.post('/api/keys', { projectId, quantity, duration: { type: 'days', days: 30 }, ...extra });
  if (r.status !== 201) throw new Error(`keygen failed: ${JSON.stringify(r.body)}`);
  return r.body.keys;
}
