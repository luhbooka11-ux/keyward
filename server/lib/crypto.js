import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { config } from '../config.js';
import { HttpError } from './errors.js';

const argon2 = promisify(crypto.argon2);
// Argon2id: 256 MiB memory, 4 passes, 4 lanes by default (see config.argon2).
const ARGON = { memory: config.argon2.memory, passes: config.argon2.passes, parallelism: config.argon2.parallelism, tagLength: 32 };

// Each hash needs ARGON.memory of RAM, so a burst of logins must not run them all
// at once. A small semaphore bounds memory use; a bounded queue sheds overload.
let running = 0;
const waiting = [];
async function withHashSlot(fn) {
  if (running >= config.argon2.concurrency) {
    if (waiting.length >= config.argon2.maxQueue) throw new HttpError(503, 'BUSY', 'The server is busy. Please try again in a moment.');
    await new Promise((resolve) => waiting.push(resolve)); // the finishing task hands its slot over
  } else running++;
  try {
    return await fn();
  } finally {
    const next = waiting.shift();
    if (next) next();
    else running--;
  }
}
export const hashQueueDepth = () => ({ running, waiting: waiting.length });

// ───────────── Passwords (Argon2id) ─────────────
export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = await withHashSlot(() => argon2('argon2id', { message: Buffer.from(password, 'utf8'), nonce: salt, ...ARGON }));
  return `$argon2id$v=19$m=${ARGON.memory},t=${ARGON.passes},p=${ARGON.parallelism}$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

export async function verifyPassword(password, stored) {
  try {
    const m = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([\w-]+)\$([\w-]+)$/.exec(stored || '');
    if (!m) {
      await hashPassword(password); // keep timing similar for unknown accounts
      return false;
    }
    const expected = Buffer.from(m[5], 'base64url');
    const hash = await withHashSlot(() => argon2('argon2id', {
      message: Buffer.from(password, 'utf8'),
      nonce: Buffer.from(m[4], 'base64url'),
      memory: +m[1],
      passes: +m[2],
      parallelism: +m[3],
      tagLength: expected.length,
    }));
    return crypto.timingSafeEqual(hash, expected);
  } catch (err) {
    if (err instanceof HttpError) throw err; // overload is reported, never treated as "wrong password"
    return false;
  }
}

/** True when a stored hash was made with weaker parameters than the current ones (it is upgraded at the next sign-in). */
export function needsRehash(stored) {
  const m = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(stored || '');
  return !m || +m[1] < ARGON.memory || +m[2] < ARGON.passes || +m[3] < ARGON.parallelism;
}

// ───────────── Tokens & hashes ─────────────
export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
export const sha256 = (v) => crypto.createHash('sha256').update(v).digest('hex');
/** Keyed hash for lookups of sensitive values (keys, HWIDs, IPs). */
export const hmac = (v) => crypto.createHmac('sha256', config.pepper).update(String(v)).digest('hex');
export function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// ───────────── Encryption at rest (AES-256-GCM) ─────────────
export function seal(plain) {
  if (plain === null || plain === undefined || plain === '') return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', config.encryptionKey, iv);
  const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  return `v1.${iv.toString('base64url')}.${cipher.getAuthTag().toString('base64url')}.${ct.toString('base64url')}`;
}

export function unseal(sealed) {
  if (!sealed) return null;
  try {
    const [v, iv, tag, ct] = sealed.split('.');
    if (v !== 'v1') return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', config.encryptionKey, Buffer.from(iv, 'base64url'));
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([decipher.update(Buffer.from(ct, 'base64url')), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

export function encryptBuffer(buf) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', config.encryptionKey, iv);
  const ct = Buffer.concat([cipher.update(buf), cipher.final()]);
  return Buffer.concat([Buffer.from('KWB1'), iv, cipher.getAuthTag(), ct]);
}

export function decryptBuffer(buf) {
  if (buf.subarray(0, 4).toString() !== 'KWB1') throw new Error('Not an encrypted backup');
  const decipher = crypto.createDecipheriv('aes-256-gcm', config.encryptionKey, buf.subarray(4, 16));
  decipher.setAuthTag(buf.subarray(16, 32));
  return Buffer.concat([decipher.update(buf.subarray(32)), decipher.final()]);
}

// ───────────── TOTP (RFC 6238) ─────────────
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Encode(buf) {
  let bits = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)];
  return out;
}
function base32Decode(str) {
  let bits = '';
  for (const c of str.replace(/=+$/, '').toUpperCase()) {
    const i = B32.indexOf(c);
    if (i < 0) continue;
    bits += i.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}
export const totpSecret = () => base32Encode(crypto.randomBytes(20));
export function totpCode(secret, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
/** Returns the matching time-step (for replay protection) or 0. */
export function totpVerify(secret, code, lastStep = 0, at = Date.now()) {
  if (!/^\d{6}$/.test(String(code || ''))) return 0;
  const current = Math.floor(at / 30000);
  for (const step of [current, current - 1, current + 1]) {
    if (step > lastStep && safeEqual(totpCode(secret, step), code)) return step;
  }
  return 0;
}

// ───────────── Ed25519 application credentials ─────────────
export function generateSigningKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  return {
    keyId: `kid_${crypto.randomBytes(8).toString('hex')}`,
    publicKey: raw.toString('base64'),
    privateKeyEnc: seal(privateKey.export({ type: 'pkcs8', format: 'pem' })),
  };
}
export function signPayload(privateKeyEnc, data) {
  const pem = unseal(privateKeyEnc);
  if (!pem) throw new Error('Signing key unavailable');
  return crypto.sign(null, Buffer.from(data), crypto.createPrivateKey(pem)).toString('base64');
}

// ───────────── License keys & public ids ─────────────
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O/1/I
export function generateLicenseKey(prefix = '') {
  const bytes = crypto.randomBytes(20);
  let s = '';
  for (let i = 0; i < 20; i++) s += KEY_ALPHABET[bytes[i] % 32];
  const body = s.match(/.{5}/g).join('-');
  return prefix ? `${prefix}-${body}` : body;
}
export const normalizeKey = (k) => String(k || '').trim().toUpperCase();
export const keyHash = (k) => hmac(`key:${normalizeKey(k)}`);
export const keyHint = (k) => `${k.slice(0, 5)}…${k.slice(-5)}`;
export const publicId = (prefix) => `${prefix}_${crypto.randomBytes(9).toString('base64url')}`;
export const appId = () => `app_${crypto.randomBytes(10).toString('hex')}`;
