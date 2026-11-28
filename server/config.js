// Environment-based configuration. No secrets live in source: they come from
// the environment / .env (created by `npm run setup`).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const envFile = process.env.ENV_FILE || path.join(root, '.env');
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

const env = process.env;
const bool = (v, d = false) => (v === undefined || v === '' ? d : /^(1|true|yes|on)$/i.test(v));
const int = (v, d) => (Number.isFinite(parseInt(v, 10)) ? parseInt(v, 10) : d);

function secret(name, minBytes = 32) {
  const v = env[name];
  if (!v) throw new Error(`Missing required secret ${name}. Run "npm run setup" to generate a .env file.`);
  const buf = Buffer.from(v, 'base64url');
  if (buf.length < minBytes) throw new Error(`${name} must be at least ${minBytes} random bytes (base64url).`);
  return buf;
}

/**
 * JWT signing keys: "kid:secret,kid2:secret2" (secrets are base64url, 32+ bytes).
 * The FIRST key signs new tokens; every key verifies. Rotate with `npm run jwt:rotate`.
 * Without JWT_KEYS a key is derived from HMAC_PEPPER so existing installs keep working.
 */
function jwtKeys(pepper) {
  const raw = (env.JWT_KEYS || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!raw.length) {
    return [{ kid: 'default', secret: Buffer.from(crypto.hkdfSync('sha256', pepper, Buffer.from('keyward-jwt'), Buffer.from('session-signing-key-v1'), 32)) }];
  }
  const seen = new Set();
  return raw.map((entry) => {
    const i = entry.indexOf(':');
    const kid = entry.slice(0, i);
    const secret = Buffer.from(entry.slice(i + 1), 'base64url');
    if (i < 1 || !/^[\w.-]{1,32}$/.test(kid)) throw new Error('JWT_KEYS entries must look like "kid:base64url-secret".');
    if (secret.length < 32) throw new Error(`JWT key "${kid}" must be at least 32 random bytes (base64url).`);
    if (seen.has(kid)) throw new Error(`JWT_KEYS contains the key id "${kid}" twice.`);
    seen.add(kid);
    return { kid, secret };
  });
}

/** CORS allowlist: exact origins ("https://app.example.com") or one-level wildcards ("https://*.example.com"). */
function corsOrigins() {
  return (env.CORS_ALLOWED_ORIGINS || '').split(',').map((s) => s.trim().replace(/\/+$/, '').toLowerCase()).filter(Boolean).map((o) => {
    if (o === '*' || o === 'null') throw new Error('CORS_ALLOWED_ORIGINS must list explicit origins; "*" and "null" are not accepted.');
    if (!/^https?:\/\/(\*\.)?[a-z0-9.-]+(:\d+)?$/.test(o)) throw new Error(`CORS_ALLOWED_ORIGINS: "${o}" is not a valid origin (scheme://host[:port]).`);
    return o;
  });
}

const nodeEnv = env.NODE_ENV || 'development';
const isProd = nodeEnv === 'production';
const port = int(env.PORT, 3000);
const dataDir = path.resolve(root, env.DATA_DIR || 'data');
const smtpHost = env.SMTP_HOST || '';

export const config = {
  root,
  nodeEnv,
  isProd,
  isTest: nodeEnv === 'test',
  appName: env.APP_NAME || 'Keyward',
  host: env.HOST || '127.0.0.1',
  port,
  baseUrl: (env.BASE_URL || `http://localhost:${port}`).replace(/\/+$/, ''),
  trustProxy: env.TRUST_PROXY ? (/^\d+$/.test(env.TRUST_PROXY) ? int(env.TRUST_PROXY, 0) : env.TRUST_PROXY) : false,
  forceHttps: bool(env.FORCE_HTTPS, isProd),
  dataDir,
  dbPath: env.DATABASE_PATH || path.join(dataDir, 'platform.db'),
  backupDir: path.resolve(root, env.BACKUP_DIR || path.join(dataDir, 'backups')),
  encryptionKey: secret('DATA_ENCRYPTION_KEY').subarray(0, 32),
  pepper: secret('HMAC_PEPPER'),
  setupToken: env.SETUP_TOKEN || '',
  smtp: smtpHost
    ? {
        host: smtpHost,
        port: int(env.SMTP_PORT, 587),
        secure: bool(env.SMTP_SECURE, false),
        user: env.SMTP_USER || '',
        pass: env.SMTP_PASS || '',
        from: env.MAIL_FROM || 'no-reply@localhost',
      }
    : null,
  requireEmailVerification: bool(env.REQUIRE_EMAIL_VERIFICATION, Boolean(smtpHost)),
  payments: {
    provider: env.PAYMENT_PROVIDER || (isProd ? 'nowpayments' : 'mock'),
    nowpaymentsApiKey: env.NOWPAYMENTS_API_KEY || '',
    nowpaymentsIpnSecret: env.NOWPAYMENTS_IPN_SECRET || '',
    nowpaymentsApiBase: env.NOWPAYMENTS_API_BASE || 'https://api.nowpayments.io/v1',
    mockSecret: env.MOCK_PAYMENT_SECRET || '',
  },
  backgroundJobs: bool(env.BACKGROUND_JOBS, nodeEnv !== 'test'),
  // Argon2id cost. Defaults: 256 MiB, 4 passes, 4 lanes. Hashing is memory-heavy, so it is queued.
  argon2: {
    memory: int(env.ARGON2_MEMORY_KIB, 262144),
    passes: int(env.ARGON2_PASSES, 4),
    parallelism: int(env.ARGON2_PARALLELISM, 4),
    concurrency: Math.max(1, int(env.ARGON2_CONCURRENCY, 2)), // at most this many hashes at once (x 256 MiB each)
    maxQueue: Math.max(1, int(env.ARGON2_MAX_QUEUE, 64)),
  },
  corsOrigins: corsOrigins(),
  redisUrl: env.REDIS_URL || '',
  // Optional IP -> approximate location lookup. Empty = no third party is ever contacted.
  // Example: https://ipapi.co/{ip}/json/  (the service then sees the IPs of owner login attempts)
  geoipLookupUrl: env.GEOIP_LOOKUP_URL || '',
  discord: { apiBase: (env.DISCORD_API_BASE || 'https://discord.com/api/v10').replace(/\/+$/, '') },
};

config.jwtKeys = jwtKeys(config.pepper);

// In production the password-hashing cost can be raised but never lowered below the baseline.
if (isProd && (config.argon2.memory < 262144 || config.argon2.passes < 4 || config.argon2.parallelism < 4)) {
  throw new Error('Argon2id cost is below the required baseline (256 MiB memory, 4 passes, 4 lanes).');
}

if (isProd && config.payments.provider === 'mock') {
  throw new Error('PAYMENT_PROVIDER=mock is not allowed in production.');
}
