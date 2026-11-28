// Platform settings stored in the database, validated and cached.
import { get, run, now, parse } from '../db.js';
import { z, check } from '../lib/errors.js';

const limit = z.object({ max: z.number().int().min(1).max(100000), windowSec: z.number().int().min(1).max(86400) });

export const SCHEMAS = {
  rate_limits: z.object({
    login: limit, // dashboard sign-in attempts per IP
    auth_misc: limit, // password reset / invite / setup per IP
    api: limit, // dashboard API per session/IP
    client: limit, // client auth API per IP + application
    client_failures: limit, // failed validations per IP before temporary block + alert
    server_api: limit, // server-to-server API per credential
  }),
  sessions: z.object({
    ttlHours: z.number().int().min(1).max(720),
    idleMinutes: z.number().int().min(5).max(43200),
    sudoMinutes: z.number().int().min(1).max(60),
    lockoutThreshold: z.number().int().min(3).max(50),
    lockoutMinutes: z.number().int().min(1).max(1440),
  }),
  privacy: z.object({
    storeIp: z.boolean(),
    ipRetentionDays: z.number().int().min(1).max(3650),
    authEventRetentionDays: z.number().int().min(1).max(3650),
    loginHistoryRetentionDays: z.number().int().min(1).max(3650),
  }),
  limits: z.object({
    maxProjects: z.number().int().min(1).max(100000),
    maxKeysPerProject: z.number().int().min(1).max(10000000),
    maxBulkKeys: z.number().int().min(1).max(5000),
  }),
  client: z.object({
    timestampSkewSec: z.number().int().min(10).max(900),
    initTtlMinutes: z.number().int().min(1).max(120),
  }),
  payments: z.object({
    currencies: z.array(z.string().trim().toLowerCase().regex(/^[a-z0-9]{2,12}$/)).min(1).max(30),
    minDepositCents: z.number().int().min(100),
    maxDepositCents: z.number().int().min(100),
    paymentTtlMinutes: z.number().int().min(10).max(1440),
  }),
  owner_security: z.object({
    repeatedFailureThreshold: z.number().int().min(2).max(50), // failed owner logins before a "repeated failures" alert
    repeatedFailureWindowMinutes: z.number().int().min(1).max(1440),
    pendingTwoFactorMinutes: z.number().int().min(1).max(30), // time allowed to enter the 2FA code after the password
    restrictedAccessCooldownMinutes: z.number().int().min(1).max(1440), // min. gap between "restricted access" alerts per account
    alertRestrictedAccess: z.boolean(),
  }),
  backups: z.object({
    enabled: z.boolean(),
    intervalHours: z.number().int().min(1).max(720),
    keep: z.number().int().min(1).max(365),
  }),
};

export const DEFAULTS = {
  rate_limits: {
    login: { max: 10, windowSec: 900 },
    auth_misc: { max: 10, windowSec: 3600 },
    api: { max: 600, windowSec: 60 },
    client: { max: 60, windowSec: 60 },
    client_failures: { max: 15, windowSec: 600 },
    server_api: { max: 120, windowSec: 60 },
  },
  sessions: { ttlHours: 168, idleMinutes: 720, sudoMinutes: 10, lockoutThreshold: 8, lockoutMinutes: 15 },
  privacy: { storeIp: true, ipRetentionDays: 30, authEventRetentionDays: 90, loginHistoryRetentionDays: 180 },
  limits: { maxProjects: 50, maxKeysPerProject: 100000, maxBulkKeys: 500 },
  client: { timestampSkewSec: 120, initTtlMinutes: 10 },
  payments: {
    currencies: ['btc', 'ltc', 'eth', 'usdttrc20', 'xmr'],
    minDepositCents: 500,
    maxDepositCents: 1000000,
    paymentTtlMinutes: 60,
  },
  owner_security: { repeatedFailureThreshold: 3, repeatedFailureWindowMinutes: 15, pendingTwoFactorMinutes: 5, restrictedAccessCooldownMinutes: 10, alertRestrictedAccess: true },
  backups: { enabled: true, intervalHours: 24, keep: 14 },
};

const cache = new Map();

export function getSetting(name) {
  if (cache.has(name)) return cache.get(name);
  const row = get('SELECT value FROM settings WHERE key = ?', name);
  const stored = parse(row?.value, {});
  // Deep-merge one level so newly added defaults appear automatically.
  const merged = { ...DEFAULTS[name] };
  for (const [k, v] of Object.entries(stored || {})) {
    merged[k] = v && typeof v === 'object' && !Array.isArray(v) ? { ...DEFAULTS[name][k], ...v } : v;
  }
  cache.set(name, merged);
  return merged;
}

export function setSetting(name, value, userId) {
  if (!SCHEMAS[name]) throw new Error(`Unknown setting ${name}`);
  const clean = check(SCHEMAS[name], value);
  const previous = getSetting(name);
  run(
    `INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
    name,
    JSON.stringify(clean),
    userId ?? null,
    now(),
  );
  cache.delete(name);
  return { previous, current: clean };
}

export const allSettings = () => Object.fromEntries(Object.keys(DEFAULTS).map((k) => [k, getSetting(k)]));
