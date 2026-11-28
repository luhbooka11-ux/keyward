// Rate limiting.
//
// With REDIS_URL set, counters live in Redis and are updated by a Lua script that
// performs INCR + EXPIRE atomically (so a counter can never be left without a
// TTL, and several app instances share one view).
//
// If Redis is down, slow or misbehaving, the limiter FAILS OPEN with respect to
// Redis — requests are never blocked or failed because of it — but instead of
// dropping protection entirely it falls back to the in-memory limiter below.
import crypto from 'node:crypto';
import { config } from '../config.js';
import { getSetting } from '../services/settings.js';
import { tooMany } from './errors.js';

// ───────── In-memory sliding window (default backend, and the Redis fallback) ─────────
const buckets = new Map(); // key -> array of timestamps

/** Record a hit and return how many hits fall inside the window. */
export function hit(key, windowMs, at = Date.now()) {
  const list = (buckets.get(key) || []).filter((t) => t > at - windowMs);
  list.push(at);
  buckets.set(key, list);
  return list.length;
}

export function count(key, windowMs, at = Date.now()) {
  const list = (buckets.get(key) || []).filter((t) => t > at - windowMs);
  if (list.length) buckets.set(key, list);
  else buckets.delete(key);
  return list.length;
}

export const clear = (key) => buckets.delete(key);
export const resetAll = () => buckets.clear();

// ───────── Redis backend ─────────
// KEYS[1] = counter key, ARGV[1] = window in milliseconds. Returns { count, ttl_ms }.
// INCR and the expiry are one atomic step; the PTTL check also repairs a key that
// somehow exists without a TTL (it would otherwise block a client forever).
export const LUA_INCR_EXPIRE = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return { current, ttl }
`;
const LUA_SHA = crypto.createHash('sha1').update(LUA_INCR_EXPIRE).digest('hex');
const PREFIX = 'kw:rl:';
const COMMAND_TIMEOUT_MS = 200; // a slow Redis must not slow every request down

let redis = null;
let degraded = false; // true while we are falling back to memory
let lastError = null;

function note(ok, err) {
  if (!ok && !degraded) {
    degraded = true;
    lastError = err?.message || String(err);
    console.error(`[ratelimit] Redis unavailable (${lastError}) — failing open to the in-memory limiter`);
  } else if (ok && degraded) {
    degraded = false;
    lastError = null;
    console.log('[ratelimit] Redis is back — shared rate limiting resumed');
  }
}

const withTimeout = (promise) => new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error('Redis command timed out')), COMMAND_TIMEOUT_MS);
  promise.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
});

/** Connect to Redis if REDIS_URL is configured. Never throws; never blocks startup. */
export async function initRateLimitStore() {
  if (!config.redisUrl || redis) return;
  const { createClient } = await import('redis');
  const client = createClient({
    url: config.redisUrl,
    disableOfflineQueue: true, // while disconnected, commands fail immediately instead of piling up
    socket: { connectTimeout: 2000, reconnectStrategy: (retries) => Math.min(200 * 2 ** Math.min(retries, 5), 5000) },
  });
  client.on('error', (err) => note(false, err)); // without a listener a connection error would crash the process
  client.on('ready', () => note(true));
  redis = client;
  client.connect().catch((err) => note(false, err));
}

/** Tests (or another store) can inject a client exposing evalSha / eval / get / del. */
export function setRateLimitClient(client) {
  redis = client;
  degraded = false;
  lastError = null;
}

export const rateLimitBackend = () => (!redis ? { backend: 'memory', healthy: true } : { backend: 'redis', healthy: !degraded, fallback: degraded ? 'memory' : null, lastError });

/** Atomic increment in Redis. Returns { count, ttlMs }, or null when Redis cannot be used right now. */
async function redisIncr(key, windowMs) {
  if (!redis || redis.isReady === false) {
    if (redis) note(false, new Error('not connected'));
    return null;
  }
  const opts = { keys: [PREFIX + key], arguments: [String(windowMs)] };
  try {
    let reply;
    try {
      reply = await withTimeout(redis.evalSha(LUA_SHA, opts));
    } catch (err) {
      if (!/NOSCRIPT/.test(String(err?.message))) throw err;
      reply = await withTimeout(redis.eval(LUA_INCR_EXPIRE, opts)); // script cache was flushed: send the source once
    }
    note(true);
    return { count: Number(reply[0]), ttlMs: Number(reply[1]) };
  } catch (err) {
    note(false, err);
    return null;
  }
}

/** Count one event against `key`; returns the number of events in the current window. */
export async function bump(key, windowMs) {
  const r = await redisIncr(key, windowMs);
  return r ? r.count : hit(key, windowMs);
}

/** Read a counter without incrementing it. */
export async function peek(key, windowMs) {
  if (redis && redis.isReady !== false && !degraded) {
    try {
      const v = await withTimeout(redis.get(PREFIX + key));
      note(true);
      return Number(v) || 0;
    } catch (err) {
      note(false, err);
    }
  }
  return count(key, windowMs);
}

/** Throws 429 when the named limit (from platform settings) is exceeded. */
export async function enforce(name, key) {
  const cfg = getSetting('rate_limits')[name];
  const windowMs = cfg.windowSec * 1000;
  const id = `${name}:${key}`;
  const r = await redisIncr(id, windowMs);
  if (r) {
    if (r.count > cfg.max) throw tooMany(Math.max(1, Math.ceil(r.ttlMs / 1000)));
    return;
  }
  // In-memory path (no Redis configured, or Redis unavailable).
  if (count(`rl:${id}`, windowMs) >= cfg.max) {
    const oldest = buckets.get(`rl:${id}`)?.[0] || Date.now();
    throw tooMany(Math.max(1, Math.ceil((oldest + windowMs - Date.now()) / 1000)));
  }
  hit(`rl:${id}`, windowMs);
}

/** Express middleware factory. */
export const rateLimit = (name, keyFn = (req) => req.ip) => (req, res, next) => {
  enforce(name, keyFn(req)).then(() => next(), next);
};

// Periodic cleanup so idle keys do not accumulate.
setInterval(() => {
  const cutoff = Date.now() - 86400_000;
  for (const [k, list] of buckets) if (!list.length || list[list.length - 1] < cutoff) buckets.delete(k);
}, 600_000).unref();
