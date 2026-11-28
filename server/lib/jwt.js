// JWT keyring (HS256). Several HMAC secrets are loaded at once: the first one
// signs, all of them verify. Every token carries a `kid` header naming the key
// that signed it, so keys can be rotated without invalidating live sessions.
//
// Hardening beyond a plain keyring:
//  * the algorithm is pinned to HS256 ("none" and algorithm-confusion tokens are rejected)
//  * signatures are compared in constant time
//  * exp is mandatory; nbf / iss / aud are checked
//  * verification reports when a token was signed by a non-active key, so the
//    caller can transparently re-issue it under the current key
import crypto from 'node:crypto';
import { config } from '../config.js';

const ISSUER = 'keyward';
const LEEWAY_S = 30;
const b64 = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');
const mac = (secret, data) => crypto.createHmac('sha256', secret).update(data).digest();

/** The keyring: [{ kid, secret }], active signing key first. */
export const keyring = () => config.jwtKeys;
export const activeKid = () => config.jwtKeys[0].kid;

/** Sign a token with the active key. `expiresAt` is a millisecond timestamp. */
export function signJwt(claims, { audience, expiresAt }) {
  const key = config.jwtKeys[0];
  const header = b64({ alg: 'HS256', typ: 'JWT', kid: key.kid });
  const payload = b64({ ...claims, iss: ISSUER, aud: audience, iat: Math.floor(Date.now() / 1000), exp: Math.floor(expiresAt / 1000) });
  return `${header}.${payload}.${mac(key.secret, `${header}.${payload}`).toString('base64url')}`;
}

/**
 * Verify a token. Returns { payload, kid, rotated } or null.
 * `rotated` is true when the signing key is still trusted but no longer the active one.
 */
export function verifyJwt(token, { audience }) {
  if (typeof token !== 'string' || token.length > 2048) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!header || header.alg !== 'HS256' || (header.typ && header.typ !== 'JWT')) return null;
  const signature = Buffer.from(parts[2], 'base64url');
  if (signature.length !== 32) return null;
  const signed = `${parts[0]}.${parts[1]}`;
  // The kid names the key directly; if it is missing or unknown, every key in the ring is tried.
  const named = config.jwtKeys.find((k) => k.kid === header.kid);
  const match = (named ? [named] : config.jwtKeys).find((k) => crypto.timingSafeEqual(mac(k.secret, signed), signature));
  if (!match) return null;
  const now = Date.now() / 1000;
  if (!payload || typeof payload.exp !== 'number' || payload.exp + LEEWAY_S < now) return null;
  if (typeof payload.nbf === 'number' && payload.nbf - LEEWAY_S > now) return null;
  if (payload.iss !== ISSUER || payload.aud !== audience) return null;
  return { payload, kid: match.kid, rotated: match.kid !== config.jwtKeys[0].kid };
}
