// Security event recording + de-duplication. Events are owner-only: they are
// never visible to resellers or staff, in-app or via webhooks.
import { insert, now } from '../db.js';
import { seal, hmac } from '../lib/crypto.js';
import { getSetting } from './settings.js';
import { emit, SYSTEM } from './events.js';

export const SECURITY_TYPES = {
  'login.suspicious': 'Suspicious login',
  'login.bruteforce': 'Login brute-force lockout',
  'login.2fa_failed': 'Repeated two-factor failures',
  'auth.repeated_failures': 'Authentication abuse',
  'auth.replay': 'Replay attempt (nonce reuse)',
  'auth.timestamp': 'Invalid request timestamp',
  'auth.sequence': 'Invalid authentication sequence',
  'auth.unknown_app': 'Unexpected application identifier',
  'auth.version_unsupported': 'Unsupported or modified client version',
  'auth.integrity_mismatch': 'Possible application tampering',
  'auth.hwid_mismatch': 'Unusual device-binding activity',
  'auth.token_reuse': 'Revoked session token reused',
  'auth.ip_churn': 'Suspicious session behaviour (many networks)',
  'api.invalid_credential': 'Suspicious API activity',
  'payment.invalid_callback': 'Rejected payment callback',
  'policy.violation': 'Security policy violation',
};

const recent = new Map(); // dedupeKey -> timestamp

export function ipFields(ip) {
  if (!ip || !getSetting('privacy').storeIp) return { enc: null, hash: null };
  return { enc: seal(ip), hash: hmac(`ip:${ip}`) };
}

/**
 * Record a security event. `dedupeKey` suppresses repeats of the same signal
 * for `dedupeMs` so an attack does not flood notifications/webhooks.
 * Client-integrity signals are indicators, not proof — the wording says so.
 */
export function securityEvent({ type, severity = 'warning', summary, projectId, applicationId, keyId, userId, ip, details = {}, dedupeKey, dedupeMs = 600_000 }) {
  const ts = now();
  if (dedupeKey) {
    const k = `${type}:${dedupeKey}`;
    if ((recent.get(k) || 0) > ts - dedupeMs) return null;
    recent.set(k, ts);
    if (recent.size > 5000) for (const [key, t] of recent) if (t < ts - 3600_000) recent.delete(key);
  }
  const f = ipFields(ip);
  const id = insert(
    `INSERT INTO security_events (type, severity, summary, project_id, application_id, key_id, user_id, ip_enc, ip_hash, details, created_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    type, severity, summary, projectId ?? null, applicationId ?? null, keyId ?? null, userId ?? null,
    f.enc, f.hash, JSON.stringify(details), ts,
  );
  emit(SYSTEM, {
    type: `security.${type}`, category: 'security', severity, title: SECURITY_TYPES[type] || type, body: summary,
    projectId, keyId, ownerOnly: true, audit: false, fields: ip ? { IP: ip } : {},
  });
  return id;
}

export const resetSecurityDedupe = () => recent.clear();
