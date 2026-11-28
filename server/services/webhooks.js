// Discord webhook storage + delivery worker (retries, backoff, failure monitoring).
import { get, all, run, now } from '../db.js';
import { seal, unseal } from '../lib/crypto.js';
import { badRequest } from '../lib/errors.js';
import { emit, SYSTEM } from './events.js';

const DISCORD_RE = /^https:\/\/(?:(?:canary|ptb)\.)?discord(?:app)?\.com\/api(?:\/v\d+)?\/webhooks\/(\d{5,25})\/([\w-]{20,200})$/;
const MAX_ATTEMPTS = 6;
const OWNER_ALERT_ATTEMPTS = 20; // owner-security alerts keep retrying for roughly half a day
const DISABLE_AFTER = 10; // consecutive failed deliveries before the hook is switched off

/** Only genuine Discord webhook URLs are accepted (this also prevents SSRF). */
export function validateWebhookUrl(url) {
  const m = DISCORD_RE.exec(String(url || '').trim());
  if (!m) throw badRequest('That does not look like a Discord webhook URL (https://discord.com/api/webhooks/…)');
  return { url: m[0], hint: `discord.com/api/webhooks/${m[1].slice(0, 4)}…/••••${m[2].slice(-4)}` };
}

let transport = async (url, body) => {
  const res = await fetch(`${url}?wait=true`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
  });
  let retryAfter;
  if (res.status === 429) {
    const data = await res.json().catch(() => ({}));
    retryAfter = Number(data.retry_after) || Number(res.headers.get('retry-after')) || 5;
  }
  return { status: res.status, retryAfter };
};
/** Tests replace the network transport. */
export const setWebhookTransport = (fn) => (transport = fn);

/** Safe representation for API responses — never includes the URL. */
export function webhookView(userId) {
  const w = get('SELECT * FROM discord_webhooks WHERE user_id = ?', userId);
  if (!w) return { configured: false };
  return {
    configured: true,
    hint: w.url_hint,
    enabled: Boolean(w.enabled),
    mutedCategories: JSON.parse(w.muted_categories || '[]'),
    consecutiveFailures: w.consecutive_failures,
    disabledReason: w.disabled_reason,
    updatedAt: w.updated_at,
  };
}

export function saveWebhook(user, { url, enabled = true, mutedCategories = [] }) {
  const scope = user.role === 'owner' ? 'owner' : 'reseller';
  const existing = get('SELECT * FROM discord_webhooks WHERE user_id = ?', user.id);
  const ts = now();
  if (url) {
    const v = validateWebhookUrl(url);
    if (existing) {
      run(
        `UPDATE discord_webhooks SET url_enc = ?, url_hint = ?, enabled = ?, muted_categories = ?, consecutive_failures = 0,
           disabled_reason = NULL, updated_at = ? WHERE id = ?`,
        seal(v.url), v.hint, enabled, JSON.stringify(mutedCategories), ts, existing.id,
      );
    } else {
      run(
        `INSERT INTO discord_webhooks (user_id, scope, reseller_id, url_enc, url_hint, enabled, muted_categories, created_at, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?)`,
        user.id, scope, scope === 'reseller' ? user.resellerId : null, seal(v.url), v.hint, enabled,
        JSON.stringify(mutedCategories), ts, ts,
      );
    }
  } else if (existing) {
    run(
      `UPDATE discord_webhooks SET enabled = ?, muted_categories = ?, updated_at = ?,
         consecutive_failures = CASE WHEN ? = 1 THEN 0 ELSE consecutive_failures END,
         disabled_reason = CASE WHEN ? = 1 THEN NULL ELSE disabled_reason END WHERE id = ?`,
      enabled, JSON.stringify(mutedCategories), ts, enabled, enabled, existing.id,
    );
  } else {
    throw badRequest('Enter a Discord webhook URL first');
  }
  // A repaired / re-enabled webhook gets the owner-security alerts it missed (last 7 days).
  if (enabled) {
    run("UPDATE webhook_deliveries SET status = 'pending', attempts = 0, next_attempt_at = ?, last_error = NULL WHERE status = 'failed' AND owner_event_id IS NOT NULL AND created_at > ? AND webhook_id = (SELECT id FROM discord_webhooks WHERE user_id = ?)",
      ts, ts - 7 * 86400_000, user.id);
  }
  return webhookView(user.id);
}

/** Best-effort immediate message to a user's CURRENT webhook (used right before it is replaced or removed). */
export async function sendNow(userId, payload) {
  const w = get('SELECT url_enc FROM discord_webhooks WHERE user_id = ?', userId);
  const url = w && unseal(w.url_enc);
  if (!url) return false;
  try {
    const r = await transport(url, JSON.stringify(payload));
    return r.status >= 200 && r.status < 300;
  } catch {
    return false;
  }
}

export function queueTest(userId, payload) {
  const w = get('SELECT id FROM discord_webhooks WHERE user_id = ?', userId);
  if (!w) throw badRequest('No webhook configured');
  const ts = now();
  run(
    'INSERT INTO webhook_deliveries (webhook_id, event_type, payload, next_attempt_at, created_at) VALUES (?,?,?,?,?)',
    w.id, 'webhook.test', JSON.stringify(payload), ts, ts,
  );
}

let running = false;
/** Deliver everything that is due. Returns the number of attempts made. */
export async function processDeliveries(limit = 20) {
  if (running) return 0;
  running = true;
  let attempts = 0;
  try {
    const due = all(
      `SELECT d.*, w.url_enc, w.enabled, w.user_id AS hook_user FROM webhook_deliveries d
       JOIN discord_webhooks w ON w.id = d.webhook_id
       WHERE d.status = 'pending' AND d.next_attempt_at <= ? ORDER BY d.id ASC LIMIT ?`,
      now(), limit,
    );
    for (const d of due) {
      if (!d.enabled && d.event_type !== 'webhook.test') {
        run("UPDATE webhook_deliveries SET status = 'failed', last_error = ? WHERE id = ?", 'Webhook disabled', d.id);
        continue;
      }
      attempts++;
      let status = 0;
      let error = null;
      let retryAfter;
      try {
        const url = unseal(d.url_enc);
        if (!url) throw new Error('Stored webhook URL could not be decrypted');
        ({ status, retryAfter } = await transport(url, d.payload));
      } catch (err) {
        error = err.name === 'TimeoutError' ? 'Timed out' : err.message;
      }
      const n = d.attempts + 1;
      if (status >= 200 && status < 300) {
        run(
          "UPDATE webhook_deliveries SET status = 'delivered', attempts = ?, last_status_code = ?, last_error = NULL, delivered_at = ? WHERE id = ?",
          n, status, now(), d.id,
        );
        run('UPDATE discord_webhooks SET consecutive_failures = 0 WHERE id = ?', d.webhook_id);
        continue;
      }
      // 401/403/404 mean the webhook was deleted or is invalid — retrying cannot help.
      const permanent = [400, 401, 403, 404].includes(status);
      const giveUp = permanent || n >= (d.owner_event_id ? OWNER_ALERT_ATTEMPTS : MAX_ATTEMPTS);
      const delay = retryAfter ? retryAfter * 1000 + 500 : Math.min(30_000 * 2 ** (n - 1), 3600_000);
      run(
        `UPDATE webhook_deliveries SET status = ?, attempts = ?, last_status_code = ?, last_error = ?, next_attempt_at = ? WHERE id = ?`,
        giveUp ? 'failed' : 'pending', n, status || null, error || `HTTP ${status}`, now() + delay, d.id,
      );
      if (giveUp) {
        run('UPDATE discord_webhooks SET consecutive_failures = consecutive_failures + 1 WHERE id = ?', d.webhook_id);
        const w = get('SELECT consecutive_failures, enabled FROM discord_webhooks WHERE id = ?', d.webhook_id);
        if (w.enabled && (permanent || w.consecutive_failures >= DISABLE_AFTER)) {
          const reason = permanent ? `Discord rejected the webhook (HTTP ${status})` : 'Too many failed deliveries';
          run('UPDATE discord_webhooks SET enabled = 0, disabled_reason = ? WHERE id = ?', reason, d.webhook_id);
          emit(SYSTEM, {
            type: 'webhook.disabled', category: 'system', severity: 'warning', title: 'Discord webhook disabled',
            body: `${reason}. Update the webhook URL in Settings to resume delivery.`,
            notify: false, webhook: false, userIds: [d.hook_user], targetType: 'webhook', targetId: d.webhook_id,
          });
        }
      }
    }
  } finally {
    running = false;
  }
  return attempts;
}

export function deliveryLog(userId, limit = 50) {
  return all(
    `SELECT d.id, d.event_type AS eventType, d.status, d.attempts, d.last_status_code AS statusCode,
            d.last_error AS error, d.created_at AS createdAt, d.delivered_at AS deliveredAt
     FROM webhook_deliveries d JOIN discord_webhooks w ON w.id = d.webhook_id
     WHERE w.user_id = ? ORDER BY d.id DESC LIMIT ?`,
    userId, limit,
  );
}
