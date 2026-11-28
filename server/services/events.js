// Central event pipeline: one call writes the audit log, fans out in-app
// notifications and queues Discord webhook deliveries — all with the same
// privacy boundaries (owner / reseller / staff).
import { get, all, run, insert, now, json, tx } from '../db.js';
import { sha256, seal } from '../lib/crypto.js';
import { config } from '../config.js';

export const SYSTEM = { userId: null, name: 'system', role: 'system' };

export function actorOf(req) {
  return {
    userId: req.user?.id ?? null,
    name: req.user?.username ?? 'anonymous',
    role: req.user ? (req.user.role === 'staff' && req.user.resellerId ? 'reseller_staff' : req.user.role) : 'anonymous',
    ip: req.ip,
    requestId: req.id,
  };
}

const str = (v) => (v === undefined || v === null ? null : typeof v === 'string' ? v : JSON.stringify(v));

/** Append a tamper-evident row to the audit log (hash chained). */
export function audit(actor, e) {
  const prev = get('SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1')?.hash || 'genesis';
  const row = {
    actor_user_id: actor.userId ?? null,
    actor_name: actor.name ?? null,
    actor_role: actor.role || 'system',
    action: e.type,
    summary: e.title || '',
    project_id: e.projectId ?? null,
    key_id: e.keyId ?? null,
    key_hint: e.keyHint ?? null,
    reseller_id: e.resellerId ?? null,
    target_type: e.targetType ?? null,
    target_id: e.targetId != null ? String(e.targetId) : null,
    old_value: str(e.old),
    new_value: str(e.new),
    request_id: actor.requestId ?? null,
    meta: str(e.meta),
    created_at: now(),
  };
  const hash = sha256(prev + JSON.stringify(row));
  return insert(
    `INSERT INTO audit_logs (actor_user_id, actor_name, actor_role, action, summary, project_id, key_id, key_hint,
       reseller_id, target_type, target_id, old_value, new_value, request_id, ip_enc, meta, created_at, prev_hash, hash)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    row.actor_user_id, row.actor_name, row.actor_role, row.action, row.summary, row.project_id, row.key_id,
    row.key_hint, row.reseller_id, row.target_type, row.target_id, row.old_value, row.new_value, row.request_id,
    seal(actor.ip), row.meta, row.created_at, prev, hash,
  );
}

/** Recompute the hash chain; returns the first broken row id, if any. */
export function verifyAuditChain() {
  let prev = 'genesis';
  let checked = 0;
  for (const r of all('SELECT * FROM audit_logs ORDER BY id ASC')) {
    const { id, ip_enc, prev_hash, hash, ...row } = r;
    if (prev_hash !== prev || sha256(prev + JSON.stringify(row)) !== hash) return { ok: false, brokenAt: id, checked };
    prev = hash;
    checked++;
  }
  return { ok: true, checked };
}

const COLORS = { info: 0x3b82f6, success: 0x22a06b, warning: 0xf59e0b, critical: 0xdc2626 };

function discordPayload(actor, e) {
  const fields = [];
  if (e.projectName) fields.push({ name: 'Project', value: e.projectName, inline: true });
  if (e.keyHint) fields.push({ name: 'Key', value: `\`${e.keyHint}\``, inline: true });
  if (actor?.name) fields.push({ name: 'Actor', value: `${actor.name} (${actor.role})`, inline: true });
  for (const [name, value] of Object.entries(e.fields || {})) {
    if (value !== undefined && value !== null && value !== '') fields.push({ name, value: String(value).slice(0, 200), inline: true });
  }
  return {
    username: config.appName,
    allowed_mentions: { parse: [] },
    embeds: [
      {
        title: e.title.slice(0, 250),
        description: (e.body || '').slice(0, 1500) || undefined,
        color: COLORS[e.severity || 'info'],
        fields: fields.slice(0, 10),
        footer: { text: `${e.category} · ${e.type}` },
        timestamp: new Date().toISOString(),
      },
    ],
  };
}

/**
 * Record an event.
 *  e.type        dotted event name, e.g. "key.banned"
 *  e.category    keys | users | permissions | resellers | requests | payments | security | system | projects
 *  e.severity    info | success | warning | critical
 *  e.ownerOnly   never leaves the owner boundary (security reports etc.)
 *  e.resellerId  when set (and not ownerOnly) the reseller's account/webhook also receives it
 *  e.userIds     extra explicit in-app recipients (e.g. the staff member who filed a request)
 *  e.audit       write to the audit log (default true)
 */
export function emit(actor, e) {
  e = { severity: 'info', category: 'system', body: '', audit: true, notify: true, webhook: true, ...e };
  return tx(() => {
    if (e.projectId && !e.projectName) e.projectName = get('SELECT name FROM projects WHERE id = ?', e.projectId)?.name;
    const auditId = e.audit ? audit(actor, e) : null;

    // In-app notifications: owners see everything; a reseller only their own.
    const recipients = new Set();
    if (e.notify) {
      for (const o of all("SELECT id FROM users WHERE role_id = 1 AND status = 'active'")) recipients.add(o.id);
      if (e.resellerId && !e.ownerOnly) {
        const r = get('SELECT user_id FROM resellers WHERE id = ?', e.resellerId);
        if (r) recipients.add(r.user_id);
      }
    }
    for (const id of e.userIds || []) recipients.add(id);
    if (actor.userId) recipients.delete(actor.userId); // you already know what you just did
    const ts = now();
    for (const uid of recipients) {
      run(
        `INSERT INTO notifications (user_id, category, severity, event_type, title, body, project_id, created_at)
         VALUES (?,?,?,?,?,?,?,?)`,
        uid, e.category, e.severity, e.type, e.title, e.body || '', e.projectId ?? null, ts,
      );
    }

    // Discord webhooks: owner hooks get every event; reseller hooks only their own, never owner-only ones.
    if (e.webhook) {
      const hooks = all(
        `SELECT w.id, w.scope, w.reseller_id, w.muted_categories FROM discord_webhooks w
         JOIN users u ON u.id = w.user_id
         WHERE w.enabled = 1 AND u.status = 'active'
           AND ((w.scope = 'owner' AND u.role_id = 1)
             OR (w.scope = 'reseller' AND u.role_id = 2 AND w.reseller_id = ? AND ? = 0))`,
        e.resellerId ?? -1,
        e.ownerOnly ? 1 : 0,
      );
      const payload = hooks.length ? JSON.stringify(discordPayload(actor, e)) : null;
      for (const h of hooks) {
        if ((JSON.parse(h.muted_categories || '[]') || []).includes(e.category)) continue;
        run(
          `INSERT INTO webhook_deliveries (webhook_id, event_type, payload, next_attempt_at, created_at) VALUES (?,?,?,?,?)`,
          h.id, e.type, payload, ts, ts,
        );
      }
    }
    return auditId;
  });
}

export { json };
