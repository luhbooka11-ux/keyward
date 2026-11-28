// Encrypted database backups (VACUUM INTO -> AES-256-GCM file) and data-retention jobs.
import fs from 'node:fs';
import path from 'node:path';
import { db, get, all, run, now } from '../db.js';
import { config } from '../config.js';
import { encryptBuffer, sha256 } from '../lib/crypto.js';
import { getSetting } from './settings.js';
import { emit, SYSTEM } from './events.js';

export function runBackup(trigger = 'scheduled') {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const name = `backup-${stamp}.db.enc`;
  const tmp = path.join(config.backupDir, `.tmp-${stamp}.db`);
  try {
    fs.mkdirSync(config.backupDir, { recursive: true });
    db.exec(`VACUUM INTO '${tmp.replace(/'/g, "''")}'`);
    const enc = encryptBuffer(fs.readFileSync(tmp));
    fs.writeFileSync(path.join(config.backupDir, name), enc, { mode: 0o600 });
    fs.rmSync(tmp, { force: true });
    run("INSERT INTO backups (file, size_bytes, sha256, status, trigger, created_at) VALUES (?,?,?,'ok',?,?)", name, enc.length, sha256(enc), trigger, now());
    // Retention: keep the newest N files.
    const keep = getSetting('backups').keep;
    const files = fs.readdirSync(config.backupDir).filter((f) => /^backup-.*\.db\.enc$/.test(f)).sort().reverse();
    for (const f of files.slice(keep)) fs.rmSync(path.join(config.backupDir, f), { force: true });
    return { ok: true, file: name, sizeBytes: enc.length };
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    run("INSERT INTO backups (file, status, error, trigger, created_at) VALUES (?,'failed',?,?,?)", name, String(err.message).slice(0, 300), trigger, now());
    emit(SYSTEM, { type: 'system.backup_failed', category: 'system', severity: 'critical', title: 'Database backup failed', body: String(err.message).slice(0, 300), ownerOnly: true });
    return { ok: false, error: err.message };
  }
}

export function backupStatus() {
  const rows = all('SELECT id, file, size_bytes AS sizeBytes, sha256, status, error, trigger, created_at AS createdAt FROM backups ORDER BY id DESC LIMIT 20');
  const cfg = getSetting('backups');
  const lastOk = rows.find((r) => r.status === 'ok');
  return {
    settings: cfg, backups: rows.map((r) => ({ ...r, exists: r.status === 'ok' && fs.existsSync(path.join(config.backupDir, r.file)) })),
    lastSuccessAt: lastOk?.createdAt ?? null,
    healthy: !cfg.enabled || Boolean(lastOk && lastOk.createdAt > now() - cfg.intervalHours * 2 * 3600_000),
  };
}

export function backupIfDue() {
  const cfg = getSetting('backups');
  if (!cfg.enabled || config.dbPath === ':memory:') return false;
  const last = get("SELECT created_at FROM backups WHERE status = 'ok' ORDER BY id DESC LIMIT 1");
  if (last && last.created_at > now() - cfg.intervalHours * 3600_000) return false;
  runBackup('scheduled');
  return true;
}

/** Privacy retention: drop IP data and old events after the configured periods. */
export function runRetention() {
  const p = getSetting('privacy');
  const ts = now();
  const ipCut = ts - p.ipRetentionDays * 86400_000;
  const out = {
    authIps: run('UPDATE auth_events SET ip_enc = NULL, ip_hash = NULL WHERE created_at < ? AND ip_hash IS NOT NULL', ipCut).changes,
    sessionIps: run('UPDATE auth_sessions SET ip_enc = NULL, ip_hash = NULL WHERE created_at < ? AND ip_hash IS NOT NULL', ipCut).changes,
    securityIps: run('UPDATE security_events SET ip_enc = NULL, ip_hash = NULL WHERE created_at < ? AND ip_hash IS NOT NULL', ipCut).changes,
    keyIps: run('UPDATE license_keys SET last_ip_enc = NULL WHERE last_auth_at IS NOT NULL AND last_auth_at < ? AND last_ip_enc IS NOT NULL', ipCut).changes,
    authEvents: run('DELETE FROM auth_events WHERE created_at < ?', ts - p.authEventRetentionDays * 86400_000).changes,
    logins: run('DELETE FROM login_history WHERE created_at < ?', ts - p.loginHistoryRetentionDays * 86400_000).changes,
    nonces: run('DELETE FROM auth_nonces WHERE expires_at < ?', ts).changes,
    authSessions: run('DELETE FROM auth_sessions WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)', ts - 7 * 86400_000, ts - 7 * 86400_000).changes,
    sessions: run('DELETE FROM sessions WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)', ts - 7 * 86400_000, ts - 7 * 86400_000).changes,
    tokens: run('DELETE FROM user_tokens WHERE expires_at < ?', ts - 7 * 86400_000).changes,
    deliveries: run("DELETE FROM webhook_deliveries WHERE status != 'pending' AND created_at < ?", ts - 30 * 86400_000).changes,
  };
  return out;
}
