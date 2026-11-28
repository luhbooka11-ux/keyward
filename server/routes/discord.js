// Dashboard API for the optional Discord bot (owners and resellers connect their own).
import crypto from 'node:crypto';
import { Router } from 'express';
import { get, all, run, insert, now } from '../db.js';
import { seal, sha256 } from '../lib/crypto.js';
import { badRequest, conflict, forbidden, notFound, check, z, zId } from '../lib/errors.js';
import { rateLimit } from '../lib/ratelimit.js';
import { emit, actorOf } from '../services/events.js';
import { inspectToken, inviteUrl, syncBot } from '../services/discord.js';
import { canUseBot, COMMANDS } from '../services/discordCommands.js';
import { requireAuth, requireSudo } from '../middleware/auth.js';

export const router = Router();
router.use(requireAuth);

/** Only the account holder configures a bot — never staff. */
function requireBotOwner(req, res, next) {
  if (!['owner', 'reseller'].includes(req.user.role)) return next(forbidden('Only owners and resellers can connect a Discord bot'));
  next();
}
const scopeReseller = (u) => (u.role === 'reseller' ? u.resellerId : null);

/** Never includes the token. */
const view = (b) => ({
  id: b.id, botUsername: b.bot_username, applicationId: b.application_id, enabled: Boolean(b.enabled), allowStaff: Boolean(b.allow_staff),
  maxPerCommand: b.max_per_command, dailyKeyLimit: b.daily_key_limit, status: b.enabled ? b.status : 'offline', lastError: b.last_error,
  connectedAt: b.connected_at, updatedAt: b.updated_at, inviteUrl: inviteUrl(b.application_id),
});
const linkRows = (where, ...params) => all(
  `SELECT l.id, l.bot_id AS botId, l.discord_user_id AS discordUserId, l.discord_username AS discordUsername, u.username, u.id AS userId, l.created_at AS createdAt, l.last_used_at AS lastUsedAt
   FROM discord_links l JOIN users u ON u.id = l.user_id WHERE ${where} ORDER BY l.id DESC`, ...params);

router.get('/bot', requireBotOwner, (req, res) => {
  const b = get('SELECT * FROM discord_bots WHERE user_id = ?', req.user.id);
  res.json({
    bot: b ? view(b) : null,
    links: b ? linkRows('l.bot_id = ?', b.id) : [],
    log: b ? all('SELECT id, discord_username AS discordUsername, command, success, detail, keys_created AS keysCreated, created_at AS createdAt FROM discord_command_log WHERE bot_id = ? ORDER BY id DESC LIMIT 30', b.id).map((r) => ({ ...r, success: Boolean(r.success) })) : [],
    keysToday: b ? get('SELECT COALESCE(SUM(keys_created), 0) AS n FROM discord_command_log WHERE bot_id = ? AND created_at > ?', b.id, now() - 86400_000).n : 0,
    commands: COMMANDS.map((c) => ({ name: c.name, description: c.description, sub: (c.options || []).filter((o) => o.type === 1).map((o) => o.name) })),
  });
});

// Connecting a bot hands it the power to act for this account, so it needs re-authentication.
router.put('/bot', requireBotOwner, requireSudo, async (req, res) => {
  const b = check(z.object({
    token: z.string().trim().max(200).optional(), enabled: z.boolean().default(true), allowStaff: z.boolean().default(false),
    maxPerCommand: z.number().int().min(1).max(100).default(25), dailyKeyLimit: z.number().int().min(0).max(100000).default(200),
  }), req.body);
  const existing = get('SELECT * FROM discord_bots WHERE user_id = ?', req.user.id);
  if (!existing && !b.token) throw badRequest('Paste your bot token first');
  const ts = now();
  let id = existing?.id;
  if (b.token) {
    const info = await inspectToken(b.token);
    const taken = get('SELECT user_id FROM discord_bots WHERE application_id = ?', info.applicationId);
    if (taken && taken.user_id !== req.user.id) throw conflict('That bot is already connected to another account. Create a separate bot application for this account.');
    if (existing) {
      run('UPDATE discord_bots SET token_enc = ?, application_id = ?, bot_username = ?, enabled = ?, allow_staff = ?, max_per_command = ?, daily_key_limit = ?, last_error = NULL, updated_at = ? WHERE id = ?',
        seal(b.token), info.applicationId, info.username, b.enabled, b.allowStaff, b.maxPerCommand, b.dailyKeyLimit, ts, existing.id);
      // A different bot application starts with no linked accounts.
      if (existing.application_id !== info.applicationId) run('DELETE FROM discord_links WHERE bot_id = ?', existing.id);
    } else {
      id = insert('INSERT INTO discord_bots (user_id, scope, reseller_id, token_enc, application_id, bot_username, enabled, allow_staff, max_per_command, daily_key_limit, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
        req.user.id, req.user.role === 'owner' ? 'owner' : 'reseller', scopeReseller(req.user), seal(b.token), info.applicationId, info.username, b.enabled, b.allowStaff, b.maxPerCommand, b.dailyKeyLimit, ts, ts);
    }
  } else {
    run('UPDATE discord_bots SET enabled = ?, allow_staff = ?, max_per_command = ?, daily_key_limit = ?, updated_at = ? WHERE id = ?', b.enabled, b.allowStaff, b.maxPerCommand, b.dailyKeyLimit, ts, existing.id);
  }
  const saved = get('SELECT * FROM discord_bots WHERE id = ?', id);
  emit(actorOf(req), {
    type: existing ? 'discord.bot_updated' : 'discord.bot_connected', category: 'security', severity: 'warning',
    title: `${req.user.username} ${existing ? 'updated' : 'connected'} Discord bot ${saved.bot_username}`, targetType: 'discord_bot', targetId: saved.application_id,
    new: { enabled: Boolean(saved.enabled), allowStaff: Boolean(saved.allow_staff), maxPerCommand: saved.max_per_command, dailyKeyLimit: saved.daily_key_limit, tokenChanged: Boolean(b.token) },
    resellerId: scopeReseller(req.user), webhook: false, notify: req.user.role !== 'owner',
  });
  syncBot(id);
  res.json({ bot: view(get('SELECT * FROM discord_bots WHERE id = ?', id)) });
});

router.delete('/bot', requireBotOwner, requireSudo, (req, res) => {
  const b = get('SELECT * FROM discord_bots WHERE user_id = ?', req.user.id);
  if (!b) throw notFound('No bot connected');
  run('DELETE FROM discord_bots WHERE id = ?', b.id);
  syncBot(b.id); // row is gone: closes the connection
  emit(actorOf(req), { type: 'discord.bot_removed', category: 'security', severity: 'warning', title: `${req.user.username} disconnected Discord bot ${b.bot_username}`, targetType: 'discord_bot', targetId: b.application_id, resellerId: scopeReseller(req.user), webhook: false, notify: req.user.role !== 'owner' });
  res.json({ ok: true });
});

router.post('/bot/reconnect', requireBotOwner, (req, res) => {
  const b = get('SELECT * FROM discord_bots WHERE user_id = ?', req.user.id);
  if (!b) throw notFound('No bot connected');
  if (!b.enabled) throw badRequest('Enable the bot first');
  syncBot(b.id);
  res.json({ ok: true });
});

// Bots the signed-in user may link their Discord account to (their own, or their team's if allowed).
router.get('/available', (req, res) => {
  const bots = all('SELECT b.*, u.username AS owner FROM discord_bots b JOIN users u ON u.id = b.user_id WHERE b.enabled = 1').filter((b) => canUseBot(b, req.user));
  res.json({
    bots: bots.map((b) => ({ id: b.id, botUsername: b.bot_username, owner: b.owner, mine: b.user_id === req.user.id, status: b.status, inviteUrl: inviteUrl(b.application_id) })),
    links: linkRows('l.user_id = ?', req.user.id),
  });
});

const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
router.post('/link-code', rateLimit('auth_misc', (req) => `dcode:${req.user.id}`), (req, res) => {
  const { botId } = check(z.object({ botId: zId }), req.body);
  const b = get('SELECT * FROM discord_bots WHERE id = ? AND enabled = 1', botId);
  if (!b || !canUseBot(b, req.user)) throw notFound('Bot not found');
  const bytes = crypto.randomBytes(8);
  const code = Array.from(bytes, (x) => CODE_ALPHABET[x % 32]).join('');
  run('UPDATE discord_link_codes SET used_at = ? WHERE bot_id = ? AND user_id = ? AND used_at IS NULL', now(), b.id, req.user.id);
  run('INSERT INTO discord_link_codes (bot_id, user_id, code_hash, expires_at, created_at) VALUES (?,?,?,?,?)', b.id, req.user.id, sha256(`dlink:${code}`), now() + 600_000, now());
  const pretty = `${code.slice(0, 4)}-${code.slice(4)}`;
  res.status(201).json({ code: pretty, command: `/link code:${pretty}`, expiresAt: now() + 600_000, botUsername: b.bot_username });
});

router.delete('/links/:id', (req, res) => {
  const l = get('SELECT l.*, b.user_id AS bot_owner, b.bot_username, b.reseller_id, b.scope FROM discord_links l JOIN discord_bots b ON b.id = l.bot_id WHERE l.id = ?', check(zId, req.params.id));
  // You may remove your own link, or any link on a bot you own.
  if (!l || (l.user_id !== req.user.id && l.bot_owner !== req.user.id)) throw notFound('Link not found');
  run('DELETE FROM discord_links WHERE id = ?', l.id);
  emit(actorOf(req), { type: 'discord.unlinked', category: 'security', title: `Discord account ${l.discord_username} unlinked from ${l.bot_username}`, targetType: 'discord_user', targetId: l.discord_user_id, resellerId: l.reseller_id, ownerOnly: l.scope === 'owner', webhook: false, notify: false });
  res.json({ ok: true });
});
