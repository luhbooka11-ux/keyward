// Discord slash commands. Every command runs as the dashboard account the
// Discord user is linked to, through the same services the dashboard uses —
// so permissions, tenant scope, pricing and balance rules are identical.
import { get, all, run, now, tx } from '../db.js';
import { sha256 } from '../lib/crypto.js';
import { HttpError } from '../lib/errors.js';
import { hit } from '../lib/ratelimit.js';
import { loadUser, can } from './accounts.js';
import { emit } from './events.js';
import { keyScope, keyView, findKeyByValue, performKeyAction, generateKeys, purchaseKeys, projectSettings, EFF } from './keys.js';

const STR = 3;
const INT = 4;
const SUB = 1;
const keyOpt = { type: STR, name: 'key', description: 'The license key', required: true, max_length: 80 };

/** Definitions registered with Discord (bulk overwrite on every connect). */
export const COMMANDS = [
  { name: 'link', description: 'Link your Discord account to your dashboard account', options: [{ type: STR, name: 'code', description: 'One-time code from Settings → Discord bot', required: true, max_length: 20 }] },
  { name: 'unlink', description: 'Remove the link between this Discord account and the dashboard' },
  { name: 'help', description: 'Show what this bot can do' },
  { name: 'balance', description: 'Show your reseller balance' },
  { name: 'packages', description: 'List what you can generate keys for' },
  {
    name: 'gen', description: 'Generate license keys',
    options: [
      { type: STR, name: 'product', description: 'Package (resellers) or project (owners)', required: true, autocomplete: true },
      { type: INT, name: 'quantity', description: 'How many keys (default 1)', min_value: 1, max_value: 100 },
      { type: INT, name: 'days', description: 'Owners only: duration in days, 0 = lifetime', min_value: 0, max_value: 36500 },
      { type: STR, name: 'note', description: 'Optional note stored on the keys', max_length: 200 },
    ],
  },
  {
    name: 'key', description: 'Look up or manage a license key',
    options: [
      { type: SUB, name: 'info', description: 'Show status, expiry and devices', options: [keyOpt] },
      { type: SUB, name: 'reset-hwid', description: 'Clear the device binding', options: [keyOpt] },
      { type: SUB, name: 'pause', description: 'Pause the key', options: [keyOpt] },
      { type: SUB, name: 'resume', description: 'Reactivate a paused key', options: [keyOpt] },
      { type: SUB, name: 'ban', description: 'Ban the key', options: [keyOpt, { type: STR, name: 'reason', description: 'Reason', max_length: 200 }] },
      { type: SUB, name: 'unban', description: 'Unban the key', options: [keyOpt] },
      { type: SUB, name: 'extend', description: 'Add days (negative to shorten)', options: [keyOpt, { type: INT, name: 'days', description: 'Days to add', required: true, min_value: -3650, max_value: 3650 }] },
    ],
  },
  { name: 'stats', description: 'Key totals in your scope' },
];

const money = (c) => `$${(c / 100).toFixed(2)}`;
/** All replies are ephemeral: only the person who ran the command sees them. */
const reply = (content, embeds) => ({ type: 4, data: { content: content || undefined, embeds, flags: 64, allowed_mentions: { parse: [] } } });
const embed = (title, description, fields = [], color = 0x1f8a4f) => ({ title, description, color, fields: fields.filter(Boolean).map(([name, value, inline = true]) => ({ name, value: String(value), inline })) });

/** May this dashboard user operate this bot? Re-checked on every command. */
export function canUseBot(bot, user) {
  if (!user || user.status !== 'active') return false;
  if (user.role === 'owner' && !user.totpEnabled) return false; // same rule as the dashboard
  if (user.id === bot.user_id) return true;
  if (!bot.allow_staff) return false;
  if (bot.scope === 'owner') return user.role === 'owner' || user.isOwnerStaff;
  return user.isResellerStaff && user.resellerId === bot.reseller_id;
}

const ownerSide = (u) => u.role === 'owner' || u.isOwnerStaff;

/** Things the user can generate keys for: packages (reseller tenant) or projects (owner side). */
function products(user) {
  if (!can(user, 'keys.create')) return [];
  if (ownerSide(user)) {
    return all("SELECT id, name, settings FROM projects WHERE status = 'active' ORDER BY name").map((p) => ({ value: `project:${p.id}`, name: p.name, project: p }));
  }
  return all(
    `SELECT kp.id, kp.name, kp.duration_days, kp.price_cents, p.name AS project_name
     FROM key_packages kp JOIN projects p ON p.id = kp.project_id
     JOIN project_resellers pr ON pr.project_id = p.id AND pr.reseller_id = ?
     WHERE kp.enabled = 1 AND p.status = 'active' AND pr.can_generate = 1 ORDER BY p.name, kp.price_cents`, user.resellerId,
  ).map((k) => ({ value: `package:${k.id}`, name: `${k.project_name} · ${k.name} — ${money(k.price_cents)}`, pkg: k }));
}

const HELP = [
  '`/link code` — connect this Discord account (get a code in the dashboard: Settings → Discord bot)',
  '`/gen product quantity` — generate keys. Resellers pay from their balance; owners generate freely',
  '`/packages` — what you can generate keys for',
  '`/balance` — reseller balance',
  '`/key info|reset-hwid|pause|resume|ban|unban|extend` — look up or manage one key',
  '`/stats` — key totals',
  '`/unlink` — disconnect this Discord account',
].join('\n');

function expiryText(v) {
  if (v.lifetime) return 'Lifetime';
  if (v.pendingActivation) return `${Math.round(v.durationSeconds / 8640) / 10} days after first use`;
  return `<t:${Math.floor(v.expiresAt / 1000)}:R>`;
}

const HANDLERS = {
  balance(ctx) {
    const { user } = ctx;
    if (user.role === 'reseller') {
      const b = get('SELECT * FROM reseller_balances WHERE reseller_id = ?', user.resellerId);
      return reply(null, [embed('Balance', null, [['Available', money(b.balance_cents)], ['Total deposited', money(b.total_deposited_cents)], ['Total spent', money(b.total_spent_cents)]])]);
    }
    if (user.role === 'owner') {
      const held = get('SELECT COALESCE(SUM(balance_cents), 0) AS n FROM reseller_balances').n;
      return reply(`Owners generate keys without a balance. Resellers currently hold ${money(held)} in total.`);
    }
    throw new HttpError(403, 'FORBIDDEN', 'Balance information is only available to the account owner.');
  },

  packages(ctx) {
    const list = products(ctx.user);
    if (!list.length) return reply('Nothing is available to you yet. Ask the owner to enable a project and packages for your account.');
    return reply(null, [embed(ownerSide(ctx.user) ? 'Projects' : 'Key packages', list.map((p) => `• ${p.name}`).join('\n').slice(0, 3900))]);
  },

  gen(ctx) {
    const { user, bot, opts } = ctx;
    const quantity = Number(opts.quantity ?? 1);
    if (quantity > bot.max_per_command) throw new HttpError(400, 'LIMIT', `This bot allows at most ${bot.max_per_command} keys per command.`);
    if (bot.daily_key_limit > 0) {
      const used = get('SELECT COALESCE(SUM(keys_created), 0) AS n FROM discord_command_log WHERE bot_id = ? AND created_at > ?', bot.id, now() - 86400_000).n;
      if (used + quantity > bot.daily_key_limit) throw new HttpError(429, 'LIMIT', `Daily bot limit reached (${used}/${bot.daily_key_limit} keys in 24h). Use the dashboard, or raise the limit in Settings → Discord bot.`);
    }
    const product = products(user).find((p) => p.value === opts.product || p.name.toLowerCase() === String(opts.product || '').toLowerCase());
    if (!product) throw new HttpError(404, 'NOT_FOUND', 'Pick a product from the suggestions (start typing in the “product” field).');
    const note = String(opts.note || '').slice(0, 200);
    let keys;
    let fields;
    if (product.pkg) {
      // Reseller tenant: debits the balance and writes the ledger, exactly like the dashboard.
      const r = purchaseKeys(ctx.actor, user, { packageId: product.pkg.id, quantity, note });
      keys = r.keys;
      fields = [['Total', money(r.totalCents)], user.role === 'reseller' ? ['Balance left', money(r.balanceCents)] : null, ['Duration', product.pkg.duration_days ? `${product.pkg.duration_days} days` : 'Lifetime']];
    } else {
      const s = projectSettings(product.project);
      const days = opts.days === undefined ? s.defaultDurationDays : Number(opts.days);
      keys = generateKeys(ctx.actor, user, { projectId: product.project.id, quantity, note, plan: 'default', durationSeconds: days === 0 ? null : days * 86400, startsOnFirstUse: s.startOnFirstUse });
      fields = [['Duration', days === 0 ? 'Lifetime' : `${days} days`]];
    }
    ctx.keysCreated = keys.length;
    ctx.detail = `${keys.length} × ${product.name}`;
    return reply(null, [embed(`${keys.length} key${keys.length === 1 ? '' : 's'} · ${product.name}`.slice(0, 250), `\`\`\`\n${keys.map((k) => k.key).join('\n')}\n\`\`\``, fields)]);
  },

  key(ctx) {
    const { user, sub, opts } = ctx;
    const k = findKeyByValue(user, opts.key);
    const v = keyView(k, user);
    ctx.detail = `${sub} ${k.key_hint}`;
    if (sub === 'info') {
      return reply(null, [embed(`Key ${k.key_hint}`, null, [
        ['Status', v.status + (v.statusReason ? ` (${v.statusReason})` : '')], ['Project', v.projectName], ['Plan', v.plan], ['Expires', expiryText(v)],
        ['Devices', `${v.devices}/${v.maxDevices}`], ['Account', v.account?.username || 'none'], ['Last auth', v.lastAuthAt ? `<t:${Math.floor(v.lastAuthAt / 1000)}:R>` : 'never'],
        v.note ? ['Note', v.note, false] : null,
      ])]);
    }
    const [action, params, done] = {
      'reset-hwid': ['reset_hwid', {}, 'HWID binding reset'], pause: ['pause', {}, 'Key paused'], resume: ['reactivate', {}, 'Key reactivated'],
      ban: ['ban', { reason: opts.reason }, 'Key banned'], unban: ['unban', {}, 'Key unbanned'], extend: ['extend', { days: opts.days }, 'Expiration updated'],
    }[sub] || [];
    if (!action) throw new HttpError(400, 'BAD_REQUEST', 'Unknown subcommand');
    performKeyAction(ctx.actor, user, k, action, params, { meta: { via: 'discord', discordUser: ctx.du.id } });
    return reply(`${done}: \`${k.key_hint}\``);
  },

  stats(ctx) {
    if (!can(ctx.user, 'keys.view')) throw new HttpError(403, 'FORBIDDEN', 'You do not have access to key information.');
    const scope = keyScope(ctx.user);
    const ts = now();
    const r = get(
      `SELECT COUNT(*) AS total, SUM(CASE WHEN ${EFF} = 'active' THEN 1 ELSE 0 END) AS active, SUM(CASE WHEN ${EFF} = 'expired' THEN 1 ELSE 0 END) AS expired,
              SUM(CASE WHEN k.status = 'banned' THEN 1 ELSE 0 END) AS banned, SUM(CASE WHEN k.status = 'paused' THEN 1 ELSE 0 END) AS paused
       FROM license_keys k WHERE ${scope.sql}`, ts, ts, ...scope.params);
    return reply(null, [embed('Keys', null, [['Total', r.total], ['Active', r.active || 0], ['Expired', r.expired || 0], ['Banned', r.banned || 0], ['Paused', r.paused || 0]])]);
  },
};

function logCommand(bot, du, userId, command, success, detail, keys = 0) {
  run('INSERT INTO discord_command_log (bot_id, user_id, discord_user_id, discord_username, command, success, detail, keys_created, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
    bot.id, userId ?? null, du.id, du.name, command, success, String(detail || '').slice(0, 200), keys, now());
}

function link(bot, du, code) {
  // Guessing protection: a handful of attempts per Discord user, then a cool-down and an alert.
  if (hit(`dlink:${bot.id}:${du.id}`, 600_000) > 5) {
    if (hit(`dlink-alert:${bot.id}:${du.id}`, 3600_000) === 1) {
      emit({ userId: null, name: 'discord', role: 'system' }, { type: 'discord.link_attempts', category: 'security', severity: 'warning', title: 'Repeated Discord link attempts', body: `Discord user ${du.name} (${du.id}) keeps entering invalid link codes on ${bot.bot_username}.`, resellerId: bot.reseller_id, ownerOnly: bot.scope === 'owner', audit: false });
    }
    return { ok: false, text: 'Too many attempts. Wait a few minutes and generate a new code in the dashboard.' };
  }
  const normalized = String(code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const row = normalized.length >= 6 ? get('SELECT * FROM discord_link_codes WHERE code_hash = ? AND bot_id = ? AND used_at IS NULL AND expires_at > ?', sha256(`dlink:${normalized}`), bot.id, now()) : null;
  const user = row ? loadUser(row.user_id) : null;
  if (!row || !canUseBot(bot, user)) return { ok: false, text: 'That code is not valid (codes work once and expire after 10 minutes). Get a new one in the dashboard: Settings → Discord bot.' };
  tx(() => {
    run('UPDATE discord_link_codes SET used_at = ? WHERE id = ?', now(), row.id);
    run('DELETE FROM discord_links WHERE bot_id = ? AND discord_user_id = ?', bot.id, du.id);
    run('INSERT INTO discord_links (bot_id, user_id, discord_user_id, discord_username, created_at) VALUES (?,?,?,?,?)', bot.id, user.id, du.id, du.name, now());
    emit({ userId: user.id, name: user.username, role: user.role }, {
      type: 'discord.linked', category: 'security', severity: 'warning', title: `Discord account ${du.name} linked to ${user.username}`,
      body: `Commands from this Discord account on ${bot.bot_username} now run as ${user.username}.`, targetType: 'discord_user', targetId: du.id,
      resellerId: bot.reseller_id, ownerOnly: bot.scope === 'owner', userIds: [bot.user_id, user.id],
    });
  });
  return { ok: true, userId: user.id, text: `Linked. Commands you run here now act as **${user.username}** (${user.role}). Try \`/help\`.` };
}

/**
 * Turn one Discord interaction into its response payload.
 * Pure with respect to the network: the gateway layer sends whatever this returns.
 */
export async function handleInteraction(bot, i) {
  const raw = i.member?.user || i.user;
  if (!raw?.id || !i.data?.name) return null;
  const du = { id: String(raw.id), name: String(raw.global_name || raw.username || raw.id).slice(0, 64) };
  const name = i.data.name;
  let options = i.data.options || [];
  let sub = null;
  if (options[0]?.type === SUB) { sub = options[0].name; options = options[0].options || []; }
  const opts = Object.fromEntries(options.map((o) => [o.name, o.value]));
  const linked = get('SELECT * FROM discord_links WHERE bot_id = ? AND discord_user_id = ?', bot.id, du.id);
  const user = linked ? loadUser(linked.user_id) : null;
  const usable = canUseBot(bot, user);

  // Autocomplete for /gen product
  if (i.type === 4) {
    const typed = String(options.find((o) => o.focused)?.value || '').toLowerCase();
    const choices = usable ? products(user).filter((p) => p.name.toLowerCase().includes(typed)).slice(0, 25).map((p) => ({ name: p.name.slice(0, 100), value: p.value })) : [];
    return { type: 8, data: { choices } };
  }
  if (i.type !== 2) return null;

  const label = sub ? `${name} ${sub}` : name;
  if (name === 'help') return reply(null, [embed(`${bot.bot_username} commands`, HELP)]);
  if (name === 'link') {
    const r = link(bot, du, opts.code);
    logCommand(bot, du, r.userId, 'link', r.ok, r.ok ? 'linked' : 'invalid code');
    return reply(r.text);
  }
  if (!usable) {
    logCommand(bot, du, null, label, false, 'not linked');
    return reply('This Discord account is not linked to a dashboard account. Sign in to the dashboard, open **Settings → Discord bot**, get a link code and run `/link`.');
  }
  if (name === 'unlink') {
    run('DELETE FROM discord_links WHERE id = ?', linked.id);
    logCommand(bot, du, user.id, 'unlink', true, '');
    return reply('Unlinked. This Discord account can no longer run commands.');
  }
  const handler = HANDLERS[name];
  if (!handler) return reply('Unknown command. Try `/help`.');

  const ctx = {
    bot, user, du, sub, opts, keysCreated: 0, detail: '',
    // Shows up in the audit log, notifications and webhooks as "<user> via Discord".
    actor: { userId: user.id, name: `${user.username} via Discord`, role: user.role === 'staff' && user.resellerId ? 'reseller_staff' : user.role, requestId: `discord:${i.id}` },
  };
  try {
    const response = await handler(ctx);
    run('UPDATE discord_links SET last_used_at = ?, discord_username = ? WHERE id = ?', now(), du.name, linked.id);
    logCommand(bot, du, user.id, label, true, ctx.detail, ctx.keysCreated);
    return response;
  } catch (err) {
    if (!(err instanceof HttpError)) throw err;
    logCommand(bot, du, user.id, label, false, err.message);
    return reply(`Could not do that: ${err.message}`);
  }
}
