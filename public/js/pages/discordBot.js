// Settings → Discord bot. Owners and resellers connect their own bot; anyone
// allowed to use a bot links their Discord account with a one-time code.
import { h, icon, ago } from '../lib/dom.js';
import { get, post, put, del, isOwner, isReseller } from '../lib/api.js';
import { table, chip, modal, confirmDialog, attempt, lazy, when, buildForm, kv, copyButton, emptyState } from '../lib/ui.js';

const STATUS = { online: ['ok', 'Online'], connecting: ['pending', 'Connecting…'], error: ['failed', 'Stopped'], offline: ['gray', 'Offline'] };
const statusChip = (s) => chip(STATUS[s]?.[0] || 'gray', STATUS[s]?.[1] || s);

async function linkCode(bot, done = () => {}) {
  let r;
  try {
    r = await post('/api/discord/link-code', { botId: bot.id });
  } catch (e) {
    return modal({ title: 'Link your Discord account', body: emptyState(e.message, 'alert') });
  }
  return modal({
    title: 'Link your Discord account', onClose: done,
    body: h('div.col',
      h('p.muted', `In any server that has ${r.botUsername} (or in a direct message with it), run this command. The code works once and expires in 10 minutes.`),
      h('div.row', h('div.secret.mono.grow', { style: { fontSize: '16px', fontWeight: 600 } }, r.command), copyButton(r.command, 'Command copied')),
      h('div.banner.info', icon('info', 16), 'Whoever runs this command gets to act as you through the bot. Do not share the code.')),
  });
}

const linksTable = (links, reload, showUser) => table([
  { label: 'Discord account', render: (l) => h('div', h('b', l.discordUsername), h('div.small.mono.muted', l.discordUserId)) },
  ...(showUser ? [{ label: 'Acts as', render: (l) => l.username }] : []),
  { label: 'Linked', render: (l) => when(l.createdAt) }, { label: 'Last used', render: (l) => h('span.muted', ago(l.lastUsedAt)) },
  { label: '', class: 'actions', render: (l) => h('button.btn.sm', { onclick: async () => { if (await confirmDialog({ title: 'Unlink Discord account', message: `${l.discordUsername} will no longer be able to run commands.`, confirmLabel: 'Unlink', danger: true }) && await attempt(() => del(`/api/discord/links/${l.id}`), 'Discord account unlinked')) reload(); } }, 'Unlink') },
], links, { empty: 'No Discord account is linked yet' });

/** Account holders (owner / reseller): full configuration. */
function ownerPanel() {
  return lazy(() => get('/api/discord/bot'), (d, reload) => {
    const b = d.bot;
    const form = buildForm([
      { name: 'token', label: b ? 'Replace bot token (leave empty to keep the current one)' : 'Bot token', type: 'password', autocomplete: 'off', maxLength: 200, placeholder: 'Paste the token from the Discord Developer Portal', hint: 'Stored encrypted and never shown again.' },
      { name: 'enabled', label: 'Bot is switched on', type: 'checkbox', value: b ? b.enabled : true },
      { name: 'allowStaff', label: isOwner() ? 'Let my team (staff and other owners) link and use this bot' : 'Let my staff link and use this bot', hint: 'Each person links their own Discord account and keeps their own dashboard permissions.', type: 'checkbox', value: b ? b.allowStaff : false },
      { name: 'maxPerCommand', label: 'Maximum keys per command', type: 'number', value: b ? b.maxPerCommand : 25, min: 1, max: 100 },
      { name: 'dailyKeyLimit', label: 'Maximum keys per 24 hours through the bot (0 = no limit)', type: 'number', value: b ? b.dailyKeyLimit : 200, min: 0, hint: 'Caps the damage if a linked Discord account is ever compromised.' },
    ]);
    const save = async () => {
      const v = form.values();
      if (await attempt(() => put('/api/discord/bot', { token: v.token || undefined, enabled: v.enabled, allowStaff: v.allowStaff, maxPerCommand: v.maxPerCommand ?? 25, dailyKeyLimit: v.dailyKeyLimit ?? 0 }), b ? 'Bot settings saved' : 'Bot connected')) setTimeout(reload, 1200);
    };
    return h('div.grid.cols-2',
      h('div.card', h('div.card-head', h('h3', 'Discord bot'), h('div.right', b ? statusChip(b.status) : chip('gray', 'Not connected'))),
        h('p.muted.small', { style: { marginBottom: '12px' } }, isReseller()
          ? 'Connect your own bot to generate and manage your keys from Discord. Keys bought through the bot come out of your balance at the same package prices.'
          : 'Connect your own bot to generate and manage keys from Discord. Commands run with the permissions of whoever is linked.'),
        b ? kv([
          ['Bot', h('b', b.botUsername)], ['Application ID', h('span.mono', b.applicationId)],
          ['Status', h('span', statusChip(b.status), b.connectedAt && b.status === 'online' ? h('span.muted.small', ` since ${ago(b.connectedAt)}`) : null)],
          b.lastError && b.status !== 'online' ? ['Last problem', h('span', { style: { color: 'var(--red)' } }, b.lastError)] : null,
          ['Used today', `${d.keysToday} key${d.keysToday === 1 ? '' : 's'}${b.dailyKeyLimit ? ` of ${b.dailyKeyLimit}` : ''}`],
        ]) : null,
        h('div', { style: { marginTop: '14px' } }, form.el),
        h('div.row',
          h('button.btn.primary', { onclick: save }, b ? 'Save' : 'Connect bot'),
          b ? h('a.btn', { href: b.inviteUrl, target: '_blank', rel: 'noopener noreferrer' }, icon('link', 15), 'Invite to a server') : null,
          b && b.enabled ? h('button.btn', { onclick: async () => { if (await attempt(() => post('/api/discord/bot/reconnect'), 'Reconnecting…')) setTimeout(reload, 2500); } }, icon('refresh', 15), 'Reconnect') : null,
          b ? h('button.btn.ghost', { onclick: async () => { if (await confirmDialog({ title: 'Disconnect bot', message: 'The bot goes offline and every linked Discord account is removed.', confirmLabel: 'Disconnect', danger: true }) && await attempt(() => del('/api/discord/bot'), 'Bot disconnected')) reload(); } }, 'Disconnect') : null)),
      h('div.card', h('div.card-head', h('h3', 'Set it up')),
        h('ol.muted', { style: { paddingLeft: '18px', lineHeight: 1.75, margin: 0 } },
          h('li', 'Open ', h('a', { href: 'https://discord.com/developers/applications', target: '_blank', rel: 'noopener noreferrer' }, 'discord.com/developers/applications'), ' → New Application.'),
          h('li', 'In the Bot tab press Reset Token and copy it. No privileged intents are needed.'),
          h('li', 'Paste the token on the left and press Connect bot.'),
          h('li', 'Press Invite to a server and add the bot to your Discord server.'),
          h('li', 'Press Link my Discord below and run the ', h('code', '/link'), ' command it gives you.')),
        h('div.banner', { style: { marginTop: '14px' } }, icon('alert', 16), 'The bot token is a password for your bot. Never post it in chat or share it.'),
        h('div.card-head', { style: { marginTop: '18px' } }, h('h3', 'Commands')),
        h('div.list', d.commands.map((c) => h('div.list-item', h('span.mono', { style: { minWidth: '92px', fontWeight: 600 } }, `/${c.name}`), h('div.grow.small.muted', c.sub.length ? `${c.description}: ${c.sub.join(', ')}` : c.description))))),
      h('div.card.span-2', h('div.card-head', h('h3', 'Linked Discord accounts'), h('div.right', b && b.enabled ? h('button.btn.sm.primary', { onclick: () => linkCode(b, reload) }, icon('link', 14), 'Link my Discord') : null)),
        b ? linksTable(d.links, reload, true) : emptyState('Connect a bot first, then link your Discord account to it.', 'link')),
      h('div.card.span-2', h('div.card-head', h('h3', 'Recent bot commands'), h('div.right', h('button.btn.sm', { onclick: reload }, icon('refresh', 14), 'Refresh'))),
        table([
          { label: 'When', render: (l) => when(l.createdAt) }, { label: 'Discord user', key: 'discordUsername' }, { label: 'Command', render: (l) => h('span.mono', `/${l.command}`) },
          { label: 'Result', render: (l) => chip(l.success ? 'ok' : 'failed', l.success ? 'OK' : 'Refused') }, { label: 'Detail', render: (l) => l.detail || '—' }, { label: 'Keys', render: (l) => l.keysCreated || '—' },
        ], d.log, { empty: 'No commands have been run yet' }),
        h('p.muted.small', { style: { marginTop: '10px' } }, 'Key actions taken through the bot also appear in the audit log as “<user> via Discord”.')));
  });
}

/** Staff: can only link to a bot their owner / reseller opened up to the team. */
function staffPanel() {
  return lazy(() => get('/api/discord/available'), (d, reload) => h('div.grid.cols-2',
    h('div.card', h('div.card-head', h('h3', 'Discord bot')),
      d.bots.length
        ? [h('p.muted', { style: { marginBottom: '12px' } }, 'Link your Discord account to run commands with your own dashboard permissions.'),
          h('div.list', d.bots.map((b) => h('div.list-item', h('div.bullet', icon('zap', 15)), h('div.grow', h('div.t', b.botUsername), h('div.s', `Run by ${b.owner}`)), statusChip(b.status), h('button.btn.sm.primary', { onclick: () => linkCode(b, reload) }, 'Link my Discord'))))]
        : emptyState('No Discord bot is available to you. The account you work for has not connected one, or has not opened it to staff.', 'zap')),
    h('div.card', h('div.card-head', h('h3', 'My linked Discord accounts')), linksTable(d.links, reload, false))));
}

export const botPanel = () => (isOwner() || isReseller() ? ownerPanel() : staffPanel());
