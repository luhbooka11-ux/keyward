// Settings: profile, Discord webhook (owners & resellers), payment configuration (owners).
import { add, mount, h, icon, title, money } from '../lib/dom.js';
import { state, get, post, put, patch, del, isOwner, isReseller, refreshState } from '../lib/api.js';
import { pageHead, table, chip, confirmDialog, attempt, toast, tabs, lazy, when, buildForm, kv } from '../lib/ui.js';

import { botPanel } from './discordBot.js';

const CATEGORIES = ['keys', 'users', 'permissions', 'resellers', 'requests', 'payments', 'security', 'projects', 'system'];

function profile() {
  const u = state.user;
  const form = buildForm([
    { name: 'username', label: 'Username', value: u.username, maxLength: 32 },
    { name: 'email', label: 'Email', type: 'email', value: u.email, hint: 'Changing your email asks for your password and requires verifying the new address.' },
  ]);
  return h('div.grid.cols-2',
    h('div.card', h('div.card-head', h('h3', 'Profile')),
      u.emailVerified ? null : h('div.banner', icon('alert', 16), 'Your email address is not verified.', h('button.btn.sm', { onclick: () => attempt(() => post('/api/account/resend-verification'), state.mailConfigured ? 'Verification email sent' : 'Verification link written to the server console') }, 'Resend link')),
      form.el,
      h('button.btn.primary', { onclick: async () => {
        form.setErrors();
        try { await patch('/api/account/profile', form.values()); await refreshState(); toast('Profile updated'); location.reload(); } catch (e) { if (e.code !== 'CANCELLED') toast(e.message, 'error'); form.setErrors(e.fields); }
      } }, 'Save profile')),
    h('div.card', h('div.card-head', h('h3', 'Your access')),
      kv([
        ['Role', chip(u.role, u.role === 'staff' ? (u.staffOf === 'reseller' ? 'Reseller staff' : 'Owner staff') : title(u.role))],
        ['Permissions', u.role === 'owner' ? 'Full administrative access' : u.permissions.length ? h('div', u.permissions.map((p) => h('span.chip.gray', { style: { margin: '0 4px 4px 0' } }, p))) : 'None'],
        ['Two-factor', u.totpEnabled ? chip('ok', 'Enabled') : h('span', chip('warning', 'Off'), ' ', h('a', { href: '#/security' }, 'Turn on'))],
      ]),
      h('div.card-head', { style: { marginTop: '22px' } }, h('h3', 'Appearance')),
      h('div.row', ['light', 'dark'].map((t) => h('button.btn.sm', { class: document.documentElement.dataset.theme === t ? 'primary' : '', onclick: () => { document.documentElement.dataset.theme = t; try { localStorage.setItem('theme-choice', t); } catch { /* ignore */ } location.reload(); } }, icon(t === 'dark' ? 'moon' : 'sun', 14), title(t))))));
}

function webhook() {
  return lazy(() => get('/api/account/webhook'), (d, reload) => {
    const w = d.webhook;
    const form = buildForm([
      { name: 'url', label: w.configured ? 'Replace webhook URL (leave empty to keep the current one)' : 'Discord webhook URL', type: 'password', placeholder: 'https://discord.com/api/webhooks/…', autocomplete: 'off', maxLength: 400, hint: 'Stored encrypted. It is never shown again or sent to the browser.' },
      { name: 'enabled', label: 'Send events to this webhook', type: 'checkbox', value: w.configured ? w.enabled : true },
      { name: 'mutedCategories', label: 'Mute categories', type: 'checks', value: w.mutedCategories || [], options: CATEGORIES.filter((c) => isOwner() || !['security', 'projects', 'system'].includes(c)).map((c) => ({ value: c, label: title(c) })) },
    ]);
    form.controls.mutedCategories.style.columns = '2';
    return h('div.grid.cols-2',
      h('div.card', h('div.card-head', h('h3', 'Discord webhook'), h('div.right', w.configured ? chip(w.enabled ? 'active' : 'disabled', w.enabled ? 'Connected' : 'Disabled') : chip('gray', 'Not set up'))),
        h('p.muted.small', { style: { marginBottom: '12px' } }, isOwner()
          ? 'Your webhook receives platform-wide events: key actions, new members, permission changes, payments and every security alert.'
          : 'Your webhook receives events about your own keys, staff and account only — never other resellers’ activity or owner security alerts.'),
        w.configured ? kv([['Current webhook', h('span.mono', w.hint)], w.disabledReason ? ['Disabled because', h('span', { style: { color: 'var(--red)' } }, w.disabledReason)] : null, ['Updated', when(w.updatedAt)]]) : null,
        h('div', { style: { marginTop: '14px' } }, form.el),
        h('div.row',
          h('button.btn.primary', { onclick: async () => { const v = form.values(); if (await attempt(() => put('/api/account/webhook', { url: v.url || undefined, enabled: v.enabled, mutedCategories: v.mutedCategories }), 'Webhook saved')) reload(); } }, 'Save webhook'),
          w.configured ? h('button.btn', { onclick: async () => { if (await attempt(() => post('/api/account/webhook/test'), 'Test message queued — check your Discord channel')) setTimeout(reload, 6500); } }, icon('send', 15), 'Send test') : null,
          w.configured ? h('button.btn.ghost', { onclick: async () => { if (await confirmDialog({ title: 'Remove webhook', message: 'Events will no longer be sent to Discord.', confirmLabel: 'Remove', danger: true }) && await attempt(() => del('/api/account/webhook'), 'Webhook removed')) reload(); } }, 'Remove') : null)),
      h('div.card', h('div.card-head', h('h3', 'How to get a webhook URL')),
        h('ol.muted', { style: { paddingLeft: '18px', lineHeight: 1.8, margin: 0 } },
          h('li', 'In Discord, open the server and channel that should receive alerts (a private channel is best).'),
          h('li', 'Channel settings (gear icon) → Integrations → Webhooks → New Webhook.'),
          h('li', 'Name it, then press Copy Webhook URL.'),
          h('li', 'Paste it on the left, save, and press Send test.')),
        h('div.banner.info', { style: { marginTop: '14px' } }, icon('info', 16), 'Anyone holding the URL can post to that channel. Treat it like a password.')),
      h('div.card.span-2', h('div.card-head', h('h3', 'Delivery log'), h('div.right', h('button.btn.sm', { onclick: reload }, icon('refresh', 14), 'Refresh'))),
        table([
          { label: 'Queued', render: (x) => when(x.createdAt) }, { label: 'Event', render: (x) => h('span.mono', x.eventType) }, { label: 'Status', render: (x) => chip(x.status) },
          { label: 'Attempts', key: 'attempts' }, { label: 'Response', render: (x) => (x.statusCode ? `HTTP ${x.statusCode}` : x.error || '—') }, { label: 'Delivered', render: (x) => (x.deliveredAt ? when(x.deliveredAt) : '—') },
        ], d.deliveries, { empty: 'Nothing has been sent yet' }),
        h('p.muted.small', { style: { marginTop: '10px' } }, 'Failed deliveries are retried up to 6 times with increasing delays. A webhook that Discord reports as deleted is switched off automatically.')));
  });
}

function payments() {
  return lazy(() => Promise.all([get('/api/security/settings'), get('/api/resellers')]), ([s, r], reload) => {
    const p = s.settings.payments;
    const form = buildForm([
      { name: 'currencies', label: 'Accepted currencies (provider tickers, comma separated)', value: p.currencies.join(', '), hint: 'e.g. btc, ltc, eth, usdttrc20, xmr' },
      { name: 'min', label: 'Minimum deposit (USD)', type: 'number', value: p.minDepositCents / 100, min: 1, step: 1 },
      { name: 'max', label: 'Maximum deposit (USD)', type: 'number', value: p.maxDepositCents / 100, min: 1, step: 1 },
      { name: 'ttl', label: 'Payment window (minutes)', type: 'number', value: p.paymentTtlMinutes, min: 10 },
    ]);
    return h('div.grid.cols-2',
      h('div.card', h('div.card-head', h('h3', 'Deposit settings')), form.el, h('button.btn.primary', { onclick: async () => {
        const v = form.values();
        if (await attempt(() => put('/api/security/settings/payments', { currencies: v.currencies.split(',').map((c) => c.trim().toLowerCase()).filter(Boolean), minDepositCents: Math.round(v.min * 100), maxDepositCents: Math.round(v.max * 100), paymentTtlMinutes: v.ttl }), 'Payment settings saved')) reload();
      } }, 'Save')),
      h('div.card', h('div.card-head', h('h3', 'Payment provider'), h('div.right', chip(r.payments.ready ? 'ok' : 'warning', r.payments.ready ? 'Ready' : 'Not configured'))),
        kv([['Provider', h('b', r.payments.provider)], ['Deposit range', `${money(p.minDepositCents)} – ${money(p.maxDepositCents)}`]]),
        h('p.muted', { style: { marginTop: '12px' } }, 'Provider credentials live in the server’s .env file (never in the database or browser): PAYMENT_PROVIDER, NOWPAYMENTS_API_KEY and NOWPAYMENTS_IPN_SECRET. Restart the server after changing them.'),
        h('p.muted', { style: { marginTop: '8px' } }, 'Balances are credited only after the provider’s signed callback is verified and re-confirmed through the provider API. Key prices are set per project under Projects → Packages & pricing.')));
  });
}

export async function render(root, route) {
  const items = [{ id: 'profile', label: 'Profile' }, ...(isOwner() || isReseller() ? [{ id: 'webhook', label: 'Discord webhook' }] : []), { id: 'bot', label: 'Discord bot' }, ...(isOwner() ? [{ id: 'payments', label: 'Payments' }] : [])];
  let tab = items.some((i) => i.id === route.query.get('tab')) ? route.query.get('tab') : 'profile';
  const pane = h('div');
  const bar = h('div');
  const draw = () => {
    mount(bar, items.length > 1 ? tabs(items, tab, (t) => { tab = t; draw(); }) : '');
    mount(pane, { profile, webhook, payments, bot: botPanel }[tab]());
  };
  add(root, pageHead('Settings', 'Your profile, integrations and platform preferences.'), bar, pane);
  draw();
}
