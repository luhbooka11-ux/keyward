// Overview dashboards: owner (platform-wide), reseller (own business), staff (scoped summary).
import { add, mount, h, icon, money, num, ago, initials, title } from '../lib/dom.js';
import { state, get, isOwner, isReseller } from '../lib/api.js';
import { pageHead, card, headRight, chip, emptyState, segmented, lazy } from '../lib/ui.js';
import { pillBars, stackedBars, gauge, areaLine, miniBars, legend } from '../lib/charts.js';

const ACTION_ICON = { created: 'plus', activated: 'zap', paused: 'pause', reactivated: 'play', banned: 'ban', unbanned: 'check', revoked: 'ban', hwid_reset: 'cpu', expiration_changed: 'clock', plan_changed: 'hash', sessions_revoked: 'logout', account_banned: 'ban', account_unbanned: 'check', redeemed: 'key', updated: 'settings' };
const ACTION_TONE = { banned: 'critical', revoked: 'critical', account_banned: 'critical', paused: 'warning', hwid_reset: 'info', expiration_changed: 'info' };

function stat({ label, value, foot, delta, href, hero, small }) {
  return h('div.card.stat', { class: [hero ? 'hero' : '', small ? 'sm' : ''] },
    h('h4', label),
    href ? h('a.go', { href, 'aria-label': `Open ${label}` }, icon('arrowUpRight', 16, 2.2)) : null,
    h('div.value', value),
    h('div.foot', delta !== undefined ? h('span.delta', delta) : null, h('span', foot)));
}

const activityList = (rows) => rows.length ? h('div.list', rows.map((a) => h('a.list-item', { href: `#/keys?open=${a.keyId}`, style: { color: 'inherit', textDecoration: 'none' } },
  h('div.bullet', { class: ACTION_TONE[a.action] || '' }, icon(ACTION_ICON[a.action] || 'key', 15)),
  h('div.grow', h('div.t', `${title(a.action)} · `, h('span.mono', a.keyHint)), h('div.s', `${a.actor || (a.actorType === 'client' ? 'Client app' : title(a.actorType))} · ${a.project}`)),
  h('span.small.muted.nowrap', ago(a.createdAt))))) : emptyState('No key activity yet', 'key');

const moneyList = (rows, empty) => rows.length ? h('div.list', rows.map((r) => h('div.list-item',
  h('div.avatar.sm.r-reseller', initials(r.reseller)),
  h('div.grow', h('div.t', r.reseller), h('div.s', r.description || ago(r.createdAt))),
  h('b.nowrap', money(r.amountCents))))) : emptyState(empty, 'coins');

const short = (v, axis) => (axis ? (v >= 100000 ? `$${Math.round(v / 100000)}k` : `$${Math.round(v / 100)}`) : money(v));

function topUps(load) {
  // The big "how much has been topped up" chart, with a range switch.
  const body = h('div');
  const draw = async (days) => {
    const d = await load(days);
    mount(body, 
      h('div.row', { style: { alignItems: 'flex-end', marginBottom: '12px' } },
        h('div', h('div.muted.small', `Top-ups · last ${days} days`), h('div', { style: { fontSize: '38px', fontWeight: 600, letterSpacing: '-.03em' } }, money(d.deposits))),
        h('div.right', legend([{ color: 'var(--g600)', label: 'Top-ups (deposits)' }, { color: '#e5a43a', label: 'Key purchases' }]))),
      stackedBars(d.days, [{ name: 'Top-ups', color: 'var(--g600)', values: d.depositSeries }, { name: 'Purchases', color: '#e5a43a', values: d.purchaseSeries }], { format: short }));
  };
  const seg = segmented([{ value: 7, label: '7d' }, { value: 30, label: '30d' }, { value: 90, label: '90d' }], 30, (v) => draw(v).catch(() => {}));
  draw(30).catch(() => {});
  return { body, seg };
}

async function ownerView(root) {
  const d = await get('/api/overview?days=30');
  const last7 = (arr) => arr.slice(-7);
  const days7 = last7(d.series.days);
  const auth7 = last7(d.series.authOk).map((v, i) => v + last7(d.series.authFailed)[i]);
  const k = d.keys;
  const other = k.banned + k.paused + k.revoked;
  const pct = k.total ? Math.round((k.active / k.total) * 100) : 0;
  const tu = topUps(async (days) => {
    const x = days === 30 ? d : await get(`/api/overview?days=${days}`);
    return { days: x.series.days, deposits: x.money.depositsCents, depositSeries: x.series.deposits, purchaseSeries: x.series.purchases };
  });
  const roleChip = (u) => chip(u.role, u.role === 'staff' ? (u.staffOf === 'reseller' ? `Staff · ${u.resellerName}` : 'Staff') : title(u.role));

  add(root, 
    pageHead('Dashboard', 'Every project, key, reseller and security signal in one place.',
      h('a.btn.primary', { href: '#/projects?new=1' }, icon('plus', 16, 2.4), 'Add Project'),
      h('a.btn.outline', { href: '#/keys?new=1' }, 'Generate Keys')),
    h('div.grid.cols-4',
      stat({ label: 'Total Projects', value: num(d.totals.projects), delta: `+${d.totals.projectsLast30}`, foot: 'using your auth · last 30 days', href: '#/projects', hero: true }),
      stat({ label: 'Active Keys', value: num(k.active), delta: `+${k.last30}`, foot: 'keys created in 30 days', href: '#/keys?status=active' }),
      stat({ label: 'Registered Users', value: num(d.totals.appUsers), delta: `+${d.totals.appUsersLast30}`, foot: 'new accounts in 30 days', href: '#/users?tab=app' }),
      stat({ label: 'Pending Requests', value: num(d.totals.pendingRequests), foot: d.totals.pendingRequests ? 'waiting for review' : 'all caught up', href: '#/requests' }),

      h('div.card.span-2',
        h('div.card-head', h('h3', 'Authentication Activity'), h('div.right', h('span.small.muted', `${num(d.auth.total24h)} requests in 24h`))),
        pillBars(days7, auth7, { unit: 'auth requests' }),
        h('div.row.small.muted', { style: { marginTop: '8px' } },
          h('span', `${num(d.auth.ok24h)} successful`), h('span', '·'), h('span', `${num(d.auth.failed24h)} failed`), h('span', '·'), h('span', `${num(d.totals.activeSessions)} live sessions`))),
      h('div.card',
        h('div.card-head', h('h3', 'Review Queue')),
        h('div', { style: { fontSize: '22px', fontWeight: 600, color: 'var(--g700)', lineHeight: 1.2 } }, d.totals.pendingOwnerRequests ? `${d.totals.pendingOwnerRequests} staff request${d.totals.pendingOwnerRequests === 1 ? '' : 's'} need you` : 'No requests waiting on you'),
        h('p.muted.small', { style: { margin: '8px 0 16px' } }, `${d.totals.pendingRequests - d.totals.pendingOwnerRequests} more with resellers · ${d.money.pendingCount} pending payment${d.money.pendingCount === 1 ? '' : 's'}`),
        h('a.btn.primary.block', { href: '#/requests' }, icon('inbox', 16), 'Review Requests')),
      h('div.card.row-2',
        h('div.card-head', h('h3', 'Projects'), h('div.right', h('a.btn.sm.outline', { href: '#/projects?new=1' }, icon('plus', 13, 2.4), 'New'))),
        d.projects.length ? h('div.list', d.projects.map((p) => h('a.list-item', { href: `#/projects/${p.id}`, style: { color: 'inherit', textDecoration: 'none' } },
          h('div.bullet', icon('folder', 15)),
          h('div.grow', h('div.t', p.name), h('div.s', `${num(p.keys)} keys · ${num(p.users)} users`)),
          p.status === 'disabled' ? chip('disabled') : null))) : emptyState('Create your first project to get an application ID.', 'folder')),

      h('div.card.span-2',
        h('div.card-head', h('h3', 'Team & Accounts'), h('div.right', h('a.btn.sm.outline', { href: '#/users?new=1' }, icon('plus', 13, 2.4), 'Add Member'))),
        h('div.list', d.team.map((u) => h('div.list-item',
          h('div.avatar.sm', { class: `r-${u.role}` }, initials(u.username)),
          h('div.grow', h('div.t', u.username), h('div.s', `${u.email} · last seen ${ago(u.lastLoginAt)}`)),
          u.status !== 'active' ? chip(u.status) : null, roleChip(u)))),
        h('div.row.small.muted', { style: { marginTop: '10px' } }, `${d.totals.owners} owner${d.totals.owners === 1 ? '' : 's'} · ${d.totals.resellers} reseller${d.totals.resellers === 1 ? '' : 's'} · ${d.totals.staff} staff`, h('a.right', { href: '#/users' }, 'View all'))),
      h('div.card',
        h('div.card-head', h('h3', 'Key Status')),
        gauge([{ value: k.active, color: 'var(--g700)' }, { value: k.expired, color: 'var(--g300)' }, { value: other, hatch: true }], { label: `${pct}%`, sub: 'Keys active' }),
        legend([{ color: 'var(--g700)', label: `Active ${num(k.active)}` }, { color: 'var(--g300)', label: `Expired ${num(k.expired)}` }, { color: 'var(--hatch)', label: `Banned / paused ${num(other)}` }])),

      h('div.card.span-3', h('div.card-head', h('h3', 'Reseller Top-ups'), h('div.right', tu.seg)), tu.body),
      h('div.col',
        stat({ label: 'All-time top-ups', value: money(d.money.allTimeDepositsCents), foot: 'verified crypto deposits', small: true }),
        stat({ label: 'All-time purchases', value: money(d.money.allTimePurchasesCents), foot: 'spent on keys by resellers', small: true }),
        stat({ label: 'Held in balances', value: money(d.money.heldBalanceCents), foot: `${d.money.pendingCount} pending · ${money(d.money.pendingCents)}`, small: true, href: '#/reseller' })),

      h('div.card.dark-card',
        h('div.card-head', h('h3', 'Security Events')),
        h('div.big', num(d.auth.securityEvents24h)),
        h('div.muted.small', 'in the last 24 hours'),
        h('div', { style: { margin: '10px 0 12px' } }, miniBars(d.series.days.slice(-14), d.series.security.slice(-14), { height: 44, color: '#6fdc9b', unit: 'events' })),
        h('a.btn.sm', { href: '#/security?tab=events', style: { background: '#fff', color: '#0b3a23' } }, 'Open security')),
      card('Security Trend', headRight(h('span.small.muted', '30 days')), areaLine(d.series.days, d.series.security, { color: '#d9822b', unit: 'events' })),
      h('div.card.span-2', h('div.card-head', h('h3', 'Keys Created'), h('div.right', h('span.small.muted', 'last 30 days'))), areaLine(d.series.days, d.series.keysCreated, { unit: 'keys' })),

      h('div.card.span-2', h('div.card-head', h('h3', 'Recent Key Activity'), h('div.right', h('a.small', { href: '#/keys' }, 'All keys'))), activityList(d.recent.keyActivity)),
      h('div.card.span-2', h('div.card-head', h('h3', 'Recent Top-ups')), moneyList(d.recent.deposits, 'No deposits yet')),
      h('div.card.span-2', h('div.card-head', h('h3', 'Recent Purchases')), moneyList(d.recent.purchases, 'No purchases yet')),
      h('div.card.span-2', h('div.card-head', h('h3', 'Recent Security Events'), h('div.right', h('a.small', { href: '#/security?tab=events' }, 'View all'))),
        d.recent.securityEvents.length ? h('div.list', d.recent.securityEvents.map((e) => h('div.list-item',
          h('div.bullet', { class: e.severity }, icon(e.severity === 'critical' ? 'alert' : 'shield', 15)),
          h('div.grow', h('div.t', title(e.type.split('.').pop())), h('div.s', { title: e.summary }, e.summary)),
          h('span.small.muted.nowrap', ago(e.createdAt))))) : emptyState('No security events recorded', 'shield')),

      stat({ label: 'Expired keys', value: num(k.expired), foot: 'past their expiration', small: true, href: '#/keys?status=expired' }),
      stat({ label: 'Banned keys', value: num(k.banned), foot: `${num(k.paused)} paused · ${num(k.revoked)} revoked`, small: true, href: '#/keys?status=banned' }),
      stat({ label: 'Resellers', value: num(d.totals.resellers), foot: 'reseller accounts', small: true, href: '#/reseller' }),
      stat({ label: 'Staff', value: num(d.totals.staff), foot: 'staff accounts', small: true, href: '#/users' })));
}

async function resellerView(root) {
  const d = await get('/api/overview/reseller?days=30');
  const k = d.keys;
  const tu = topUps(async (days) => {
    const x = days === 30 ? d : await get(`/api/overview/reseller?days=${days}`);
    return { days: x.series.days, deposits: x.series.deposits.reduce((a, b) => a + b, 0), depositSeries: x.series.deposits, purchaseSeries: x.series.purchases };
  });
  add(root, 
    pageHead('Dashboard', 'Your balance, keys and team at a glance.',
      h('a.btn.primary', { href: '#/reseller?deposit=1' }, icon('plus', 16, 2.4), 'Add Funds'),
      h('a.btn.outline', { href: '#/reseller' }, 'Buy Keys')),
    h('div.grid.cols-4',
      stat({ label: 'Balance', value: money(d.balanceCents), foot: `${d.pendingPayments.count} pending · ${money(d.pendingPayments.cents)}`, href: '#/reseller', hero: true }),
      stat({ label: 'Active Keys', value: num(k.active), delta: `+${k.last30}`, foot: 'created in 30 days', href: '#/keys?status=active' }),
      stat({ label: 'Keys Created', value: num(k.total), foot: `${num(k.expired)} expired`, href: '#/keys' }),
      stat({ label: 'Staff Requests', value: num(d.pendingStaffRequests), foot: d.pendingStaffRequests ? 'waiting for review' : 'all caught up', href: '#/requests' }),
      h('div.card.span-3', h('div.card-head', h('h3', 'Deposits & Purchases'), h('div.right', tu.seg)), tu.body),
      h('div.col',
        stat({ label: 'Total deposited', value: money(d.totalDepositedCents), foot: 'verified deposits', small: true }),
        stat({ label: 'Total spent', value: money(d.totalSpentCents), foot: 'on license keys', small: true }),
        stat({ label: 'Staff members', value: num(d.staff), foot: 'under your account', small: true, href: '#/users' })),
      h('div.card.span-2', h('div.card-head', h('h3', 'Recent Key Activity')), activityList(d.recent.keyActivity)),
      card('Recent Purchases', d.recent.purchases.length ? h('div.list', d.recent.purchases.map((p) => h('div.list-item',
        h('div.bullet', icon('key', 15)), h('div.grow', h('div.t', `${p.quantity} × ${p.package}`), h('div.s', `${p.project} · ${ago(p.createdAt)}`)), h('b', money(p.totalCents))))) : emptyState('No purchases yet', 'coins')),
      card('Key Status', gauge([{ value: k.active, color: 'var(--g700)' }, { value: k.expired, color: 'var(--g300)' }, { value: k.banned + k.paused + k.revoked, hatch: true }], { label: `${k.total ? Math.round((k.active / k.total) * 100) : 0}%`, sub: 'Keys active' }))));
}

async function staffView(root) {
  const d = await get('/api/overview');
  add(root, pageHead('Dashboard', `Signed in as ${state.user.username}.`, h('a.btn.primary', { href: '#/requests?new=1' }, icon('plus', 16, 2.4), 'New Request')));
  if (!d.keys) return void add(root, emptyState('You do not have access to key information yet.'));
  add(root, h('div.grid.cols-4',
    stat({ label: 'Keys in your scope', value: num(d.keys.total), foot: 'visible to you', href: '#/keys', hero: true }),
    stat({ label: 'Active', value: num(d.keys.active), foot: 'currently valid', href: '#/keys?status=active' }),
    stat({ label: 'Expired', value: num(d.keys.expired), foot: 'past expiration', href: '#/keys?status=expired' }),
    stat({ label: 'My Pending Requests', value: num(d.myRequests), foot: 'awaiting review', href: '#/requests' }),
    card('Keys Created', headRight(h('span.small.muted', 'last 30 days')), areaLine(d.series.days, d.series.keysCreated, { unit: 'keys' })),
    h('div.card.span-2', h('div.card-head', h('h3', 'Recent Key Activity')), activityList(d.recent.keyActivity))));
  root.querySelector('.grid > .card:nth-child(5)')?.classList.add('span-2');
}

export async function render(root) {
  if (isOwner()) return ownerView(root);
  if (isReseller()) return resellerView(root);
  return staffView(root);
}
export { lazy };
