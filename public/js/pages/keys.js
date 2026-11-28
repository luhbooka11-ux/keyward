// License keys: searchable/sortable table, generation, purchase, detail and every key action.
import { add, mount, h, icon, fmtDateTime, ago, title, money, num } from '../lib/dom.js';
import { state, get, post, del, can, isOwner, qs } from '../lib/api.js';
import { pageHead, table, pager, chip, mono, copyButton, menuButton, modal, formModal, confirmDialog, attempt, toast, tabs, kv, emptyState, lazy, when } from '../lib/ui.js';

const u = () => state.user;
const ownerSide = () => u().role === 'owner' || (u().role === 'staff' && u().staffOf === 'owner');
const STATUSES = ['active', 'paused', 'banned', 'expired', 'revoked'];

export function expiry(k) {
  if (k.lifetime) return h('span.chip.gray', 'Lifetime');
  if (k.pendingActivation) return h('span.muted', `${Math.round(k.durationSeconds / 86400 * 10) / 10}d after first use`);
  return h('span', { title: new Date(k.expiresAt).toLocaleString() }, k.expiresAt < Date.now() ? `expired ${ago(k.expiresAt)}` : ago(k.expiresAt).replace(/^in /, 'in '));
}

/** Which actions the signed-in user may run directly (the server re-checks every one). */
function allowed(action) {
  const user = u();
  if (user.role === 'owner') return true;
  const perm = { reset_hwid: 'keys.reset_hwid', delete: 'keys.delete', extend: 'keys.extend', set_expiry: 'keys.extend', set_lifetime: 'keys.extend', pause: 'keys.pause', reactivate: 'keys.pause' }[action] || 'keys.ban';
  if (user.role === 'staff' && user.staffOf === 'owner') return can(perm);
  if (!['reset_hwid', 'delete'].includes(action)) return false; // reseller tenant
  return user.role === 'reseller' || can(perm);
}

async function act(key, action, body = {}, okMessage) {
  return attempt(() => (action === 'delete' ? del(`/api/keys/${key.id}`) : post(`/api/keys/${key.id}/action`, { action, ...body })), okMessage);
}

/** Run an action with the right confirmation / form. Returns true when something changed. */
export async function runAction(key, action) {
  const name = h('span.mono', key.hint);
  switch (action) {
    case 'pause': { const r = await confirmDialog({ title: 'Pause key', message: ['Pause ', name, '? Active sessions end immediately and the key stops authenticating until reactivated.'], confirmLabel: 'Pause key', reason: true }); return r && act(key, 'pause', r, 'Key paused'); }
    case 'reactivate': return act(key, 'reactivate', {}, 'Key reactivated');
    case 'ban': { const r = await confirmDialog({ title: 'Ban key', message: ['Ban ', name, '? All sessions are revoked.'], confirmLabel: 'Ban key', danger: true, reason: 'Reason shown to the client (optional)' }); return r && act(key, 'ban', r, 'Key banned'); }
    case 'unban': return act(key, 'unban', {}, 'Key unbanned');
    case 'revoke': return (await confirmDialog({ title: 'Permanently revoke key', message: 'Revocation cannot be undone. The key will never authenticate again.', confirmLabel: 'Revoke forever', danger: true, typeToConfirm: 'REVOKE' })) && act(key, 'revoke', {}, 'Key revoked');
    case 'reset_hwid': return (await confirmDialog({ title: 'Reset HWID', message: ['Clear the device binding on ', name, '? The next device to authenticate becomes the bound device.'], confirmLabel: 'Reset HWID' })) && act(key, 'reset_hwid', {}, 'HWID binding reset');
    case 'revoke_sessions': return (await confirmDialog({ title: 'Revoke sessions', message: 'End every active client session for this key? The client must authenticate again.', confirmLabel: 'Revoke sessions' })) && act(key, 'revoke_sessions', {}, 'Sessions revoked');
    case 'set_lifetime': return (await confirmDialog({ title: 'Make lifetime', message: ['Remove the expiration from ', name, '?'], confirmLabel: 'Set lifetime' })) && act(key, 'set_lifetime', {}, 'Key set to lifetime');
    case 'delete': return (await confirmDialog({ title: 'Delete key', message: ['Delete ', name, ' and its history? This cannot be undone.'], confirmLabel: 'Delete key', danger: true })) && act(key, 'delete', {}, 'Key deleted');
    case 'ban_account': { const r = await confirmDialog({ title: 'Ban account', message: `Ban the account “${key.account?.username}”? It will not be able to log in with any key.`, confirmLabel: 'Ban account', danger: true, reason: true }); return r && act(key, 'ban_account', r, 'Account banned'); }
    case 'unban_account': return act(key, 'unban_account', {}, 'Account unbanned');
    case 'extend': return formModal({ title: 'Change expiration', intro: 'Add days to extend, or enter a negative number to shorten.', submitLabel: 'Apply',
      fields: [{ name: 'days', label: 'Days', type: 'number', value: 30, step: 1 }], onSubmit: (v) => post(`/api/keys/${key.id}/action`, { action: 'extend', days: v.days }) }).then((r) => { if (r) toast('Expiration updated'); return r; });
    case 'set_expiry': return formModal({ title: 'Set custom expiration', submitLabel: 'Set date',
      fields: [{ name: 'expiresAt', label: 'Expires at', type: 'datetime', value: new Date((key.expiresAt || Date.now() + 30 * 86400e3) - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16) }],
      onSubmit: (v) => post(`/api/keys/${key.id}/action`, { action: 'set_expiry', expiresAt: v.expiresAt }) }).then((r) => { if (r) toast('Expiration updated'); return r; });
    case 'set_plan': return formModal({ title: 'Change plan', submitLabel: 'Change plan', fields: [{ name: 'plan', label: 'Plan', value: key.plan, maxLength: 40, hint: 'Your application receives this value after authentication.' }],
      onSubmit: (v) => post(`/api/keys/${key.id}/action`, { action: 'set_plan', plan: v.plan }) }).then((r) => { if (r) toast('Plan changed'); return r; });
    case 'update': return formModal({ title: 'Edit key', fields: [{ name: 'note', label: 'Note', value: key.note, maxLength: 200 }, { name: 'maxDevices', label: 'Device limit', type: 'number', value: key.maxDevices, min: 1, max: 100 }],
      onSubmit: (v) => post(`/api/keys/${key.id}/action`, { action: 'update', note: v.note, maxDevices: v.maxDevices }) }).then((r) => { if (r) toast('Key updated'); return r; });
    default: return false;
  }
}

/** Staff without direct permission file a request instead. */
export function requestFor(key, preset) {
  const resellerStaff = u().staffOf === 'reseller';
  const actions = [{ value: 'reset_hwid', label: 'HWID reset' }, { value: 'delete_key', label: 'Key deletion' }, ...(resellerStaff ? [] : [{ value: 'extend_key', label: 'Key extension' }, { value: 'change_status', label: 'Key status change' }]), { value: 'other', label: 'Other' }];
  return formModal({
    title: 'Submit request', intro: ['For key ', h('span.mono', key.hint), `. It goes to ${resellerStaff ? 'your reseller' : 'an owner'} for approval.`], submitLabel: 'Submit request',
    fields: [
      { name: 'action', label: 'Requested action', type: 'select', options: actions, value: preset || 'reset_hwid' },
      { name: 'days', label: 'Days to add (negative to shorten)', type: 'number', value: 30, show: (v) => v.action === 'extend_key' },
      { name: 'status', label: 'Change', type: 'select', options: [{ value: 'pause', label: 'Pause' }, { value: 'reactivate', label: 'Reactivate' }, { value: 'ban', label: 'Ban' }, { value: 'unban', label: 'Unban' }], show: (v) => v.action === 'change_status' },
      { name: 'reason', label: 'Reason', type: 'textarea', placeholder: 'Why is this needed?' },
    ],
    onSubmit: (v) => post('/api/requests', { action: v.action, keyId: key.id, reason: v.reason, ...(v.action === 'extend_key' ? { days: v.days } : {}), ...(v.action === 'change_status' ? { status: v.status } : {}) }),
  }).then((r) => { if (r) toast('Request submitted'); return r; });
}

function actionItems(k, done) {
  const run = (a) => async () => { if (await runAction(k, a)) done(); };
  const item = (a, label, ic, extra = {}) => (allowed(a) ? { label, icon: ic, onClick: run(a), ...extra } : null);
  const items = [
    k.status === 'active' || k.status === 'expired' ? item('pause', 'Pause', 'pause') : null,
    k.status === 'paused' ? item('reactivate', 'Reactivate', 'play') : null,
    item('reset_hwid', 'Reset HWID', 'cpu'),
    k.status !== 'revoked' && !k.lifetime ? item('extend', 'Extend / shorten', 'clock') : null,
    k.status !== 'revoked' ? item('set_expiry', 'Set custom expiration', 'clock') : null,
    k.status !== 'revoked' && !k.lifetime ? item('set_lifetime', 'Make lifetime', 'zap') : null,
    item('set_plan', 'Change plan', 'hash'),
    item('update', 'Edit note / devices', 'settings'),
    item('revoke_sessions', 'Revoke sessions', 'logout'),
    k.account ? (k.account.status === 'banned' ? item('unban_account', 'Unban account', 'user') : item('ban_account', 'Ban account', 'user', { danger: true })) : null,
    'sep',
    k.status === 'banned' ? item('unban', 'Unban', 'check') : k.status !== 'revoked' ? item('ban', 'Ban', 'ban', { danger: true }) : null,
    k.status !== 'revoked' ? item('revoke', 'Revoke permanently', 'ban', { danger: true }) : null,
    item('delete', 'Delete', 'trash', { danger: true }),
  ];
  if (u().role === 'staff' && can('requests.submit')) items.push('sep', { label: 'Submit a request…', icon: 'send', onClick: async () => { await requestFor(k); } });
  // trim leading / doubled separators
  return items.filter(Boolean).filter((it, i, arr) => it !== 'sep' || (i > 0 && arr[i - 1] !== 'sep' && i < arr.length - 1));
}

export function openKey(id, onChange = () => {}) {
  let tab = 'history';
  const body = lazy(() => get(`/api/keys/${id}`), (d, reload) => {
    const k = d.key;
    const changed = () => { onChange(); get(`/api/keys/${id}`).then(reload, () => m.close()); };
    const sections = [
      { id: 'history', label: 'History', count: d.history.length },
      { id: 'devices', label: 'Devices', count: d.devices.length },
      ...(d.ipHistory ? [{ id: 'ips', label: 'IP history', count: d.ipHistory.length }, { id: 'sessions', label: 'Sessions', count: d.sessions.length }, { id: 'activity', label: 'Auth activity', count: d.activity.length }] : []),
    ];
    const pane = h('div');
    const drawTab = () => {
      const content = {
        history: () => table([{ label: 'When', render: (r) => when(r.createdAt) }, { label: 'Action', render: (r) => title(r.action) }, { label: 'By', render: (r) => r.actor || title(r.actorType) }, { label: 'Change', render: (r) => (r.oldValue || r.newValue ? `${r.oldValue ?? '—'} → ${r.newValue ?? '—'}` : '—') }], d.history, { empty: 'No history yet' }),
        devices: () => table([{ label: 'Device', render: (r) => h('span.mono', r.hwid) }, { label: 'Status', render: (r) => chip(r.active ? 'active' : 'gray', r.active ? 'Bound' : 'Reset') }, { label: 'First seen', render: (r) => when(r.firstSeenAt) }, { label: 'Last seen', render: (r) => when(r.lastSeenAt) }, { label: 'Reset', render: (r) => (r.resetAt ? when(r.resetAt) : '—') }], d.devices, { empty: 'No device has been bound to this key' }),
        ips: () => table([{ label: 'IP address', render: (r) => h('span.mono', r.ip || 'removed (retention)') }, { label: 'First seen', render: (r) => when(r.firstSeenAt) }, { label: 'Last seen', render: (r) => when(r.lastSeenAt) }, { label: 'Requests', key: 'events' }, { label: 'Failures', key: 'failures' }], d.ipHistory, { empty: 'No authentication from any address yet' }),
        sessions: () => table([{ label: 'Started', render: (r) => when(r.createdAt) }, { label: 'Version', render: (r) => r.version || '—' }, { label: 'IP', render: (r) => h('span.mono', r.ip || '—') }, { label: 'Last seen', render: (r) => ago(r.lastSeenAt) }, { label: 'State', render: (r) => (r.active ? chip('active') : chip('gray', r.revokedAt ? `Ended: ${title(r.revokeReason || 'revoked')}` : 'Expired')) }], d.sessions, { empty: 'No sessions' }),
        activity: () => table([{ label: 'When', render: (r) => when(r.createdAt) }, { label: 'Call', key: 'type' }, { label: 'Result', render: (r) => chip(r.success ? 'ok' : 'failed', r.code) }, { label: 'Version', render: (r) => r.version || '—' }], d.activity, { empty: 'No authentication attempts yet' }),
      }[tab]();
      mount(pane, tabs(sections, tab, (t) => { tab = t; drawTab(); }), content);
    };
    drawTab();
    return [
      h('div.row', { style: { marginBottom: '14px' } }, h('div.secret.grow.mono', { style: { fontSize: '15px', fontWeight: 600 } }, k.key), copyButton(k.key, 'Key copied'), chip(k.status)),
      k.statusReason ? h('div.banner', icon('info', 16), `Reason: ${k.statusReason}`) : null,
      kv([
        ['Project', k.projectName], ['Plan', k.plan], ['Created', `${fmtDateTime(k.createdAt)}${k.creator ? ` by ${k.creator}` : ''}`],
        ['Expires', expiry(k)], ['Activated', k.activatedAt ? fmtDateTime(k.activatedAt) : 'Not used yet'],
        ['Account', k.account ? h('span', k.account.username, ' ', k.account.status === 'banned' ? chip('banned') : null) : 'None'],
        ['Devices', `${k.devices} of ${k.maxDevices} bound`], k.reseller ? ['Reseller', k.reseller] : null,
        ['Last authentication', k.lastAuthAt ? `${fmtDateTime(k.lastAuthAt)}${k.lastIp ? ` from ${k.lastIp}` : ''}` : 'Never'],
        k.note ? ['Note', k.note] : null,
      ]),
      h('div.row', { style: { margin: '16px 0' } },
        allowed('reset_hwid') ? h('button.btn.sm', { onclick: async () => { if (await runAction(k, 'reset_hwid')) changed(); } }, icon('cpu', 14), 'Reset HWID') : can('requests.submit') && u().role === 'staff' ? h('button.btn.sm', { onclick: () => requestFor(k, 'reset_hwid') }, icon('send', 14), 'Request HWID reset') : null,
        k.status === 'paused' && allowed('reactivate') ? h('button.btn.sm', { onclick: async () => { if (await runAction(k, 'reactivate')) changed(); } }, icon('play', 14), 'Reactivate') : null,
        (k.status === 'active' || k.status === 'expired') && allowed('pause') ? h('button.btn.sm', { onclick: async () => { if (await runAction(k, 'pause')) changed(); } }, icon('pause', 14), 'Pause') : null,
        allowed('extend') && !k.lifetime && k.status !== 'revoked' ? h('button.btn.sm', { onclick: async () => { if (await runAction(k, 'extend')) changed(); } }, icon('clock', 14), 'Extend') : null,
        h('span.right'),
        menuButton(() => actionItems(k, () => (k.__deleted ? m.close() : changed())), h('span.row', { style: { gap: '6px' } }, 'More actions', icon('chevronDown', 14)))),
      pane,
    ];
  });
  const m = modal({ title: 'License key', wide: true, body });
  return m;
}

/** Show freshly created keys once, with copy / download. */
function showNewKeys(keys, heading = 'Keys created') {
  const text = keys.map((k) => k.key).join('\n');
  modal({
    title: heading, wide: keys.length > 6,
    body: h('div.col', h('p.muted', `${keys.length} key${keys.length === 1 ? '' : 's'} ready. They also appear in the table.`),
      h('pre.secret.mono', { style: { maxHeight: '320px', overflow: 'auto', margin: 0, whiteSpace: 'pre-wrap' } }, text)),
    footer: [
      h('button.btn', { onclick: () => { const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: 'keys.txt' }); a.click(); URL.revokeObjectURL(a.href); } }, icon('download', 15), 'Download .txt'),
      h('button.btn.primary', { onclick: async () => { try { await navigator.clipboard.writeText(text); toast('Keys copied'); } catch { toast('Copy failed', 'error'); } } }, icon('copy', 15), 'Copy all'),
    ],
  });
}

async function generate(projects, preset, done) {
  const resellers = isOwner() ? (await get('/api/resellers')).resellers : [];
  const settingsOf = (id) => projects.find((p) => String(p.id) === String(id))?.settings || {};
  const first = preset || projects[0]?.id;
  const r = await formModal({
    title: 'Generate keys', submitLabel: 'Generate',
    fields: [
      { name: 'projectId', label: 'Project', type: 'select', options: projects.map((p) => ({ value: p.id, label: p.name })), value: first },
      { name: 'quantity', label: 'Quantity', type: 'number', value: 1, min: 1, max: 5000 },
      { name: 'type', label: 'Duration', type: 'select', options: [{ value: 'days', label: 'Number of days' }, { value: 'lifetime', label: 'Lifetime' }, { value: 'date', label: 'Fixed expiration date' }], value: 'days' },
      { name: 'days', label: 'Days', type: 'number', value: settingsOf(first).defaultDurationDays || 30, min: 1, show: (v) => v.type === 'days' },
      { name: 'expiresAt', label: 'Expires at', type: 'datetime', show: (v) => v.type === 'date' },
      { name: 'startsOnFirstUse', label: 'Start the countdown on first use', hint: 'Otherwise the key starts expiring from now.', type: 'checkbox', value: settingsOf(first).startOnFirstUse !== false, show: (v) => v.type === 'days' },
      { name: 'plan', label: 'Plan', value: 'default', maxLength: 40 },
      { name: 'maxDevices', label: 'Device limit', type: 'number', value: settingsOf(first).defaultMaxDevices || 1, min: 1, max: 100 },
      { name: 'note', label: 'Note (optional)', maxLength: 200 },
      ...(resellers.length ? [{ name: 'resellerId', label: 'Assign to reseller', type: 'select', options: [{ value: '', label: 'Nobody (owner keys)' }, ...resellers.map((x) => ({ value: x.id, label: x.name }))] }] : []),
    ],
    onSubmit: (v) => post('/api/keys', {
      projectId: Number(v.projectId), quantity: v.quantity, plan: v.plan || 'default', note: v.note || '', maxDevices: v.maxDevices || undefined,
      duration: v.type === 'days' ? { type: 'days', days: v.days } : v.type === 'date' ? { type: 'date', expiresAt: v.expiresAt } : { type: 'lifetime' },
      startsOnFirstUse: v.type === 'days' && v.startsOnFirstUse, resellerId: v.resellerId ? Number(v.resellerId) : null,
    }),
  });
  if (r?.keys) { done(); showNewKeys(r.keys); }
}

export async function buy(done = () => {}) {
  const { packages } = await get('/api/resellers/me/packages');
  if (!packages.length) return void modal({ title: 'Buy keys', body: emptyState('No key packages are available to your account yet. Ask the owner to enable a project and pricing for you.', 'store') });
  const label = (p) => `${p.projectName} · ${p.name} — ${money(p.priceCents)} (${p.durationDays ? `${p.durationDays} days` : 'lifetime'})`;
  const total = h('div.banner.ok');
  const r = await formModal({
    title: 'Buy keys', submitLabel: 'Purchase', intro: 'The total is deducted from your reseller balance.',
    fields: [
      { name: 'packageId', label: 'Package', type: 'select', options: packages.map((p) => ({ value: p.id, label: label(p) })), value: packages[0].id },
      { name: 'quantity', label: 'Quantity', type: 'number', value: 1, min: 1, max: 5000 },
      { name: 'note', label: 'Note (optional)', maxLength: 200 },
      { name: '_total', type: 'static', node: total, show: (v) => { const p = packages.find((x) => String(x.id) === String(v.packageId)); total.textContent = `Total: ${money((p?.priceCents || 0) * (v.quantity || 0))}`; return true; } },
    ],
    onSubmit: (v) => post('/api/keys/purchase', { packageId: Number(v.packageId), quantity: v.quantity, note: v.note || '' }),
  });
  if (r?.keys) { done(); showNewKeys(r.keys, `Purchased · balance ${money(r.balanceCents)}`); }
}

export async function render(root, route) {
  const projects = (await get('/api/projects')).projects;
  const f = { resellerId: route.query.get('reseller') || '', projectId: route.query.get('project') || '', status: route.query.get('status') || '', q: route.query.get('q') || '', sort: 'created', dir: 'desc', page: 1 };
  const selected = new Set();
  const list = h('div');
  const bulkBar = h('div.banner.info.hidden');
  const canGenerate = ownerSide() && can('keys.create');
  const canBuy = !ownerSide() && can('keys.create');

  const load = async () => {
    const d = await get(`/api/keys${qs({ projectId: f.projectId, resellerId: f.resellerId, status: f.status, q: f.q, sort: f.sort, dir: f.dir, page: f.page })}`);
    selected.clear();
    drawBulk();
    const allBox = h('input', { type: 'checkbox', 'aria-label': 'Select all', onchange: () => { list.querySelectorAll('tbody input[type=checkbox]').forEach((c) => { c.checked = allBox.checked; allBox.checked ? selected.add(Number(c.value)) : selected.delete(Number(c.value)); }); drawBulk(); } });
    mount(list, 
      table([
        { label: allBox, render: (k) => h('input', { type: 'checkbox', value: k.id, 'aria-label': 'Select key', onchange: (e) => { e.target.checked ? selected.add(k.id) : selected.delete(k.id); drawBulk(); } }) },
        { label: 'Key', render: (k) => mono(k.key) },
        { label: 'Project', key: 'projectName' },
        { label: 'Status', sort: 'status', render: (k) => chip(k.status) },
        { label: 'Plan', sort: 'plan', key: 'plan' },
        { label: 'Expires', sort: 'expires', render: expiry },
        { label: 'Account', render: (k) => k.account?.username || h('span.muted', '—') },
        { label: 'Devices', render: (k) => `${k.devices}/${k.maxDevices}` },
        ...(ownerSide() ? [{ label: 'Owner', render: (k) => k.reseller ? chip('reseller', k.reseller) : h('span.muted', k.creator || '—') }] : []),
        { label: 'Last auth', sort: 'lastAuth', render: (k) => h('span.muted', ago(k.lastAuthAt)) },
        { label: '', class: 'actions', render: (k) => menuButton(() => [{ label: 'View details', icon: 'eye', onClick: () => openKey(k.id, load) }, 'sep', ...actionItems(k, load)]) },
      ], d.keys, {
        sort: f.sort, dir: f.dir, empty: f.q || f.status || f.projectId ? 'No keys match these filters' : 'No license keys yet — generate your first keys to get started',
        onSort: (key) => { f.dir = f.sort === key && f.dir === 'desc' ? 'asc' : 'desc'; f.sort = key; f.page = 1; load(); },
        onRow: (k) => openKey(k.id, load),
      }),
      pager(d, (p) => { f.page = p; load(); }));
  };

  const bulk = async (action, label, danger) => {
    const ids = [...selected];
    const ok = await confirmDialog({ title: `${label} ${ids.length} key${ids.length === 1 ? '' : 's'}`, message: `Apply “${label}” to the selected keys?`, confirmLabel: label, danger, reason: ['pause', 'ban'].includes(action) });
    if (!ok) return;
    await attempt(async () => {
      const r = await post('/api/keys/bulk', { ids, action, ...(typeof ok === 'object' ? ok : {}) });
      toast(`${r.ok} updated${r.failed.length ? `, ${r.failed.length} skipped (${r.failed[0].error})` : ''}`, r.failed.length ? 'error' : 'success');
    });
    load();
  };
  function drawBulk() {
    bulkBar.classList.toggle('hidden', !selected.size);
    const b = (a, label, danger) => (allowed(a) ? h('button.btn.sm', { class: danger ? 'danger' : '', onclick: () => bulk(a, label, danger) }, label) : null);
    mount(bulkBar, h('b', `${selected.size} selected`), b('pause', 'Pause'), b('reactivate', 'Reactivate'), b('reset_hwid', 'Reset HWID'), b('ban', 'Ban', true), b('delete', 'Delete', true));
  }

  const search = h('input', { placeholder: 'Exact key, note, plan or account…', value: f.q, 'aria-label': 'Search keys', onkeydown: (e) => { if (e.key === 'Enter') { f.q = search.value.trim(); f.page = 1; load(); } } });
  add(root, 
    pageHead('Keys', ownerSide() ? 'Generate, search and control every license key.' : 'License keys that belong to your reseller account.',
      canGenerate ? h('button.btn.primary', { onclick: () => generate(projects, f.projectId, load), disabled: !projects.length }, icon('plus', 16, 2.4), 'Generate Keys') : null,
      canBuy ? h('button.btn.primary', { onclick: () => attempt(() => buy(load)) }, icon('plus', 16, 2.4), 'Buy Keys') : null,
      h('a.btn.outline', { href: '#', onclick: (e) => { e.preventDefault(); window.location.assign(`/api/keys/export${qs({ projectId: f.projectId, status: f.status, q: f.q })}`); } }, icon('download', 15), 'Export CSV')),
    h('div.card',
      h('div.toolbar',
        h('select.input.pill', { 'aria-label': 'Project', onchange: (e) => { f.projectId = e.target.value; f.page = 1; load(); } }, h('option', { value: '' }, 'All projects'), projects.map((p) => h('option', { value: p.id, selected: String(p.id) === f.projectId }, p.name))),
        h('select.input.pill', { 'aria-label': 'Status', onchange: (e) => { f.status = e.target.value; f.page = 1; load(); } }, h('option', { value: '' }, 'Any status'), STATUSES.map((st) => h('option', { value: st, selected: st === f.status }, title(st)))),
        h('div.search.grow', icon('search', 16), search),
        h('button.btn.sm', { onclick: () => { f.q = search.value.trim(); f.page = 1; load(); } }, 'Search')),
      bulkBar, list));
  await load();
  if (route.query.get('open')) openKey(Number(route.query.get('open')), load);
  if (route.query.get('new') && canGenerate && projects.length) generate(projects, f.projectId, load);
  void num;
}
