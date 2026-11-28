// Reseller Center: owners manage resellers and balances; resellers deposit crypto and buy keys.
import { add, mount, h, icon, money, num, ago, initials, title } from '../lib/dom.js';
import { get, post, isOwner } from '../lib/api.js';
import { pageHead, table, chip, modal, formModal, attempt, toast, tabs, emptyState, lazy, when, copyButton, mono, kv } from '../lib/ui.js';
import { buy } from './keys.js';

const txTable = (rows) => table([
  { label: 'When', render: (t) => when(t.createdAt) }, { label: 'Type', render: (t) => chip(t.type === 'deposit' ? 'ok' : t.type === 'purchase' ? 'info' : 'pending', title(t.type)) },
  { label: 'Description', key: 'description' }, { label: 'Amount', render: (t) => h('b', { style: { color: t.amountCents >= 0 ? 'var(--g600)' : 'var(--text)' } }, `${t.amountCents >= 0 ? '+' : ''}${money(t.amountCents)}`) },
  { label: 'Balance after', render: (t) => money(t.balanceAfterCents) }, { label: 'Transaction ID', render: (t) => h('span.mono.muted', t.id) },
], rows, { empty: 'No transactions yet' });

const payTable = (rows, extra = []) => table([
  { label: 'Created', render: (p) => when(p.createdAt) }, { label: 'Amount', render: (p) => h('b', money(p.amountCents)) }, { label: 'Currency', render: (p) => p.currency.toUpperCase() },
  { label: 'Status', render: (p) => chip(p.status) }, { label: 'Payment ID', render: (p) => h('span.mono.muted', p.id) }, ...extra,
], rows, { empty: 'No deposits yet' });

// ───────── Owner ─────────
async function ownerView(root) {
  const d = await get('/api/resellers');
  const p = d.payments;
  const manage = (r) => {
    const body = lazy(() => get(`/api/resellers/${r.id}`), (x) => [
      kv([['Balance', h('b', money(x.reseller.balanceCents))], ['Total deposited', money(x.reseller.depositedCents)], ['Total spent', money(x.reseller.spentCents)],
        ['Projects', x.projects.length ? x.projects.map((pr) => h('a.chip.gray', { href: `#/projects/${pr.id}?tab=resellers`, style: { marginRight: '4px' }, onclick: () => m.close() }, pr.name)) : 'None — enable a project under Projects → Reseller access'],
        ['Staff', x.staff.length ? x.staff.map((s) => s.username).join(', ') : 'None']]),
      h('h4', { style: { margin: '18px 0 8px' } }, 'Ledger'), txTable(x.transactions),
      h('h4', { style: { margin: '18px 0 8px' } }, 'Deposits'), payTable(x.payments),
    ]);
    const m = modal({ title: r.name, wide: true, body });
  };
  const adjust = async (r) => {
    const res = await formModal({ title: `Adjust balance · ${r.name}`, submitLabel: 'Apply adjustment', intro: `Current balance ${money(r.balanceCents)}. Adjustments are written to the immutable ledger with your name and reason.`,
      fields: [{ name: 'amount', label: 'Amount in USD (negative to deduct)', type: 'number', step: 0.01, value: 10 }, { name: 'reason', label: 'Reason', placeholder: 'e.g. Bank transfer received, refund, correction', maxLength: 200 }],
      onSubmit: (v) => post(`/api/resellers/${r.id}/adjust`, { amountCents: Math.round((v.amount || 0) * 100), reason: v.reason }) });
    if (res) { toast(`Balance is now ${money(res.balanceCents)}`); location.reload(); }
  };
  const total = (k) => d.resellers.reduce((a, r) => a + r[k], 0);
  add(root, 
    pageHead('Reseller Center', 'Resellers, their balances and what they have spent.', h('a.btn.primary', { href: '#/users?new=1' }, icon('plus', 16, 2.4), 'Add Reseller')),
    p.ready ? null : h('div.banner', icon('alert', 16), `Crypto deposits are not available yet: the “${p.provider}” payment provider has no API credentials in the server .env file. Resellers cannot top up until it is configured.`),
    p.provider === 'mock' ? h('div.banner.info', icon('info', 16), 'Test payment provider active — deposits are simulated and no real money moves. Set PAYMENT_PROVIDER=nowpayments for production.') : null,
    h('div.grid.cols-4', { style: { marginBottom: '14px' } },
      h('div.card.stat.hero', h('h4', 'Held in balances'), h('div.value', money(total('balanceCents'))), h('div.foot', `${d.resellers.length} reseller${d.resellers.length === 1 ? '' : 's'}`)),
      h('div.card.stat', h('h4', 'Total top-ups'), h('div.value', money(total('depositedCents'))), h('div.foot', 'verified deposits + credits')),
      h('div.card.stat', h('h4', 'Total purchases'), h('div.value', money(total('spentCents'))), h('div.foot', 'spent on keys')),
      h('div.card.stat', h('h4', 'Reseller keys'), h('div.value', num(total('keys'))), h('div.foot', 'created by resellers'))),
    h('div.card', h('div.card-head', h('h3', 'Resellers'), h('div.right', h('span.small.muted', `Deposits: ${p.currencies.map((c) => c.toUpperCase()).join(', ')} · min ${money(p.minDepositCents)}`), h('a.btn.sm', { href: '#/settings?tab=payments' }, 'Payment settings'))),
      table([
        { label: 'Reseller', render: (r) => h('div.row', { style: { flexWrap: 'nowrap' } }, h('div.avatar.sm.r-reseller', initials(r.name)), h('div', h('b', r.name), h('div.small.muted', r.email))) },
        { label: 'Status', render: (r) => chip(r.userStatus === 'invited' ? 'invited' : r.status) },
        { label: 'Balance', render: (r) => h('b', money(r.balanceCents)) }, { label: 'Deposited', render: (r) => money(r.depositedCents) }, { label: 'Spent', render: (r) => money(r.spentCents) },
        { label: 'Keys', render: (r) => h('a', { href: `#/keys?reseller=${r.id}` }, num(r.keys)) }, { label: 'Staff', key: 'staff' }, { label: 'Projects', key: 'projects' },
        { label: 'Last sign-in', render: (r) => h('span.muted', ago(r.lastLoginAt)) },
        { label: '', class: 'actions', render: (r) => [h('button.btn.sm.ghost', { onclick: () => manage(r) }, 'Ledger'), h('button.btn.sm', { onclick: () => adjust(r) }, 'Adjust balance')] },
      ], d.resellers, { empty: 'No resellers yet. Add one, then enable a project and packages for them.', onRow: manage })));
}

// ───────── Reseller ─────────
function paymentModal(pay, cfg, done) {
  let current = pay;
  const body = h('div.col');
  const draw = () => mount(body, 
    h('div.row', chip(current.status), h('span.muted.small', `Payment ${current.id}`)),
    current.status === 'pending' ? [
      h('p.muted', `Send exactly this amount of ${current.currency.toUpperCase()} to the address below. Your balance is credited automatically after the payment provider confirms the transaction.`),
      kv([['Amount to send', h('span.row', h('b.mono', `${current.payAmount} ${current.currency.toUpperCase()}`), copyButton(String(current.payAmount)))], ['Address', mono(current.payAddress)], ['You receive', h('b', money(current.amountCents))], ['Expires', current.expiresAt ? ago(current.expiresAt) : '—']]),
      cfg.simulate ? h('div.banner.info', icon('info', 16), 'Test provider: no real payment is needed.', h('button.btn.sm', { onclick: async () => { await attempt(async () => { await post(`/api/resellers/me/deposits/${current.id}/simulate`, { status: 'confirmed' }); await refresh(); }, 'Signed test callback processed'); } }, 'Simulate confirmation')) : null,
    ] : h('div.banner', { class: current.status === 'confirmed' ? 'ok' : '' }, icon(current.status === 'confirmed' ? 'check' : 'alert', 16), current.status === 'confirmed' ? `${money(current.amountCents)} was added to your balance.` : `This payment ${current.status}. No funds were credited.`));
  const refresh = async () => {
    const { payments } = await get('/api/resellers/me/deposits');
    const next = payments.find((x) => x.id === current.id);
    if (next) { const changed = next.status !== current.status; current = next; draw(); if (changed) done(); }
  };
  draw();
  const timer = setInterval(() => (current.status === 'pending' ? refresh().catch(() => {}) : clearInterval(timer)), 8000);
  modal({ title: 'Deposit', body, footer: h('button.btn', { onclick: () => refresh().catch(() => {}) }, icon('refresh', 15), 'Check status'), onClose: () => clearInterval(timer) });
}

async function resellerView(root, route) {
  const [dash, cfg, pk] = await Promise.all([get('/api/overview/reseller'), get('/api/resellers/me/config'), get('/api/resellers/me/packages')]);
  const reload = () => { mount(root); resellerView(root, { query: new URLSearchParams() }); };
  const deposit = async () => {
    if (!cfg.ready) return toast('Deposits are not configured yet. Ask the platform owner.', 'error');
    const r = await formModal({ title: 'Add funds', submitLabel: 'Create payment', intro: `Minimum ${money(cfg.minDepositCents)}, maximum ${money(cfg.maxDepositCents)}.`,
      fields: [{ name: 'amount', label: 'Amount (USD)', type: 'number', value: Math.max(25, cfg.minDepositCents / 100), min: cfg.minDepositCents / 100, step: 1 }, { name: 'currency', label: 'Pay with', type: 'select', options: cfg.currencies.map((c) => ({ value: c, label: c.toUpperCase() })) }],
      onSubmit: (v) => post('/api/resellers/me/deposits', { amountCents: Math.round((v.amount || 0) * 100), currency: v.currency }) });
    if (r?.payment) paymentModal(r.payment, cfg, reload);
  };
  let tab = 'transactions';
  const pane = h('div');
  const draw = () => mount(pane, 
    tabs([{ id: 'transactions', label: 'Transactions' }, { id: 'deposits', label: 'Deposit history' }, { id: 'purchases', label: 'Key purchases' }], tab, (t) => { tab = t; draw(); }),
    tab === 'transactions' ? lazy(() => get('/api/resellers/me/transactions'), (d) => txTable(d.transactions))
      : tab === 'deposits' ? lazy(() => get('/api/resellers/me/deposits'), (d) => payTable(d.payments, [{ label: '', class: 'actions', render: (p) => (p.status === 'pending' ? h('button.btn.sm', { onclick: () => paymentModal(p, cfg, reload) }, 'Open') : null) }]))
        : lazy(() => get('/api/resellers/me/purchases'), (d) => table([{ label: 'When', render: (x) => when(x.createdAt) }, { label: 'Package', render: (x) => h('b', x.package) }, { label: 'Project', key: 'project' }, { label: 'Qty', key: 'quantity' }, { label: 'Unit price', render: (x) => money(x.unitPriceCents) }, { label: 'Total', render: (x) => h('b', money(x.totalCents)) }, { label: 'Bought by', key: 'buyer' }], d.purchases, { empty: 'No purchases yet' })));
  draw();
  add(root, 
    pageHead('Reseller Center', 'Top up your balance with crypto and buy license keys.', h('button.btn.primary', { onclick: deposit }, icon('plus', 16, 2.4), 'Add Funds'), h('button.btn.outline', { onclick: () => attempt(() => buy(reload)) }, 'Buy Keys')),
    cfg.ready ? null : h('div.banner', icon('alert', 16), 'Deposits are not available yet — the platform owner has not finished configuring the payment provider.'),
    h('div.grid.cols-4', { style: { marginBottom: '14px' } },
      h('div.card.stat.hero', h('h4', 'Current balance'), h('div.value', money(dash.balanceCents)), h('div.foot', 'available to spend')),
      h('div.card.stat', h('h4', 'Total deposits'), h('div.value', money(dash.totalDepositedCents)), h('div.foot', 'verified')),
      h('div.card.stat', h('h4', 'Total purchases'), h('div.value', money(dash.totalSpentCents)), h('div.foot', `${num(dash.keys.total)} keys created`)),
      h('div.card.stat', h('h4', 'Pending payments'), h('div.value', num(dash.pendingPayments.count)), h('div.foot', money(dash.pendingPayments.cents)))),
    h('div.card', { style: { marginBottom: '14px' } }, h('div.card-head', h('h3', 'Available key packages')),
      pk.packages.length ? h('div.grid.cols-4', pk.packages.map((p) => h('div.card', { style: { background: 'var(--card-2)', boxShadow: 'none' } },
        h('div.small.muted', p.projectName), h('h4', { style: { fontSize: '16px', margin: '2px 0 8px' } }, p.name),
        h('div', { style: { fontSize: '28px', fontWeight: 600 } }, money(p.priceCents), h('span.small.muted', ' / key')),
        h('div.small.muted', { style: { margin: '4px 0 12px' } }, `${p.durationDays ? `${p.durationDays} days` : 'Lifetime'} · plan ${p.plan}`),
        h('button.btn.sm.primary.block', { disabled: dash.balanceCents < p.priceCents, onclick: () => attempt(() => buy(reload)) }, dash.balanceCents < p.priceCents ? 'Insufficient balance' : 'Buy'))))
        : emptyState('No packages are available to you yet. The owner enables projects and sets prices.', 'store')),
    h('div.card', pane));
  if (route.query.get('deposit')) deposit();
}

export async function render(root, route) {
  return isOwner() ? ownerView(root) : resellerView(root, route);
}
