// Notification centre: read/unread, severity, categories, search, history.
import { add, mount, h, icon, ago, title } from '../lib/dom.js';
import { get, post, qs } from '../lib/api.js';
import { pageHead, pager, attempt, emptyState } from '../lib/ui.js';
import { refreshBadges } from '../main.js';

const ICON = { security: 'shield', keys: 'key', users: 'users', permissions: 'lock', resellers: 'store', requests: 'inbox', payments: 'coins', system: 'settings', projects: 'folder' };
const TONE = { critical: 'critical', warning: 'warning', info: 'info', success: '' };
const LINK = { keys: '#/keys', requests: '#/requests', payments: '#/reseller', users: '#/users', security: '#/security?tab=events', projects: '#/projects', resellers: '#/reseller', permissions: '#/users' };

export async function render(root) {
  const f = { category: '', severity: '', unread: '', q: '', page: 1 };
  const list = h('div');
  const cats = h('select.input.pill', { 'aria-label': 'Category', onchange: (e) => { f.category = e.target.value; f.page = 1; load(); } });
  const sub = h('p');

  const load = async () => {
    const d = await get(`/api/notifications${qs(f)}`);
    sub.textContent = d.unread ? `${d.unread} unread` : 'You are all caught up.';
    mount(cats, h('option', { value: '' }, 'All categories'), ...d.categories.map((c) => h('option', { value: c.category, selected: c.category === f.category }, `${title(c.category)} (${c.n})`)));
    mount(list, 
      d.notifications.length ? h('div.list', d.notifications.map((n) => h('div.list-item', { style: { alignItems: 'flex-start', padding: '13px 0', opacity: n.readAt ? 0.62 : 1 } },
        h('div.bullet', { class: TONE[n.severity] }, icon(ICON[n.category] || 'bell', 15)),
        h('div.grow',
          h('div.row', { style: { gap: '8px' } }, h('b', n.title), n.readAt ? null : h('span.chip.green', 'New'), n.severity === 'critical' ? h('span.chip.red', 'Critical') : n.severity === 'warning' ? h('span.chip.amber', 'Warning') : null),
          n.body ? h('div.muted', { style: { fontSize: '13px', marginTop: '2px', whiteSpace: 'pre-wrap' } }, n.body) : null,
          h('div.small.muted', { style: { marginTop: '4px' } }, `${title(n.category)} · ${ago(n.createdAt)} · `, h('span.mono', n.eventType), LINK[n.category] ? [' · ', h('a', { href: LINK[n.category] }, 'Open')] : null)),
        h('button.btn.sm.ghost', { title: n.readAt ? 'Mark as unread' : 'Mark as read', onclick: async () => { await attempt(() => post(`/api/notifications/${n.id}/read`, { read: !n.readAt })); load(); refreshBadges(); } }, icon(n.readAt ? 'mail' : 'check', 15)))))
        : emptyState(f.q || f.category || f.severity || f.unread ? 'No notifications match these filters' : 'No notifications yet', 'bell'),
      pager(d, (p) => { f.page = p; load(); }));
  };

  const search = h('input', { placeholder: 'Search notifications…', 'aria-label': 'Search notifications', onkeydown: (e) => { if (e.key === 'Enter') { f.q = search.value.trim(); f.page = 1; load(); } } });
  add(root, 
    h('div.page-head', h('div', h('h1', 'Notifications'), sub), h('div.actions', h('button.btn.outline', { onclick: async () => { if (await attempt(() => post('/api/notifications/read-all'), 'All notifications marked as read')) { load(); refreshBadges(); } } }, icon('check', 15), 'Mark all read'))),
    h('div.card',
      h('div.toolbar',
        cats,
        h('select.input.pill', { 'aria-label': 'Severity', onchange: (e) => { f.severity = e.target.value; f.page = 1; load(); } }, [['', 'Any severity'], ['critical', 'Critical'], ['warning', 'Warning'], ['success', 'Success'], ['info', 'Info']].map(([v, l]) => h('option', { value: v }, l))),
        h('label.check', { style: { padding: 0 } }, h('input', { type: 'checkbox', onchange: (e) => { f.unread = e.target.checked ? '1' : ''; f.page = 1; load(); } }), 'Unread only'),
        h('div.search.grow', icon('search', 16), search)),
      list));
  await load();
  void pageHead;
}
