// Application shell: boot, hash router, sidebar + top bar.
import { h, icon, mount, initials } from './lib/dom.js';
import { state, listeners, refreshState, get, post, can, isOwner, isReseller } from './lib/api.js';
import { toast, toastError, menuButton } from './lib/ui.js';
import { renderAuth } from './pages/auth.js';

const root = document.getElementById('app');
const PAGES = {
  overview: () => import('./pages/overview.js'),
  projects: () => import('./pages/projects.js'),
  keys: () => import('./pages/keys.js'),
  users: () => import('./pages/users.js'),
  reseller: () => import('./pages/reseller.js'),
  requests: () => import('./pages/requests.js'),
  notifications: () => import('./pages/notifications.js'),
  security: () => import('./pages/security.js'),
  settings: () => import('./pages/settings.js'),
  docs: () => import('./pages/docs.js'),
};
const AUTH_ROUTES = ['login', 'setup', 'forgot', 'reset', 'invite', 'verify'];

/** Navigation depends on role and permissions (the server enforces the same rules). */
function navItems() {
  const u = state.user;
  const owner = u.role === 'owner';
  const reseller = u.role === 'reseller';
  return [
    { id: 'overview', label: 'Overview', icon: 'grid', show: true },
    { id: 'projects', label: 'Projects', icon: 'folder', show: owner },
    { id: 'keys', label: 'Keys', icon: 'key', show: can('keys.view') },
    { id: 'users', label: owner ? 'Users & Staff' : 'Staff', icon: 'users', show: owner || (reseller && can('staff.manage')) },
    { id: 'reseller', label: 'Reseller Center', icon: 'store', show: owner || reseller },
    { id: 'requests', label: 'Requests', icon: 'inbox', show: owner || reseller || can('requests.submit'), badge: 'requests' },
    { id: 'notifications', label: 'Notifications', icon: 'bell', show: true, badge: 'notifications' },
    { id: 'security', label: 'Security', icon: 'shield', show: true },
    { id: 'settings', label: 'Settings', icon: 'settings', show: true },
  ].filter((i) => i.show);
}

export const go = (path) => { location.hash = `#/${path}`; };
const route = () => {
  const [page = '', ...rest] = location.hash.replace(/^#\/?/, '').split('?')[0].split('/');
  const query = new URLSearchParams(location.hash.split('?')[1] || '');
  return { page, args: rest.map(decodeURIComponent), query };
};

let shell = null;
const badges = { notifications: 0, requests: 0 };

// Dark is the default. A choice is only remembered when the user picks one.
function setTheme(t, remember = true) {
  document.documentElement.dataset.theme = t;
  if (remember) try { localStorage.setItem('theme-choice', t); } catch { /* ignore */ }
}
try { setTheme(localStorage.getItem('theme-choice') === 'light' ? 'light' : 'dark', false); } catch { setTheme('dark', false); }

function buildShell() {
  const u = state.user;
  const content = h('main.content', { id: 'content' });
  const nav = h('nav');
  const bellDot = h('span.dot.hidden');
  const app = h('div.app');
  try { if (localStorage.getItem('nav') === 'collapsed') app.classList.add('collapsed'); } catch { /* ignore */ }

  const drawNav = () => {
    const cur = route().page || 'overview';
    mount(nav,
      h('div.nav-label', 'MENU'),
      navItems().slice(0, 7).map((i) => navLink(i, cur)),
      h('div.nav-label', 'GENERAL'),
      navItems().slice(7).map((i) => navLink(i, cur)),
      isOwner() ? navLink({ id: 'docs', label: 'Developer Docs', icon: 'book' }, cur) : null,
      h('button.nav-item', { onclick: logout }, icon('logout', 19), h('span', 'Logout')));
    bellDot.classList.toggle('hidden', !badges.notifications);
  };
  const navLink = (i, cur) => h('a.nav-item', { class: cur === i.id ? 'active' : '', href: `#/${i.id}`, title: i.label, onclick: () => app.classList.remove('nav-open') },
    icon(i.icon, 19), h('span', i.label), i.badge && badges[i.badge] ? h('span.nav-badge', badges[i.badge] > 99 ? '99+' : badges[i.badge]) : null);

  const search = h('input', { placeholder: can('keys.view') ? 'Search keys, notes, accounts…' : 'Search', 'aria-label': 'Search', onkeydown: (e) => {
    if (e.key === 'Enter' && search.value.trim() && can('keys.view')) { go(`keys?q=${encodeURIComponent(search.value.trim())}`); search.value = ''; }
  } });
  document.addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); search.focus(); } });

  const themeBtn = h('button.icon-btn', { title: 'Toggle theme', 'aria-label': 'Toggle theme', onclick: () => {
    setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
    mount(themeBtn, icon(document.documentElement.dataset.theme === 'dark' ? 'sun' : 'moon'));
  } }, icon(document.documentElement.dataset.theme === 'dark' ? 'sun' : 'moon'));

  const roleLabel = u.role === 'staff' ? (u.staffOf === 'reseller' ? 'Reseller staff' : 'Staff') : u.role[0].toUpperCase() + u.role.slice(1);
  app.append(
    h('aside.sidebar',
      h('div.brand', h('div.brand-mark', icon('key', 18, 2.4)), h('span', state.appName)),
      nav,
      h('div.sidebar-foot', isOwner()
        ? h('div.promo', h('div.promo-dot', icon('code', 14, 2.4)), h('h4', 'Integrate the auth API'), h('p', 'SDK examples & endpoint reference'), h('a.btn', { href: '#/docs' }, 'Open docs'))
        : h('div.promo', h('div.promo-dot', icon('shield', 14, 2.4)), h('h4', u.totpEnabled ? 'Account protected' : 'Protect your account'), h('p', u.totpEnabled ? 'Two-factor authentication is on' : 'Turn on two-factor authentication'), h('a.btn', { href: '#/security' }, 'Security')))),
    h('div.main',
      h('header.topbar',
        h('button.icon-btn.menu-toggle', { 'aria-label': 'Menu', onclick: () => app.classList.toggle('nav-open') }, icon('menu')),
        h('button.icon-btn.collapse-toggle', { title: 'Collapse sidebar', 'aria-label': 'Collapse sidebar', onclick: () => {
          app.classList.toggle('collapsed');
          try { localStorage.setItem('nav', app.classList.contains('collapsed') ? 'collapsed' : 'open'); } catch { /* ignore */ }
        } }, icon('sidebar')),
        h('div.search', icon('search', 17), search, h('span.kbd', 'Ctrl K')),
        h('span.right'),
        themeBtn,
        h('a.icon-btn', { href: '#/notifications', title: 'Notifications', 'aria-label': 'Notifications' }, icon('bell'), bellDot),
        menuButton([
          { label: 'Settings', icon: 'settings', onClick: () => go('settings') },
          { label: 'Security', icon: 'shield', onClick: () => go('security') },
          'sep',
          { label: 'Log out', icon: 'logout', danger: true, onClick: logout },
        ], h('span.profile', h('span.avatar', { class: `r-${u.role}` }, initials(u.username)), h('div', h('b', u.username), h('small', `${roleLabel} · ${u.email}`))))),
      content));
  return { app, content, drawNav };
}

async function logout() {
  try { await post('/api/auth/logout'); } catch { /* already signed out */ }
  state.user = null;
  state.csrf = null;
  shell = null;
  go('login');
  render();
}

async function pollBadges() {
  if (!state.user) return;
  try {
    const n = await get('/api/notifications/unread-count');
    badges.notifications = n.unread;
    if (isOwner() || isReseller()) {
      const r = await get('/api/requests?status=pending');
      badges.requests = r.requests.filter((q) => q.canReview).length;
    }
    shell?.drawNav();
  } catch { /* ignore */ }
}
export const refreshBadges = pollBadges;
setInterval(pollBadges, 45_000);

let renderSeq = 0;
async function render() {
  const seq = ++renderSeq;
  const r = route();
  document.title = state.appName;
  if (!state.user) {
    shell = null;
    const page = state.setupRequired ? 'setup' : AUTH_ROUTES.includes(r.page) && r.page !== 'setup' ? r.page : 'login';
    if (state.mfaPending && page === 'login') return renderAuth(root, 'mfa', r, onSignedIn);
    return renderAuth(root, page, r, onSignedIn);
  }
  if (state.twoFactorRequired) {
    shell = null;
    return renderAuth(root, 'enroll', r, onSignedIn);
  }
  if (AUTH_ROUTES.includes(r.page) && r.page !== 'verify') return go('overview');
  if (r.page === 'verify') {
    try { await post('/api/auth/verify-email', { token: r.args[0] }); toast('Email address verified'); await refreshState(); } catch (e) { toastError(e); }
    return go('settings');
  }
  if (!shell) {
    shell = buildShell();
    mount(root, shell.app);
    pollBadges();
  }
  const allowed = new Set([...navItems().map((i) => i.id), ...(isOwner() ? ['docs'] : [])]);
  const page = allowed.has(r.page) ? r.page : 'overview';
  if (page !== r.page) return go(page);
  shell.drawNav();
  shell.app.classList.remove('nav-open');
  document.querySelector('.menu')?.remove();
  mount(shell.content, h('div.empty', 'Loading…'));
  try {
    const mod = await PAGES[page]();
    if (seq !== renderSeq) return;
    const fresh = h('main.content', { id: 'content' });
    shell.content.replaceWith(fresh);
    shell.content = fresh;
    await mod.render(fresh, r);
    document.title = `${page[0].toUpperCase()}${page.slice(1)} · ${state.appName}`;
  } catch (err) {
    if (seq !== renderSeq) return;
    mount(shell.content, h('div.empty', icon('alert', 28), h('div', err.message || 'Failed to load this page')));
  }
}

async function onSignedIn() {
  await refreshState();
  if (AUTH_ROUTES.includes(route().page) || !route().page) go('overview');
  render();
}

listeners.onSignedOut = () => { shell = null; toast('Your session has ended. Please sign in again.', 'error'); render(); };
window.addEventListener('hashchange', render);

(async () => {
  try {
    await refreshState();
  } catch (err) {
    mount(root, h('div.boot', err.message));
    return;
  }
  if (!location.hash) history.replaceState(null, '', '#/overview');
  render();
})();
