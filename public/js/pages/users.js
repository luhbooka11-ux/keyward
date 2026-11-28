// Users & Staff: dashboard accounts (owners, resellers, staff) and end-user app accounts.
import { add, mount, h, icon, ago, initials, title } from '../lib/dom.js';
import { state, get, post, patch, del, isOwner, qs } from '../lib/api.js';
import { pageHead, table, pager, chip, menuButton, modal, formModal, confirmDialog, attempt, toast, tabs, copyButton, lazy, when } from '../lib/ui.js';

function showInvite(url, username) {
  if (!url) return toast(`Invitation emailed to ${username}`);
  return modal({ title: 'Send this invitation link', body: h('div.col',
    h('div.banner.info', icon('info', 16), 'Email is not configured on this server, so pass this single-use link to the user yourself. It expires in 7 days.'),
    h('div.row', h('div.secret.mono.grow', url), copyButton(url, 'Invitation link copied'))) });
}

const roleChip = (u) => chip(u.role, u.isPrimary ? 'Primary owner' : u.role === 'staff' ? (u.staffOf === 'reseller' ? `Staff · ${u.resellerName}` : 'Staff') : title(u.role));

async function team(pane) {
  const [{ users }, perms] = await Promise.all([get('/api/users'), get('/api/users/permissions')]);
  const permOptions = (current = []) => perms.permissions.map((p) => ({ value: p.key, label: p.key, hint: p.description + (perms.base.includes(p.key) ? ' (included for all staff)' : ''), disabled: perms.base.includes(p.key) }));
  const reload = () => team(pane);

  const invite = async () => {
    const roles = isOwner()
      ? [{ value: 'staff', label: 'Staff — restricted access, reports to owners' }, { value: 'reseller', label: 'Reseller — own balance, keys and staff' }, { value: 'owner', label: 'Owner — full control of the platform' }]
      : [{ value: 'staff', label: 'Staff — works on your keys' }];
    const r = await formModal({
      title: isOwner() ? 'Add member' : 'Add staff member', submitLabel: 'Send invitation',
      intro: 'They receive a link to set their own password. You never see or choose it.',
      fields: [
        { name: 'role', label: 'Role', type: 'select', options: roles, value: 'staff' },
        { name: 'email', label: 'Email', type: 'email' },
        { name: 'username', label: 'Username', maxLength: 32 },
        { name: 'displayName', label: 'Reseller display name', placeholder: 'Shown in reports and on keys', show: (v) => v.role === 'reseller', maxLength: 60 },
        { name: 'permissions', label: 'Additional permissions', type: 'checks', options: permOptions(), value: perms.base, show: (v) => v.role === 'staff' },
        { name: '_warn', type: 'static', node: h('div.banner', icon('alert', 16), 'Owners can do everything, including removing you. You will be asked to confirm your password.'), show: (v) => v.role === 'owner' },
      ],
      onSubmit: (v) => post('/api/users', { role: v.role, email: v.email, username: v.username, displayName: v.role === 'reseller' && v.displayName ? v.displayName : undefined, permissions: v.role === 'staff' ? v.permissions : [] }).then((x) => ({ ...x, username: v.username })),
    });
    if (r) { showInvite(r.inviteUrl, r.username); reload(); }
  };

  const actions = (u) => {
    const me = u.id === state.user.id;
    return [
      u.role === 'staff' ? { label: 'Edit permissions', icon: 'lock', onClick: async () => {
        const r = await formModal({ title: `Permissions · ${u.username}`, intro: 'Staff can always view permitted keys and submit requests. Grant more only where needed.',
          fields: [{ name: 'permissions', type: 'checks', options: permOptions(), value: [...perms.base, ...(u.permissions || [])] }],
          onSubmit: (v) => patch(`/api/users/${u.id}`, { permissions: v.permissions }) });
        if (r) { toast('Permissions updated'); reload(); }
      } } : null,
      u.status === 'invited' ? { label: 'Resend invitation', icon: 'mail', onClick: async () => { try { const r = await post(`/api/users/${u.id}/resend-invite`); showInvite(r.inviteUrl, u.username); } catch (e) { toast(e.message, 'error'); } } } : null,
      !me && u.status === 'active' ? { label: 'Suspend', icon: 'pause', danger: true, onClick: async () => { if (await confirmDialog({ title: `Suspend ${u.username}`, message: u.role === 'reseller' ? 'The reseller and all of their staff lose access immediately. Their keys keep working.' : 'They are signed out everywhere and cannot sign in.', confirmLabel: 'Suspend', danger: true }) && await attempt(() => patch(`/api/users/${u.id}`, { status: 'suspended' }), 'Account suspended')) reload(); } } : null,
      !me && u.status === 'suspended' ? { label: 'Reinstate', icon: 'play', onClick: async () => { if (await attempt(() => patch(`/api/users/${u.id}`, { status: 'active' }), 'Account reinstated')) reload(); } } : null,
      !me && isOwner() && u.totpEnabled ? { label: 'Reset two-factor', icon: 'shield', onClick: async () => { if (await confirmDialog({ title: 'Reset two-factor', message: `Only do this after verifying ${u.username}'s identity. Their 2FA is removed and they are signed out.`, confirmLabel: 'Reset 2FA', danger: true }) && await attempt(() => post(`/api/users/${u.id}/reset-2fa`), 'Two-factor reset')) reload(); } } : null,
      !me ? 'sep' : null,
      !me ? { label: 'Remove account', icon: 'trash', danger: true, onClick: async () => { if (await confirmDialog({ title: `Remove ${u.username}`, message: u.role === 'owner' ? 'This owner loses all access. This cannot be undone.' : 'The account is deleted. This cannot be undone.', confirmLabel: 'Remove', danger: true, typeToConfirm: u.username }) && await attempt(() => del(`/api/users/${u.id}`), 'Account removed')) reload(); } } : null,
    ].filter(Boolean);
  };

  const counts = users.reduce((a, u) => ((a[u.role] = (a[u.role] || 0) + 1), a), {});
  mount(pane, 
    h('div.toolbar',
      h('span.muted', isOwner() ? `${counts.owner || 0} owner${counts.owner === 1 ? '' : 's'} · ${counts.reseller || 0} reseller${counts.reseller === 1 ? '' : 's'} · ${counts.staff || 0} staff` : `${users.length} staff member${users.length === 1 ? '' : 's'} under your account`),
      h('span.right'), h('button.btn.primary', { onclick: invite }, icon('plus', 16, 2.4), isOwner() ? 'Add Member' : 'Add Staff')),
    table([
      { label: 'Account', render: (u) => h('div.row', { style: { flexWrap: 'nowrap' } }, h('div.avatar.sm', { class: `r-${u.role}` }, initials(u.username)), h('div', h('b', u.username, u.id === state.user.id ? h('span.muted', ' (you)') : null), h('div.small.muted', u.email))) },
      { label: 'Role', render: roleChip },
      { label: 'Status', render: (u) => chip(u.status) },
      { label: 'Permissions', render: (u) => (u.role === 'staff' ? (u.permissions.length ? u.permissions.map((p) => h('span.chip.gray', { style: { marginRight: '4px' } }, p.replace('keys.', ''))) : h('span.muted', 'view + request')) : h('span.muted', u.role === 'owner' ? 'Everything' : 'Reseller set')) },
      { label: '2FA', render: (u) => (u.totpEnabled ? chip('ok', 'On') : chip('gray', 'Off')) },
      { label: 'Last sign-in', render: (u) => h('span.muted', ago(u.lastLoginAt)) },
      { label: '', class: 'actions', render: (u) => { const items = actions(u); return items.length ? menuButton(items) : null; } },
    ], users, { empty: isOwner() ? 'No accounts yet' : 'You have not added any staff yet' }));
}

function appUsers(pane) {
  const f = { q: '', page: 1 };
  const list = h('div');
  const load = async () => {
    const d = await get(`/api/app-users${qs(f)}`);
    mount(list, table([
      { label: 'Username', render: (u) => h('b', u.username) }, { label: 'Project', key: 'projectName' },
      { label: 'License key', render: (u) => (u.keyId ? h('a.mono', { href: `#/keys?open=${u.keyId}` }, u.keyHint) : h('span.muted', 'none')) },
      { label: 'Status', render: (u) => chip(u.status) }, { label: 'Registered', render: (u) => when(u.createdAt) }, { label: 'Last login', render: (u) => h('span.muted', ago(u.lastLoginAt)) },
      { label: '', class: 'actions', render: (u) => menuButton([
        u.status === 'active' ? { label: 'Ban account', icon: 'ban', danger: true, onClick: async () => { const r = await confirmDialog({ title: `Ban ${u.username}`, message: 'The account is signed out and cannot log in to the application.', confirmLabel: 'Ban', danger: true, reason: true }); if (r && await attempt(() => post(`/api/app-users/${u.id}/status`, { status: 'banned', reason: r.reason }), 'Account banned')) load(); } }
          : { label: 'Unban account', icon: 'check', onClick: async () => { if (await attempt(() => post(`/api/app-users/${u.id}/status`, { status: 'active' }), 'Account unbanned')) load(); } },
        isOwner() ? { label: 'Delete account', icon: 'trash', danger: true, onClick: async () => { if (await confirmDialog({ title: `Delete ${u.username}`, message: 'The username becomes available again and the license key is detached.', confirmLabel: 'Delete', danger: true }) && await attempt(() => del(`/api/app-users/${u.id}`), 'Account deleted')) load(); } } : null,
      ]) },
    ], d.users, { empty: 'No end users have registered through your applications yet' }), pager(d, (p) => { f.page = p; load(); }));
  };
  const search = h('input', { placeholder: 'Search username…', 'aria-label': 'Search users', onkeydown: (e) => { if (e.key === 'Enter') { f.q = search.value.trim(); f.page = 1; load(); } } });
  mount(pane, h('div.toolbar', h('div.search', icon('search', 16), search), h('span.muted.small', 'Accounts created by people using your applications (via the client API).')), list);
  load().catch((e) => toast(e.message, 'error'));
}

export async function render(root, route) {
  let tab = route.query.get('tab') === 'app' && isOwner() ? 'app' : 'team';
  const pane = h('div.card');
  const bar = h('div');
  const draw = () => {
    mount(bar, isOwner() ? tabs([{ id: 'team', label: 'Team & resellers' }, { id: 'app', label: 'Application users' }], tab, (t) => { tab = t; draw(); }) : '');
    mount(pane, h('div.empty', 'Loading…'));
    (tab === 'team' ? team(pane) : Promise.resolve(appUsers(pane))).catch((e) => mount(pane, h('div.empty', e.message)));
  };
  add(root, pageHead(isOwner() ? 'Users & Staff' : 'Staff', isOwner() ? 'Everyone with an account, what role they hold and what they can do.' : 'People who help manage your keys.'), bar, pane);
  draw();
  if (route.query.get('new')) setTimeout(() => pane.querySelector('.btn.primary')?.click(), 400);
  void lazy;
}
