// Security: own account protection for everyone; platform security for owners.
import { add, mount, h, icon, ago, title, num } from '../lib/dom.js';
import { state, get, post, put, del, isOwner, refreshState, qs } from '../lib/api.js';
import { ownerLoginsPanel, replaceAuthenticator } from './ownerLogins.js';
import { pageHead, table, pager, chip, modal, formModal, confirmDialog, attempt, toast, tabs, lazy, when, buildForm, kv, copyButton } from '../lib/ui.js';

const device = (ua = '') => {
  const os = /Windows/.test(ua) ? 'Windows' : /Mac OS/.test(ua) ? 'macOS' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : 'Unknown device';
  const br = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : 'browser';
  return `${br} on ${os}`;
};

function showRecoveryCodes(codes) {
  const text = codes.join('\n');
  modal({ title: 'Save your recovery codes', body: h('div.col',
    h('div.banner', icon('alert', 16), 'Each code works once if you lose your authenticator. They are shown only now — store them somewhere safe.'),
    h('pre.secret.mono', { style: { margin: 0, columns: 2 } }, text)),
  footer: h('button.btn.primary', { onclick: async () => { try { await navigator.clipboard.writeText(text); toast('Recovery codes copied'); } catch { toast('Copy failed', 'error'); } } }, icon('copy', 15), 'Copy codes') });
}

function account() {
  const twofa = lazy(() => get('/api/account/2fa'), (d, reload) => {
    const done = async () => { await refreshState(); reload(); };
    if (d.enabled) {
      return [
        h('div.banner.ok', icon('shield', 16), 'Two-factor authentication is on.'),
        h('p.muted.small', { style: { marginBottom: '12px' } }, `${d.recoveryCodesLeft} recovery code${d.recoveryCodesLeft === 1 ? '' : 's'} left.`),
        h('div.row',
          h('button.btn.sm', { onclick: async () => { try { const r = await post('/api/account/2fa/recovery-codes'); showRecoveryCodes(r.recoveryCodes); reload(); } catch (e) { if (e.code !== 'CANCELLED') toast(e.message, 'error'); } } }, 'New recovery codes'),
          h('button.btn.sm', { onclick: () => replaceAuthenticator(reload, showRecoveryCodes) }, 'Replace authenticator'),
          // Owners must keep two-factor on (enforced by the server), so there is nothing to switch off.
          isOwner() ? null : h('button.btn.sm.danger', { onclick: async () => { if (await confirmDialog({ title: 'Turn off two-factor', message: 'Your account will be protected by your password only.', confirmLabel: 'Turn off', danger: true }) && await attempt(() => post('/api/account/2fa/disable'), 'Two-factor authentication disabled')) done(); } }, 'Turn off')),
        isOwner() ? h('p.muted.small', { style: { marginTop: '10px' } }, 'Required for owner accounts. Every sign-in needs your password and a code.') : null,
      ];
    }
    return [
      h('p.muted', { style: { marginBottom: '12px' } }, 'Add a second step at sign-in with an authenticator app (Google Authenticator, Authy, 1Password…). Strongly recommended for owners and resellers.'),
      h('button.btn.primary', { onclick: async () => {
        let setup;
        try { setup = await post('/api/account/2fa/setup'); } catch (e) { return toast(e.message, 'error'); }
        const r = await formModal({ title: 'Set up two-factor authentication', submitLabel: 'Enable',
          fields: [
            { name: '_qr', type: 'static', node: h('div.col', { style: { alignItems: 'center' } }, h('img', { src: setup.qr, alt: 'QR code for your authenticator app', width: 200, height: 200, style: { borderRadius: '12px', background: '#fff', padding: '8px' } }), h('div.small.muted', 'Scan with your authenticator app, or enter the key manually:'), h('div.row', h('span.mono', setup.secret), copyButton(setup.secret))) },
            { name: 'code', label: '6-digit code from the app', placeholder: '123456', autocomplete: 'one-time-code' },
          ],
          onSubmit: (v) => post('/api/account/2fa/enable', { code: (v.code || '').replace(/\s/g, '') }) });
        if (r) { await done(); showRecoveryCodes(r.recoveryCodes); }
      } }, icon('shield', 15), 'Set up two-factor'),
    ];
  });

  const password = buildForm([
    { name: 'current', label: 'Current password', type: 'password', autocomplete: 'current-password' },
    { name: 'next', label: 'New password', type: 'password', autocomplete: 'new-password', hint: 'At least 10 characters.' },
  ]);
  const sessions = lazy(() => get('/api/account/sessions'), (d, reload) => [
    table([
      { label: 'Device', render: (s) => h('div', h('b', device(s.userAgent)), s.current ? h('span.chip.green', { style: { marginLeft: '8px' } }, 'This session') : null) },
      { label: 'IP address', render: (s) => h('span.mono', s.ip || '—') }, { label: 'Signed in', render: (s) => when(s.createdAt) }, { label: 'Last active', render: (s) => ago(s.lastSeenAt) },
      { label: '', class: 'actions', render: (s) => (s.current ? null : h('button.btn.sm', { onclick: async () => { if (await attempt(() => del(`/api/account/sessions/${s.id}`), 'Session revoked')) reload(); } }, 'Revoke')) },
    ], d.sessions),
    d.sessions.length > 1 ? h('button.btn.sm', { style: { marginTop: '10px' }, onclick: async () => { if (await attempt(() => post('/api/account/sessions/revoke-others'), 'Other sessions signed out')) reload(); } }, 'Sign out all other sessions') : null,
  ]);
  return h('div.grid.cols-2',
    h('div.card', h('div.card-head', h('h3', 'Two-factor authentication')), twofa),
    h('div.card', h('div.card-head', h('h3', 'Change password')), password.el, h('button.btn.primary', { onclick: async () => {
      try { const r = await post('/api/account/password', password.values()); toast(`Password changed${r.sessionsRevoked ? ` · ${r.sessionsRevoked} other session(s) signed out` : ''}`); Object.values(password.controls).forEach((c) => (c.value = '')); } catch (e) { toast(e.message, 'error'); password.setErrors(e.fields); }
    } }, 'Update password')),
    h('div.card.span-2', h('div.card-head', h('h3', 'Active sessions')), sessions),
    h('div.card.span-2', h('div.card-head', h('h3', 'Login activity')), lazy(() => get('/api/account/logins'), (d) => table([
      { label: 'When', render: (l) => when(l.createdAt) }, { label: 'Result', render: (l) => chip(l.success ? 'ok' : 'failed', l.success ? 'Signed in' : title(l.reason || 'failed')) },
      { label: 'IP address', render: (l) => h('span.mono', l.ip || '—') }, { label: 'Device', render: (l) => device(l.userAgent) },
    ], d.logins, { empty: 'No sign-ins recorded yet' }))),
    h('div.card.span-2', h('div.card-head', h('h3', 'Account recovery')),
      h('p.muted', 'Lost your password? Use “Forgot your password” on the sign-in page. Lost your authenticator? Use a recovery code, or ask an owner to reset your two-factor from Users & Staff.'),
      isOwner() ? h('p.muted', { style: { marginTop: '8px' } }, 'Emergency (every owner locked out): on the server, run ', h('code', 'npm run owner:recover -- <email>'), '. It needs shell access to the server, resets that owner’s password to a one-time link, clears 2FA and is written to the audit log.') : null));
}

function events() {
  const f = { type: '', severity: '', page: 1 };
  const list = h('div');
  const types = h('select.input.pill', { 'aria-label': 'Event type', onchange: (e) => { f.type = e.target.value; f.page = 1; load(); } });
  const load = async () => {
    const d = await get(`/api/security/events${qs(f)}`);
    if (types.children.length < 2) mount(types, h('option', { value: '' }, 'All event types'), ...Object.entries(d.types).map(([k, v]) => h('option', { value: k }, v)));
    mount(list, table([
      { label: 'When', render: (e) => when(e.createdAt) }, { label: 'Severity', render: (e) => chip(e.severity) },
      { label: 'Event', render: (e) => h('div', h('b', e.label), h('div.small.muted', { style: { maxWidth: '520px', whiteSpace: 'normal' } }, e.summary)) },
      { label: 'Project', render: (e) => e.project || '—' }, { label: 'Key', render: (e) => (e.keyId ? h('a.mono', { href: `#/keys?open=${e.keyId}` }, e.keyHint) : '—') },
      { label: 'Source IP', render: (e) => h('span.mono', e.ip || '—') },
    ], d.events, { empty: 'No security events — nothing suspicious has been detected' }), pager(d, (p) => { f.page = p; load(); }));
  };
  load().catch((e) => toast(e.message, 'error'));
  return h('div.col',
    lazy(() => get('/api/security/summary'), (s) => h('div.grid.cols-4',
      h('div.card.stat.sm', h('h4', 'Events (24h)'), h('div.value', num(s.events24h)), h('div.foot', `${s.critical7d} critical this week`)),
      h('div.card.stat.sm', h('h4', 'Failed sign-ins (24h)'), h('div.value', num(s.failedLogins24h)), h('div.foot', 'dashboard accounts')),
      h('div.card.stat.sm', h('h4', 'Live sessions'), h('div.value', num(s.clientSessions)), h('div.foot', `${s.dashboardSessions} dashboard · ${s.clientSessions} client`)),
      h('div.card.stat.sm', h('h4', 'Accounts without 2FA'), h('div.value', num(s.accountsWithout2fa)), h('div.foot', { style: { color: s.ownersWithout2fa ? 'var(--red)' : '' } }, s.ownersWithout2fa ? `${s.ownersWithout2fa} of them are owners` : 'all owners protected')))),
    h('div.card', h('div.toolbar', types,
      h('select.input.pill', { 'aria-label': 'Severity', onchange: (e) => { f.severity = e.target.value; f.page = 1; load(); } }, [['', 'Any severity'], ['critical', 'Critical'], ['warning', 'Warning'], ['info', 'Info']].map(([v, l]) => h('option', { value: v }, l))),
      h('span.small.muted', 'Client-reported signals (version, integrity) are indicators, not proof of tampering.')), list));
}

function audit() {
  const f = { q: '', action: '', page: 1 };
  const list = h('div');
  const load = async () => {
    const d = await get(`/api/security/audit${qs(f)}`);
    mount(list, table([
      { label: 'When', render: (a) => when(a.createdAt) }, { label: 'Actor', render: (a) => h('div', h('b', a.actor || 'system'), h('div.small.muted', title(a.actorRole))) },
      { label: 'Action', render: (a) => h('span.mono', a.action) }, { label: 'Summary', render: (a) => h('div', { style: { maxWidth: '380px', whiteSpace: 'normal' } }, a.summary) },
      { label: 'Project', render: (a) => a.project || '—' }, { label: 'Key', render: (a) => (a.keyHint ? h('span.mono', a.keyHint) : '—') },
    ], d.entries, { empty: 'No audit entries match', onRow: (a) => modal({ title: 'Audit entry', body: kv([
      ['Entry', `#${a.id}`], ['When', new Date(a.createdAt).toLocaleString()], ['Actor', `${a.actor || 'system'} (${title(a.actorRole)})`], ['Action', h('span.mono', a.action)], ['Summary', a.summary],
      ['Project', a.project || '—'], ['Key', a.keyHint || '—'], ['Target', a.targetType ? `${a.targetType} ${a.targetId || ''}` : '—'],
      ['Previous value', a.oldValue ? h('span.mono', a.oldValue) : '—'], ['New value', a.newValue ? h('span.mono', a.newValue) : '—'],
      ['Request ID', a.requestId ? h('span.mono', a.requestId) : '—'], a.ip !== undefined ? ['IP address', h('span.mono', a.ip || '—')] : null,
    ]) }) }), pager(d, (p) => { f.page = p; load(); }));
  };
  const search = h('input', { placeholder: 'Search actor, summary or key…', 'aria-label': 'Search audit log', onkeydown: (e) => { if (e.key === 'Enter') { f.q = search.value.trim(); f.page = 1; load(); } } });
  load().catch((e) => toast(e.message, 'error'));
  return h('div.card', h('div.toolbar',
    h('select.input.pill', { 'aria-label': 'Category', onchange: (e) => { f.action = e.target.value; f.page = 1; load(); } }, [['', 'All actions'], ['key.', 'Keys'], ['user.', 'Users'], ['permissions.', 'Permissions'], ['request.', 'Requests'], ['payment.', 'Payments'], ['reseller.', 'Resellers'], ['project.', 'Projects'], ['account.', 'Accounts'], ['settings.', 'Settings'], ['webhook.', 'Webhooks']].map(([v, l]) => h('option', { value: v }, l))),
    h('div.search.grow', icon('search', 16), search),
    isOwner() ? h('button.btn.sm', { onclick: async () => { try { const r = await get('/api/security/audit/verify'); toast(r.ok ? `Integrity verified — ${r.checked} entries, hash chain intact` : `Tampering detected at entry #${r.brokenAt}`, r.ok ? 'success' : 'error', 7000); } catch (e) { toast(e.message, 'error'); } } }, icon('shield', 14), 'Verify integrity') : null), list);
}

const SETTINGS = [
  { name: 'owner_security', title: 'Owner login alerts', hint: 'Every owner login attempt is always recorded and alerted. These settings only tune the extra signals.', fields: [['repeatedFailureThreshold', 'Failed owner logins before a “repeated failures” alert'], ['repeatedFailureWindowMinutes', 'Counted within (minutes)'], ['pendingTwoFactorMinutes', 'Minutes allowed to enter the 2FA code after the password'], ['restrictedAccessCooldownMinutes', 'Minimum minutes between restricted-access alerts per account'], ['alertRestrictedAccess', 'Alert when a non-owner requests an owner-only API', 'bool']] },
  { name: 'rate_limits', title: 'Rate limits', hint: 'Maximum requests per window (seconds).', pairs: [['login', 'Dashboard sign-in attempts per IP'], ['auth_misc', 'Password reset / invitations per IP'], ['api', 'Dashboard API per session'], ['client', 'Client auth API per IP + application'], ['client_failures', 'Failed client validations before temporary block + alert'], ['server_api', 'Server API per credential']] },
  { name: 'sessions', title: 'Sessions & lockout', fields: [['ttlHours', 'Maximum session length (hours)'], ['idleMinutes', 'Sign out after inactivity (minutes)'], ['sudoMinutes', 'Password confirmation stays valid (minutes)'], ['lockoutThreshold', 'Failed sign-ins before lockout'], ['lockoutMinutes', 'Lockout duration (minutes)']] },
  { name: 'privacy', title: 'Privacy & retention', hint: 'IP addresses are encrypted at rest and removed after the retention period.', fields: [['storeIp', 'Record IP addresses', 'bool'], ['ipRetentionDays', 'Keep IP addresses (days)'], ['authEventRetentionDays', 'Keep authentication events (days)'], ['loginHistoryRetentionDays', 'Keep login history (days)']] },
  { name: 'limits', title: 'Resource limits', fields: [['maxProjects', 'Maximum projects'], ['maxKeysPerProject', 'Maximum keys per project'], ['maxBulkKeys', 'Maximum keys per generation']] },
  { name: 'client', title: 'Client request validation', fields: [['timestampSkewSec', 'Allowed clock skew for signed requests (seconds)'], ['initTtlMinutes', 'Time allowed between init and login (minutes)']] },
];

function settingsCard(def, all, reload) {
  const cur = all[def.name];
  const fields = def.pairs
    ? def.pairs.flatMap(([k, label]) => [{ name: `${k}.max`, label: `${label} — max`, type: 'number', value: cur[k].max, min: 1 }, { name: `${k}.windowSec`, label: 'per seconds', type: 'number', value: cur[k].windowSec, min: 1 }])
    : def.fields.map(([k, label, type]) => (type === 'bool' ? { name: k, label, type: 'checkbox', value: cur[k] } : { name: k, label, type: 'number', value: cur[k], min: 0 }));
  const form = buildForm(fields);
  if (def.pairs) form.el.classList.add('grid-2');
  return h('div.card', h('div.card-head', h('h3', def.title)), def.hint ? h('p.muted.small', { style: { marginBottom: '12px' } }, def.hint) : null, form.el,
    h('button.btn.primary.sm', { onclick: async () => {
      const v = form.values();
      const body = def.pairs ? Object.fromEntries(def.pairs.map(([k]) => [k, { max: v[`${k}.max`], windowSec: v[`${k}.windowSec`] }])) : { ...cur, ...v };
      if (await attempt(() => put(`/api/security/settings/${def.name}`, body), `${def.title} saved`)) reload();
    } }, 'Save'));
}

function platform() {
  return lazy(() => Promise.all([get('/api/security/settings'), get('/api/security/summary'), get('/api/security/backups')]), ([s, sum, b], reload) => {
    const env = sum.environment;
    const flag = (ok, yes, no) => chip(ok ? 'ok' : 'warning', ok ? yes : no);
    const bform = buildForm([{ name: 'enabled', label: 'Automatic backups', type: 'checkbox', value: b.settings.enabled }, { name: 'intervalHours', label: 'Every (hours)', type: 'number', value: b.settings.intervalHours, min: 1 }, { name: 'keep', label: 'Backups to keep', type: 'number', value: b.settings.keep, min: 1 }]);
    return h('div.grid.cols-2',
      h('div.card', h('div.card-head', h('h3', 'Deployment checks')), kv([
        ['Environment', flag(env.production, 'Production', 'Development')], ['HTTPS enforced', flag(env.httpsEnforced, 'Yes', 'No — set FORCE_HTTPS behind TLS')],
        ['Email delivery', flag(env.mailConfigured, 'SMTP configured', 'Not configured (links print to console)')], ['Email verification', flag(env.emailVerificationRequired, 'Required', 'Not required')],
        ['Payment provider', flag(env.paymentsReady && env.paymentProvider !== 'mock', env.paymentProvider, env.paymentProvider === 'mock' ? 'Test provider (mock)' : `${env.paymentProvider} — missing credentials`)],
        ['Password hashing', env.passwordHashing],
        ['Session signing keys', `${env.jwtKeys[0]} (active)${env.jwtKeys.length > 1 ? ` + ${env.jwtKeys.length - 1} verify-only` : ''}`],
        ['Rate limiting', env.rateLimit.backend === 'redis' ? flag(env.rateLimit.healthy, 'Redis (shared)', `Redis unreachable — using in-memory fallback`) : chip('ok', 'In-memory (single server)')],
        ['Cross-origin access', env.corsOrigins.length ? env.corsOrigins.join(', ') : 'Same-origin only (no other site may call the API)'],
        ['Webhook failures (24h)', sum.webhookFailures24h ? chip('warning', String(sum.webhookFailures24h)) : chip('ok', 'None')],
      ])),
      h('div.card', h('div.card-head', h('h3', 'Backup status'), h('div.right', chip(b.healthy ? 'ok' : 'warning', b.healthy ? 'Healthy' : 'Attention'))),
        h('p.muted.small', { style: { marginBottom: '10px' } }, `Encrypted (AES-256-GCM) snapshots in the server backup folder. Last successful backup: ${b.lastSuccessAt ? ago(b.lastSuccessAt) : 'never'}.`),
        bform.el,
        h('div.row', h('button.btn.primary.sm', { onclick: async () => { if (await attempt(() => put('/api/security/settings/backups', bform.values()), 'Backup settings saved')) reload(); } }, 'Save'),
          h('button.btn.sm', { onclick: async () => { if (await attempt(() => post('/api/security/backups'), 'Backup created')) reload(); } }, icon('download', 14), 'Back up now')),
        b.backups.length ? h('div', { style: { marginTop: '12px' } }, table([{ label: 'When', render: (x) => when(x.createdAt) }, { label: 'File', render: (x) => h('span.mono', x.file) }, { label: 'Size', render: (x) => (x.sizeBytes ? `${(x.sizeBytes / 1024).toFixed(0)} KB` : '—') }, { label: 'Result', render: (x) => chip(x.status, x.status === 'ok' ? (x.exists ? 'OK' : 'Rotated out') : 'Failed') }], b.backups.slice(0, 5))) : null),
      SETTINGS.map((def) => settingsCard(def, s.settings, reload)),
      h('div.card', h('div.card-head', h('h3', 'Project credentials')), h('p.muted', 'Application IDs, signing keys and server API keys are managed per project: open a project to rotate or revoke them.'), h('a.btn.sm', { href: '#/projects', style: { marginTop: '12px' } }, 'Open projects')));
  });
}

export async function render(root, route) {
  let tab = route.query.get('tab') || 'account';
  const items = [{ id: 'account', label: 'My account' }, ...(isOwner() ? [{ id: 'owners', label: 'Owner login activity' }, { id: 'events', label: 'Security events' }] : []), { id: 'audit', label: isOwner() ? 'Audit log' : 'Activity log' }, ...(isOwner() ? [{ id: 'platform', label: 'Platform security' }] : [])];
  if (!items.some((i) => i.id === tab)) tab = 'account';
  const pane = h('div');
  const bar = h('div');
  const draw = () => {
    mount(bar, tabs(items, tab, (t) => { tab = t; draw(); }));
    mount(pane, { account, events, audit, platform, owners: ownerLoginsPanel }[tab]());
  };
  add(root, pageHead('Security', isOwner() ? 'Protect your account and monitor the whole platform.' : 'Protect your account and review activity.'), bar, pane);
  draw();
  void state;
}
