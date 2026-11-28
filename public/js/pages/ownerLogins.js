// Security → Owner login activity. Every owner login attempt (successful or
// failed), suspicious-access indicators, and control over owner sessions.
import { h, icon, mount, num, ago, title } from '../lib/dom.js';
import { get, post, qs } from '../lib/api.js';
import { table, pager, chip, modal, confirmDialog, attempt, toast, lazy, when, kv, segmented, formModal, copyButton } from '../lib/ui.js';

const ALERT = { delivered: ['ok', 'Sent'], pending: ['pending', 'Retrying'], failed: ['failed', 'Failed'], not_sent: ['gray', 'Not sent'] };
const STATE = { active: ['ok', 'Active'], awaiting_2fa: ['pending', 'Awaiting 2FA'], revoked: ['failed', 'Revoked'], expired: ['gray', 'Expired'] };
const TWO_FA = { verified: 'ok', failed: 'failed', not_completed: 'pending', not_enrolled: 'pending' };

/** Move two-factor to a new authenticator. The current one keeps working until the new one is verified. */
export async function replaceAuthenticator(onDone, showCodes) {
  let setup;
  try {
    setup = await post('/api/account/2fa/setup');
  } catch (e) {
    if (e.code !== 'CANCELLED') toast(e.message, 'error');
    return;
  }
  const r = await formModal({
    title: 'Replace authenticator', submitLabel: 'Switch to this authenticator',
    intro: 'Scan this with the new authenticator app. Your current authenticator keeps working until you confirm a code from the new one.',
    fields: [
      { name: '_qr', type: 'static', node: h('div.col', { style: { alignItems: 'center' } }, h('img', { src: setup.qr, alt: 'QR code for your authenticator app', width: 200, height: 200, style: { borderRadius: '12px', background: '#fff', padding: '8px' } }), h('div.row', h('span.mono', setup.secret), copyButton(setup.secret))) },
      { name: 'code', label: '6-digit code from the new app', placeholder: '123456', autocomplete: 'one-time-code' },
    ],
    onSubmit: (v) => post('/api/account/2fa/enable', { code: (v.code || '').replace(/\s/g, '') }),
  });
  if (r) { showCodes(r.recoveryCodes); onDone(); }
}

function details(e, labels) {
  modal({
    title: e.title, wide: true,
    body: kv([
      ['Event', `#${e.id} · ${new Date(e.createdAt).toLocaleString()}`],
      e.username ? ['Account', h('span', e.username, ' ', e.isPrimary ? chip('owner', 'Primary owner') : chip('gray', 'Owner'))] : null,
      e.result ? ['Result', chip(e.result === 'success' ? 'ok' : 'failed', e.result === 'success' ? 'Successful' : 'Failed')] : null,
      e.failure ? ['Reason', labels.FAILURES[e.failure] || e.failure] : null,
      e.twoFactor ? ['Two-factor', labels.TWO_FACTOR[e.twoFactor] || e.twoFactor] : null,
      e.method ? ['Method', e.method.replace(/\+/g, ' + ').replace(/_/g, ' ')] : null,
      e.actor ? ['Triggered by', e.actor] : null,
      ['IP address', h('span.mono', e.ip || 'not recorded')], ['Approximate location', e.location || 'Unavailable'],
      ['Browser', e.browser || '—'], ['Device', e.device || '—'],
      e.deviceId ? ['Device ID', h('span.mono', e.deviceId)] : null, e.sessionId ? ['Session', `#${e.sessionId}`] : null,
      e.flags.length ? ['Indicators', h('div', e.flags.map((f) => h('span.chip.amber', { style: { margin: '0 4px 4px 0' } }, labels.FLAGS[f] || f)))] : null,
      e.detail ? ['Details', e.detail] : null,
      ['Discord alert', h('span', chip(...(ALERT[e.alert] || ALERT.not_sent)), e.alertAttempts ? h('span.muted.small', ` ${e.alertAttempts} attempt${e.alertAttempts === 1 ? '' : 's'}`) : null, e.alertError ? h('div.small', { style: { color: 'var(--red)' } }, e.alertError) : null)],
    ]),
  });
}

export function ownerLoginsPanel() {
  const f = { kind: 'logins', result: '', ip: '', userId: '', flagged: '', page: 1 };
  const banner = h('div');
  const stats = h('div.grid.cols-4', { style: { marginBottom: '14px' } });
  const list = h('div');
  const ownerSelect = h('select.input.pill', { 'aria-label': 'Owner', onchange: (e) => { f.userId = e.target.value; f.page = 1; load(); } });

  const load = async () => {
    const d = await get(`/api/security/owner-logins${qs(f)}`);
    const a = d.alerts;
    const who = a.youArePrimary ? 'your' : `the primary owner’s (${a.primaryOwner})`;
    mount(banner,
      a.webhook === 'active' ? h('div.banner.ok', icon('shield', 16), `Every owner login attempt is recorded here and sent to ${who} private Discord webhook.`)
        : a.webhook === 'disabled' ? h('div.banner', icon('alert', 16), `Alerts are being recorded but not delivered: ${who} Discord webhook is switched off${a.webhookProblem ? ` (${a.webhookProblem})` : ''}.`, a.youArePrimary ? h('a.btn.sm', { href: '#/settings?tab=webhook' }, 'Fix webhook') : null)
          : h('div.banner', icon('alert', 16), a.youArePrimary ? 'Login attempts are being recorded, but no Discord alerts are sent yet: you have not set up your Discord webhook.' : `Login attempts are being recorded, but no Discord alerts are sent: the primary owner (${a.primaryOwner}) has not set up a Discord webhook.`, a.youArePrimary ? h('a.btn.sm', { href: '#/settings?tab=webhook' }, 'Set up webhook') : null),
      a.locationSource === 'none' ? h('div.banner.info', icon('info', 16), 'Approximate locations are only shown for local addresses: no location source is configured (see README → Owner login security).') : null);
    mount(stats,
      h('div.card.stat.sm', h('h4', 'Successful logins'), h('div.value', num(d.summary.success24h)), h('div.foot', 'last 24 hours')),
      h('div.card.stat.sm', h('h4', 'Failed attempts'), h('div.value', num(d.summary.failed24h)), h('div.foot', { style: { color: d.summary.failed24h ? 'var(--red)' : '' } }, 'last 24 hours')),
      h('div.card.stat.sm', h('h4', 'Flagged events'), h('div.value', num(d.summary.flagged7d)), h('div.foot', 'unfamiliar IP, device or location · 7 days')),
      h('div.card.stat.sm', h('h4', 'Alerts not delivered'), h('div.value', num(d.summary.undelivered)), h('div.foot', d.summary.undelivered && a.webhook === 'active'
        ? h('button.btn.sm', { onclick: async () => { if (await attempt(async () => { const r = await post('/api/security/owner-logins/resend-alerts'); toast(`${r.requeued + r.queued} alert(s) queued for delivery`); })) setTimeout(load, 6500); } }, 'Resend to Discord')
        : 'last 7 days')));
    if (ownerSelect.children.length < 2) mount(ownerSelect, h('option', { value: '' }, 'All owners'), d.owners.map((o) => h('option', { value: o.id }, o.username)));
    mount(list,
      table([
        { label: 'When', render: (e) => when(e.createdAt) },
        { label: 'Account', render: (e) => (e.username ? h('div', h('b', e.username), e.isPrimary ? h('div.small.muted', 'Primary owner') : null) : h('span.muted', e.actor || '—')) },
        { label: 'Event', render: (e) => (e.type === 'login' ? chip(e.result === 'success' ? 'ok' : 'failed', e.result === 'success' ? 'Login success' : 'Login failed') : h('span.small', { style: { fontWeight: 700 } }, title(e.title.toLowerCase()))) },
        { label: '2FA', render: (e) => (e.twoFactor ? chip(TWO_FA[e.twoFactor] || 'gray', d.labels.TWO_FACTOR[e.twoFactor].split(' (')[0]) : h('span.muted', '—')) },
        { label: 'IP address', render: (e) => (e.ip ? h('a.mono', { href: '#', title: 'Show everything from this address', onclick: (ev) => { ev.preventDefault(); ev.stopPropagation(); f.ip = e.ip; ipBox.value = e.ip; f.page = 1; load(); } }, e.ip) : h('span.muted', '—')) },
        { label: 'Location', render: (e) => e.location || h('span.muted', 'Unavailable') },
        { label: 'Browser / device', render: (e) => h('div', e.browser || '—', h('div.small.muted', e.device || '')) },
        { label: 'Indicators', render: (e) => (e.flags.length ? e.flags.map((x) => h('span.chip.amber', { style: { marginRight: '4px' } }, d.labels.FLAGS[x] || x)) : e.failure ? h('span.small.muted', d.labels.FAILURES[e.failure] || e.failure) : h('span.muted', '—')) },
        { label: 'Discord', render: (e) => chip(...(ALERT[e.alert] || ALERT.not_sent)) },
      ], d.events, { empty: f.ip || f.result || f.flagged || f.userId ? 'No events match these filters' : 'No owner login attempts recorded yet', onRow: (e) => details(e, d.labels) }),
      pager(d, (p) => { f.page = p; load(); }));
  };

  const ipBox = h('input', { placeholder: 'Search exact IP address…', 'aria-label': 'Search by IP address', onkeydown: (e) => { if (e.key === 'Enter') { f.ip = ipBox.value.trim(); f.page = 1; load(); } } });
  const sessions = lazy(() => get('/api/security/owner-sessions'), (d, reload) => {
    const revokeAll = async (includeCurrent) => {
      const ok = await confirmDialog(includeCurrent
        ? { title: 'Require re-authentication', message: 'Every owner session is signed out now — including this one. Each owner must sign in again with password and two-factor.', confirmLabel: 'Sign everyone out', danger: true }
        : { title: 'Sign out other sessions', message: 'Every owner session except this one is signed out immediately.', confirmLabel: 'Sign out others', danger: true });
      if (!ok) return;
      try {
        const r = await post('/api/security/owner-sessions/revoke-all', { includeCurrent });
        toast(`${r.revoked} session${r.revoked === 1 ? '' : 's'} signed out`);
        if (includeCurrent) location.reload(); else { reload(); load(); }
      } catch (e) { if (e.code !== 'CANCELLED') toast(e.message, 'error'); }
    };
    return [
      h('div.toolbar', h('span.muted.small', 'Active and recently ended sessions of every owner account.'), h('span.right'),
        h('button.btn.sm', { onclick: () => revokeAll(false) }, 'Sign out all other sessions'),
        h('button.btn.sm.danger', { onclick: () => revokeAll(true) }, 'Require re-authentication')),
      table([
        { label: 'Account', render: (s) => h('div', h('b', s.username), s.isPrimary ? h('div.small.muted', 'Primary owner') : null) },
        { label: 'State', render: (s) => h('span', chip(...STATE[s.state]), s.current ? h('span.chip.green', { style: { marginLeft: '6px' } }, 'This session') : null) },
        { label: 'Browser / device', render: (s) => h('div', s.browser, h('div.small.muted', `${s.device}${s.deviceId ? ` · ${s.deviceId}` : ''}`)) },
        { label: 'IP address', render: (s) => h('span.mono', s.ip || '—') },
        { label: 'Signed in', render: (s) => when(s.createdAt) }, { label: 'Last active', render: (s) => h('span.muted', ago(s.lastSeenAt)) },
        { label: 'Ended', render: (s) => (s.revokedAt ? h('div', when(s.revokedAt), h('div.small.muted', title(s.revokeReason || 'revoked'))) : h('span.muted', '—')) },
        { label: '', class: 'actions', render: (s) => (s.state === 'active' || s.state === 'awaiting_2fa' ? h('button.btn.sm', { onclick: async () => {
          if (!(await confirmDialog({ title: 'Revoke session', message: s.current ? 'This is the session you are using — you will be signed out.' : `Sign out ${s.username}’s session from ${s.ip || 'unknown address'} (${s.browser})?`, confirmLabel: 'Revoke', danger: true }))) return;
          try { const r = await post(`/api/security/owner-sessions/${s.id}/revoke`); toast('Session revoked'); if (r.signedOut) location.reload(); else { reload(); load(); } } catch (e) { if (e.code !== 'CANCELLED') toast(e.message, 'error'); }
        } }, 'Revoke') : null) },
      ], d.sessions, { empty: 'No owner sessions' }),
    ];
  });

  load().catch((e) => toast(e.message, 'error'));
  return h('div.col',
    banner, stats,
    h('div.card', h('div.card-head', h('h3', 'Owner login attempts')),
      h('div.toolbar',
        segmented([{ value: 'logins', label: 'Logins' }, { value: 'all', label: 'All owner security events' }], 'logins', (v) => { f.kind = v; f.page = 1; load(); }),
        h('select.input.pill', { 'aria-label': 'Result', onchange: (e) => { f.result = e.target.value; f.page = 1; load(); } }, [['', 'Any result'], ['success', 'Successful'], ['failed', 'Failed']].map(([v, l]) => h('option', { value: v }, l))),
        ownerSelect,
        h('label.check', { style: { padding: 0 } }, h('input', { type: 'checkbox', onchange: (e) => { f.flagged = e.target.checked ? '1' : ''; f.page = 1; load(); } }), 'Flagged only'),
        h('div.search.grow', icon('search', 16), ipBox),
        h('button.btn.sm', { onclick: () => { f.ip = ipBox.value.trim(); f.page = 1; load(); } }, 'Search'),
        h('button.btn.sm.ghost', { onclick: () => { ipBox.value = ''; f.ip = ''; f.page = 1; load(); } }, 'Clear')),
      list,
      h('p.muted.small', { style: { marginTop: '10px' } }, 'An unfamiliar IP, device or location is a signal to investigate, not proof of compromise — addresses change and can be shared or hidden behind VPNs. This log is append-only and independent of Discord.')),
    h('div.card', h('div.card-head', h('h3', 'Owner sessions')), sessions));
}
