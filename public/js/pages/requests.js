// Requests: staff submit, owners / resellers review.
import { add, mount, h, icon, title } from '../lib/dom.js';
import { state, get, post } from '../lib/api.js';
import { pageHead, table, chip, formModal, attempt, toast, tabs, when, modal, kv } from '../lib/ui.js';
import { refreshBadges } from '../main.js';

async function newRequest(done) {
  const { keys } = await get('/api/keys?pageSize=100');
  const resellerStaff = state.user.staffOf === 'reseller';
  const actions = [{ value: 'reset_hwid', label: 'HWID reset' }, { value: 'delete_key', label: 'Key deletion' }, ...(resellerStaff ? [] : [{ value: 'extend_key', label: 'Key extension' }, { value: 'change_status', label: 'Key status change' }]), { value: 'other', label: 'Other' }];
  const r = await formModal({
    title: 'New request', submitLabel: 'Submit request', intro: `This request goes to ${resellerStaff ? 'your reseller' : 'an owner'} for approval.`,
    fields: [
      { name: 'action', label: 'Requested action', type: 'select', options: actions },
      { name: 'keyId', label: 'License key', type: 'select', options: [{ value: '', label: keys.length ? 'Select a key…' : 'No keys available' }, ...keys.map((k) => ({ value: k.id, label: `${k.hint} · ${k.projectName} · ${k.status}` }))], hint: 'Tip: you can also start a request from a key’s menu on the Keys page.' },
      { name: 'days', label: 'Days to add (negative to shorten)', type: 'number', value: 30, show: (v) => v.action === 'extend_key' },
      { name: 'status', label: 'Change', type: 'select', options: [{ value: 'pause', label: 'Pause' }, { value: 'reactivate', label: 'Reactivate' }, { value: 'ban', label: 'Ban' }, { value: 'unban', label: 'Unban' }], show: (v) => v.action === 'change_status' },
      { name: 'reason', label: 'Reason', type: 'textarea', placeholder: 'Explain why this is needed' },
    ],
    onSubmit: (v) => post('/api/requests', { action: v.action, keyId: v.keyId ? Number(v.keyId) : undefined, reason: v.reason, ...(v.action === 'extend_key' ? { days: v.days } : {}), ...(v.action === 'change_status' ? { status: v.status } : {}) }),
  });
  if (r) { toast('Request submitted'); done(); }
}

const describe = (q) => (q.action === 'extend_key' ? `${q.actionLabel} (${q.params.days > 0 ? '+' : ''}${q.params.days} days)` : q.action === 'change_status' ? `${q.actionLabel}: ${title(q.params.status)}` : q.actionLabel);

export async function render(root, route) {
  let status = route.query.get('status') || '';
  const pane = h('div.card');
  const load = async () => {
    const d = await get(`/api/requests${status ? `?status=${status}` : ''}`);
    const review = async (q, decision) => {
      const r = await formModal({
        title: decision === 'approved' ? 'Approve request' : 'Reject request', submitLabel: decision === 'approved' ? 'Approve' : 'Reject', danger: decision === 'rejected',
        intro: decision === 'approved' ? (q.action === 'other' ? 'This request is not automatic — mark it completed once you have handled it.' : `Approving runs “${describe(q)}” on ${q.keyHint || 'the key'} immediately, under your authority.`) : `${q.requester} will be notified.`,
        fields: [{ name: 'comment', label: 'Comment for the requester (optional)', type: 'textarea' }],
        onSubmit: (v) => post(`/api/requests/${q.id}/review`, { decision, comment: v.comment || '' }),
      });
      if (r) { toast(r.note || (r.status === 'completed' ? 'Approved and completed' : `Request ${r.status}`)); load(); refreshBadges(); }
    };
    const details = (q) => modal({ title: `Request ${q.id}`, body: kv([
      ['Status', chip(q.status)], ['Requested by', q.requester], ['Action', describe(q)], ['Project', q.project || '—'],
      ['Key', q.keyId ? h('a.mono', { href: `#/keys?open=${q.keyId}` }, q.keyHint) : q.keyHint ? h('span.mono', `${q.keyHint} (deleted)`) : '—'],
      ['Reason', q.reason], ['Submitted', when(q.createdAt)], ['Routed to', q.routeType === 'owner' ? 'Owners' : `Reseller ${q.routeReseller || ''}`],
      ['Reviewer', q.reviewer || '—'], ['Reviewed', q.reviewedAt ? when(q.reviewedAt) : '—'], ['Reviewer comment', q.reviewerComment || '—'],
      q.resultNote ? ['Result', q.resultNote] : null, q.completedAt ? ['Completed', when(q.completedAt)] : null,
    ]) });
    const c = d.counts;
    mount(pane, 
      tabs([{ id: '', label: 'All', count: Object.values(c).reduce((a, b) => a + b, 0) }, { id: 'pending', label: 'Pending', count: c.pending || 0 }, { id: 'approved', label: 'Approved', count: c.approved || 0 }, { id: 'completed', label: 'Completed', count: c.completed || 0 }, { id: 'rejected', label: 'Rejected', count: c.rejected || 0 }], status, (s) => { status = s; load(); }),
      table([
        { label: 'Request', render: (q) => h('div', h('b', describe(q)), h('div.small.muted.mono', q.id)) },
        { label: 'Requested by', render: (q) => h('div', q.requester, h('div.small.muted', q.routeType === 'owner' ? 'Owner staff' : `Staff of ${q.routeReseller}`)) },
        { label: 'Project / key', render: (q) => h('div', q.project || '—', q.keyHint ? h('div.small.mono.muted', q.keyHint) : null) },
        { label: 'Reason', render: (q) => h('div', { style: { maxWidth: '260px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }, title: q.reason }, q.reason) },
        { label: 'Submitted', render: (q) => when(q.createdAt) },
        { label: 'Status', render: (q) => chip(q.status) },
        { label: 'Reviewer', render: (q) => q.reviewer || h('span.muted', '—') },
        { label: '', class: 'actions', render: (q) => [
          q.canReview && q.status === 'pending' ? [h('button.btn.sm.primary', { onclick: () => review(q, 'approved') }, icon('check', 14), 'Approve'), ' ', h('button.btn.sm', { onclick: () => review(q, 'rejected') }, 'Reject')] : null,
          q.canReview && q.status === 'approved' ? h('button.btn.sm', { onclick: async () => { if (await attempt(() => post(`/api/requests/${q.id}/complete`, {}), 'Marked completed')) load(); } }, 'Mark completed') : null,
        ] },
      ], d.requests, { empty: d.canSubmit ? 'You have not submitted any requests yet' : 'No requests here', onRow: details }));
    return d;
  };
  const d = await load();
  add(root, 
    pageHead('Requests', d.canSubmit ? 'Ask for actions you are not permitted to perform yourself.' : state.user.role === 'owner' ? 'Staff requests across the platform. Reseller staff requests are handled by their reseller.' : 'Requests from your staff.',
      d.canSubmit ? h('button.btn.primary', { onclick: () => attempt(() => newRequest(load)) }, icon('plus', 16, 2.4), 'New Request') : null),
    pane);
  if (route.query.get('new') && d.canSubmit) newRequest(load);
}
