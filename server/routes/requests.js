// Staff requests and approvals. Owner staff -> owners; reseller staff -> their reseller.
import { Router } from 'express';
import { get, all, run, insert, now, tx, parse } from '../db.js';
import { badRequest, forbidden, notFound, check, z, zId, zText } from '../lib/errors.js';
import { publicId } from '../lib/crypto.js';
import { can } from '../services/accounts.js';
import { emit, actorOf } from '../services/events.js';
import { getKeyFor, authorizeKeyAction, performKeyAction, keyScope, projectFor } from '../services/keys.js';
import { requireAuth } from '../middleware/auth.js';

export const router = Router();
router.use(requireAuth);

const LABEL = { reset_hwid: 'HWID reset', delete_key: 'Key deletion', extend_key: 'Key extension', change_status: 'Key status change', other: 'Other' };
// Reseller staff may only request what their reseller is able to do.
const RESELLER_ACTIONS = ['reset_hwid', 'delete_key', 'other'];

const SELECT = `
  SELECT q.*, u.username AS requester, p.name AS project_name, a.decision, a.comment, a.created_at AS reviewed_at, rv.username AS reviewer,
         rr.display_name AS route_reseller
  FROM requests q JOIN users u ON u.id = q.requester_id
  LEFT JOIN projects p ON p.id = q.project_id
  LEFT JOIN approvals a ON a.request_id = q.id LEFT JOIN users rv ON rv.id = a.reviewer_id
  LEFT JOIN resellers rr ON rr.id = q.route_reseller_id`;

/** Which requests a user may see / review. */
function visibility(user) {
  if (user.role === 'owner') return { sql: '1=1', params: [] }; // owners keep platform-wide oversight
  if (user.role === 'reseller') return { sql: "q.route_type = 'reseller' AND q.route_reseller_id = ?", params: [user.resellerId] };
  return { sql: 'q.requester_id = ?', params: [user.id] };
}
const canReview = (user, q) =>
  user.role === 'owner' || (user.role === 'reseller' && can(user, 'requests.review') && q.route_type === 'reseller' && q.route_reseller_id === user.resellerId);

const view = (q, user) => ({
  id: q.public_id, requester: q.requester, requesterId: q.requester_id, projectId: q.project_id, project: q.project_name,
  keyId: q.key_id, keyHint: q.key_hint, action: q.action, actionLabel: LABEL[q.action], params: parse(q.params, {}), reason: q.reason,
  status: q.status, routeType: q.route_type, routeReseller: q.route_reseller, createdAt: q.created_at, completedAt: q.completed_at,
  reviewer: q.reviewer, reviewedAt: q.reviewed_at, reviewerComment: q.comment, resultNote: q.result_note, canReview: canReview(user, q),
});

router.get('/', (req, res) => {
  const f = check(z.object({ status: z.enum(['pending', 'approved', 'rejected', 'completed']).optional() }), req.query);
  const v = visibility(req.user);
  const where = [v.sql];
  const params = [...v.params];
  if (f.status) { where.push('q.status = ?'); params.push(f.status); }
  const rows = all(`${SELECT} WHERE ${where.join(' AND ')} ORDER BY CASE q.status WHEN 'pending' THEN 0 ELSE 1 END, q.id DESC LIMIT 200`, ...params);
  const counts = Object.fromEntries(all(`SELECT q.status, COUNT(*) AS n FROM requests q WHERE ${v.sql} GROUP BY q.status`, ...v.params).map((r) => [r.status, r.n]));
  res.json({ requests: rows.map((q) => view(q, req.user)), counts, canSubmit: req.user.role === 'staff' && can(req.user, 'requests.submit') });
});

router.post('/', (req, res) => {
  const u = req.user;
  if (u.role !== 'staff' || !can(u, 'requests.submit')) throw forbidden('Only staff members submit requests');
  const b = check(z.object({
    action: z.enum(['reset_hwid', 'delete_key', 'extend_key', 'change_status', 'other']),
    keyId: zId.optional(), projectId: zId.optional(),
    days: z.number().int().min(-3650).max(3650).refine((v) => v !== 0).optional(),
    status: z.enum(['pause', 'reactivate', 'ban', 'unban']).optional(),
    reason: zText(500).pipe(z.string().min(5, 'Please explain why (at least 5 characters)')),
  }), req.body);
  if (u.isResellerStaff && !RESELLER_ACTIONS.includes(b.action)) throw forbidden('That kind of request is not available for reseller staff');
  let key = null;
  let projectId = b.projectId ?? null;
  if (b.action !== 'other') {
    if (!b.keyId) throw badRequest('Choose a key for this request');
    key = getKeyFor(u, b.keyId); // must be a key the requester is permitted to see
    projectId = key.project_id;
  } else if (b.keyId) {
    key = getKeyFor(u, b.keyId);
    projectId = key.project_id;
  } else if (projectId) projectFor(u, projectId);
  const params = {};
  if (b.action === 'extend_key') {
    if (!b.days) throw badRequest('Enter the number of days');
    params.days = b.days;
  }
  if (b.action === 'change_status') {
    if (!b.status) throw badRequest('Choose the requested status change');
    params.status = b.status;
  }
  if (key && get("SELECT 1 AS x FROM requests WHERE key_id = ? AND action = ? AND status = 'pending'", key.id, b.action)) throw badRequest('There is already a pending request of this type for that key');
  const pid = publicId('req');
  tx(() => {
    insert(
      'INSERT INTO requests (public_id, requester_id, project_id, key_id, key_hint, action, params, reason, route_type, route_reseller_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
      pid, u.id, projectId, key?.id ?? null, key?.key_hint ?? null, b.action, JSON.stringify(params), b.reason, u.isResellerStaff ? 'reseller' : 'owner', u.isResellerStaff ? u.resellerId : null, now());
    emit(actorOf(req), {
      type: 'request.submitted', category: 'requests', title: `${LABEL[b.action]} requested by ${u.username}`, body: b.reason,
      projectId, keyId: key?.id, keyHint: key?.key_hint, targetType: 'request', targetId: pid,
      resellerId: u.isResellerStaff ? u.resellerId : null, ownerOnly: !u.isResellerStaff, new: { action: b.action, params },
    });
  });
  res.status(201).json({ id: pid });
});

function load(req) {
  const v = visibility(req.user);
  const q = get(`${SELECT} WHERE q.public_id = ? AND ${v.sql}`, String(req.params.id), ...v.params);
  if (!q) throw notFound('Request not found');
  return q;
}

const EXEC = { reset_hwid: () => ['reset_hwid', {}], delete_key: () => ['delete', {}], extend_key: (p) => ['extend', { days: p.days }], change_status: (p) => [p.status, {}] };

router.post('/:id/review', (req, res) => {
  const q = load(req);
  if (!canReview(req.user, q)) throw forbidden('You are not the approver for this request');
  if (q.status !== 'pending') throw badRequest('This request has already been reviewed');
  const b = check(z.object({ decision: z.enum(['approved', 'rejected']), comment: zText(500).default('') }), req.body);
  const actor = actorOf(req);
  const params = parse(q.params, {});
  const result = tx(() => {
    let status = b.decision;
    let note = null;
    if (b.decision === 'approved' && q.action !== 'other') {
      // The approver's own authority applies: check it before recording the approval.
      const scope = keyScope(req.user);
      const key = q.key_id ? get(`SELECT k.* FROM license_keys k WHERE k.id = ? AND ${scope.sql}`, q.key_id, ...scope.params) : null;
      if (!key) {
        note = 'The key no longer exists.';
      } else {
        const [action, p] = EXEC[q.action](params);
        authorizeKeyAction(req.user, key, action);
        performKeyAction(actor, req.user, key, action, { ...p, reason: `Request ${q.public_id}` }, { meta: { requestId: q.public_id, requestedBy: q.requester } });
        status = 'completed';
      }
    }
    insert('INSERT INTO approvals (request_id, reviewer_id, decision, comment, created_at) VALUES (?,?,?,?,?)', q.id, req.user.id, b.decision, b.comment, now());
    run('UPDATE requests SET status = ?, result_note = ?, completed_at = ? WHERE id = ?', status, note, status === 'completed' ? now() : null, q.id);
    emit(actor, {
      type: `request.${b.decision}`, category: 'requests', severity: b.decision === 'approved' ? 'success' : 'warning',
      title: `Request ${b.decision}: ${LABEL[q.action]}${q.key_hint ? ` (${q.key_hint})` : ''}`, body: b.comment,
      projectId: q.project_id, keyId: q.key_id, keyHint: q.key_hint, targetType: 'request', targetId: q.public_id,
      resellerId: q.route_reseller_id, ownerOnly: q.route_type === 'owner', userIds: [q.requester_id],
      old: 'pending', new: status, meta: { requester: q.requester },
    });
    return { status, note };
  });
  res.json(result);
});

// For "other" requests (or approved ones that could not run automatically).
router.post('/:id/complete', (req, res) => {
  const q = load(req);
  if (!canReview(req.user, q)) throw forbidden('You are not the approver for this request');
  if (q.status !== 'approved') throw badRequest('Only approved requests can be marked completed');
  const { note } = check(z.object({ note: zText(300).default('') }), req.body);
  run("UPDATE requests SET status = 'completed', result_note = ?, completed_at = ? WHERE id = ?", note || q.result_note, now(), q.id);
  emit(actorOf(req), {
    type: 'request.completed', category: 'requests', severity: 'success', title: `Request completed: ${LABEL[q.action]}`, body: note,
    projectId: q.project_id, targetType: 'request', targetId: q.public_id, resellerId: q.route_reseller_id, ownerOnly: q.route_type === 'owner', userIds: [q.requester_id],
  });
  res.json({ ok: true });
});
