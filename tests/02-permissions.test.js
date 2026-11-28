import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, bootstrapOwner, invite, createProject, genKeys, db, webhooks, ratelimit } from './helpers.js';

const srv = await startServer();
test.after(() => srv.close());

const owner = await bootstrapOwner(srv.base);
const alpha = await createProject(owner, 'Alpha');
const beta = await createProject(owner, 'Beta');
const resA = await invite(srv.base, owner, { role: 'reseller', username: 'reseller_a' });
const resB = await invite(srv.base, owner, { role: 'reseller', username: 'reseller_b' });
const ridA = (await resA.get('/api/auth/state')).body.user.resellerId;
const ridB = (await resB.get('/api/auth/state')).body.user.resellerId;
const ownerStaff = await invite(srv.base, owner, { role: 'staff', username: 'owner_staff' });
const staffA = await invite(srv.base, resA, { role: 'staff', username: 'staff_a' });
const staffAPower = await invite(srv.base, resA, { role: 'staff', username: 'staff_a_power', permissions: ['keys.reset_hwid'] });

// Reseller A may work on Alpha only; reseller B on Alpha too (to prove reseller-vs-reseller isolation).
await owner.put(`/api/projects/${alpha.id}/resellers/${ridA}`, { enabled: true });
await owner.put(`/api/projects/${alpha.id}/resellers/${ridB}`, { enabled: true });
await owner.post(`/api/projects/${alpha.id}/packages`, { name: '30 days', durationDays: 30, plan: 'default', priceCents: 500, enabled: true });
const pkg = (await owner.get(`/api/projects/${alpha.id}/packages`)).body.packages[0];
await owner.sudo();
await owner.post(`/api/resellers/${ridA}/adjust`, { amountCents: 5000, reason: 'test credit' });
await owner.post(`/api/resellers/${ridB}/adjust`, { amountCents: 5000, reason: 'test credit' });

const ownerKeys = await genKeys(owner, alpha.id, 2);
const betaKeys = await genKeys(owner, beta.id, 1);
const keysA = (await resA.post('/api/keys/purchase', { packageId: pkg.id, quantity: 2 })).body.keys;
const keysB = (await resB.post('/api/keys/purchase', { packageId: pkg.id, quantity: 1 })).body.keys;

test('owner sees every project and key', async () => {
  assert.equal((await owner.get('/api/projects')).body.projects.length, 2);
  assert.equal((await owner.get('/api/keys')).body.total, 6);
});

test('resellers only see their own keys and permitted projects', async () => {
  const list = await resA.get('/api/keys');
  assert.equal(list.body.total, 2);
  assert.ok(list.body.keys.every((k) => k.resellerId === ridA));
  assert.deepEqual((await resA.get('/api/projects')).body.projects.map((p) => p.name), ['Alpha']);
  // direct object access to someone else's key -> 404, not 403 (no existence leak)
  for (const id of [keysB[0].id, ownerKeys[0].id, betaKeys[0].id]) {
    assert.equal((await resA.get(`/api/keys/${id}`)).status, 404);
    assert.equal((await resA.post(`/api/keys/${id}/action`, { action: 'reset_hwid' })).status, 404);
    assert.equal((await resA.del(`/api/keys/${id}`)).status, 404);
  }
  // filters cannot widen the scope
  assert.equal((await resA.get(`/api/keys?resellerId=${ridB}`)).body.total, 2);
  assert.equal((await resA.get(`/api/keys?projectId=${beta.id}`)).body.total, 0);
  assert.equal((await resA.get(`/api/projects/${beta.id}`)).status, 404);
});

test('resellers never receive project credentials or owner data', async () => {
  const p = (await resA.get('/api/projects')).body.projects[0];
  assert.equal(p.application, undefined);
  assert.equal(p.credential, undefined);
  assert.equal(p.settings, undefined);
  for (const path of ['/api/resellers', `/api/resellers/${ridB}`, '/api/security/events', '/api/security/settings', '/api/security/summary', '/api/security/backups', `/api/projects/${alpha.id}/credentials`, `/api/projects/${alpha.id}/api-keys`, `/api/projects/${alpha.id}/packages`]) {
    assert.equal((await resA.get(path)).status, 403, path);
  }
  const ov = (await resA.get('/api/overview')).body;
  assert.equal(ov.limited, true);
  assert.equal(ov.money, undefined);
  assert.equal(ov.team, undefined);
});

test('resellers cannot pause, ban, extend or re-price', async () => {
  const id = keysA[0].id;
  for (const action of ['pause', 'ban', 'revoke', 'set_lifetime']) assert.equal((await resA.post(`/api/keys/${id}/action`, { action })).status, 403, action);
  assert.equal((await resA.post(`/api/keys/${id}/action`, { action: 'extend', days: 30 })).status, 403);
  assert.equal((await resA.post('/api/keys', { projectId: alpha.id, quantity: 1, duration: { type: 'lifetime' } })).status, 403);
  assert.equal((await resA.patch(`/api/projects/${alpha.id}/packages/${pkg.id}`, { name: 'free', durationDays: 30, priceCents: 0 })).status, 403);
  assert.equal((await resA.post(`/api/resellers/${ridA}/adjust`, { amountCents: 100000, reason: 'self credit' })).status, 403);
  assert.equal((await resA.post(`/api/resellers/${ridB}/adjust`, { amountCents: -100, reason: 'sabotage' })).status, 403);
  // allowed: reset HWID + delete on own keys
  assert.equal((await resA.post(`/api/keys/${id}/action`, { action: 'reset_hwid' })).status, 200);
});

test('per-project reseller switches are enforced server-side', async () => {
  await owner.put(`/api/projects/${alpha.id}/resellers/${ridA}`, { enabled: true, canGenerate: false, canDelete: false, canResetHwid: false });
  assert.equal((await resA.post('/api/keys/purchase', { packageId: pkg.id, quantity: 1 })).status, 403);
  assert.equal((await resA.post(`/api/keys/${keysA[0].id}/action`, { action: 'reset_hwid' })).status, 403);
  assert.equal((await resA.del(`/api/keys/${keysA[0].id}`)).status, 403);
  await owner.put(`/api/projects/${alpha.id}/resellers/${ridA}`, { enabled: true });
});

test('staff: restricted by default, explicit grants unlock actions', async () => {
  const id = ownerKeys[0].id;
  assert.equal((await ownerStaff.get('/api/keys')).status, 200);
  assert.equal((await ownerStaff.post(`/api/keys/${id}/action`, { action: 'reset_hwid' })).status, 403);
  assert.equal((await ownerStaff.post(`/api/keys/${id}/action`, { action: 'ban' })).status, 403);
  assert.equal((await ownerStaff.del(`/api/keys/${id}`)).status, 403);
  assert.equal((await ownerStaff.post('/api/keys', { projectId: alpha.id, quantity: 1, duration: { type: 'lifetime' } })).status, 403);
  for (const path of ['/api/users', '/api/resellers', '/api/security/events', '/api/security/settings', '/api/account/webhook', `/api/projects/${alpha.id}/credentials`]) {
    assert.equal((await ownerStaff.get(path)).status, 403, path);
  }
  assert.equal((await ownerStaff.patch(`/api/projects/${alpha.id}`, { name: 'Hacked' })).status, 403);
  assert.equal((await ownerStaff.get('/api/keys')).body.keys[0].lastIp, undefined, 'IP data is owner-only');

  await owner.patch(`/api/users/${ownerStaff.userId}`, { permissions: ['keys.reset_hwid'] });
  assert.equal((await ownerStaff.post(`/api/keys/${id}/action`, { action: 'reset_hwid' })).status, 200);
  assert.equal((await ownerStaff.post(`/api/keys/${id}/action`, { action: 'ban' })).status, 403, 'only what was granted');
  await owner.patch(`/api/users/${ownerStaff.userId}`, { permissions: [] });
});

test('reseller staff are confined to the reseller tenant and cannot see finances', async () => {
  assert.equal((await staffA.get('/api/keys')).body.total, 2);
  assert.equal((await staffA.get(`/api/keys/${keysB[0].id}`)).status, 404);
  for (const path of ['/api/resellers/me/transactions', '/api/resellers/me/deposits', '/api/resellers/me/purchases', '/api/overview/reseller', '/api/account/webhook', '/api/users']) {
    assert.equal((await staffA.get(path)).status, 403, path);
  }
  assert.equal((await staffA.post('/api/resellers/me/deposits', { amountCents: 1000, currency: 'btc' })).status, 403);
  assert.equal((await staffA.post(`/api/keys/${keysA[0].id}/action`, { action: 'reset_hwid' })).status, 403, 'must request');
  assert.equal((await staffAPower.post(`/api/keys/${keysA[0].id}/action`, { action: 'reset_hwid' })).status, 200, 'reseller granted independent resets');
  // a reseller cannot grant owner-only permissions to staff
  await resA.patch(`/api/users/${staffA.userId}`, { permissions: ['keys.ban', 'keys.extend', 'keys.reset_hwid'] });
  const granted = (await resA.get('/api/users')).body.users.find((u) => u.id === staffA.userId).permissions;
  assert.deepEqual(granted, ['keys.reset_hwid']);
  await resA.patch(`/api/users/${staffA.userId}`, { permissions: [] });
  // reseller B cannot see or manage reseller A's staff
  assert.ok(!(await resB.get('/api/users')).body.users.some((u) => u.id === staffA.userId));
  assert.equal((await resB.patch(`/api/users/${staffA.userId}`, { permissions: ['keys.reset_hwid'] })).status, 404);
});

test('requests route to the right approver and are audited', async () => {
  // reseller staff -> their reseller
  const r1 = await staffA.post('/api/requests', { action: 'reset_hwid', keyId: keysA[0].id, reason: 'customer changed PC' });
  assert.equal(r1.status, 201);
  assert.equal((await staffA.post('/api/requests', { action: 'extend_key', keyId: keysA[0].id, days: 30, reason: 'please extend it' })).status, 403);
  assert.equal((await staffA.post('/api/requests', { action: 'reset_hwid', keyId: keysB[0].id, reason: 'not my tenant key' })).status, 404);
  assert.ok((await resA.get('/api/requests')).body.requests.some((q) => q.id === r1.body.id && q.canReview));
  assert.ok(!(await resB.get('/api/requests')).body.requests.some((q) => q.id === r1.body.id), 'other reseller cannot see it');
  assert.equal((await resB.post(`/api/requests/${r1.body.id}/review`, { decision: 'approved' })).status, 404);
  assert.equal((await staffA.post(`/api/requests/${r1.body.id}/review`, { decision: 'approved' })).status, 403, 'staff cannot approve own request');
  assert.ok((await owner.get('/api/requests')).body.requests.some((q) => q.id === r1.body.id), 'owner oversight');
  const ok = await resA.post(`/api/requests/${r1.body.id}/review`, { decision: 'approved', comment: 'fine' });
  assert.equal(ok.body.status, 'completed');
  assert.equal((await resA.post(`/api/requests/${r1.body.id}/review`, { decision: 'rejected' })).status, 400, 'no double review');

  // owner staff -> owners; resellers never see it
  const r2 = await ownerStaff.post('/api/requests', { action: 'extend_key', keyId: ownerKeys[1].id, days: 15, reason: 'loyal customer' });
  assert.equal(r2.status, 201);
  assert.ok(!(await resA.get('/api/requests')).body.requests.some((q) => q.id === r2.body.id));
  const before = db.get('SELECT expires_at FROM license_keys WHERE id = ?', ownerKeys[1].id).expires_at;
  assert.equal((await owner.post(`/api/requests/${r2.body.id}/review`, { decision: 'approved' })).body.status, 'completed');
  assert.equal(db.get('SELECT expires_at FROM license_keys WHERE id = ?', ownerKeys[1].id).expires_at - before, 15 * 86400_000);
  const r3 = await ownerStaff.post('/api/requests', { action: 'delete_key', keyId: ownerKeys[1].id, reason: 'duplicate key' });
  assert.equal((await owner.post(`/api/requests/${r3.body.id}/review`, { decision: 'rejected', comment: 'keep it' })).body.status, 'rejected');
  assert.ok(db.get('SELECT 1 AS x FROM license_keys WHERE id = ?', ownerKeys[1].id), 'rejected request changed nothing');

  for (const [id, decision] of [[r1.body.id, 'approved'], [r2.body.id, 'approved'], [r3.body.id, 'rejected']]) {
    assert.ok(db.get('SELECT 1 AS x FROM audit_logs WHERE action = ? AND target_id = ?', `request.${decision}`, id), `${decision} audited`);
  }
  // staff see only their own requests
  assert.ok((await staffA.get('/api/requests')).body.requests.every((q) => q.requester === 'staff_a'));
});

test('webhook privacy: URLs never leave the server, events respect tenant boundaries', async () => {
  const sent = [];
  webhooks.setWebhookTransport(async (url, body) => { sent.push({ url, body: JSON.parse(body) }); return { status: 204 }; });
  const urlOwner = 'https://discord.com/api/webhooks/111111111111111111/ownerOWNERownerOWNERownerOWNERowner_token';
  const urlA = 'https://discord.com/api/webhooks/222222222222222222/resellerAresellerAresellerAresellerA_token';
  const urlB = 'https://discord.com/api/webhooks/333333333333333333/resellerBresellerBresellerBresellerB_token';
  assert.equal((await owner.put('/api/account/webhook', { url: 'https://evil.example/hook' })).status, 400, 'only Discord URLs (SSRF guard)');
  assert.equal((await owner.put('/api/account/webhook', { url: 'http://169.254.169.254/latest' })).status, 400);
  assert.equal((await owner.put('/api/account/webhook', { url: urlOwner })).status, 200);
  await resA.sudo(); await resB.sudo();
  assert.equal((await resA.put('/api/account/webhook', { url: urlA })).status, 200);
  assert.equal((await resB.put('/api/account/webhook', { url: urlB })).status, 200);
  assert.equal((await staffA.put('/api/account/webhook', { url: urlA })).status, 403, 'staff cannot configure webhooks');

  const viewed = JSON.stringify((await resA.get('/api/account/webhook')).body);
  assert.ok(!viewed.includes('resellerAresellerA'), 'token never returned');
  assert.ok(!db.get('SELECT url_enc FROM discord_webhooks WHERE scope = ?', 'reseller').url_enc.includes('discord.com'), 'encrypted at rest');

  db.run('DELETE FROM webhook_deliveries');
  await owner.post(`/api/keys/${keysA[1].id}/action`, { action: 'ban', reason: 'chargeback' }); // reseller A's key
  await owner.post(`/api/keys/${ownerKeys[0].id}/action`, { action: 'pause' }); // owner's own key
  await owner.patch(`/api/projects/${alpha.id}`, { versionPolicy: { enforce: true, allowedVersions: ['1.0.0'] } }); // owner-only
  await webhooks.processDeliveries(100);

  const to = (needle) => sent.filter((s) => s.url.includes(needle)).map((s) => s.body.embeds[0].footer.text);
  assert.equal(to('ownerOWNER').length, 3, 'owner webhook receives everything');
  assert.deepEqual(to('resellerA'), ['keys · key.banned'], 'reseller A only their own key event');
  assert.deepEqual(to('resellerB'), [], 'reseller B receives nothing');
  assert.ok(sent.every((s) => !JSON.stringify(s.body).includes(keysA[1].key)), 'full keys are never sent to Discord');
  webhooks.setWebhookTransport(async () => ({ status: 204 }));
});

test('webhook delivery: retries with backoff, then failure is recorded', async () => {
  db.run('DELETE FROM webhook_deliveries');
  let calls = 0;
  webhooks.setWebhookTransport(async () => { calls++; return { status: 500 }; });
  await owner.post('/api/account/webhook/test');
  await webhooks.processDeliveries();
  let d = db.get('SELECT * FROM webhook_deliveries ORDER BY id DESC LIMIT 1');
  assert.equal(d.status, 'pending');
  assert.equal(d.attempts, 1);
  assert.ok(d.next_attempt_at > Date.now(), 'backoff scheduled');
  for (let i = 0; i < 6; i++) { db.run('UPDATE webhook_deliveries SET next_attempt_at = 0'); await webhooks.processDeliveries(); }
  d = db.get('SELECT * FROM webhook_deliveries ORDER BY id DESC LIMIT 1');
  assert.equal(d.status, 'failed');
  assert.equal(calls, 6);
  assert.ok((await owner.get('/api/account/webhook')).body.deliveries.some((x) => x.status === 'failed'));
  // a deleted webhook (404) is disabled straight away and the owner is told
  webhooks.setWebhookTransport(async () => ({ status: 404 }));
  await owner.post('/api/account/webhook/test');
  await webhooks.processDeliveries();
  assert.equal((await owner.get('/api/account/webhook')).body.webhook.enabled, false);
  webhooks.setWebhookTransport(async () => ({ status: 204 }));
});

test('notifications: owner-only events stay private; resellers see only their own', async () => {
  const nA = (await resA.get('/api/notifications')).body.notifications;
  const nB = (await resB.get('/api/notifications')).body.notifications;
  assert.ok(nA.some((n) => n.eventType === 'key.banned'));
  assert.ok(!nB.some((n) => n.eventType === 'key.banned'));
  for (const list of [nA, nB, (await staffA.get('/api/notifications')).body.notifications]) {
    assert.ok(!list.some((n) => n.category === 'security' && n.eventType.startsWith('security.')), 'no security reports');
    assert.ok(!list.some((n) => n.eventType.startsWith('project.')), 'no project administration events');
  }
  // you cannot read or mark someone else's notification
  const foreign = db.get('SELECT id FROM notifications WHERE user_id != ? LIMIT 1', resA.userId).id;
  assert.equal((await resA.post(`/api/notifications/${foreign}/read`)).status, 404);
  // read / unread
  const first = nA[0];
  await resA.post(`/api/notifications/${first.id}/read`);
  assert.ok((await resA.get('/api/notifications?unread=1')).body.notifications.every((n) => n.id !== first.id));
  await resA.post('/api/notifications/read-all');
  assert.equal((await resA.get('/api/notifications/unread-count')).body.unread, 0);
});

test('audit log scopes: owner global, reseller own tenant, staff restricted', async () => {
  const all = (await owner.get('/api/security/audit')).body;
  assert.ok(all.total > 10);
  const a = (await resA.get('/api/security/audit')).body.entries;
  assert.ok(a.length > 0);
  const idsB = new Set(keysB.map((k) => k.id));
  assert.ok(a.every((e) => !e.summary.includes('reseller_b')));
  assert.ok(a.every((e) => e.ip === undefined));
  assert.ok(!a.some((e) => e.action.startsWith('project.') || e.action.startsWith('settings.')));
  const s = (await staffA.get('/api/security/audit')).body.entries;
  assert.ok(s.every((e) => e.actor === 'staff_a'), 'staff without audit.view see only their own actions');
  assert.equal((await resA.get('/api/security/audit/verify')).status, 403);
  assert.deepEqual((await owner.get('/api/security/audit/verify')).body.ok, true);
  void idsB;
});

test('audit log and ledger are append-only at the database level', () => {
  assert.throws(() => db.run("UPDATE audit_logs SET summary = 'tampered' WHERE id = 1"), /append-only/);
  assert.throws(() => db.run('DELETE FROM audit_logs WHERE id = 1'), /append-only/);
  assert.throws(() => db.run('UPDATE financial_transactions SET amount_cents = 1 WHERE id = 1'), /immutable/);
  assert.throws(() => db.run('DELETE FROM financial_transactions WHERE id = 1'), /immutable/);
});

test('sensitive actions require re-authentication and typed confirmation', async () => {
  const fresh = await invite(srv.base, owner, { role: 'owner', username: 'second_owner' });
  assert.equal((await fresh.post(`/api/projects/${beta.id}/credentials/rotate`)).body.error.code, 'SUDO_REQUIRED');
  assert.equal((await fresh.del(`/api/projects/${beta.id}`, { confirm: 'Beta' })).body.error.code, 'SUDO_REQUIRED');
  assert.equal((await fresh.put('/api/security/settings/limits', { maxProjects: 1, maxKeysPerProject: 1, maxBulkKeys: 1 })).body.error.code, 'SUDO_REQUIRED');
  ratelimit.resetAll();
  assert.equal((await fresh.sudo('wrong password')).status, 401);
  await fresh.sudo();
  assert.equal((await fresh.del(`/api/projects/${beta.id}`, { confirm: 'nope' })).status, 400);
  assert.equal((await fresh.del(`/api/projects/${beta.id}`, { confirm: 'Beta' })).status, 200);
  assert.equal(db.get('SELECT COUNT(*) AS n FROM license_keys WHERE project_id = ?', beta.id).n, 0, 'project data removed with it');
});

test('resource limits are enforced', async () => {
  await owner.sudo();
  await owner.put('/api/security/settings/limits', { maxProjects: 1, maxKeysPerProject: 7, maxBulkKeys: 3 });
  assert.equal((await owner.post('/api/projects', { name: 'Gamma' })).body.error.code, 'LIMIT_REACHED');
  assert.equal((await owner.post('/api/keys', { projectId: alpha.id, quantity: 4, duration: { type: 'lifetime' } })).status, 400);
  const have = db.get('SELECT COUNT(*) AS n FROM license_keys WHERE project_id = ?', alpha.id).n;
  assert.equal((await owner.post('/api/keys', { projectId: alpha.id, quantity: 3, duration: { type: 'lifetime' } })).status, have + 3 > 7 ? 409 : 201);
});
