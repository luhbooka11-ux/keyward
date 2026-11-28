// Owner login security: mandatory 2FA, every attempt recorded + alerted to the
// primary owner's private Discord webhook, activity page API, session control.
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.TRUST_PROXY = '1'; // lets the tests present different client IPs (as a reverse proxy would)
const { startServer, Client, invite, PASSWORD, db, ratelimit, webhooks, totpFor, totpSecrets, cryptoLib } = await import('./helpers.js');
const ownerSec = await import('../server/services/ownerSecurity.js');

const srv = await startServer();
test.after(() => srv.close());
test.beforeEach(() => {
  ratelimit.resetAll();
  db.run('UPDATE users SET failed_logins = 0, locked_until = NULL');
});

// Simulated Discord
const sent = [];
let discordUp = true;
webhooks.setWebhookTransport(async (url, body) => {
  if (!discordUp) throw new Error('connect ECONNREFUSED');
  sent.push({ url, body: JSON.parse(body) });
  return { status: 204 };
});
const deliver = () => webhooks.processDeliveries(500);
const embeds = (title) => sent.map((s) => s.body.embeds[0]).filter((e) => !title || e.title === title);
const field = (e, name) => e.fields.find((f) => f.name === name)?.value;
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';
const FIREFOX_PHONE = 'Mozilla/5.0 (Android 14; Mobile; rv:127.0) Gecko/127.0 Firefox/127.0';
const from = (ip, ua = CHROME, extra = {}) => { const c = new Client(srv.base); c.extraHeaders = { 'x-forwarded-for': ip, 'user-agent': ua, ...extra }; return c; };
const events = (where = '1=1', ...p) => db.all(`SELECT * FROM owner_security_events WHERE ${where} ORDER BY id`, ...p);
const lastEvent = () => db.get('SELECT * FROM owner_security_events ORDER BY id DESC LIMIT 1');
const PROTECTED = ['/api/projects', '/api/keys', '/api/users', '/api/overview', '/api/resellers', '/api/security/events', '/api/security/audit', '/api/security/owner-logins', '/api/security/owner-sessions', '/api/security/settings', '/api/account/webhook', '/api/notifications', '/api/discord/bot'];

const HOME = '203.0.113.7';
const owner = from(HOME);
let primaryId;
const WEBHOOK = 'https://discord.com/api/webhooks/111111111111111111/primaryPRIMARYprimaryPRIMARYprimary_token';

test('the primary owner has no exemption: nothing is reachable without authenticating', async () => {
  assert.equal((await owner.post('/api/auth/setup', { setupToken: 'test-setup-token', email: 'owner@test.dev', username: 'owner', password: PASSWORD })).status, 201);
  primaryId = db.get("SELECT id FROM users WHERE username = 'owner'").id;
  const anon = from(HOME);
  for (const p of PROTECTED) assert.equal((await anon.get(p)).status, 401, `${p} needs a session`);
  assert.equal((await anon.post('/api/projects', { name: 'X' })).status, 401);
  assert.equal((await anon.get('/api/auth/state')).body.user, null);
  // Knowing a dashboard URL gives you the public shell only — never data.
  assert.equal((await fetch(`${srv.base}/#/security?tab=owners`)).status, 200);
  // A forged / stale cookie is not a session.
  anon.cookie = 'sid=' + 'A'.repeat(43);
  assert.equal((await anon.get('/api/projects')).status, 401);
});

test('an owner with only a password can do exactly one thing: enrol two-factor', async () => {
  const r = await owner.login('owner@test.dev');
  assert.equal(r.status, 200);
  assert.equal(r.body.twoFactorRequired, true);
  for (const p of PROTECTED) {
    const res = await owner.get(p);
    assert.equal(res.status, 403, p);
    assert.equal(res.body.error.code, 'TWO_FACTOR_REQUIRED', p);
  }
  assert.equal((await owner.post('/api/projects', { name: 'Nope' })).body.error.code, 'TWO_FACTOR_REQUIRED');
  assert.equal((await owner.post('/api/account/password', { current: PASSWORD, next: 'another long password 1' })).body.error.code, 'TWO_FACTOR_REQUIRED');
  assert.equal((await owner.get('/api/auth/state')).body.twoFactorRequired, true);
  const e = lastEvent();
  assert.equal(e.title, 'OWNER LOGIN SUCCESS');
  assert.equal(e.two_factor, 'not_enrolled');
  assert.ok(JSON.parse(e.flags).includes('enrollment_required'));
  await owner.enroll2fa();
  assert.equal((await owner.get('/api/projects')).status, 200);
  assert.equal(lastEvent().title, 'OWNER 2FA ENABLED');
});

test('password and two-factor are both required at every owner login', async () => {
  const c = from(HOME);
  assert.equal((await c.login('owner@test.dev', 'wrong password!!')).status, 401);
  const pw = await c.login('owner@test.dev', PASSWORD, { twoFactor: false });
  assert.equal(pw.body.mfaRequired, true);
  assert.equal(pw.body.user, undefined);
  for (const p of PROTECTED) assert.equal((await c.get(p)).status, 401, `password alone must not open ${p}`);
  assert.equal((await c.post('/api/auth/login/2fa', { code: '000000' })).status, 401);
  const code = totpFor('owner@test.dev');
  assert.equal((await c.post('/api/auth/login/2fa', { code })).status, 200);
  assert.equal((await c.get('/api/projects')).status, 200);
  // a captured code cannot be replayed
  const replay = from(HOME);
  await replay.login('owner@test.dev', PASSWORD, { twoFactor: false });
  assert.equal((await replay.post('/api/auth/login/2fa', { code })).status, 401);
  // sensitive actions need fresh password + 2FA, even inside a valid session
  assert.equal((await c.put('/api/account/webhook', { url: WEBHOOK })).body.error.code, 'SUDO_REQUIRED');
  ratelimit.resetAll();
  assert.equal((await c.post('/api/auth/sudo', { password: PASSWORD })).status, 401, 'password without a code is not enough');
  assert.equal(lastEvent().title, 'OWNER RE-AUTHENTICATION FAILED');
  // owners cannot switch 2FA off
  await c.sudo();
  assert.equal((await c.post('/api/account/2fa/disable')).status, 403);
  assert.equal(db.get('SELECT totp_enabled FROM users WHERE id = ?', primaryId).totp_enabled, 1);
  // logout really ends the session
  const cookie = c.cookie;
  await c.post('/api/auth/logout');
  c.cookie = cookie;
  assert.equal((await c.get('/api/projects')).status, 401);
});

test('every successful owner login is alerted to the primary owner webhook, with the observed IP', async () => {
  await owner.sudo();
  assert.equal((await owner.put('/api/account/webhook', { url: WEBHOOK })).status, 200);
  await deliver();
  sent.length = 0;
  const c = from('198.51.100.23', CHROME, { 'cf-ipcountry': 'DE', 'cf-ipcity': 'Berlin' });
  assert.equal((await c.login('owner@test.dev')).status, 200);
  await deliver();
  const [e] = embeds('OWNER LOGIN SUCCESS');
  assert.ok(e, 'alert sent');
  assert.equal(field(e, 'Account'), 'Primary Owner (owner)');
  assert.equal(field(e, 'Status'), 'Successful');
  assert.equal(field(e, 'IP Address'), '198.51.100.23');
  assert.equal(field(e, 'Location'), 'Berlin, DE');
  assert.equal(field(e, 'Browser'), 'Chrome 126');
  assert.equal(field(e, 'Device'), 'Computer · Windows 10/11');
  assert.equal(field(e, '2FA'), 'Verified');
  assert.match(field(e, 'Time'), /^<t:\d+:F> \(\d{4}-\d\d-\d\dT/);
  assert.match(field(e, 'Flags'), /Unfamiliar IP address/);
  assert.match(field(e, 'Flags'), /Unusual location/);
  assert.match(field(e, 'Session'), /^#\d+$/);
  assert.ok(sent.every((s) => s.url === WEBHOOK));
});

test('every failed owner login is alerted: bad password, bad 2FA code, and 2FA never completed', async () => {
  sent.length = 0;
  const attacker = from('192.0.2.66', FIREFOX_PHONE);
  await attacker.login('owner@test.dev', 'guess-number-one');
  await attacker.login('owner', 'guess-by-username'); // username instead of email
  await deliver();
  const bad = embeds('OWNER LOGIN FAILED');
  assert.equal(bad.length, 2);
  assert.equal(field(bad[0], 'Status'), 'Failed');
  assert.equal(field(bad[0], 'IP Address'), '192.0.2.66');
  assert.equal(field(bad[0], 'Reason'), 'Incorrect password');
  assert.equal(field(bad[0], '2FA'), 'Not completed');
  assert.equal(field(bad[0], 'Browser'), 'Firefox 127');
  assert.equal(field(bad[0], 'Device'), 'Phone · Android 14');
  assert.match(field(bad[0], 'Flags'), /Unfamiliar IP address[\s\S]*Unfamiliar device/);

  // correct password (stolen?) + wrong code
  sent.length = 0;
  await attacker.login('owner@test.dev', PASSWORD, { twoFactor: false });
  await attacker.post('/api/auth/login/2fa', { code: '123456' });
  await deliver();
  const twofa = embeds('OWNER LOGIN FAILED').at(-1);
  assert.equal(field(twofa, 'Reason'), 'Incorrect two-factor code');
  assert.equal(field(twofa, '2FA'), 'Failed');
  assert.equal(field(twofa, 'IP Address'), '192.0.2.66');

  // correct password, then the attacker gives up: reported by the background sweep
  sent.length = 0;
  const quitter = from('192.0.2.77');
  await quitter.login('owner@test.dev', PASSWORD, { twoFactor: false });
  assert.equal(ownerSec.sweepPendingTwoFactor(), 0, 'still inside the allowed window');
  db.run('UPDATE sessions SET expires_at = ? WHERE mfa_pending = 1 AND revoked_at IS NULL', Date.now() - 1000);
  assert.ok(ownerSec.sweepPendingTwoFactor() >= 1);
  assert.equal(ownerSec.sweepPendingTwoFactor(), 0, 'reported once');
  await deliver();
  const abandoned = embeds('OWNER LOGIN FAILED').find((e) => field(e, 'IP Address') === '192.0.2.77');
  assert.match(field(abandoned, 'Reason'), /two-factor verification was never completed/);
  assert.equal(field(abandoned, '2FA'), 'Not completed');
  assert.equal((await quitter.post('/api/auth/login/2fa', { code: totpFor('owner@test.dev') })).status, 401, 'expired challenge is dead');
});

test('repeated failures raise a dedicated alert and a flag', async () => {
  // The owner account already crossed the threshold (3 failures in 15 minutes) during the previous test.
  const crossings = events("type = 'repeated_failures'");
  assert.equal(crossings.length, 1, 'one dedicated alert when the threshold is crossed');
  assert.match(crossings[0].detail, /3 failed login attempts .* within 15 minutes/);
  assert.ok(db.all("SELECT payload FROM webhook_deliveries WHERE event_type = 'owner.repeated_failures'").some((r) => JSON.parse(r.payload).embeds[0].title === 'REPEATED OWNER LOGIN FAILURES'));
  sent.length = 0;
  const c = from('192.0.2.90');
  for (let i = 0; i < 3; i++) await c.login('owner@test.dev', `nope-${i}-nope`);
  await deliver();
  const failed = embeds('OWNER LOGIN FAILED');
  assert.equal(failed.length, 3, 'each further failure is still alerted individually');
  assert.ok(failed.every((e) => /Repeated failures/.test(field(e, 'Flags'))), 'and carries the repeated-failures flag');
  assert.equal(events("type = 'repeated_failures'").length, 1, 'the dedicated alert is not repeated for every attempt');
});

test('every login alert carries the source IP, and no secret ever reaches Discord', async () => {
  const all = db.all("SELECT payload FROM webhook_deliveries WHERE event_type = 'owner.login'").map((r) => JSON.parse(r.payload).embeds[0]);
  assert.ok(all.length >= 6);
  for (const e of all) assert.match(field(e, 'IP Address') || '', /^\d{1,3}(\.\d{1,3}){3}$/, `${e.title} has an IP`);
  const everything = JSON.stringify(db.all('SELECT payload FROM webhook_deliveries'));
  const secrets = [PASSWORD, totpSecrets.get('owner@test.dev'), ...db.all('SELECT csrf_token FROM sessions').map((s) => s.csrf_token), ...Object.values(owner.jar), 'guess-number-one', 'test-setup-token'];
  for (const s of secrets) assert.ok(!everything.includes(s), 'no password, token, cookie or 2FA secret in alerts');
  assert.ok(!everything.includes('primaryPRIMARY'), 'the webhook URL itself is never echoed');
});

test('login history lives in a protected, append-only database log (not just in Discord)', async () => {
  const rows = events("type = 'login'");
  assert.ok(rows.filter((r) => r.result === 'success').length >= 3);
  assert.ok(rows.filter((r) => r.result === 'failed').length >= 6);
  const r = rows.find((x) => x.failure === 'bad_2fa' && cryptoLib.unseal(x.ip_enc) === '192.0.2.66');
  assert.equal(r.user_id, primaryId);
  assert.equal(r.is_primary, 1);
  assert.equal(r.two_factor, 'failed');
  assert.equal(r.method, 'password+totp');
  assert.match(r.ip_enc, /^v1\./, 'IP encrypted at rest');
  assert.equal(cryptoLib.unseal(r.ip_enc), '192.0.2.66');
  assert.ok(r.user_agent.includes('Firefox') && r.device_hash && r.session_id && r.created_at);
  assert.throws(() => db.run("UPDATE owner_security_events SET result = 'success' WHERE id = ?", r.id), /append-only/);
  assert.throws(() => db.run('DELETE FROM owner_security_events WHERE id = ?', r.id), /append-only/);
  // mirrored into the hash-chained audit log
  assert.ok(db.get("SELECT 1 AS x FROM audit_logs WHERE action = 'owner.login.failed' AND target_id = ?", String(r.id)));
  assert.ok(db.get("SELECT 1 AS x FROM audit_logs WHERE action = 'owner.login.success'"));
  assert.equal((await owner.get('/api/security/audit/verify')).body.ok, true);
});

test('a Discord outage never loses an event: recorded, queued, retried, delivered', async () => {
  await deliver();
  sent.length = 0;
  discordUp = false;
  const c = from('192.0.2.150');
  await c.login('owner@test.dev', 'while-discord-is-down');
  const ev = lastEvent();
  assert.equal(ev.failure, 'bad_password', 'event stored even though Discord is unreachable');
  await deliver();
  let d = db.get('SELECT * FROM webhook_deliveries WHERE owner_event_id = ?', ev.id);
  assert.equal(d.status, 'pending');
  assert.equal(d.attempts, 1);
  assert.match(d.last_error, /ECONNREFUSED/, 'delivery failure recorded');
  assert.ok(d.next_attempt_at > Date.now(), 'retry scheduled');
  for (let i = 0; i < 7; i++) { db.run('UPDATE webhook_deliveries SET next_attempt_at = 0 WHERE status = ?', 'pending'); await deliver(); }
  d = db.get('SELECT * FROM webhook_deliveries WHERE owner_event_id = ?', ev.id);
  assert.equal(d.status, 'pending', 'owner alerts keep retrying well past the normal limit');
  assert.equal((await owner.get('/api/security/owner-logins')).body.events.find((x) => x.id === ev.id).alert, 'pending');
  discordUp = true;
  db.run('UPDATE webhook_deliveries SET next_attempt_at = 0 WHERE status = ?', 'pending');
  await deliver();
  assert.equal(db.get('SELECT status FROM webhook_deliveries WHERE owner_event_id = ?', ev.id).status, 'delivered');
  assert.ok(embeds('OWNER LOGIN FAILED').some((e) => field(e, 'IP Address') === '192.0.2.150'));

  // No webhook at all: still recorded; the backlog is sent once a webhook exists.
  await owner.sudo();
  await owner.del('/api/account/webhook');
  sent.length = 0;
  await from('192.0.2.151').login('owner@test.dev', 'no-webhook-configured');
  const orphan = lastEvent();
  assert.equal(orphan.failure, 'bad_password');
  assert.equal(db.get('SELECT COUNT(*) AS n FROM webhook_deliveries WHERE owner_event_id = ?', orphan.id).n, 0);
  assert.equal((await owner.get('/api/security/owner-logins')).body.alerts.webhook, 'missing');
  await owner.put('/api/account/webhook', { url: WEBHOOK });
  await deliver();
  assert.ok(embeds('OWNER LOGIN FAILED').some((e) => field(e, 'IP Address') === '192.0.2.151'), 'missed alert delivered after the webhook was set up');
});

test('owner login activity: search by IP, filter by result, unfamiliar-device indicators', async () => {
  const all = (await owner.get('/api/security/owner-logins')).body;
  assert.ok(all.total >= 10);
  assert.ok(all.events.every((e) => e.type === 'login'));
  const failed = (await owner.get('/api/security/owner-logins?result=failed')).body.events;
  assert.ok(failed.length && failed.every((e) => e.result === 'failed'));
  const ok = (await owner.get('/api/security/owner-logins?result=success')).body.events;
  assert.ok(ok.length && ok.every((e) => e.result === 'success' && e.twoFactor));
  const byIp = (await owner.get('/api/security/owner-logins?ip=192.0.2.66')).body.events;
  assert.ok(byIp.length >= 3 && byIp.every((e) => e.ip === '192.0.2.66'));
  assert.equal((await owner.get('/api/security/owner-logins?ip=10.9.9.9')).body.total, 0);
  const flagged = (await owner.get('/api/security/owner-logins?flagged=1')).body.events;
  assert.ok(flagged.some((e) => e.flags.includes('new_device')) && flagged.some((e) => e.flags.includes('new_ip')));
  const berlin = ok.find((e) => e.ip === '198.51.100.23');
  assert.equal(berlin.location, 'Berlin, DE');
  assert.equal(berlin.browser, 'Chrome 126');
  assert.ok(berlin.flags.includes('new_location'));
  assert.ok(all.summary.failed24h >= 6 && all.summary.success24h >= 3);
  const everything = (await owner.get('/api/security/owner-logins?kind=all')).body.events.map((e) => e.title);
  assert.ok(everything.includes('OWNER SECURITY WEBHOOK CONFIGURED'));
  // familiar device + familiar IP -> no flags
  const again = from(HOME);
  again.jar = { ...owner.jar };
  delete again.jar.sid;
  await again.login('owner@test.dev');
  assert.deepEqual(JSON.parse(lastEvent().flags), []);
});

test('an optional location lookup enriches alerts; a failing lookup changes nothing', async () => {
  const asked = [];
  ownerSec.setGeoLookup(async (ip) => { asked.push(ip); if (ip === '192.0.2.200') throw new Error('lookup down'); return { city: 'Lisbon', country_name: 'Portugal' }; });
  sent.length = 0;
  await from('192.0.2.201').login('owner@test.dev', 'located-attempt-1');
  await from('192.0.2.200').login('owner@test.dev', 'lookup-broken-here');
  await new Promise((r) => setTimeout(r, 60));
  await deliver();
  const f = embeds('OWNER LOGIN FAILED');
  assert.equal(field(f.find((e) => field(e, 'IP Address') === '192.0.2.201'), 'Location'), 'Lisbon, Portugal');
  assert.equal(field(f.find((e) => field(e, 'IP Address') === '192.0.2.200'), 'Location'), 'Unavailable');
  assert.equal((await owner.get('/api/security/owner-logins?ip=192.0.2.201')).body.events[0].location, 'Lisbon, Portugal');
  await from(HOME).login('owner@test.dev', 'loopback-or-known');
  ownerSec.setGeoLookup(null);
  assert.deepEqual(asked.sort(), ['192.0.2.200', '192.0.2.201', HOME].sort());
});

test('suspicious sessions can be reviewed and revoked; owners can force re-authentication', async () => {
  const thief = from('192.0.2.240', FIREFOX_PHONE);
  await thief.login('owner@test.dev');
  assert.equal((await thief.get('/api/projects')).status, 200);
  const list = (await owner.get('/api/security/owner-sessions')).body.sessions;
  const bad = list.find((s) => s.ip === '192.0.2.240' && s.state === 'active');
  assert.ok(bad && bad.browser === 'Firefox 127' && bad.isPrimary && !bad.current);
  assert.equal(list.filter((s) => s.current).length, 1);
  assert.ok(list.some((s) => s.state === 'revoked'), 'revoked sessions stay visible');
  ratelimit.resetAll();
  const stale = from(HOME); stale.jar = { ...owner.jar }; stale.csrf = owner.csrf;
  db.run('UPDATE sessions SET sudo_until = NULL');
  assert.equal((await stale.post(`/api/security/owner-sessions/${bad.id}/revoke`)).body.error.code, 'SUDO_REQUIRED');
  await owner.sudo();
  assert.equal((await owner.post(`/api/security/owner-sessions/${bad.id}/revoke`)).status, 200);
  assert.equal((await thief.get('/api/projects')).status, 401, 'revoked session is dead immediately');
  assert.equal(lastEvent().title, 'OWNER SESSION REVOKED');
  // force logout of every other owner session
  const other = from(HOME);
  await other.login('owner@test.dev');
  const r = await owner.post('/api/security/owner-sessions/revoke-all', { userId: primaryId });
  assert.ok(r.body.revoked >= 1);
  assert.equal((await other.get('/api/projects')).status, 401);
  assert.equal((await owner.get('/api/projects')).status, 200, 'the session that issued the order survives');
  // require re-authentication for everyone, including yourself
  assert.equal((await owner.post('/api/security/owner-sessions/revoke-all', { includeCurrent: true })).body.signedOut, true);
  assert.equal((await owner.get('/api/projects')).status, 401);
  await owner.login('owner@test.dev');
  await deliver();
  assert.ok(embeds('OWNER SESSIONS REVOKED').length >= 2);
});

test('staff and resellers cannot read owner login reports or touch the primary owner webhook — and trying is reported', async () => {
  await owner.sudo();
  const reseller = await invite(srv.base, owner, { role: 'reseller', username: 'reseller1' });
  const staff = await invite(srv.base, owner, { role: 'staff', username: 'staff1', permissions: ['audit.view', 'keys.ban'] });
  const resellerStaff = await invite(srv.base, reseller, { role: 'staff', username: 'rstaff1' });
  sent.length = 0;
  for (const c of [reseller, staff, resellerStaff]) {
    for (const p of ['/api/security/owner-logins', '/api/security/owner-logins?kind=all', '/api/security/owner-sessions', '/api/security/events', '/api/security/summary']) assert.equal((await c.get(p)).status, 403, p);
    assert.equal((await c.post('/api/security/owner-sessions/revoke-all', {})).status, 403);
    assert.equal((await c.post('/api/security/owner-logins/resend-alerts')).status, 403);
    // their own notification feed and audit view contain no owner login data
    const notes = JSON.stringify((await c.get('/api/notifications')).body);
    const audit = JSON.stringify((await c.get('/api/security/audit')).body);
    for (const leak of ['OWNER LOGIN', '192.0.2.66', '198.51.100.23', 'owner.login']) assert.ok(!notes.includes(leak) && !audit.includes(leak), `no "${leak}" for non-owners`);
  }
  // the primary owner's webhook: a reseller only ever sees their own (none), staff see nothing at all
  assert.deepEqual((await reseller.get('/api/account/webhook')).body.webhook, { configured: false });
  assert.equal((await staff.get('/api/account/webhook')).status, 403);
  assert.equal((await resellerStaff.put('/api/account/webhook', { url: WEBHOOK })).status, 403);
  await reseller.sudo();
  assert.equal((await reseller.del('/api/account/webhook')).status, 200, 'deleting "their" webhook cannot remove the owner one');
  assert.ok(db.get('SELECT 1 AS x FROM discord_webhooks WHERE user_id = ?', primaryId));
  assert.ok(!JSON.stringify(db.all('SELECT url_enc, url_hint FROM discord_webhooks')).includes('primaryPRIMARY'), 'stored encrypted; hint shows no token');
  await deliver();
  const probes = embeds('RESTRICTED OWNER RESOURCE ACCESS ATTEMPT');
  assert.equal(probes.length, 3, 'one alert per account (cool-down prevents floods)');
  assert.ok(probes.some((e) => /reseller1 \(reseller\)/.test(field(e, 'Triggered by'))));
  assert.match(field(probes[0], 'Details'), /GET \/api\/security\/owner-logins/);
});

test('owner-level changes and escalation attempts are alerted', async () => {
  const reseller = from(HOME); await reseller.login('reseller1@test.dev');
  sent.length = 0;
  // escalation: non-owner tries to mint an owner; setup route replayed
  assert.equal((await reseller.post('/api/users', { email: 'evil@test.dev', username: 'evil_owner', role: 'owner' })).status, 403);
  assert.equal((await from('192.0.2.250').post('/api/auth/setup', { setupToken: 'test-setup-token', email: 'x@test.dev', username: 'takeover', password: PASSWORD })).status, 403);
  // recovery attempt against the owner
  await from('192.0.2.251').post('/api/auth/forgot', { email: 'owner@test.dev' });
  // a second owner is created (needs re-auth), enrols, and signs in
  await owner.sudo();
  const second = await invite(srv.base, owner, { role: 'owner', username: 'second' });
  // password change
  assert.equal((await second.post('/api/account/password', { current: PASSWORD, next: 'a different passphrase 77' })).status, 200);
  await deliver();
  const titles = embeds().map((e) => e.title);
  for (const t of ['PRIVILEGE ESCALATION ATTEMPT BLOCKED', 'OWNER ACCOUNT CREATION ATTEMPT BLOCKED', 'OWNER PASSWORD RECOVERY REQUESTED', 'NEW OWNER ACCOUNT CREATED', 'NEW OWNER ACCOUNT ACTIVATED', 'OWNER LOGIN SUCCESS', 'OWNER 2FA ENABLED', 'OWNER PASSWORD CHANGED']) {
    assert.ok(titles.includes(t), `alert sent: ${t}`);
  }
  const login = embeds('OWNER LOGIN SUCCESS').find((e) => field(e, 'Account') === 'Owner (second)');
  assert.ok(login, 'additional owners are covered exactly like the primary');
  assert.equal(db.get("SELECT COUNT(*) AS n FROM users WHERE username IN ('evil_owner', 'takeover')").n, 0);

  // The alerts are private to the primary owner: another owner's webhook does not receive them.
  const OTHER = 'https://discord.com/api/webhooks/222222222222222222/secondSECONDsecondSECONDsecondSEC_token';
  second.email = 'second@test.dev';
  await second.sudo('a different passphrase 77');
  assert.equal((await second.put('/api/account/webhook', { url: OTHER })).status, 200);
  sent.length = 0;
  await from('192.0.2.252').login('owner@test.dev', 'only-primary-hears-this');
  await deliver();
  assert.ok(sent.some((s) => s.url === WEBHOOK && s.body.embeds[0].title === 'OWNER LOGIN FAILED'));
  assert.ok(!sent.some((s) => s.url === OTHER && /^OWNER LOGIN/.test(s.body.embeds[0].title)));

  // Nobody but the primary owner can change the primary owner account.
  assert.equal((await second.patch(`/api/users/${primaryId}`, { status: 'suspended' })).status, 403);
  assert.equal((await second.post(`/api/users/${primaryId}/reset-2fa`)).status, 403);
  assert.equal((await second.del(`/api/users/${primaryId}`)).status, 403);
  assert.equal(db.get('SELECT status, totp_enabled FROM users WHERE id = ?', primaryId).totp_enabled, 1);
  assert.equal(lastEvent().title, 'PRIMARY OWNER ACCOUNT CHANGE BLOCKED');
  // …and the primary can reset another owner's 2FA, which forces that owner to enrol again
  const secondId = db.get("SELECT id FROM users WHERE username = 'second'").id;
  await owner.sudo();
  assert.equal((await owner.post(`/api/users/${secondId}/reset-2fa`)).status, 200);
  const back = from(HOME);
  const relog = await back.login('second@test.dev', 'a different passphrase 77');
  assert.equal(relog.body.twoFactorRequired, true);
  assert.equal((await back.get('/api/projects')).body.error.code, 'TWO_FACTOR_REQUIRED');
});

test('replacing the authenticator never leaves a gap, and replacing the webhook warns the old channel', async () => {
  await owner.login('owner@test.dev');
  const oldSecret = totpSecrets.get('owner@test.dev');
  assert.equal((await owner.post('/api/account/2fa/setup')).body.error.code, 'SUDO_REQUIRED');
  await owner.sudo();
  const setup = await owner.post('/api/account/2fa/setup');
  assert.equal(setup.status, 200);
  assert.notEqual(setup.body.secret, oldSecret);
  // until the new device is proven, the old authenticator is still the one that counts
  assert.equal((await from(HOME).login('owner@test.dev')).status, 200);
  assert.equal((await owner.post('/api/account/2fa/enable', { code: cryptoLib.totpCode(oldSecret, Math.floor(Date.now() / 30000)) })).status, 400);
  const done = await owner.post('/api/account/2fa/enable', { code: cryptoLib.totpCode(setup.body.secret, Math.floor(Date.now() / 30000)) });
  assert.equal(done.status, 200);
  assert.equal(done.body.recoveryCodes.length, 10);
  assert.equal(lastEvent().title, 'OWNER 2FA CHANGED');
  ratelimit.resetAll();
  assert.equal((await from(HOME).login('owner@test.dev')).status, 401, 'old authenticator no longer works');
  totpSecrets.set('owner@test.dev', setup.body.secret);
  ratelimit.resetAll();
  assert.equal((await from(HOME).login('owner@test.dev')).status, 200);

  sent.length = 0;
  const NEW = 'https://discord.com/api/webhooks/333333333333333333/attackerATTACKERattackerATTACKER_token';
  await owner.sudo();
  assert.equal((await owner.put('/api/account/webhook', { url: NEW })).status, 200);
  assert.ok(sent.some((s) => s.url === WEBHOOK && s.body.embeds[0].title === 'OWNER SECURITY WEBHOOK REPLACED'), 'the old channel is told before it goes quiet');
  assert.ok(db.get("SELECT 1 AS x FROM audit_logs WHERE action = 'webhook.updated'"), 'webhook changes are audited');
  assert.ok(db.get("SELECT 1 AS x FROM owner_security_events WHERE title = 'OWNER SECURITY WEBHOOK REPLACED'"));
});
