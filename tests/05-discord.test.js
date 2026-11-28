// Discord bot tests against a simulated Discord (fake REST + fake Gateway socket).
import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer, bootstrapOwner, invite, createProject, genKeys, db, ratelimit, PASSWORD } from './helpers.js';

const discord = await import('../server/services/discord.js');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ───────── Simulated Discord ─────────
const tok = (n) => `${'M'.repeat(22)}${n}.${'abcdef'}.${'x'.repeat(27)}`; // shaped like a bot token; not a real one
const TOKENS = { [tok(1)]: { id: '900000000000000001', username: 'ShopBot' }, [tok(2)]: { id: '900000000000000002', username: 'OwnerBot' }, [tok(3)]: { id: '900000000000000003', username: 'RivalBot' } };
const calls = [];
const replies = new Map(); // interaction id -> resolve
const sockets = [];

discord.setDiscordTransport({
  rest: async (method, path, token, body) => {
    calls.push({ method, path, token, body });
    if (path.startsWith('/interactions/')) { replies.get(path.split('/')[2])?.(body); return { status: 204, data: null }; }
    const bot = TOKENS[token];
    if (!bot) return { status: 401, data: { message: '401: Unauthorized' } };
    if (path === '/users/@me') return { status: 200, data: { ...bot, bot: true } };
    if (path === '/oauth2/applications/@me') return { status: 200, data: { id: bot.id } };
    if (path === '/gateway/bot') return { status: 200, data: { url: 'wss://gateway.fake' } };
    if (method === 'PUT' && path.endsWith('/commands')) return { status: 200, data: body };
    return { status: 404, data: null };
  },
  socket: (url) => {
    const s = {
      url, sent: [], closed: null,
      send(str) {
        const p = JSON.parse(str);
        s.sent.push(p);
        if (p.op === 2) s.push({ op: 0, t: 'READY', s: 1, d: { session_id: 'sess-1', resume_gateway_url: 'wss://resume.fake' } });
        if (p.op === 6) s.push({ op: 0, t: 'RESUMED', s: 2, d: {} });
        if (p.op === 1) s.push({ op: 11 });
      },
      close(code) { s.closed = code; },
      push(p) { queueMicrotask(() => s.onmessage?.({ data: JSON.stringify(p) })); },
    };
    sockets.push(s);
    s.push({ op: 10, d: { heartbeat_interval: 60_000 } });
    return s;
  },
});

let seq = 10;
/** Send a slash command through the fake gateway and wait for the bot's reply. */
function command(socket, discordUser, name, options = [], type = 2) {
  const id = String(7000 + seq++);
  const done = new Promise((resolve, reject) => { replies.set(id, resolve); setTimeout(() => reject(new Error(`no reply to /${name}`)), 3000); });
  socket.push({ op: 0, t: 'INTERACTION_CREATE', s: seq, d: { id, token: `itok-${id}`, type, data: { name, options }, member: { user: discordUser } } });
  return done;
}
const opt = (name, value, extra = {}) => ({ name, value, type: typeof value === 'number' ? 4 : 3, ...extra });
const sub = (name, ...options) => [{ name, type: 1, options }];
const text = (r) => `${r.data.content || ''} ${(r.data.embeds || []).map((e) => `${e.title || ''} ${e.description || ''} ${(e.fields || []).map((f) => `${f.name}=${f.value}`).join(' ')}`).join(' ')}`;
const liveSocket = (appId) => { const bot = db.get('SELECT id FROM discord_bots WHERE application_id = ?', appId); return bot && sockets.filter((s) => s.closed === null).at(-1); };

// ───────── Fixtures ─────────
const srv = await startServer();
test.after(() => { discord.stopAllBots(); return srv.close(); });
test.beforeEach(() => ratelimit.resetAll());

const owner = await bootstrapOwner(srv.base);
const alpha = await createProject(owner, 'Alpha');
const shop = await invite(srv.base, owner, { role: 'reseller', username: 'shop' });
const rival = await invite(srv.base, owner, { role: 'reseller', username: 'rival' });
const shopStaff = await invite(srv.base, shop, { role: 'staff', username: 'shop_staff' });
const ownerStaff = await invite(srv.base, owner, { role: 'staff', username: 'owner_staff' });
const ridShop = (await shop.get('/api/auth/state')).body.user.resellerId;
const ridRival = (await rival.get('/api/auth/state')).body.user.resellerId;
for (const rid of [ridShop, ridRival]) await owner.put(`/api/projects/${alpha.id}/resellers/${rid}`, { enabled: true });
await owner.post(`/api/projects/${alpha.id}/packages`, { name: 'Monthly', durationDays: 30, plan: 'default', priceCents: 500, enabled: true });
const pkg = (await owner.get(`/api/projects/${alpha.id}/packages`)).body.packages[0];
await owner.sudo();
await owner.post(`/api/resellers/${ridShop}/adjust`, { amountCents: 2000, reason: 'test credit' });
await owner.post(`/api/resellers/${ridRival}/adjust`, { amountCents: 2000, reason: 'test credit' });
const rivalKey = (await rival.post('/api/keys/purchase', { packageId: pkg.id, quantity: 1 })).body.keys[0];
const [ownerKey] = await genKeys(owner, alpha.id, 1);

const SHOP_DISCORD = { id: '111', username: 'shop_on_discord' };
const STAFF_DISCORD = { id: '222', username: 'staffer' };
const STRANGER = { id: '999', username: 'stranger' };
const OWNER_DISCORD = { id: '333', username: 'boss' };
let shopSock;
let ownerSock;

test('only owners and resellers can connect a bot, with re-authentication and a valid token', async () => {
  assert.equal((await shopStaff.put('/api/discord/bot', { token: tok(1) })).status, 403);
  assert.equal((await shopStaff.get('/api/discord/bot')).status, 403);
  assert.equal((await shop.put('/api/discord/bot', { token: tok(1) })).body.error.code, 'SUDO_REQUIRED');
  await shop.sudo();
  assert.equal((await shop.put('/api/discord/bot', { token: 'not-a-token' })).status, 400);
  assert.equal((await shop.put('/api/discord/bot', { token: tok(9) })).status, 400, 'token rejected by Discord');
  const ok = await shop.put('/api/discord/bot', { token: tok(1) });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.bot.botUsername, 'ShopBot');
  assert.match(ok.body.bot.inviteUrl, /client_id=900000000000000001&scope=bot%20applications\.commands/);
  // the token is encrypted at rest and never returned
  assert.ok(!JSON.stringify((await shop.get('/api/discord/bot')).body).includes('MMMM'));
  assert.match(db.get('SELECT token_enc FROM discord_bots').token_enc, /^v1\./);
  // one bot application serves exactly one account
  await rival.sudo();
  assert.equal((await rival.put('/api/discord/bot', { token: tok(1) })).status, 409);
});

test('gateway: registers commands, identifies without intents, goes online', async () => {
  await sleep(50);
  shopSock = liveSocket('900000000000000001');
  assert.ok(shopSock.url.startsWith('wss://gateway.fake/?v=10&encoding=json'));
  const identify = shopSock.sent.find((p) => p.op === 2);
  assert.equal(identify.d.intents, 0, 'no message or member intents requested');
  const reg = calls.find((c) => c.method === 'PUT' && c.path === '/applications/900000000000000001/commands');
  assert.deepEqual(reg.body.map((c) => c.name).sort(), ['balance', 'gen', 'help', 'key', 'link', 'packages', 'stats', 'unlink']);
  assert.equal((await shop.get('/api/discord/bot')).body.bot.status, 'online');
});

test('unlinked Discord users can do nothing; link codes are single-use and guess-limited', async () => {
  const before = db.get('SELECT balance_cents FROM reseller_balances WHERE reseller_id = ?', ridShop).balance_cents;
  const denied = await command(shopSock, STRANGER, 'gen', [opt('product', `package:${pkg.id}`), opt('quantity', 1)]);
  assert.match(text(denied), /not linked/);
  assert.equal(denied.data.flags, 64, 'replies are ephemeral');
  assert.deepEqual((await command(shopSock, STRANGER, 'gen', [opt('product', '', { focused: true })], 4)).data.choices, [], 'no product list for strangers');
  assert.match(text(await command(shopSock, STRANGER, 'link', [opt('code', 'AAAA-BBBB')])), /not valid/);

  const code = (await shop.post('/api/discord/link-code', { botId: (await shop.get('/api/discord/bot')).body.bot.id })).body;
  assert.match(code.command, /^\/link code:[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'link', [opt('code', code.code)])), /Linked/);
  assert.match(text(await command(shopSock, STRANGER, 'link', [opt('code', code.code)])), /not valid/, 'code cannot be reused');
  for (let i = 0; i < 5; i++) await command(shopSock, STRANGER, 'link', [opt('code', `ZZZZ-ZZZ${i}`)]);
  assert.match(text(await command(shopSock, STRANGER, 'link', [opt('code', 'ZZZZ-ZZZZ')])), /Too many attempts/);
  assert.equal(db.get('SELECT balance_cents FROM reseller_balances WHERE reseller_id = ?', ridShop).balance_cents, before);
  assert.ok(db.get("SELECT 1 AS x FROM audit_logs WHERE action = 'discord.linked'"));
});

test('/gen as a reseller buys from the balance, exactly like the dashboard', async () => {
  const choices = (await command(shopSock, SHOP_DISCORD, 'gen', [opt('product', 'mon', { focused: true })], 4)).data.choices;
  assert.equal(choices.length, 1);
  assert.match(choices[0].name, /Alpha · Monthly — \$5\.00/);
  const r = await command(shopSock, SHOP_DISCORD, 'gen', [opt('product', choices[0].value), opt('quantity', 2), opt('note', 'discord order')]);
  const out = text(r);
  assert.match(out, /2 keys/);
  assert.equal((out.match(/[A-Z2-9]{5}(-[A-Z2-9]{5}){3}/g) || []).length, 2);
  assert.match(out, /Total=\$10\.00/);
  assert.match(out, /Balance left=\$10\.00/);
  assert.equal(r.data.flags, 64);
  assert.equal(db.get('SELECT balance_cents FROM reseller_balances WHERE reseller_id = ?', ridShop).balance_cents, 1000);
  assert.equal(db.get("SELECT COUNT(*) AS n FROM financial_transactions WHERE reseller_id = ? AND type = 'purchase'", ridShop).n, 1);
  assert.equal(db.get('SELECT COUNT(*) AS n FROM license_keys WHERE reseller_id = ?', ridShop).n, 2);
  const audit = db.get("SELECT * FROM audit_logs WHERE action = 'key.created' AND reseller_id = ? ORDER BY id DESC", ridShop);
  assert.equal(audit.actor_name, 'shop via Discord');
  assert.match(audit.request_id, /^discord:/);
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'balance')), /Available=\$10\.00/);

  assert.match(text(await command(shopSock, SHOP_DISCORD, 'gen', [opt('product', choices[0].value), opt('quantity', 3)])), /balance is too low/i);
  assert.equal(db.get('SELECT balance_cents FROM reseller_balances WHERE reseller_id = ?', ridShop).balance_cents, 1000, 'failed purchase costs nothing');
});

test('per-command and daily limits cap what a Discord account can spend', async () => {
  await shop.put('/api/discord/bot', { enabled: true, maxPerCommand: 1, dailyKeyLimit: 3 });
  await sleep(50);
  shopSock = sockets.filter((s) => s.closed === null).at(-1);
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'gen', [opt('product', `package:${pkg.id}`), opt('quantity', 2)])), /at most 1 keys per command/);
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'gen', [opt('product', `package:${pkg.id}`), opt('quantity', 1)])), /1 key/);
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'gen', [opt('product', `package:${pkg.id}`), opt('quantity', 1)])), /Daily bot limit reached \(3\/3/);
  assert.equal(db.get('SELECT balance_cents FROM reseller_balances WHERE reseller_id = ?', ridShop).balance_cents, 500);
  await shop.put('/api/discord/bot', { enabled: true, maxPerCommand: 25, dailyKeyLimit: 0 });
  await sleep(50);
  shopSock = sockets.filter((s) => s.closed === null).at(-1);
});

test('tenant boundaries and reseller restrictions hold through the bot', async () => {
  const mine = db.get('SELECT id FROM license_keys WHERE reseller_id = ? LIMIT 1', ridShop).id;
  const myKey = (await shop.get(`/api/keys/${mine}`)).body.key.key;
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'key', sub('info', opt('key', myKey)))), /Status=active/);
  for (const foreign of [rivalKey.key, ownerKey.key]) {
    assert.match(text(await command(shopSock, SHOP_DISCORD, 'key', sub('info', opt('key', foreign)))), /Key not found/);
    assert.match(text(await command(shopSock, SHOP_DISCORD, 'key', sub('reset-hwid', opt('key', foreign)))), /Key not found/);
  }
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'key', sub('reset-hwid', opt('key', myKey)))), /HWID binding reset/);
  for (const action of ['ban', 'pause']) assert.match(text(await command(shopSock, SHOP_DISCORD, 'key', sub(action, opt('key', myKey)))), /Resellers cannot perform this action/);
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'key', sub('extend', opt('key', myKey), opt('days', 365)))), /Resellers cannot/);
  assert.equal(db.get('SELECT status FROM license_keys WHERE id = ?', mine).status, 'active');
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'stats')), /Total=3/);
  // owner switches off generation for this reseller on the project -> the bot obeys immediately
  await owner.put(`/api/projects/${alpha.id}/resellers/${ridShop}`, { enabled: true, canGenerate: false });
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'gen', [opt('product', `package:${pkg.id}`)])), /Pick a product/);
  await owner.put(`/api/projects/${alpha.id}/resellers/${ridShop}`, { enabled: true });
});

test('staff can only link when the account holder allows it, and keep their own permissions', async () => {
  const botId = (await shop.get('/api/discord/bot')).body.bot.id;
  assert.deepEqual((await shopStaff.get('/api/discord/available')).body.bots, []);
  assert.equal((await shopStaff.post('/api/discord/link-code', { botId })).status, 404);
  assert.equal((await ownerStaff.post('/api/discord/link-code', { botId })).status, 404, 'other tenants never');
  await shop.put('/api/discord/bot', { enabled: true, allowStaff: true, maxPerCommand: 25, dailyKeyLimit: 0 });
  await sleep(50);
  shopSock = sockets.filter((s) => s.closed === null).at(-1);
  assert.equal((await ownerStaff.post('/api/discord/link-code', { botId })).status, 404);
  const code = (await shopStaff.post('/api/discord/link-code', { botId })).body.code;
  assert.match(text(await command(shopSock, STAFF_DISCORD, 'link', [opt('code', code)])), /act as \*\*shop_staff\*\*/);
  // base staff: can look keys up, cannot spend the reseller's balance, see finances or reset HWIDs
  const mine = db.get('SELECT id FROM license_keys WHERE reseller_id = ? LIMIT 1', ridShop).id;
  const myKey = (await shop.get(`/api/keys/${mine}`)).body.key.key;
  assert.match(text(await command(shopSock, STAFF_DISCORD, 'key', sub('info', opt('key', myKey)))), /Status=active/);
  assert.match(text(await command(shopSock, STAFF_DISCORD, 'gen', [opt('product', `package:${pkg.id}`)])), /Pick a product/);
  assert.match(text(await command(shopSock, STAFF_DISCORD, 'balance')), /only available to the account owner/);
  assert.match(text(await command(shopSock, STAFF_DISCORD, 'key', sub('reset-hwid', opt('key', myKey)))), /submit a request/);
  await shop.patch(`/api/users/${shopStaff.userId}`, { permissions: ['keys.create'] });
  const bought = text(await command(shopSock, STAFF_DISCORD, 'gen', [opt('product', `package:${pkg.id}`)]));
  assert.match(bought, /1 key/);
  assert.ok(!bought.includes('Balance left'), 'staff never see the balance');
  // turning staff access off cuts them off without touching the link row
  await shop.put('/api/discord/bot', { enabled: true, allowStaff: false, maxPerCommand: 25, dailyKeyLimit: 0 });
  await sleep(50);
  shopSock = sockets.filter((s) => s.closed === null).at(-1);
  assert.match(text(await command(shopSock, STAFF_DISCORD, 'stats')), /not linked/);
});

test('owner bot: free generation and full key control, all audited', async () => {
  const r = await owner.put('/api/discord/bot', { token: tok(2) });
  assert.equal(r.status, 200);
  await sleep(50);
  ownerSock = sockets.filter((s) => s.closed === null).at(-1);
  const botId = r.body.bot.id;
  assert.equal((await shop.post('/api/discord/link-code', { botId })).status, 404, 'a reseller cannot link to the owner bot');
  const code = (await owner.post('/api/discord/link-code', { botId })).body.code;
  await command(ownerSock, OWNER_DISCORD, 'link', [opt('code', code)]);
  const choices = (await command(ownerSock, OWNER_DISCORD, 'gen', [opt('product', '', { focused: true })], 4)).data.choices;
  assert.deepEqual(choices, [{ name: 'Alpha', value: `project:${alpha.id}` }]);
  const out = text(await command(ownerSock, OWNER_DISCORD, 'gen', [opt('product', choices[0].value), opt('quantity', 2), opt('days', 0)]));
  assert.match(out, /Duration=Lifetime/);
  const key = out.match(/[A-Z2-9]{5}(-[A-Z2-9]{5}){3}/)[0];
  assert.match(text(await command(ownerSock, OWNER_DISCORD, 'key', sub('ban', opt('key', key), opt('reason', 'leaked')))), /Key banned/);
  assert.match(text(await command(ownerSock, OWNER_DISCORD, 'key', sub('info', opt('key', key)))), /Status=banned \(leaked\)/);
  assert.match(text(await command(ownerSock, OWNER_DISCORD, 'key', sub('info', opt('key', rivalKey.key)))), /Status=active/, 'owners see every key');
  const a = db.get("SELECT * FROM audit_logs WHERE action = 'key.banned' ORDER BY id DESC");
  assert.equal(a.actor_name, 'owner via Discord');
  assert.match(a.meta, /"via":"discord"/);
  assert.ok((await owner.get('/api/discord/bot')).body.log.some((l) => l.command === 'key ban' && l.success));
});

test('access ends when the link, the account or the bot goes away', async () => {
  const links = (await shop.get('/api/discord/bot')).body.links;
  assert.equal((await rival.del(`/api/discord/links/${links[0].id}`)).status, 404, 'cannot unlink on someone else’s bot');
  // suspended account
  await owner.patch(`/api/users/${shop.userId}`, { status: 'suspended' });
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'balance')), /not linked/);
  await owner.patch(`/api/users/${shop.userId}`, { status: 'active' });
  const shop2 = await (async () => { const { Client } = await import('./helpers.js'); const c = new Client(srv.base); await c.login('shop@test.dev', PASSWORD); return c; })();
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'balance')), /Available/);
  // /unlink
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'unlink')), /Unlinked/);
  assert.match(text(await command(shopSock, SHOP_DISCORD, 'balance')), /not linked/);
  // disabling stops the connection
  await shop2.sudo();
  await shop2.put('/api/discord/bot', { enabled: false });
  await sleep(30);
  assert.equal(shopSock.closed, 1000);
  assert.equal((await shop2.get('/api/discord/bot')).body.bot.status, 'offline');
  assert.equal((await shop2.del('/api/discord/bot')).status, 200);
  assert.equal(db.get("SELECT COUNT(*) AS n FROM discord_bots WHERE scope = 'reseller'").n, 0);
});

test('gateway resilience: resume on reconnect request, stop on a revoked token', async () => {
  ownerSock.push({ op: 7 });
  await sleep(40);
  assert.equal(ownerSock.closed, 4000, 'old socket closed with a resumable code');
  const next = sockets.filter((s) => s.closed === null).at(-1);
  assert.ok(next.url.startsWith('wss://resume.fake'));
  const resume = next.sent.find((p) => p.op === 6);
  assert.equal(resume.d.session_id, 'sess-1');
  assert.equal((await owner.get('/api/discord/bot')).body.bot.status, 'online');
  // still answers commands after resuming
  assert.match(text(await command(next, OWNER_DISCORD, 'help')), /\/gen product quantity/);
  // Discord closes with "authentication failed" -> bot stops and the owner is told why
  next.onclose({ code: 4004 });
  await sleep(20);
  const bot = (await owner.get('/api/discord/bot')).body.bot;
  assert.equal(bot.status, 'error');
  assert.match(bot.lastError, /rejected the bot token/);
  assert.equal(discord.liveConnections(), 1, 'connection object kept only for status; no retry scheduled');
  assert.ok(db.get("SELECT 1 AS x FROM notifications WHERE event_type = 'discord.bot_error'"));
});
