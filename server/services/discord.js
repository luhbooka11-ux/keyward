// Discord bot connections. Each connected bot keeps one Gateway WebSocket open
// (so it works on localhost — no public URL needed), registers its slash
// commands, and answers interactions over the REST callback endpoint.
import { get, all, run, now } from '../db.js';
import { config } from '../config.js';
import { unseal } from '../lib/crypto.js';
import { HttpError, badRequest } from '../lib/errors.js';
import { emit, SYSTEM } from './events.js';
import { COMMANDS, handleInteraction } from './discordCommands.js';

// ───────── Transport (replaceable in tests) ─────────
let rest = async (method, path, token, body) => {
  const res = await fetch(`${config.discord.apiBase}${path}`, {
    method,
    headers: { ...(token ? { authorization: `Bot ${token}` } : {}), 'content-type': 'application/json', 'user-agent': 'DiscordBot (https://example.com, 1.0)' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(15_000),
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty body */ }
  return { status: res.status, data };
};
let openSocket = (url) => new WebSocket(url);
export function setDiscordTransport(t = {}) {
  if (t.rest) rest = t.rest;
  if (t.socket) openSocket = t.socket;
}

const BAD_TOKEN = 'Discord rejected the bot token. Reset the token in the Discord Developer Portal and paste the new one.';

/** Validate a bot token with Discord and return the bot's identity. */
export async function inspectToken(token) {
  if (!/^[\w-]{18,}\.[\w-]{4,}\.[\w-]{20,}$/.test(token)) throw badRequest('That does not look like a Discord bot token.');
  let me;
  let app;
  try {
    me = await rest('GET', '/users/@me', token);
    if (me.status === 401) throw badRequest(BAD_TOKEN);
    if (me.status !== 200 || !me.data?.id) throw new Error(`HTTP ${me.status}`);
    app = await rest('GET', '/oauth2/applications/@me', token);
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(502, 'DISCORD_UNAVAILABLE', `Could not reach Discord (${err.message}). Try again in a moment.`);
  }
  if (!me.data.bot) throw badRequest('That token does not belong to a bot. Create a bot under your application in the Developer Portal.');
  return { applicationId: String(app?.data?.id || me.data.id), username: String(me.data.username).slice(0, 64) };
}

export const inviteUrl = (applicationId) => `https://discord.com/oauth2/authorize?client_id=${encodeURIComponent(applicationId)}&scope=bot%20applications.commands&permissions=0`;

function setStatus(id, status, error = null) {
  run(`UPDATE discord_bots SET status = ?, last_error = ?, connected_at = CASE WHEN ? = 'online' THEN ? ELSE connected_at END WHERE id = ?`, status, error, status, now(), id);
}

// Close codes after which reconnecting cannot succeed (bad token, bad intents, …).
const FATAL = new Set([4004, 4010, 4011, 4012, 4013, 4014]);

class Connection {
  constructor(bot) {
    this.id = bot.id;
    this.appId = bot.application_id;
    this.owner = bot.user_id;
    this.name = bot.bot_username;
    this.token = unseal(bot.token_enc);
    this.seq = null;
    this.sessionId = null;
    this.resumeUrl = null;
    this.gatewayUrl = null;
    this.attempt = 0;
    this.stopped = false;
  }

  async start() {
    if (this.stopped) return;
    if (!this.token) return this.fail('The stored bot token could not be decrypted. Paste the token again.');
    setStatus(this.id, 'connecting');
    try {
      const reg = await rest('PUT', `/applications/${this.appId}/commands`, this.token, COMMANDS);
      if (reg.status === 401) return this.fail(BAD_TOKEN);
      if (reg.status >= 400) throw new Error(`Registering commands failed (HTTP ${reg.status})`);
      const gw = await rest('GET', '/gateway/bot', this.token);
      if (gw.status === 401) return this.fail(BAD_TOKEN);
      if (!gw.data?.url) throw new Error(`Gateway lookup failed (HTTP ${gw.status})`);
      this.gatewayUrl = gw.data.url;
      this.open(false);
    } catch (err) {
      this.retry(err.message);
    }
    return undefined;
  }

  open(resume) {
    if (this.stopped) return;
    this.resuming = Boolean(resume && this.sessionId);
    const base = (this.resuming && this.resumeUrl) || this.gatewayUrl;
    let ws;
    try {
      ws = openSocket(`${base.replace(/\/+$/, '')}/?v=10&encoding=json`);
    } catch (err) {
      return this.retry(err.message);
    }
    this.ws = ws;
    ws.onmessage = (ev) => {
      if (this.ws !== ws) return;
      let p;
      try { p = JSON.parse(typeof ev.data === 'string' ? ev.data : String(ev.data)); } catch { return; }
      this.onPayload(p);
    };
    ws.onclose = (ev) => { if (this.ws === ws) this.onClose(ev?.code); };
    ws.onerror = () => { /* a close event follows */ };
    return undefined;
  }

  send(op, d) {
    try { this.ws?.send(JSON.stringify({ op, d })); } catch { /* socket gone; close handler reconnects */ }
  }

  onPayload(p) {
    if (p.s !== null && p.s !== undefined) this.seq = p.s;
    switch (p.op) {
      case 10: // Hello
        this.heartbeat(p.d.heartbeat_interval);
        if (this.resuming) this.send(6, { token: this.token, session_id: this.sessionId, seq: this.seq });
        // No gateway intents: interactions are delivered regardless, and the bot reads no messages or member data.
        else this.send(2, { token: this.token, intents: 0, properties: { os: process.platform, browser: 'keyward', device: 'keyward' } });
        break;
      case 11: this.acked = true; break;
      case 1: this.send(1, this.seq); break;
      case 7: this.reconnect(true); break; // server asked us to reconnect
      case 9: { // invalid session
        const resumable = Boolean(p.d);
        if (!resumable) this.sessionId = null;
        this.later(() => this.reconnect(resumable), 1500 + Math.random() * 3000);
        break;
      }
      case 0:
        if (p.t === 'READY') {
          this.sessionId = p.d.session_id;
          this.resumeUrl = p.d.resume_gateway_url || null;
          this.attempt = 0;
          setStatus(this.id, 'online');
        } else if (p.t === 'RESUMED') {
          this.attempt = 0;
          setStatus(this.id, 'online');
        } else if (p.t === 'INTERACTION_CREATE') this.interaction(p.d);
        break;
      default:
    }
  }

  async interaction(d) {
    let response;
    try {
      const bot = get('SELECT * FROM discord_bots WHERE id = ?', this.id);
      if (!bot || !bot.enabled) return;
      response = await handleInteraction(bot, d);
    } catch (err) {
      console.error('[discord] command failed:', err);
      response = { type: 4, data: { content: 'Something went wrong running that command. It has been logged.', flags: 64 } };
    }
    if (!response) return;
    try {
      const r = await rest('POST', `/interactions/${d.id}/${d.token}/callback`, null, response);
      if (r.status >= 400) console.error(`[discord] interaction reply rejected (HTTP ${r.status})`, r.data?.message || '');
    } catch (err) {
      console.error('[discord] interaction reply failed:', err.message);
    }
  }

  heartbeat(interval) {
    this.clearTimers();
    this.acked = true;
    const beat = () => {
      if (!this.acked) return this.reconnect(true); // zombie connection
      this.acked = false;
      this.send(1, this.seq);
      return undefined;
    };
    this.hbFirst = setTimeout(() => {
      beat();
      this.hb = setInterval(beat, interval);
      this.hb.unref?.();
    }, Math.floor(interval * Math.random()));
    this.hbFirst.unref?.();
  }

  later(fn, ms) {
    clearTimeout(this.timer);
    this.timer = setTimeout(() => { if (!this.stopped) fn(); }, ms);
    this.timer.unref?.();
  }

  clearTimers() {
    clearTimeout(this.hbFirst);
    clearInterval(this.hb);
  }

  drop(code) {
    const ws = this.ws;
    this.ws = null;
    this.clearTimers();
    try { ws?.close(code); } catch { /* already closed */ }
  }

  reconnect(resume) {
    if (this.stopped) return;
    this.drop(resume ? 4000 : 1000); // 4000 keeps the session resumable
    this.open(resume);
  }

  onClose(code) {
    this.ws = null;
    this.clearTimers();
    if (this.stopped) return;
    if (FATAL.has(code)) {
      this.fail(code === 4004 ? BAD_TOKEN : `Discord refused the connection (close code ${code}).`);
      return;
    }
    if ([4007, 4009].includes(code)) this.sessionId = null; // session cannot be resumed
    this.retry(`Connection lost (code ${code ?? 'unknown'}), reconnecting…`, true);
  }

  retry(reason, resume = false) {
    if (this.stopped) return;
    this.attempt++;
    setStatus(this.id, 'connecting', reason);
    const delay = Math.min(60_000, 1000 * 2 ** Math.min(this.attempt, 6)) * (0.75 + Math.random() / 2);
    this.later(() => (this.gatewayUrl ? this.open(resume) : this.start()), delay);
  }

  /** Stop for good and tell the account holder why. */
  fail(message) {
    this.stop();
    setStatus(this.id, 'error', message);
    emit(SYSTEM, { type: 'discord.bot_error', category: 'system', severity: 'warning', title: `Discord bot ${this.name} stopped`, body: message, notify: false, webhook: false, audit: false, userIds: [this.owner] });
  }

  stop() {
    this.stopped = true;
    clearTimeout(this.timer);
    this.drop(1000);
  }
}

const connections = new Map();

/** Bring the live connection in line with the database row (start, restart or stop). */
export function syncBot(botId) {
  connections.get(botId)?.stop();
  connections.delete(botId);
  const bot = get('SELECT * FROM discord_bots WHERE id = ?', botId);
  if (!bot) return;
  if (!bot.enabled) return void setStatus(botId, 'offline');
  const c = new Connection(bot);
  connections.set(botId, c);
  c.start();
}

export function startAllBots() {
  for (const b of all('SELECT id FROM discord_bots WHERE enabled = 1')) syncBot(b.id);
}

export function stopAllBots() {
  for (const c of connections.values()) c.stop();
  connections.clear();
  run("UPDATE discord_bots SET status = 'offline' WHERE status IN ('online','connecting')");
}

export const liveConnections = () => connections.size;
