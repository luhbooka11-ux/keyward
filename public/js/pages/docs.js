// Developer documentation — describes the API exactly as implemented in server/routes/client.js and serverapi.js.
import { add, mount, h, icon } from '../lib/dom.js';
import { state, get } from '../lib/api.js';
import { pageHead, copyButton, table } from '../lib/ui.js';

const code = (text) => h('pre.code', h('span', { style: { position: 'absolute', top: '8px', right: '8px' } }, copyButton(text, 'Code copied')), text);
const p = (...c) => h('p', ...c);
const c = (t) => h('code', t);
const endpoint = (method, path) => h('h4', h('span.method', method), h('span.mono', path));
const fields = (rows) => table([{ label: 'Field', render: (r) => h('span.mono', r[0]) }, { label: 'Type', key: 1 }, { label: 'Description', key: 2 }], rows);

export async function render(root) {
  const [{ projects }, meta] = await Promise.all([get('/api/projects'), get('/api/v1/meta')]);
  const base = location.origin;
  const proj = projects[0];
  const appId = proj?.application.appId || 'app_xxxxxxxxxxxxxxxxxxxx';
  const pub = proj?.credential?.publicKey || '<base64 Ed25519 public key>';

  const node = `import { KeywardClient, KeywardError } from './keyward.js';   // sdk/node/keyward.js
import { machineIdSync } from 'node-machine-id';                 // any stable device identifier works

const auth = new KeywardClient({
  baseUrl: '${base}',
  appId: '${appId}',
  publicKey: '${pub}',
  version: '1.0.0',
});

try {
  await auth.init();                                             // 1. handshake
  const { license } = await auth.license(userKey, machineIdSync()); // 2. validate the key + bind this device
  console.log('Licensed until', license.lifetime ? 'forever' : new Date(license.expires_at * 1000));

  setInterval(async () => {                                      // 3. heartbeat
    try { await auth.check(); }
    catch (e) { console.error('License no longer valid:', e.code); process.exit(1); }
  }, 5 * 60 * 1000);
} catch (e) {
  if (e instanceof KeywardError) console.error(e.code, e.message);
  else throw e;
}`;

  const python = `# sdk/python/keyward.py  —  pip install requests cryptography
from keyward import Keyward, KeywardError
import uuid

auth = Keyward(
    base_url="${base}",
    app_id="${appId}",
    public_key="${pub}",
    version="1.0.0",
)

try:
    auth.init()
    result = auth.login("username", "password", hwid=str(uuid.getnode()))
    print("Plan:", result["license"]["plan"])
    auth.check()          # call periodically
except KeywardError as e:
    print(e.code, e)`;

  const cppConfig = `// CONFIG block at the top of keyward.cpp — all PUBLIC values
#define KEYWARD_BASE_URL   "${base}"
#define KEYWARD_APP_ID     "${appId}"
#define KEYWARD_PUBLIC_KEY "${pub}"
#define KEYWARD_VERSION    "1.0.0"`;

  const cpp = `// Windows x64 — drop in sdk/cpp/keyward.hpp + keyward.cpp
// Link: winhttp.lib bcrypt.lib    Build: cl /std:c++17 /EHsc your.cpp keyward.cpp
#include "keyward.hpp"
#include <cstdio>

int main() {
    keyward::Result lic = keyward::authenticate("XXXXX-XXXXX-XXXXX-XXXXX");

    if (!lic.valid) {            // wrong key, expired, banned, OR a different device
        std::printf("License invalid: %s\\n", lic.message.c_str());
        return 1;
    }

    std::printf("License valid — expires %s\\n", lic.expiry_string().c_str());
    // ... your application runs here ...
    return 0;
}`;

  const curl = `curl -X POST ${base}/api/v1/client/init \\
  -H "Content-Type: application/json" \\
  -d '{"app_id":"${appId}","version":"1.0.0","timestamp":'$(date +%s)',"nonce":"'$(openssl rand -hex 16)'"}' -i`;

  const csharp = `// Reference implementation (.NET 8+, NuGet: NSec.Cryptography). Mirrors the Node SDK.
using System.Net.Http.Json; using System.Security.Cryptography; using System.Text.Json; using NSec.Cryptography;

public sealed class Keyward(string baseUrl, string appId, string publicKeyB64, string version) {
    readonly HttpClient http = new();
    readonly PublicKey key = PublicKey.Import(SignatureAlgorithm.Ed25519, Convert.FromBase64String(publicKeyB64), KeyBlobFormat.RawPublicKey);
    string? session;

    public async Task<JsonElement> Call(string op, Dictionary<string, object?> fields) {
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        fields["app_id"] = appId; fields["nonce"] = nonce;
        fields["timestamp"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (session != null) fields["session_token"] = session;
        var res = await http.PostAsJsonAsync($"{baseUrl}/api/v1/client/{op}", fields);
        var raw = await res.Content.ReadAsByteArrayAsync();
        var ok = res.Headers.TryGetValues("X-Signature", out var sig)
              && SignatureAlgorithm.Ed25519.Verify(key, raw, Convert.FromBase64String(sig.First()));
        var body = JsonDocument.Parse(raw).RootElement;
        if (ok && body.GetProperty("nonce").GetString() != nonce) ok = false;
        if (body.GetProperty("success").GetBoolean() && !ok) throw new Exception("Signature check failed");
        if (!body.GetProperty("success").GetBoolean()) throw new Exception(body.GetProperty("code").GetString());
        var data = body.GetProperty("data");
        if (op == "init") session = data.GetProperty("session_token").GetString();
        return data;
    }
}`;

  const serverExample = `# Create 5 keys of 30 days from your own backend
curl -X POST ${base}/api/v1/server/keys \\
  -H "Authorization: Bearer ska_your_private_key" -H "Content-Type: application/json" \\
  -d '{"quantity":5,"days":30,"plan":"default"}'

# Look a key up
curl "${base}/api/v1/server/keys/lookup?key=XXXXX-XXXXX-XXXXX-XXXXX" -H "Authorization: Bearer ska_your_private_key"

# Ban it
curl -X POST ${base}/api/v1/server/keys/action \\
  -H "Authorization: Bearer ska_your_private_key" -H "Content-Type: application/json" \\
  -d '{"key":"XXXXX-XXXXX-XXXXX-XXXXX","action":"ban","reason":"chargeback"}'`;

  const sections = [
    ['start', 'Getting started', [
      p('Your application talks to the ', h('b', 'client authentication API'), ' at ', c(`${base}/api/${meta.apiVersion}/client`), '. It is independent of this dashboard: no dashboard login, cookie or admin credential is involved.'),
      p('The client only ever holds two ', h('b', 'public'), ' values — the application ID and the Ed25519 public key. Every server response is signed with the matching private key, which never leaves the server. A cracked hosts file or fake server therefore cannot forge a “success” response.'),
      h('ul', h('li', 'Create a project (which creates its application).'), h('li', 'Copy the application ID and public key into your client.'), h('li', 'Call ', c('init'), ', then ', c('license'), ' or ', c('login'), ', then ', c('check'), ' periodically.'), h('li', 'Generate license keys under Keys and hand them to your users.')),
    ]],
    ['app', 'Creating an application', [
      p('Go to ', h('a', { href: '#/projects?new=1' }, 'Projects → Add Project'), '. Each project is fully isolated: its own application ID, signing key, license keys, users and settings. A key from one project is “not found” in every other project.'),
      proj ? p('Values for ', h('b', proj.name), ': application ID ', c(appId), ' · public key ', c(pub)) : p('You have no projects yet — the examples below use placeholders.'),
      p('Rotate the signing key or the application ID from the project’s Overview tab if either is ever abused. Old builds stop working after rotation.'),
    ]],
    ['integrate', 'Integrating authentication', [
      p('Every request is a JSON ', c('POST'), ' with three envelope fields:'),
      fields([['app_id', 'string', 'Your application ID'], ['timestamp', 'integer', `Unix seconds. Must be within the server’s allowed clock skew`], ['nonce', 'string', '16–64 random url-safe characters. Single use — reusing one returns REPLAY_DETECTED']]),
      p('Every response has the same shape, plus two headers: ', c('X-Signature'), ' (base64 Ed25519 signature of the exact response body) and ', c('X-Key-Id'), '.'),
      code(`{ "success": true, "code": "OK", "message": "Success", "data": { ... }, "nonce": "<your nonce>", "timestamp": 1790000000 }`),
      p(h('b', 'Your client must: '), '(1) verify the signature over the raw body bytes, (2) check ', c('nonce'), ' equals the one it sent, and only then (3) trust ', c('success'), '. The SDKs do this for you.'),
    ]],
    ['validate', 'Validating keys', [
      endpoint('POST', '/api/v1/client/init'), fields([['version', 'string', 'Your client version, checked against the project’s version policy'], ['integrity', 'string (optional)', 'Hex digest of your binary; compared with the known-good hashes you configured']]),
      p('Returns ', c('session_token'), ' (send it with every later call), ', c('expires_in'), ' and ', c('app'), ' info (name, latest_version, download_url, registration_enabled, hwid_required).'),
      endpoint('POST', '/api/v1/client/license'), fields([['session_token', 'string', 'From init'], ['license_key', 'string', 'The user’s key'], ['hwid', 'string', '8–256 characters identifying the device (required when HWID lock is on)']]),
      p('Returns ', c('license'), ' { plan, expires_at (unix seconds or null), lifetime, max_devices } and ', c('session'), ' { expires_at }.'),
    ]],
    ['register', 'Registering accounts', [
      endpoint('POST', '/api/v1/client/register'), fields([['session_token', 'string', 'From init'], ['username', 'string', '3–32 letters, digits, dot, dash, underscore'], ['password', 'string', '8–128 characters (stored as Argon2id)'], ['license_key', 'string', 'An unused, valid key — it becomes bound to the account'], ['hwid', 'string', 'Device identifier']]),
      p('Registration can be disabled per project (license-key-only applications).'),
      endpoint('POST', '/api/v1/client/redeem'), p('Attach a new key to an existing account (for example after the old one expired). Fields: ', c('session_token'), ', ', c('username'), ', ', c('password'), ', ', c('license_key'), '. Then call ', c('init'), ' + ', c('login'), ' again.'),
    ]],
    ['login', 'Logging in', [
      endpoint('POST', '/api/v1/client/login'), fields([['session_token', 'string', 'From init'], ['username', 'string', ''], ['password', 'string', ''], ['hwid', 'string', 'Device identifier']]),
      p('Wrong usernames and wrong passwords return the same ', c('CREDENTIALS_INVALID'), ' so accounts cannot be enumerated. The account’s key is re-validated on every login.'),
    ]],
    ['hwid', 'HWID / device binding', [
      p('The first device(s) to authenticate with a key are bound to it, up to the key’s device limit. Other devices receive ', c('HWID_MISMATCH'), ' until someone with permission resets the binding (Keys → Reset HWID, or a staff request).'),
      p('Send any stable identifier you can compute on the device. The server stores only a keyed hash for matching plus an encrypted copy for owner review. IP addresses are recorded separately and are never used as a device identity.'),
    ]],
    ['sessions', 'Session management', [
      endpoint('POST', '/api/v1/client/check'), p('Heartbeat. Re-validates the session, the key (status + expiry) and the account on the server and slides the session expiry forward. Call it every few minutes and stop the application when it fails.'),
      endpoint('POST', '/api/v1/client/logout'), p('Ends the session. Sessions are also revoked server-side when a key is paused, banned, revoked, deleted, has its HWID reset, or when an owner revokes them.'),
      p('Session tokens are random, stored only as hashes, valid for a single application, and useless after revocation. Keep the token in memory — do not write it to disk or logs.'),
    ]],
    ['expiry', 'Handling expiration', [
      p(c('license.expires_at'), ' is informational. The server is the authority: when a key expires, ', c('license'), '/', c('login'), ' return ', c('KEY_EXPIRED'), ' and ', c('check'), ' fails. Never decide “still licensed” from a locally stored date.'),
      p('Keys can be created to start counting down on first use; ', c('expires_at'), ' is then set at first successful authentication.'),
    ]],
    ['errors', 'Error handling', [
      p('Failed calls have ', c('success: false'), ' and a stable ', c('code'), '. HTTP status codes mirror the code. Errors raised before the application is identified (', c('APP_NOT_FOUND'), ', some ', c('RATE_LIMITED'), ') are unsigned — treat them as failures.'),
      table([{ label: 'Code', render: (r) => h('span.mono', r[0]) }, { label: 'HTTP', render: (r) => r[1].http }, { label: 'Meaning', render: (r) => r[1].description }], Object.entries(meta.errorCodes)),
    ]],
    ['sdk', 'SDK examples', [
      h('h4', 'Windows (C++ / x64)'),
      p('Drop ', c('sdk/cpp/keyward.hpp'), ' and ', c('sdk/cpp/keyward.cpp'), ' into your project and link ', c('winhttp.lib'), ' + ', c('bcrypt.lib'), ' (both ship with Windows — no other dependency). The whole check is one call:'),
      code(cpp),
      p('Paste these ', h('b', 'public'), ' values into the ', c('CONFIG'), ' block at the top of ', c('keyward.cpp'), ':'),
      code(cppConfig),
      p('The server response is verified with an embedded Ed25519 check, the device fingerprint (HWID) is computed automatically, and ', h('b', 'a key activated on another machine comes back as invalid'), ' with a short message — never as valid. The two files are heavily hardened (compile-time string obfuscation, anti-debug, secret wiping), but as with every client the real guarantee is the signature check, not the obfuscation.'),
      h('h4', 'Node.js'), code(node),
      h('h4', 'Python'), code(python),
      h('h4', 'C# (reference)'), code(csharp),
      h('h4', 'Raw HTTP'), code(curl),
      p('The Node, Python and C++ SDKs live in the ', c('sdk/'), ' folder of this installation.'),
    ]],
    ['reference', 'API reference', [
      table([{ label: 'Endpoint', render: (r) => h('span.mono', r[0]) }, { label: 'Session stage', key: 1 }, { label: 'Purpose', key: 2 }], [
        ['POST /api/v1/client/init', '—', 'Handshake, version & integrity policy, returns session_token'],
        ['POST /api/v1/client/license', 'init', 'Authenticate with a license key'],
        ['POST /api/v1/client/register', 'init', 'Create an account bound to a key and authenticate'],
        ['POST /api/v1/client/login', 'init', 'Authenticate with username + password'],
        ['POST /api/v1/client/redeem', 'init', 'Attach a new key to an existing account'],
        ['POST /api/v1/client/check', 'authenticated', 'Heartbeat / re-validation'],
        ['POST /api/v1/client/logout', 'authenticated', 'End the session'],
        ['GET /api/v1/meta', '—', 'API version, server time and the error code table'],
      ]),
      p('Calling an endpoint in the wrong stage returns ', c('SEQUENCE_INVALID'), ' and is reported to owners. API versions are part of the path (', c(`/api/${meta.apiVersion}/`), '); supported versions: ', meta.supportedVersions.join(', '), '.'),
    ]],
    ['server', 'Key management API', [
      p('For your ', h('b', 'own backend'), ' (a store, a Discord bot, a billing system). Authenticated with a private, project-scoped API key created under Project → API keys. ', h('b', 'Never ship this key in a client application.')),
      table([{ label: 'Endpoint', render: (r) => h('span.mono', r[0]) }, { label: 'Scope', key: 1 }, { label: 'Purpose', key: 2 }], [
        ['GET /api/v1/server/keys?status=&page=&page_size=', 'keys:read', 'List keys of the project'],
        ['GET /api/v1/server/keys/lookup?key=', 'keys:read', 'Details for one key'],
        ['POST /api/v1/server/keys', 'keys:write', 'Create keys: quantity, days | lifetime, plan, note, max_devices, starts_on_first_use'],
        ['POST /api/v1/server/keys/action', 'keys:write', 'key + action: pause, reactivate, ban, unban, revoke, reset_hwid, extend (days), set_lifetime, revoke_sessions, delete'],
      ]),
      code(serverExample),
    ]],
    ['security', 'Security best practices', [
      h('ul',
        h('li', 'Embed only the application ID and public key. No owner secret, database credential or ', c('ska_'), ' key belongs in a distributed binary.'),
        h('li', 'Always verify the response signature and nonce before acting on a response. Use HTTPS so the TLS certificate identifies the server as well.'),
        h('li', 'Treat every client-side check as advisory. Gate valuable functionality on data the server returns after authentication rather than on a local boolean.'),
        h('li', 'Call ', c('check'), ' regularly and exit cleanly when it fails.'),
        h('li', 'Keep session tokens in memory; never log tokens, passwords or license keys.'),
        h('li', 'Set a version policy and report an integrity hash. These are client-reported signals: useful for spotting modified builds, but a determined attacker can spoof them, so they are surfaced as indicators rather than proof.'),
        h('li', 'Ship updates through a signed channel and bump the allowed versions list when you retire a build.'),
        h('li', 'No client-side protection is unbreakable. The design assumes the client can be modified and keeps every licensing decision on the server.')),
    ]],
  ];

  add(root, 
    pageHead('Developer Docs', `Integrate ${state.appName} authentication into your applications.`),
    h('div.docs',
      h('nav.card', sections.map(([id, label]) => h('a', { href: '#/docs', onclick: (e) => { e.preventDefault(); document.getElementById(`doc-${id}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' }); } }, label))),
      h('div', sections.map(([id, label, body]) => h('section.card', { id: `doc-${id}` }, h('h2', label), body)))));
  void icon;
}
