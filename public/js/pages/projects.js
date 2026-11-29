// Projects: list, create, and per-project configuration (owner only).
import { add, mount, h, icon, num, money, ago, title } from '../lib/dom.js';
import { get, post, patch, put, del } from '../lib/api.js';
import { pageHead, table, chip, mono, modal, formModal, confirmDialog, attempt, toast, tabs, kv, emptyState, lazy, buildForm, when, copyButton } from '../lib/ui.js';

const lines = (v) => String(v || '').split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const codeBlock = (text) => h('pre.code', { style: { position: 'relative' } }, h('span', { style: { position: 'absolute', top: '8px', right: '8px' } }, copyButton(text, 'Copied')), text);

async function createProject() {
  const r = await formModal({
    title: 'Add project', submitLabel: 'Create project', intro: 'Each project gets its own application ID, signing key, license database and settings.',
    fields: [
      { name: 'name', label: 'Project name', placeholder: 'e.g. My Launcher', maxLength: 60 },
      { name: 'applicationName', label: 'Application name', placeholder: 'Shown to clients (defaults to the project name)', maxLength: 60 },
      { name: 'description', label: 'Description (optional)', type: 'textarea', max: 300 },
    ],
    onSubmit: (v) => post('/api/projects', { name: v.name, applicationName: v.applicationName || undefined, description: v.description || '' }),
  });
  if (r?.project) { toast('Project created'); location.hash = `#/projects/${r.project.id}?tab=integrate`; }
}

async function listView(root, route) {
  const { projects, limits } = await get('/api/projects');
  add(root, 
    pageHead('Projects', `${projects.length} of ${limits.maxProjects} projects · each one is fully isolated.`,
      h('button.btn.primary', { onclick: createProject }, icon('plus', 16, 2.4), 'Add Project')),
    projects.length ? h('div.grid.cols-3', projects.map((p) => h('a.card.stat', { href: `#/projects/${p.id}`, style: { color: 'inherit', textDecoration: 'none' } },
      h('div.row', h('div.bullet', icon('folder', 16)), h('h4.grow', p.name), chip(p.status)),
      h('div.muted.small', p.application.name === p.name ? p.description || 'No description' : `App: ${p.application.name}`),
      h('div.row', { style: { gap: '18px', marginTop: '6px' } },
        h('div', h('div', { style: { fontSize: '26px', fontWeight: 600 } }, num(p.stats.keys)), h('div.small.muted', 'keys')),
        h('div', h('div', { style: { fontSize: '26px', fontWeight: 600 } }, num(p.stats.active)), h('div.small.muted', 'active')),
        h('div', h('div', { style: { fontSize: '26px', fontWeight: 600 } }, num(p.stats.users)), h('div.small.muted', 'users')),
        h('div', h('div', { style: { fontSize: '26px', fontWeight: 600 } }, num(p.stats.auth24h)), h('div.small.muted', 'auth / 24h'))),
      h('div.small.mono.muted', { style: { marginTop: '6px' } }, p.application.appId))))
      : h('div.card', emptyState('No projects yet. Add one to get an application ID and start issuing license keys.', 'folder')));
  if (route.query.get('new')) createProject();
}

function saveBar(form, onSave, label = 'Save changes') {
  const btn = h('button.btn.primary', { onclick: async () => { btn.disabled = true; form.setErrors(); try { await onSave(form.values()); toast('Saved'); } catch (e) { if (e.code !== 'CANCELLED') toast(e.message, 'error'); form.setErrors(e.fields); } btn.disabled = false; } }, label);
  return h('div.row', { style: { marginTop: '6px' } }, btn);
}

async function detailView(root, id, route) {
  let p = (await get(`/api/projects/${id}`)).project;
  let tab = route.query.get('tab') || 'overview';
  const pane = h('div');
  const head = h('div');
  const reloadProject = async () => { p = (await get(`/api/projects/${id}`)).project; drawHead(); };

  const drawHead = () => mount(head, pageHead(p.name, p.description || `Application “${p.application.name}”`,
    h('a.btn.outline', { href: `#/keys?project=${p.id}` }, icon('key', 15), 'View Keys'),
    h('a.btn', { href: '#/projects' }, icon('chevronLeft', 15), 'All projects')));

  const panes = {
    overview: () => h('div.grid.cols-2',
      h('div.card', h('div.card-head', h('h3', 'Application credentials')),
        h('p.muted.small', { style: { marginBottom: '12px' } }, 'These two values are public and are the only things embedded in your client application. The private signing key never leaves this server.'),
        kv([
          ['Application ID', mono(p.application.appId)],
          ['Public key (Ed25519)', p.credential ? mono(p.credential.publicKey) : '—'],
          ['Key ID', p.credential ? h('span.mono', p.credential.keyId) : '—'],
          ['Issued', p.credential ? ago(p.credential.createdAt) : '—'],
          ['Status', chip(p.status)],
        ]),
        h('div.row', { style: { marginTop: '16px' } },
          h('button.btn.sm', { onclick: async () => {
            if (!(await confirmDialog({ title: 'Rotate signing key', message: 'A new Ed25519 key pair is generated and the old one is revoked. Client builds must be updated with the new public key or they will reject server responses.', confirmLabel: 'Rotate key', danger: true }))) return;
            if (await attempt(() => post(`/api/projects/${id}/credentials/rotate`, { revokePrevious: true }), 'Signing key rotated')) { await reloadProject(); draw(); }
          } }, icon('refresh', 14), 'Rotate signing key'),
          h('button.btn.sm', { onclick: async () => {
            if (!(await confirmDialog({ title: 'Rotate application ID', message: 'Use this if the application ID is being abused. Every existing client build stops working until rebuilt with the new ID, and all sessions are revoked.', confirmLabel: 'Rotate ID', danger: true, typeToConfirm: p.name }))) return;
            if (await attempt(() => post(`/api/projects/${id}/app-id/rotate`), 'Application ID rotated')) { await reloadProject(); draw(); }
          } }, icon('refresh', 14), 'Rotate application ID'))),
      h('div.card', h('div.card-head', h('h3', 'Statistics')),
        kv([['Total keys', num(p.stats.keys)], ['Active', num(p.stats.active)], ['Expired', num(p.stats.expired)], ['Banned', num(p.stats.banned)], ['Paused', num(p.stats.paused)], ['Registered users', num(p.stats.users)], ['Live sessions', num(p.stats.activeSessions)], ['Auth requests (24h)', num(p.stats.auth24h)]])),
      h('div.card.span-2', h('div.card-head', h('h3', 'Signing key history')), lazy(() => get(`/api/projects/${id}/credentials`), (d) => table([
        { label: 'Key ID', render: (c) => h('span.mono', c.keyId) }, { label: 'Public key', render: (c) => mono(c.publicKey) }, { label: 'Status', render: (c) => chip(c.status) }, { label: 'Created', render: (c) => when(c.createdAt) }, { label: 'Revoked', render: (c) => (c.revokedAt ? when(c.revokedAt) : '—') },
      ], d.credentials)))),

    integrate: () => {
      const base = location.origin;
      const appId = p.application.appId;
      const pub = p.credential ? p.credential.publicKey : 'PASTE_PUBLIC_KEY';
      const cppConfig = `// keyward.cpp — CONFIG block (every value here is PUBLIC)
#define KEYWARD_BASE_URL   "${base}"
#define KEYWARD_APP_ID     "${appId}"
#define KEYWARD_PUBLIC_KEY "${pub}"
#define KEYWARD_VERSION    "1.0.0"`;
      const cpp = `#include "keyward.hpp"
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
      const node = `import { KeywardClient } from './keyward.js';   // sdk/node/keyward.js

const auth = new KeywardClient({
  baseUrl: '${base}',
  appId: '${appId}',
  publicKey: '${pub}',
  version: '1.0.0',
});

await auth.init();                               // handshake
const { license } = await auth.license(userKey, deviceId);
console.log('Licensed until', license.lifetime ? 'forever' : new Date(license.expires_at * 1000));`;
      const python = `from keyward import Keyward   # sdk/python/keyward.py

auth = Keyward(base_url="${base}", app_id="${appId}",
               public_key="${pub}", version="1.0.0")

auth.init()
info = auth.license(user_key, hwid=device_id)
print("plan:", info["license"]["plan"])`;

      return h('div.col', { style: { gap: '16px' } },
        h('div.card',
          h('div.card-head', h('h3', 'Connect your source to this project')),
          h('p.muted.small', { style: { marginBottom: '12px' } }, 'Your application identifies itself with these two public values. Paste them into your source — no secret is embedded, and every server response is signature-verified against the public key so a fake server cannot forge a “valid” result.'),
          kv([
            ['Application ID', mono(appId)],
            ['Public key (Ed25519)', p.credential ? mono(pub) : '—'],
            ['Client API base', mono(`${base}/api/v1/client`)],
          ]),
          h('p.muted.small', { style: { marginTop: '12px' } }, p.settings.hwidLock
            ? 'HWID lock is ON — each key binds to its first device(s); another machine gets HWID_MISMATCH, which your app receives as invalid.'
            : 'HWID lock is OFF — devices are recorded but not enforced. Turn it on in Settings to lock each key to its device.')),

        h('div.card',
          h('div.card-head', h('h3', 'Windows (C++ / x64)'), h('div.right.small.muted', 'sdk/cpp')),
          h('p.muted.small', { style: { marginBottom: '10px' } }, 'Add ', mono('keyward.hpp'), ' + ', mono('keyward.cpp'), ' to your project and link ', mono('winhttp.lib'), ' + ', mono('bcrypt.lib'), ' (both ship with Windows). The whole check is one call:'),
          codeBlock(cpp),
          h('p.muted.small', { style: { margin: '12px 0 6px' } }, 'Then paste this project’s values into the ', mono('CONFIG'), ' block at the top of ', mono('keyward.cpp'), ':'),
          codeBlock(cppConfig),
          h('p.muted.small', { style: { marginTop: '10px' } }, 'Ed25519 verification, the device HWID and memory hygiene are handled inside the SDK. A key activated on another machine comes back ', h('b', 'invalid'), ', never valid.')),

        h('div.card',
          h('div.card-head', h('h3', 'Other languages')),
          h('h4', { style: { marginBottom: '6px' } }, 'Node.js'), codeBlock(node),
          h('h4', { style: { margin: '14px 0 6px' } }, 'Python'), codeBlock(python),
          h('p.muted.small', { style: { marginTop: '12px' } }, 'Full request/response protocol, every error code, and the server-to-server key API are in ', h('a', { href: '#/docs' }, 'Developer Docs'), '.')));
    },

    settings: () => {
      const s = p.settings;
      const form = buildForm([
        { name: 'name', label: 'Project name', value: p.name, maxLength: 60 },
        { name: 'applicationName', label: 'Application name', value: p.application.name, maxLength: 60 },
        { name: 'description', label: 'Description', type: 'textarea', value: p.description, max: 300 },
        { name: 'status', label: 'Status', type: 'select', value: p.status, options: [{ value: 'active', label: 'Active' }, { value: 'disabled', label: 'Disabled — clients cannot authenticate' }] },
        { name: 'keyPrefix', label: 'Key prefix', value: s.keyPrefix, maxLength: 8, hint: 'Optional. New keys look like PREFIX-XXXXX-XXXXX-XXXXX-XXXXX.' },
        { name: 'defaultDurationDays', label: 'Default key duration (days)', type: 'number', value: s.defaultDurationDays, min: 1 },
        { name: 'defaultMaxDevices', label: 'Default device limit per key', type: 'number', value: s.defaultMaxDevices, min: 1, max: 100 },
        { name: 'sessionTtlMinutes', label: 'Client session lifetime (minutes)', type: 'number', value: s.sessionTtlMinutes, min: 5, hint: 'Clients must call “check” (heartbeat) within this window.' },
        { name: 'hwidLock', label: 'Require and enforce HWID binding', hint: 'Keys bind to the first device(s) and refuse others until reset.', type: 'checkbox', value: s.hwidLock },
        { name: 'startOnFirstUse', label: 'Reseller keys start counting down on first use', type: 'checkbox', value: s.startOnFirstUse },
        { name: 'allowRegistration', label: 'Allow username/password registration', hint: 'Turn off for license-key-only applications.', type: 'checkbox', value: s.allowRegistration },
      ]);
      return h('div.card', { style: { maxWidth: '720px' } }, h('div.card-head', h('h3', 'Project settings')), form.el, saveBar(form, async (v) => {
        const { name, applicationName, description, status, ...settings } = v;
        await patch(`/api/projects/${id}`, { name, applicationName, description, status, settings });
        await reloadProject();
      }));
    },

    versions: () => {
      const vp = p.application.versionPolicy;
      const form = buildForm([
        { name: 'latestVersion', label: 'Latest version', value: vp.latestVersion, placeholder: '1.0.0', maxLength: 40 },
        { name: 'downloadUrl', label: 'Download URL', value: vp.downloadUrl, placeholder: 'https://…', hint: 'Returned to outdated clients so they can update.' },
        { name: 'allowedVersions', label: 'Allowed versions (one per line)', type: 'textarea', value: vp.allowedVersions.join('\n'), hint: 'Leave empty to accept any version.' },
        { name: 'enforce', label: 'Block clients that are not on the allowed list', hint: 'When off, unlisted versions are only reported as a security event.', type: 'checkbox', value: vp.enforce },
        { name: 'integrityHashes', label: 'Known-good integrity hashes (one per line)', type: 'textarea', value: vp.integrityHashes.join('\n'), hint: 'Hex digests (e.g. SHA-256 of your release binary) that the client reports at init.' },
        { name: 'enforceIntegrity', label: 'Block clients reporting an unknown integrity hash', hint: 'Integrity values come from the client and can be spoofed — treat them as an indicator. Off = flag only.', type: 'checkbox', value: vp.enforceIntegrity },
      ]);
      return h('div.card', { style: { maxWidth: '720px' } }, h('div.card-head', h('h3', 'Application version policy')), form.el, saveBar(form, async (v) => {
        await patch(`/api/projects/${id}`, { versionPolicy: { ...v, allowedVersions: lines(v.allowedVersions), integrityHashes: lines(v.integrityHashes) } });
        await reloadProject();
      }));
    },

    packages: () => {
      const fields = (x = {}) => [
        { name: 'name', label: 'Package name', value: x.name || '', placeholder: 'e.g. 30 days', maxLength: 60 },
        { name: 'lifetime', label: 'Lifetime key', type: 'checkbox', value: x.id ? x.durationDays === null : false },
        { name: 'durationDays', label: 'Duration (days)', type: 'number', value: x.durationDays || 30, min: 1, show: (v) => !v.lifetime },
        { name: 'price', label: 'Price per key (USD)', type: 'number', value: x.priceCents !== undefined ? x.priceCents / 100 : 5, min: 0, step: 0.01 },
        { name: 'plan', label: 'Plan', value: x.plan || 'default', maxLength: 40 },
        { name: 'enabled', label: 'Available for purchase', type: 'checkbox', value: x.enabled ?? true },
      ];
      const body = (v) => ({ name: v.name, durationDays: v.lifetime ? null : v.durationDays, plan: v.plan || 'default', priceCents: Math.round((v.price || 0) * 100), enabled: v.enabled });
      const box = lazy(() => get(`/api/projects/${id}/packages`), (d, reload) => table([
        { label: 'Package', key: 'name' }, { label: 'Duration', render: (x) => (x.durationDays ? `${x.durationDays} days` : 'Lifetime') }, { label: 'Plan', key: 'plan' },
        { label: 'Price', render: (x) => h('b', money(x.priceCents)) }, { label: 'Status', render: (x) => chip(x.enabled ? 'active' : 'disabled', x.enabled ? 'On sale' : 'Hidden') },
        { label: '', class: 'actions', render: (x) => [
          h('button.btn.sm.ghost', { onclick: async () => { if (await formModal({ title: 'Edit package', fields: fields(x), onSubmit: (v) => patch(`/api/projects/${id}/packages/${x.id}`, body(v)) })) { toast('Package updated'); reload(); } } }, 'Edit'),
          h('button.btn.sm.ghost', { onclick: async () => { if (await confirmDialog({ title: 'Delete package', message: `Remove “${x.name}”? Existing keys are not affected.`, confirmLabel: 'Delete', danger: true }) && await attempt(() => del(`/api/projects/${id}/packages/${x.id}`), 'Package deleted')) reload(); } }, icon('trash', 14)),
        ] },
      ], d.packages, { empty: 'No packages yet. Resellers can only buy keys through packages you define here.' }));
      return h('div.card', h('div.card-head', h('h3', 'Key packages & pricing'), h('div.right', h('button.btn.sm.primary', { onclick: async () => { if (await formModal({ title: 'New package', submitLabel: 'Create', fields: fields(), onSubmit: (v) => post(`/api/projects/${id}/packages`, body(v)) })) { toast('Package created'); box.reload(); } } }, icon('plus', 13, 2.4), 'New package'))),
        h('p.muted.small', { style: { marginBottom: '10px' } }, 'Prices are controlled by owners only. A reseller pays the package price from their balance for every key.'), box);
    },

    resellers: () => h('div.card', h('div.card-head', h('h3', 'Reseller access')),
      h('p.muted.small', { style: { marginBottom: '10px' } }, 'Choose which resellers may work on this project and what they are allowed to do with their own keys.'),
      lazy(() => get(`/api/projects/${id}/resellers`), (d, reload) => {
        const toggle = (r, field) => h('input', { type: 'checkbox', checked: r[field], disabled: field !== 'enabled' && !r.enabled, 'aria-label': field, style: { width: '17px', height: '17px', accentColor: 'var(--g700)' }, onchange: async (e) => {
          const next = { enabled: r.enabled, canGenerate: r.canGenerate, canDelete: r.canDelete, canResetHwid: r.canResetHwid, [field]: e.target.checked };
          if (field === 'enabled' && e.target.checked) Object.assign(next, { canGenerate: true, canDelete: true, canResetHwid: true });
          await attempt(() => put(`/api/projects/${id}/resellers/${r.id}`, next), 'Reseller access updated');
          reload();
        } });
        return table([
          { label: 'Reseller', render: (r) => h('b', r.name) }, { label: 'Keys here', key: 'keys' },
          { label: 'Access', render: (r) => toggle(r, 'enabled') }, { label: 'Buy / generate', render: (r) => toggle(r, 'canGenerate') },
          { label: 'Delete keys', render: (r) => toggle(r, 'canDelete') }, { label: 'Reset HWID', render: (r) => toggle(r, 'canResetHwid') },
        ], d.resellers, { empty: 'No resellers yet. Add one under Users & Staff.' });
      })),

    api: () => {
      const box = lazy(() => get(`/api/projects/${id}/api-keys`), (d, reload) => table([
        { label: 'Name', key: 'name' }, { label: 'Key', render: (x) => h('span.mono', `${x.prefix}…`) }, { label: 'Scopes', render: (x) => x.scopes.join(', ') },
        { label: 'Last used', render: (x) => ago(x.lastUsedAt) }, { label: 'Status', render: (x) => chip(x.revokedAt ? 'revoked' : 'active') },
        { label: '', class: 'actions', render: (x) => (x.revokedAt ? null : h('button.btn.sm.ghost', { onclick: async () => { if (await confirmDialog({ title: 'Revoke API key', message: `“${x.name}” stops working immediately.`, confirmLabel: 'Revoke', danger: true }) && await attempt(() => del(`/api/projects/${id}/api-keys/${x.id}`), 'API key revoked')) reload(); } }, 'Revoke')) },
      ], d.apiKeys, { empty: 'No server API keys. Create one to manage keys from your own backend.' }));
      return h('div.card', h('div.card-head', h('h3', 'Server API keys'), h('div.right', h('button.btn.sm.primary', { onclick: async () => {
        const r = await formModal({ title: 'New server API key', submitLabel: 'Create key', intro: 'For your own backend only. Never put this key in an application you distribute.',
          fields: [{ name: 'name', label: 'Name', placeholder: 'e.g. Store backend', maxLength: 60 }, { name: 'scopes', label: 'Scopes', type: 'checks', value: ['keys:read'], options: [{ value: 'keys:read', label: 'keys:read', hint: 'List and look up keys' }, { value: 'keys:write', label: 'keys:write', hint: 'Create keys and change their status' }] }],
          onSubmit: (v) => post(`/api/projects/${id}/api-keys`, v) });
        if (!r) return;
        box.reload();
        modal({ title: 'Copy your API key now', body: h('div.col', h('div.banner', icon('alert', 16), 'This is the only time the key is shown. Only a hash is stored.'), h('div.row', h('div.secret.mono.grow', r.secret), copyButton(r.secret, 'API key copied'))) });
      } }, icon('plus', 13, 2.4), 'New API key'))),
        h('p.muted.small', { style: { marginBottom: '10px' } }, 'Private, project-scoped credentials for the server-to-server API (see Developer Docs → Key management API).'), box);
    },

    activity: () => h('div.card', h('div.card-head', h('h3', 'Project activity')), lazy(() => get(`/api/projects/${id}/activity`), (d) => table([
      { label: 'When', render: (a) => when(a.createdAt) }, { label: 'Actor', render: (a) => `${a.actor || 'system'} (${title(a.role)})` }, { label: 'Event', render: (a) => h('span.mono', a.action) }, { label: 'Summary', key: 'summary' },
    ], d.activity, { empty: 'No activity recorded for this project yet' }))),

    danger: () => h('div.card', { style: { maxWidth: '720px', border: '1.5px solid var(--red)' } }, h('div.card-head', h('h3', 'Delete project')),
      h('p.muted', { style: { marginBottom: '14px' } }, `Deleting “${p.name}” permanently removes its application, credentials, ${num(p.stats.keys)} license keys, ${num(p.stats.users)} user accounts and sessions. The audit log keeps a record of the deletion.`),
      h('button.btn.danger', { onclick: async () => {
        if (!(await confirmDialog({ title: 'Delete project', message: 'This cannot be undone.', confirmLabel: 'Delete project', danger: true, typeToConfirm: p.name }))) return;
        if (await attempt(() => del(`/api/projects/${id}`, { confirm: p.name }), 'Project deleted')) location.hash = '#/projects';
      } }, icon('trash', 15), 'Delete this project')),
  };

  const draw = () => mount(pane, 
    tabs([{ id: 'overview', label: 'Overview' }, { id: 'integrate', label: 'Integrate' }, { id: 'settings', label: 'Settings' }, { id: 'versions', label: 'Version policy' }, { id: 'packages', label: 'Packages & pricing' }, { id: 'resellers', label: 'Reseller access' }, { id: 'api', label: 'API keys' }, { id: 'activity', label: 'Activity' }, { id: 'danger', label: 'Danger zone' }], tab, (t) => { tab = t; draw(); }),
    panes[tab]());
  drawHead();
  draw();
  add(root, head, pane);
}

export async function render(root, route) {
  if (route.args[0]) return detailView(root, Number(route.args[0]), route);
  return listView(root, route);
}
