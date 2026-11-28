// API client: CSRF header, session expiry handling, and the "sudo" re-auth flow.
import { sudoPrompt } from './ui.js';

export const state = { user: null, csrf: null, appName: 'Dashboard', setupRequired: false, mfaPending: false, mailConfigured: false, devMode: false, paymentProvider: '' };
export const listeners = { onSignedOut: () => {} };

export class ApiError extends Error {
  constructor(status, code, message, fields) {
    super(message);
    this.status = status;
    this.code = code;
    this.fields = fields || {};
  }
}

async function raw(method, path, body) {
  const headers = { 'X-Requested-With': 'dashboard' };
  if (state.csrf) headers['X-CSRF-Token'] = state.csrf;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin' });
  } catch {
    throw new ApiError(0, 'NETWORK', 'Could not reach the server. Check your connection.');
  }
  const type = res.headers.get('content-type') || '';
  const data = type.includes('json') ? await res.json().catch(() => ({})) : await res.text();
  if (!res.ok) {
    const e = data?.error || {};
    throw new ApiError(res.status, e.code || 'ERROR', e.message || `Request failed (${res.status})`, e.fields);
  }
  if (data && typeof data === 'object' && data.csrf) state.csrf = data.csrf;
  return data;
}

export async function api(method, path, body) {
  try {
    return await raw(method, path, body);
  } catch (err) {
    if (err.code === 'SUDO_REQUIRED') {
      // Sensitive action: confirm the password (and 2FA code) once, then retry.
      const ok = await sudoPrompt((password, code) => raw('POST', '/api/auth/sudo', { password, code: code || undefined }), state.user?.totpEnabled);
      if (!ok) throw new ApiError(403, 'CANCELLED', 'Action cancelled');
      return raw(method, path, body);
    }
    if (err.status === 401 && err.code === 'UNAUTHENTICATED' && state.user) {
      state.user = null;
      listeners.onSignedOut();
    }
    throw err;
  }
}
export const get = (p) => api('GET', p);
export const post = (p, b = {}) => api('POST', p, b);
export const put = (p, b = {}) => api('PUT', p, b);
export const patch = (p, b = {}) => api('PATCH', p, b);
export const del = (p, b) => api('DELETE', p, b);

export async function refreshState() {
  Object.assign(state, await raw('GET', '/api/auth/state'));
  return state;
}
export const can = (perm) => Boolean(state.user) && (state.user.role === 'owner' || state.user.permissions.includes(perm));
export const isOwner = () => state.user?.role === 'owner';
export const isReseller = () => state.user?.role === 'reseller';
export const qs = (obj) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj)) if (v !== undefined && v !== null && v !== '') p.set(k, v);
  const str = p.toString();
  return str ? `?${str}` : '';
};
