// Keyward client SDK for Node.js (18+). Zero dependencies.
//
//   import { KeywardClient } from './keyward.js';
//   const auth = new KeywardClient({ baseUrl, appId, publicKey, version: '1.0.0' });
//   await auth.init();
//   const { license } = await auth.license('XXXXX-XXXXX-XXXXX-XXXXX', hwid);
//
// Only PUBLIC values go in your application: the app id and the Ed25519 public
// key. Every response is signature-checked, so a fake server cannot fake success.
import crypto from 'node:crypto';

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export class KeywardError extends Error {
  constructor(code, message, data, verified) {
    super(message);
    this.name = 'KeywardError';
    this.code = code;
    this.data = data ?? null;
    this.verified = verified; // false when the error response carried no valid signature
  }
}

export class KeywardClient {
  constructor({ baseUrl, appId, publicKey, version, integrity }) {
    if (!baseUrl || !appId || !publicKey || !version) throw new Error('baseUrl, appId, publicKey and version are required');
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.appId = appId;
    this.version = version;
    this.integrity = integrity;
    this.key = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKey, 'base64')]), format: 'der', type: 'spki' });
    this.sessionToken = null;
  }

  async call(op, fields = {}) {
    const nonce = crypto.randomBytes(16).toString('hex');
    const res = await fetch(`${this.baseUrl}/api/v1/client/${op}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ app_id: this.appId, timestamp: Math.floor(Date.now() / 1000), nonce, session_token: this.sessionToken ?? undefined, ...fields }),
    });
    const raw = await res.text();
    const signature = res.headers.get('x-signature');
    let verified = false;
    if (signature) {
      try {
        verified = crypto.verify(null, Buffer.from(raw), this.key, Buffer.from(signature, 'base64'));
      } catch {
        verified = false;
      }
    }
    let body;
    try {
      body = JSON.parse(raw);
    } catch {
      throw new KeywardError('BAD_RESPONSE', 'Server returned a malformed response', null, false);
    }
    // A response only counts if it is signed by the server AND answers this exact request.
    if (verified && body.nonce !== nonce) verified = false;
    if (body.success && !verified) throw new KeywardError('SIGNATURE_INVALID', 'Response signature check failed — do not trust this server', null, false);
    if (!body.success) throw new KeywardError(body.code || 'ERROR', body.message || 'Request failed', body.data, verified);
    return body.data;
  }

  async init() {
    const data = await this.call('init', { version: this.version, integrity: this.integrity });
    this.sessionToken = data.session_token;
    return data;
  }
  license(licenseKey, hwid) {
    return this.call('license', { license_key: licenseKey, hwid });
  }
  register(username, password, licenseKey, hwid) {
    return this.call('register', { username, password, license_key: licenseKey, hwid });
  }
  login(username, password, hwid) {
    return this.call('login', { username, password, hwid });
  }
  redeem(username, password, licenseKey) {
    return this.call('redeem', { username, password, license_key: licenseKey });
  }
  /** Heartbeat — call periodically; throws when the licence is no longer valid. */
  check() {
    return this.call('check');
  }
  async logout() {
    const r = await this.call('logout');
    this.sessionToken = null;
    return r;
  }
}
