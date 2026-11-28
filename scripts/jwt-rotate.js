// Rotate the JWT signing keys in .env without signing anyone out.
//
//   npm run jwt:rotate                    add a new signing key (older keys keep verifying)
//   npm run jwt:rotate -- --list          show the key ids in the ring
//   npm run jwt:rotate -- --retire <kid>  remove a key (tokens it signed stop working)
//
// Restart the server afterwards. Sessions signed by an older key are re-issued
// under the new key the next time they are used, so after your maximum session
// lifetime (7 days by default) old keys can be retired.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const file = process.env.ENV_FILE || path.join(root, '.env');
if (!fs.existsSync(file)) {
  console.error(`${file} not found. Run "npm run setup" first.`);
  process.exit(1);
}
const args = process.argv.slice(2);
let text = fs.readFileSync(file, 'utf8');
const read = (name) => new RegExp(`^${name}=(.*)$`, 'm').exec(text)?.[1].trim() || '';

let keys = read('JWT_KEYS').split(',').map((s) => s.trim()).filter(Boolean);
if (!keys.length) {
  // No explicit ring yet: the server has been using a key derived from HMAC_PEPPER.
  // Write it down as "default" so sessions it signed stay valid after rotation.
  const pepper = Buffer.from(read('HMAC_PEPPER'), 'base64url');
  if (pepper.length < 32) {
    console.error('HMAC_PEPPER is missing from the env file; cannot preserve the current signing key.');
    process.exit(1);
  }
  const derived = Buffer.from(crypto.hkdfSync('sha256', pepper, Buffer.from('keyward-jwt'), Buffer.from('session-signing-key-v1'), 32));
  keys = [`default:${derived.toString('base64url')}`];
}
const kids = () => keys.map((k) => k.slice(0, k.indexOf(':')));

if (args[0] === '--list') {
  console.log(`Signing key: ${kids()[0]}`);
  console.log(`Verify-only: ${kids().slice(1).join(', ') || '(none)'}`);
  process.exit(0);
}

if (args[0] === '--retire') {
  const kid = args[1];
  if (!kid || !kids().includes(kid)) {
    console.error(`Unknown key id. Keys in the ring: ${kids().join(', ')}`);
    process.exit(1);
  }
  if (keys.length === 1) {
    console.error('Cannot retire the only key. Add a new one first: npm run jwt:rotate');
    process.exit(1);
  }
  keys = keys.filter((k) => !k.startsWith(`${kid}:`));
  console.log(`Retired "${kid}". Sessions still signed by it will have to sign in again.`);
} else {
  const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
  const kid = `k${stamp}-${crypto.randomBytes(2).toString('hex')}`;
  keys.unshift(`${kid}:${crypto.randomBytes(32).toString('base64url')}`);
  console.log(`New signing key "${kid}" added. ${keys.length - 1} older key(s) remain valid for verification.`);
}

const line = `JWT_KEYS=${keys.join(',')}`;
text = /^JWT_KEYS=.*$/m.test(text) ? text.replace(/^JWT_KEYS=.*$/m, line) : `${text.replace(/\s*$/, '')}\n\n# JWT signing keys (first = active). Managed by: npm run jwt:rotate\n${line}\n`;
fs.writeFileSync(file, text, { mode: 0o600 });
console.log(`Key ring is now: ${kids().join(', ')}  (first one signs)`);
console.log('Restart the server to load it.');
