// Creates a .env file with freshly generated secrets. Never overwrites an
// existing file (losing DATA_ENCRYPTION_KEY would make stored data unreadable).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const target = path.join(root, '.env');
const rand = (n) => crypto.randomBytes(n).toString('base64url');

if (fs.existsSync(target)) {
  console.log('.env already exists — leaving it untouched.');
  process.exit(0);
}

const env = fs
  .readFileSync(path.join(root, '.env.example'), 'utf8')
  .replace(/^DATA_ENCRYPTION_KEY=.*$/m, `DATA_ENCRYPTION_KEY=${rand(32)}`)
  .replace(/^HMAC_PEPPER=.*$/m, `HMAC_PEPPER=${rand(32)}`)
  .replace(/^SETUP_TOKEN=.*$/m, `SETUP_TOKEN=${rand(18)}`)
  .replace(/^MOCK_PAYMENT_SECRET=.*$/m, `MOCK_PAYMENT_SECRET=${rand(24)}`)
  .replace(/^JWT_KEYS=.*$/m, `JWT_KEYS=k1:${rand(32)}`);

fs.writeFileSync(target, env, { mode: 0o600 });
console.log('Created .env with new random secrets.');
console.log('Back up DATA_ENCRYPTION_KEY and HMAC_PEPPER somewhere safe: without them the database cannot be read.');
console.log('Next: npm start, then open http://localhost:3000/#/setup and paste SETUP_TOKEN from .env');
