// Prints the current two-factor code for the DEMO owner (data/demo.db only).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const file = path.join(root, 'data', 'demo-credentials.txt');
const key = fs.existsSync(file) && /two-factor key.*: ([A-Z2-7]{16,})\s*$/m.exec(fs.readFileSync(file, 'utf8'))?.[1];
if (!key) {
  console.error('No demo two-factor key found. Run: npm run seed:demo');
  process.exit(1);
}
process.env.DATABASE_PATH = ':memory:';
const { totpCode } = await import('../server/lib/crypto.js');
const step = Math.floor(Date.now() / 30000);
console.log(`Demo owner code: ${totpCode(key, step)}  (valid for ${30 - Math.floor((Date.now() / 1000) % 30)}s)`);
