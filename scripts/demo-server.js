// Runs the dashboard against the throw-away demo database on port 3100.
// (Create the data first with:  npm run seed:demo)
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dbFile = path.join(root, 'data', 'demo.db');
if (!fs.existsSync(dbFile)) {
  console.error('No demo database yet. Run: npm run seed:demo');
  process.exit(1);
}
process.env.DATABASE_PATH = dbFile;
process.env.PORT = process.env.DEMO_PORT || '3100';
process.env.BASE_URL = `http://localhost:${process.env.PORT}`;
process.env.NODE_ENV = 'development';
process.env.PAYMENT_PROVIDER = 'mock';
process.env.BACKUP_DIR = path.join(root, 'data', 'demo-backups');
await import('../server/index.js');
