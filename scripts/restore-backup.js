// Decrypt a backup into a plain SQLite file (needs the same DATA_ENCRYPTION_KEY).
//
//   npm run backup:restore -- data/backups/backup-2026-01-01T00-00-00.db.enc restored.db
//
// Then stop the server, replace data/platform.db with the restored file, and start it again.
import fs from 'node:fs';

const [src, dest] = process.argv.slice(2);
if (!src || !dest) {
  console.error('Usage: npm run backup:restore -- <backup.db.enc> <output.db>');
  process.exit(1);
}
if (fs.existsSync(dest)) {
  console.error(`${dest} already exists — choose a new file name so nothing is overwritten.`);
  process.exit(1);
}
process.env.DATABASE_PATH = ':memory:'; // do not touch the live database while restoring
const { decryptBuffer } = await import('../server/lib/crypto.js');
fs.writeFileSync(dest, decryptBuffer(fs.readFileSync(src)), { mode: 0o600 });
console.log(`Restored to ${dest}`);
