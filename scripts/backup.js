// Create an encrypted backup right now:  npm run backup
const { runBackup } = await import('../server/services/backup.js');
const r = runBackup('manual');
if (r.ok) console.log(`Backup written: ${r.file} (${Math.round(r.sizeBytes / 1024)} KB)`);
else {
  console.error(`Backup failed: ${r.error}`);
  process.exit(1);
}
