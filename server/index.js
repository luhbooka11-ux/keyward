// Entry point: HTTP server + background jobs.
import { config } from './config.js';
import { get } from './db.js';
import { createApp } from './app.js';
import { processDeliveries } from './services/webhooks.js';
import { expirePayments } from './services/payments.js';
import { backupIfDue, runRetention } from './services/backup.js';
import { startAllBots, stopAllBots } from './services/discord.js';
import { sweepPendingTwoFactor, flushOwnerAlerts } from './services/ownerSecurity.js';
import { initRateLimitStore } from './lib/ratelimit.js';

await initRateLimitStore(); // Redis-backed rate limiting when REDIS_URL is set; in-memory otherwise

const app = createApp();
const server = app.listen(config.port, config.host, () => {
  console.log(`${config.appName} listening on http://${config.host}:${config.port} (${config.nodeEnv})`);
  if (!get('SELECT 1 AS x FROM users WHERE role_id = 1 LIMIT 1')) {
    console.log(`\nNo owner account exists yet. Open ${config.baseUrl}/#/setup and use the SETUP_TOKEN from your .env file.\n`);
  }
});

const safely = (name, fn) => async () => {
  try {
    await fn();
  } catch (err) {
    console.error(`[job:${name}]`, err);
  }
};

if (config.backgroundJobs) {
  setInterval(safely('webhooks', processDeliveries), 5_000).unref();
  setInterval(safely('payments', expirePayments), 60_000).unref();
  setInterval(safely('owner-security', () => { sweepPendingTwoFactor(); flushOwnerAlerts(); }), 20_000).unref();
  setInterval(safely('retention', runRetention), 3600_000).unref();
  setInterval(safely('backup', backupIfDue), 15 * 60_000).unref();
  setTimeout(safely('startup', () => { runRetention(); backupIfDue(); }), 10_000).unref();
  setTimeout(safely('discord', startAllBots), 1_500).unref();
}

function shutdown() {
  stopAllBots();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
