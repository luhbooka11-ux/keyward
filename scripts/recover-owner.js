// Emergency account recovery. Requires shell access to the server (which is the
// trust anchor): resets an owner's password to a one-time link, clears 2FA,
// unlocks the account, revokes sessions, and records it in the audit log.
//
//   npm run owner:recover -- owner@example.com
const email = process.argv[2];
if (!email) {
  console.error('Usage: npm run owner:recover -- <owner email>');
  process.exit(1);
}

const { get, run, tx } = await import('../server/db.js');
const { config } = await import('../server/config.js');
const { createUserToken, revokeUserSessions } = await import('../server/services/accounts.js');
const { emit } = await import('../server/services/events.js');
const { ownerAlert } = await import('../server/services/ownerSecurity.js');

const user = get('SELECT * FROM users WHERE email = ? AND role_id = 1', email);
if (!user) {
  console.error(`No owner account with the email ${email}.`);
  process.exit(1);
}

const token = tx(() => {
  run("UPDATE users SET status = 'active', totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = 0, failed_logins = 0, locked_until = NULL WHERE id = ?", user.id);
  run('DELETE FROM recovery_codes WHERE user_id = ?', user.id);
  revokeUserSessions(user.id);
  emit({ userId: null, name: 'server-console', role: 'system' }, {
    type: 'owner.emergency_recovery', category: 'security', severity: 'critical', title: `Emergency recovery used for owner ${user.username}`,
    body: 'Run from the server console: password reset link issued, two-factor cleared, sessions revoked.', targetType: 'user', targetId: user.id, ownerOnly: true,
  });
  return createUserToken(user.id, 'reset_password');
});
ownerAlert({ ip: null, userAgent: 'server console' }, user.id, {
  type: 'recovery', title: 'OWNER EMERGENCY RECOVERY USED', severity: 'critical', actor: 'server console',
  detail: 'Emergency recovery was run on the server: a password reset link was issued, two-factor was cleared and all sessions were signed out. The account must enrol two-factor again before it can do anything.',
});

console.log(`\nRecovery prepared for ${user.username} <${user.email}>.`);
console.log('Open this link within 1 hour to set a new password, then re-enable two-factor authentication:\n');
console.log(`  ${config.baseUrl}/#/reset/${token}\n`);
