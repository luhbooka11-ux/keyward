-- Owner login security: every owner login attempt is recorded in an
-- append-only table (independent of Discord) and alerted to the primary owner.

CREATE TABLE owner_security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,                       -- login | reauth | session | password | two_factor | recovery | access | owner_creation | webhook
  title TEXT NOT NULL,                      -- e.g. "OWNER LOGIN SUCCESS"
  severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info','success','warning','critical')),
  user_id INTEGER,                          -- the owner account concerned (no FK: history outlives accounts)
  username TEXT,
  is_primary INTEGER NOT NULL DEFAULT 0,
  result TEXT CHECK (result IN ('success','failed')),          -- login / reauth events
  method TEXT,                              -- password | password+totp | password+recovery_code
  two_factor TEXT,                          -- verified | failed | not_completed | not_enrolled
  failure TEXT,                             -- bad_password | bad_2fa | two_factor_not_completed | account_locked | ...
  detail TEXT NOT NULL DEFAULT '',
  actor TEXT,                               -- who triggered it, when not the owner themself
  ip_enc TEXT,
  ip_hash TEXT,
  location TEXT,
  country TEXT,
  user_agent TEXT,
  browser TEXT,
  device TEXT,
  device_hash TEXT,
  session_id INTEGER,
  flags TEXT NOT NULL DEFAULT '[]',         -- new_ip, new_device, new_location, repeated_failures, ...
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_owner_events_created ON owner_security_events(created_at);
CREATE INDEX idx_owner_events_user ON owner_security_events(user_id, created_at);
CREATE INDEX idx_owner_events_ip ON owner_security_events(ip_hash);
CREATE INDEX idx_owner_events_type ON owner_security_events(type, result, created_at);

CREATE TRIGGER owner_events_no_update BEFORE UPDATE ON owner_security_events
BEGIN SELECT RAISE(ABORT, 'owner security log is append-only'); END;
CREATE TRIGGER owner_events_no_delete BEFORE DELETE ON owner_security_events
BEGIN SELECT RAISE(ABORT, 'owner security log is append-only'); END;

-- Link a queued Discord alert back to its event so delivery state can be shown.
ALTER TABLE webhook_deliveries ADD COLUMN owner_event_id INTEGER;
CREATE INDEX idx_deliveries_owner_event ON webhook_deliveries(owner_event_id);

-- Device recognition (random first-party cookie, stored only as a keyed hash).
ALTER TABLE sessions ADD COLUMN device_hash TEXT;
ALTER TABLE sessions ADD COLUMN revoke_reason TEXT;

-- Replacing an authenticator without ever dropping to "no 2FA".
ALTER TABLE users ADD COLUMN totp_pending_enc TEXT;

-- Approximate locations resolved for IPs (only populated when a lookup source is configured).
CREATE TABLE ip_locations (
  ip_hash TEXT PRIMARY KEY,
  location TEXT,
  country TEXT,
  looked_up_at INTEGER NOT NULL
);
