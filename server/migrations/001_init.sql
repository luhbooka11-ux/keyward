-- Core schema. Timestamps are unix milliseconds (INTEGER). Money is integer cents.

-- ───────────── Accounts, roles, permissions ─────────────
CREATE TABLE roles (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE CHECK (name IN ('owner','reseller','staff'))
);

CREATE TABLE permissions (
  id INTEGER PRIMARY KEY,
  key TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL,
  grantable_owner_staff INTEGER NOT NULL DEFAULT 0,
  grantable_reseller_staff INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE role_permissions (
  role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT,
  role_id INTEGER NOT NULL REFERENCES roles(id),
  status TEXT NOT NULL DEFAULT 'invited' CHECK (status IN ('invited','active','suspended')),
  email_verified_at INTEGER,
  totp_secret_enc TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  totp_last_step INTEGER NOT NULL DEFAULT 0,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER,
  last_login_at INTEGER,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_users_role ON users(role_id);

CREATE TABLE user_permissions (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  granted_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, permission_id)
);

CREATE TABLE user_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('invite','verify_email','reset_password')),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_user_tokens_user ON user_tokens(user_id, type);

CREATE TABLE recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at INTEGER
);
CREATE INDEX idx_recovery_user ON recovery_codes(user_id);

CREATE TABLE sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  mfa_pending INTEGER NOT NULL DEFAULT 0,
  sudo_until INTEGER,
  ip_enc TEXT,
  ip_hash TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE TABLE login_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  email TEXT,
  success INTEGER NOT NULL,
  reason TEXT,
  ip_enc TEXT,
  ip_hash TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_login_history_user ON login_history(user_id, created_at);
CREATE INDEX idx_login_history_ip ON login_history(ip_hash, created_at);

-- ───────────── Resellers ─────────────
CREATE TABLE resellers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  display_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  created_at INTEGER NOT NULL
);

CREATE TABLE reseller_staff (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  reseller_id INTEGER NOT NULL REFERENCES resellers(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_reseller_staff_reseller ON reseller_staff(reseller_id);

CREATE TABLE reseller_balances (
  reseller_id INTEGER PRIMARY KEY REFERENCES resellers(id) ON DELETE CASCADE,
  balance_cents INTEGER NOT NULL DEFAULT 0 CHECK (balance_cents >= 0),
  total_deposited_cents INTEGER NOT NULL DEFAULT 0,
  total_spent_cents INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

-- ───────────── Projects & applications ─────────────
CREATE TABLE projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  settings TEXT NOT NULL DEFAULT '{}',
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL UNIQUE REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  app_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  version_policy TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);

-- Ed25519 response-signing keys. The public key ships in client apps; the
-- private key never leaves the server and is encrypted at rest.
CREATE TABLE application_credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  key_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  private_key_enc TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired','revoked')),
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX idx_app_creds_app ON application_credentials(application_id, status);

-- Private server-to-server API keys (hashed, shown once).
CREATE TABLE api_credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL DEFAULT '[]',
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  revoked_at INTEGER
);
CREATE INDEX idx_api_creds_project ON api_credentials(project_id);

CREATE TABLE project_resellers (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  reseller_id INTEGER NOT NULL REFERENCES resellers(id) ON DELETE CASCADE,
  can_generate INTEGER NOT NULL DEFAULT 1,
  can_delete INTEGER NOT NULL DEFAULT 1,
  can_reset_hwid INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (project_id, reseller_id)
);

CREATE TABLE key_packages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  duration_days INTEGER CHECK (duration_days IS NULL OR duration_days > 0),
  plan TEXT NOT NULL DEFAULT 'default',
  price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_packages_project ON key_packages(project_id);

-- ───────────── License keys ─────────────
CREATE TABLE key_batches (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  reseller_id INTEGER REFERENCES resellers(id) ON DELETE SET NULL,
  package_id INTEGER REFERENCES key_packages(id) ON DELETE SET NULL,
  package_name TEXT,
  quantity INTEGER NOT NULL,
  unit_price_cents INTEGER NOT NULL DEFAULT 0,
  total_cents INTEGER NOT NULL DEFAULT 0,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_batches_reseller ON key_batches(reseller_id, created_at);

CREATE TABLE license_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  key_hash TEXT NOT NULL UNIQUE,
  key_enc TEXT NOT NULL,
  key_hint TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','paused','banned','revoked')),
  plan TEXT NOT NULL DEFAULT 'default',
  duration_seconds INTEGER,
  starts_on_first_use INTEGER NOT NULL DEFAULT 0,
  activated_at INTEGER,
  expires_at INTEGER,
  max_devices INTEGER NOT NULL DEFAULT 1,
  note TEXT NOT NULL DEFAULT '',
  status_reason TEXT,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  creator_type TEXT NOT NULL DEFAULT 'user',
  reseller_id INTEGER REFERENCES resellers(id) ON DELETE SET NULL,
  batch_id INTEGER REFERENCES key_batches(id) ON DELETE SET NULL,
  last_auth_at INTEGER,
  last_ip_enc TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_keys_project ON license_keys(project_id, status);
CREATE INDEX idx_keys_reseller ON license_keys(reseller_id);
CREATE INDEX idx_keys_created ON license_keys(created_at);
CREATE INDEX idx_keys_expires ON license_keys(expires_at);

-- End-user accounts registered through the client authentication API.
CREATE TABLE app_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  username TEXT NOT NULL COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  key_id INTEGER REFERENCES license_keys(id) ON DELETE SET NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','banned')),
  status_reason TEXT,
  last_login_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE (project_id, username)
);
CREATE INDEX idx_app_users_key ON app_users(key_id);

CREATE TABLE key_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_id INTEGER NOT NULL REFERENCES license_keys(id) ON DELETE CASCADE,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  actor_type TEXT NOT NULL DEFAULT 'user',
  action TEXT NOT NULL,
  old_value TEXT,
  new_value TEXT,
  meta TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_key_history_key ON key_history(key_id, created_at);
CREATE INDEX idx_key_history_created ON key_history(created_at);

CREATE TABLE device_bindings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_id INTEGER NOT NULL REFERENCES license_keys(id) ON DELETE CASCADE,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  hwid_hash TEXT NOT NULL,
  hwid_enc TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  reset_at INTEGER,
  reset_by INTEGER REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX idx_bindings_key ON device_bindings(key_id, active);

CREATE TABLE auth_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  key_id INTEGER REFERENCES license_keys(id) ON DELETE CASCADE,
  app_user_id INTEGER REFERENCES app_users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  stage TEXT NOT NULL DEFAULT 'init' CHECK (stage IN ('init','authenticated')),
  hwid_hash TEXT,
  client_version TEXT,
  ip_enc TEXT,
  ip_hash TEXT,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  revoke_reason TEXT
);
CREATE INDEX idx_auth_sessions_key ON auth_sessions(key_id);
CREATE INDEX idx_auth_sessions_project ON auth_sessions(project_id, expires_at);

CREATE TABLE auth_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  application_id INTEGER REFERENCES applications(id) ON DELETE CASCADE,
  key_id INTEGER REFERENCES license_keys(id) ON DELETE SET NULL,
  app_user_id INTEGER REFERENCES app_users(id) ON DELETE SET NULL,
  type TEXT NOT NULL,
  success INTEGER NOT NULL,
  code TEXT NOT NULL,
  hwid_hash TEXT,
  client_version TEXT,
  ip_enc TEXT,
  ip_hash TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_auth_events_project ON auth_events(project_id, created_at);
CREATE INDEX idx_auth_events_key ON auth_events(key_id, created_at);
CREATE INDEX idx_auth_events_created ON auth_events(created_at);

CREATE TABLE auth_nonces (
  application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (application_id, nonce)
) WITHOUT ROWID;
CREATE INDEX idx_nonces_expiry ON auth_nonces(expires_at);

-- ───────────── Payments & ledger ─────────────
CREATE TABLE payments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_id TEXT NOT NULL UNIQUE,
  reseller_id INTEGER NOT NULL REFERENCES resellers(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_payment_id TEXT,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
  pay_currency TEXT NOT NULL,
  pay_amount TEXT,
  pay_address TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','confirmed','expired','failed')),
  status_detail TEXT,
  credited INTEGER NOT NULL DEFAULT 0,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  expires_at INTEGER,
  confirmed_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (provider, provider_payment_id)
);
CREATE INDEX idx_payments_reseller ON payments(reseller_id, created_at);
CREATE INDEX idx_payments_status ON payments(status, expires_at);

-- Every provider callback we accept is stored once; the unique fingerprint
-- makes replays a no-op.
CREATE TABLE payment_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  payment_id INTEGER NOT NULL REFERENCES payments(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE,
  provider_status TEXT NOT NULL,
  payload TEXT NOT NULL,
  received_at INTEGER NOT NULL
);

CREATE TABLE financial_transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_id TEXT NOT NULL UNIQUE,
  reseller_id INTEGER NOT NULL REFERENCES resellers(id),
  type TEXT NOT NULL CHECK (type IN ('deposit','purchase','adjustment')),
  amount_cents INTEGER NOT NULL,
  balance_after_cents INTEGER NOT NULL CHECK (balance_after_cents >= 0),
  payment_id INTEGER UNIQUE REFERENCES payments(id),
  batch_id INTEGER REFERENCES key_batches(id) ON DELETE SET NULL,
  description TEXT NOT NULL DEFAULT '',
  actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_ledger_reseller ON financial_transactions(reseller_id, created_at);
CREATE INDEX idx_ledger_created ON financial_transactions(created_at);

-- The ledger is immutable: rows may only be inserted. (Foreign-key SET NULL
-- on actor/batch is the single permitted mutation.)
CREATE TRIGGER ledger_no_update BEFORE UPDATE OF public_id, reseller_id, type, amount_cents, balance_after_cents, payment_id, description, created_at
ON financial_transactions BEGIN SELECT RAISE(ABORT, 'financial ledger is immutable'); END;
CREATE TRIGGER ledger_no_delete BEFORE DELETE ON financial_transactions
BEGIN SELECT RAISE(ABORT, 'financial ledger is immutable'); END;

-- ───────────── Requests & approvals ─────────────
CREATE TABLE requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_id TEXT NOT NULL UNIQUE,
  requester_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  key_id INTEGER REFERENCES license_keys(id) ON DELETE SET NULL,
  key_hint TEXT,
  action TEXT NOT NULL CHECK (action IN ('reset_hwid','delete_key','extend_key','change_status','other')),
  params TEXT NOT NULL DEFAULT '{}',
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected','completed')),
  route_type TEXT NOT NULL CHECK (route_type IN ('owner','reseller')),
  route_reseller_id INTEGER REFERENCES resellers(id) ON DELETE CASCADE,
  result_note TEXT,
  created_at INTEGER NOT NULL,
  completed_at INTEGER
);
CREATE INDEX idx_requests_route ON requests(route_type, route_reseller_id, status);
CREATE INDEX idx_requests_requester ON requests(requester_id);

CREATE TABLE approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id INTEGER NOT NULL UNIQUE REFERENCES requests(id) ON DELETE CASCADE,
  reviewer_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approved','rejected')),
  comment TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);

-- ───────────── Notifications & webhooks ─────────────
CREATE TABLE notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('info','success','warning','critical')),
  event_type TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
  read_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_notifications_user ON notifications(user_id, read_at, created_at);

CREATE TABLE discord_webhooks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK (scope IN ('owner','reseller')),
  reseller_id INTEGER REFERENCES resellers(id) ON DELETE CASCADE,
  url_enc TEXT NOT NULL,
  url_hint TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  muted_categories TEXT NOT NULL DEFAULT '[]',
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  disabled_reason TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE webhook_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  webhook_id INTEGER NOT NULL REFERENCES discord_webhooks(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  payload TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivered','failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  last_status_code INTEGER,
  last_error TEXT,
  created_at INTEGER NOT NULL,
  delivered_at INTEGER
);
CREATE INDEX idx_deliveries_due ON webhook_deliveries(status, next_attempt_at);
CREATE INDEX idx_deliveries_webhook ON webhook_deliveries(webhook_id, created_at);

-- ───────────── Audit & security ─────────────
CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_user_id INTEGER,
  actor_name TEXT,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  project_id INTEGER,
  key_id INTEGER,
  key_hint TEXT,
  reseller_id INTEGER,
  target_type TEXT,
  target_id TEXT,
  old_value TEXT,
  new_value TEXT,
  request_id TEXT,
  ip_enc TEXT,
  meta TEXT,
  created_at INTEGER NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE INDEX idx_audit_created ON audit_logs(created_at);
CREATE INDEX idx_audit_reseller ON audit_logs(reseller_id, created_at);
CREATE INDEX idx_audit_project ON audit_logs(project_id, created_at);
CREATE INDEX idx_audit_actor ON audit_logs(actor_user_id, created_at);

-- Append-only: no deliberate foreign keys, no updates, no deletes.
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;

CREATE TABLE security_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('info','warning','critical')),
  summary TEXT NOT NULL,
  project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
  application_id INTEGER REFERENCES applications(id) ON DELETE SET NULL,
  key_id INTEGER REFERENCES license_keys(id) ON DELETE SET NULL,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  ip_enc TEXT,
  ip_hash TEXT,
  details TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_security_created ON security_events(created_at);
CREATE INDEX idx_security_type ON security_events(type, created_at);

-- ───────────── Platform settings & backups ─────────────
CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE backups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  file TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT,
  status TEXT NOT NULL CHECK (status IN ('ok','failed')),
  error TEXT,
  trigger TEXT NOT NULL DEFAULT 'scheduled',
  created_at INTEGER NOT NULL
);

-- ───────────── Seed: roles & permission catalogue ─────────────
INSERT INTO roles (id, name) VALUES (1,'owner'), (2,'reseller'), (3,'staff');

INSERT INTO permissions (id, key, description, grantable_owner_staff, grantable_reseller_staff) VALUES
  (1,  'keys.view',        'View permitted license keys',                        1, 1),
  (2,  'keys.create',      'Generate license keys',                              1, 1),
  (3,  'keys.reset_hwid',  'Reset HWID bindings without submitting a request',   1, 1),
  (4,  'keys.delete',      'Delete license keys without submitting a request',   1, 1),
  (5,  'keys.extend',      'Change key expiration',                              1, 0),
  (6,  'keys.pause',       'Pause and reactivate keys',                          1, 0),
  (7,  'keys.ban',         'Ban, unban and revoke keys and accounts',            1, 0),
  (8,  'requests.submit',  'Submit key management requests',                     1, 1),
  (9,  'audit.view',       'View activity logs in their scope',                  1, 1),
  (10, 'requests.review',  'Review staff requests',                              0, 0),
  (11, 'staff.manage',     'Manage staff accounts',                              0, 0),
  (12, 'webhook.manage',   'Configure a Discord webhook',                        0, 0),
  (13, 'billing.view',     'View balance, deposits and purchases',               0, 0),
  (14, 'billing.deposit',  'Create cryptocurrency deposits',                     0, 0);

-- Owners implicitly hold every permission (enforced in code). Resellers:
INSERT INTO role_permissions (role_id, permission_id) VALUES
  (2,1),(2,2),(2,3),(2,4),(2,9),(2,10),(2,11),(2,12),(2,13),(2,14);
-- Staff start with view + request rights; everything else is granted per user.
INSERT INTO role_permissions (role_id, permission_id) VALUES (3,1),(3,8);
