-- Optional Discord bots. An owner or reseller connects their own bot; Discord
-- users are linked one-to-one to dashboard accounts and every command runs with
-- that dashboard account's permissions and tenant scope.

CREATE TABLE discord_bots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL CHECK (scope IN ('owner','reseller')),
  reseller_id INTEGER REFERENCES resellers(id) ON DELETE CASCADE,
  token_enc TEXT NOT NULL,                 -- bot token, AES-256-GCM encrypted
  application_id TEXT NOT NULL UNIQUE,     -- one bot serves exactly one account
  bot_username TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  allow_staff INTEGER NOT NULL DEFAULT 0,  -- may the account's team link and use the bot
  max_per_command INTEGER NOT NULL DEFAULT 25 CHECK (max_per_command BETWEEN 1 AND 100),
  daily_key_limit INTEGER NOT NULL DEFAULT 200 CHECK (daily_key_limit >= 0), -- 0 = unlimited
  status TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('offline','connecting','online','error')),
  last_error TEXT,
  connected_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE discord_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bot_id INTEGER NOT NULL REFERENCES discord_bots(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  discord_user_id TEXT NOT NULL,
  discord_username TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  UNIQUE (bot_id, discord_user_id)
);
CREATE INDEX idx_discord_links_user ON discord_links(user_id);

CREATE TABLE discord_link_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bot_id INTEGER NOT NULL REFERENCES discord_bots(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE discord_command_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bot_id INTEGER NOT NULL REFERENCES discord_bots(id) ON DELETE CASCADE,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  discord_user_id TEXT NOT NULL,
  discord_username TEXT NOT NULL,
  command TEXT NOT NULL,
  success INTEGER NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  keys_created INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_discord_log_bot ON discord_command_log(bot_id, created_at);
