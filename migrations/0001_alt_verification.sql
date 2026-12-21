-- Daddy Bot Alt Shield: anti-alt verification, clustering and moderation.
-- Every identifying signal stored here is a keyed HMAC digest. Raw IPs, cookies,
-- FingerprintJS visitor IDs, phone numbers and OAuth tokens are never persisted.

CREATE TABLE IF NOT EXISTS alt_guild_config (
  guild_id                  TEXT PRIMARY KEY,
  verified_role_id          TEXT,
  unverified_role_id        TEXT,
  quarantine_role_id        TEXT,
  muted_role_id             TEXT,
  verify_channel_id         TEXT,
  staff_alert_channel_id    TEXT,
  mod_log_channel_id        TEXT,
  alt_mod_role_id           TEXT,
  vpn_policy                TEXT NOT NULL DEFAULT 'review',
  min_account_age_hours     INTEGER NOT NULL DEFAULT 24,
  trust_bypass_days         INTEGER NOT NULL DEFAULT 365,
  auto_action_ban_evasion   INTEGER NOT NULL DEFAULT 0,
  raid_mode_enabled         INTEGER NOT NULL DEFAULT 0,
  updated_at                INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alt_identities (
  guild_id            TEXT NOT NULL,
  user_id             TEXT NOT NULL,
  ip_hash             TEXT,
  cookie_hash         TEXT,
  fp_hash             TEXT,
  optional_phone_hash TEXT,
  asn_flag            TEXT NOT NULL DEFAULT 'unknown',
  risk_score          INTEGER NOT NULL DEFAULT 0,
  confidence_tier     TEXT NOT NULL DEFAULT 'clean',
  group_tag           TEXT NOT NULL,
  status              TEXT NOT NULL DEFAULT 'unverified',
  account_created_at  INTEGER NOT NULL,
  invite_code         TEXT,
  verified_at         INTEGER,
  last_checked_at     INTEGER NOT NULL,
  PRIMARY KEY (guild_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_alt_ip     ON alt_identities (guild_id, ip_hash);
CREATE INDEX IF NOT EXISTS idx_alt_cookie ON alt_identities (guild_id, cookie_hash);
CREATE INDEX IF NOT EXISTS idx_alt_fp     ON alt_identities (guild_id, fp_hash);
CREATE INDEX IF NOT EXISTS idx_alt_phone  ON alt_identities (guild_id, optional_phone_hash);
CREATE INDEX IF NOT EXISTS idx_alt_group  ON alt_identities (guild_id, group_tag);

CREATE TABLE IF NOT EXISTS alt_signal_events (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  guild_id        TEXT NOT NULL,
  user_id         TEXT NOT NULL,
  group_tag       TEXT NOT NULL,
  matched_signals TEXT NOT NULL,
  risk_score      INTEGER NOT NULL,
  created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alt_whitelist_pairs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  guild_id    TEXT NOT NULL,
  user_id_a   TEXT NOT NULL,
  user_id_b   TEXT NOT NULL,
  approved_by TEXT NOT NULL,
  reason      TEXT,
  created_at  INTEGER NOT NULL,
  UNIQUE (guild_id, user_id_a, user_id_b)
);

CREATE TABLE IF NOT EXISTS alt_mod_actions (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  guild_id     TEXT NOT NULL,
  group_tag    TEXT NOT NULL,
  target_id    TEXT NOT NULL,
  moderator_id TEXT NOT NULL,
  action       TEXT NOT NULL,
  duration_sec INTEGER,
  reason       TEXT,
  created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alt_verify_nonces (
  nonce      TEXT PRIMARY KEY,
  guild_id   TEXT NOT NULL,
  user_id    TEXT,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alt_ip_cache (
  ip_hash    TEXT PRIMARY KEY,
  asn_flag   TEXT NOT NULL,
  checked_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

-- Support tables -----------------------------------------------------------

-- One persistent alert panel per cluster so updates edit the same message.
CREATE TABLE IF NOT EXISTS alt_alert_panels (
  guild_id     TEXT NOT NULL,
  group_tag    TEXT NOT NULL,
  channel_id   TEXT NOT NULL,
  message_id   TEXT NOT NULL,
  page         INTEGER NOT NULL DEFAULT 0,
  last_action  TEXT,
  confidence_tier TEXT NOT NULL DEFAULT 'shared_ip',
  risk_score   INTEGER NOT NULL DEFAULT 0,
  signals      TEXT NOT NULL DEFAULT '[]',
  updated_at   INTEGER NOT NULL,
  PRIMARY KEY (guild_id, group_tag)
);

-- Per-moderator target selection for the panel's action buttons. Expires quickly.
CREATE TABLE IF NOT EXISTS alt_action_selections (
  guild_id     TEXT NOT NULL,
  group_tag    TEXT NOT NULL,
  moderator_id TEXT NOT NULL,
  target_ids   TEXT NOT NULL,
  expires_at   INTEGER NOT NULL,
  PRIMARY KEY (guild_id, group_tag, moderator_id)
);

-- History of every device hash seen for an account, not just the latest one.
CREATE TABLE IF NOT EXISTS alt_identity_signals (
  guild_id      TEXT NOT NULL,
  user_id       TEXT NOT NULL,
  kind          TEXT NOT NULL,
  hash          TEXT NOT NULL,
  first_seen_at INTEGER NOT NULL,
  last_seen_at  INTEGER NOT NULL,
  PRIMARY KEY (guild_id, user_id, kind, hash)
);
CREATE INDEX IF NOT EXISTS idx_alt_signal_lookup ON alt_identity_signals (guild_id, kind, hash);

CREATE TABLE IF NOT EXISTS alt_rate_limits (
  bucket     TEXT PRIMARY KEY,
  count      INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alt_api_usage (
  day      TEXT NOT NULL,
  provider TEXT NOT NULL,
  calls    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, provider)
);

-- Short-retention normalized names of banned accounts for fuzzy similarity checks.
CREATE TABLE IF NOT EXISTS alt_banned_names (
  guild_id  TEXT NOT NULL,
  user_id   TEXT NOT NULL,
  name_norm TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (guild_id, user_id)
);

CREATE TABLE IF NOT EXISTS alt_joins (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  guild_id  TEXT NOT NULL,
  user_id   TEXT NOT NULL,
  joined_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alt_joins_guild_time ON alt_joins (guild_id, joined_at);

CREATE TABLE IF NOT EXISTS alt_timed_actions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  guild_id   TEXT NOT NULL,
  user_id    TEXT NOT NULL,
  action     TEXT NOT NULL,
  role_id    TEXT,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alt_timed_expiry ON alt_timed_actions (expires_at);
CREATE INDEX IF NOT EXISTS idx_alt_timed_user ON alt_timed_actions (guild_id, user_id);

CREATE TABLE IF NOT EXISTS alt_guild_assets (
  guild_id   TEXT NOT NULL,
  kind       TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (guild_id, kind)
);

-- Retry queue for Discord role updates that failed after the verification commit.
CREATE TABLE IF NOT EXISTS alt_sync_jobs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  guild_id   TEXT NOT NULL,
  user_id    TEXT NOT NULL,
  actions    TEXT NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alt_sync_jobs_created ON alt_sync_jobs (created_at);
