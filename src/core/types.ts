export type AsnFlag = 'clean' | 'vpn' | 'proxy' | 'tor' | 'unknown';
export type ConfidenceTier = 'clean' | 'shared_ip' | 'likely_alt' | 'ban_evasion';
export type IdentityStatus =
  | 'unverified'
  | 'verified'
  | 'quarantined'
  | 'flagged_shared_ip'
  | 'whitelisted'
  | 'left'
  | 'banned';
export type VpnPolicy = 'review' | 'block_verify' | 'allow';

export interface GuildConfig {
  guild_id: string;
  verified_role_id: string | null;
  unverified_role_id: string | null;
  quarantine_role_id: string | null;
  muted_role_id: string | null;
  verify_channel_id: string | null;
  staff_alert_channel_id: string | null;
  mod_log_channel_id: string | null;
  alt_mod_role_id: string | null;
  vpn_policy: VpnPolicy;
  min_account_age_hours: number;
  trust_bypass_days: number;
  auto_action_ban_evasion: boolean;
  raid_mode_enabled: boolean;
  updated_at: number;
}

export interface AltIdentity {
  guild_id: string;
  user_id: string;
  ip_hash: string | null;
  cookie_hash: string | null;
  fp_hash: string | null;
  optional_phone_hash: string | null;
  asn_flag: AsnFlag;
  risk_score: number;
  confidence_tier: ConfidenceTier;
  group_tag: string;
  status: IdentityStatus;
  account_created_at: number;
  invite_code: string | null;
  verified_at: number | null;
  last_checked_at: number;
}

export interface SignalHashes {
  ip: string | null;
  cookie: string | null;
  fp: string | null;
  phone: string | null;
}

export interface ScoreMatch {
  identity: AltIdentity;
  match: {
    cookie: boolean;
    fp: boolean;
    phone: boolean;
    ip: boolean;
  };
}

export type SignalCode =
  | 'cookie_match'
  | 'fp_match'
  | 'phone_match'
  | 'ip_match'
  | 'banned_link'
  | 'vpn_flag'
  | 'new_account'
  | 'default_avatar'
  | 'join_burst'
  | 'banned_similar';

export interface PanelRow {
  guild_id: string;
  group_tag: string;
  channel_id: string;
  message_id: string;
  page: number;
  last_action: string | null;
  tier: ConfidenceTier;
  score: number;
  signals: SignalCode[];
  updated_at: number;
}

export interface WhitelistPair {
  id: number;
  guild_id: string;
  user_id_a: string;
  user_id_b: string;
  approved_by: string;
  reason: string | null;
  created_at: number;
}

export interface ModActionRecord {
  id: number;
  guild_id: string;
  group_tag: string;
  target_id: string;
  moderator_id: string;
  action: string;
  duration_sec: number | null;
  reason: string | null;
  created_at: number;
}

export interface TimedAction {
  id: number;
  guild_id: string;
  user_id: string;
  action: string;
  role_id: string | null;
  expires_at: number;
  created_at: number;
}

export interface SyncJob {
  id: number;
  guild_id: string;
  user_id: string;
  actions: string;
  attempts: number;
  created_at: number;
}

export interface SqlStatement {
  sql: string;
  args?: Array<string | number | null>;
}

export interface DbResultSet {
  rows: Array<Record<string, unknown>>;
  rowsAffected?: number;
}

/** Minimal interface shared by the Node and Workers libSQL clients. */
export interface DbClient {
  execute(stmt: string | SqlStatement): Promise<DbResultSet>;
  batch(stmts: Array<SqlStatement>, mode?: 'write' | 'read' | 'deferred'): Promise<unknown>;
}

export const DEFAULT_CONFIG_VALUES = {
  vpn_policy: 'review' as VpnPolicy,
  min_account_age_hours: 24,
  trust_bypass_days: 365,
  auto_action_ban_evasion: false,
  raid_mode_enabled: false,
};
