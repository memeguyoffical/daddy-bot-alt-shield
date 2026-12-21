import { DEFAULT_CONFIG_VALUES, type DbClient, type GuildConfig, type VpnPolicy } from '../types.js';
import { asNumber, asString, getRow } from './util.js';

export function rowToGuildConfig(row: Record<string, unknown>): GuildConfig {
  const vpn = asString(row.vpn_policy);
  return {
    guild_id: asString(row.guild_id) ?? '',
    verified_role_id: asString(row.verified_role_id),
    unverified_role_id: asString(row.unverified_role_id),
    quarantine_role_id: asString(row.quarantine_role_id),
    muted_role_id: asString(row.muted_role_id),
    verify_channel_id: asString(row.verify_channel_id),
    staff_alert_channel_id: asString(row.staff_alert_channel_id),
    mod_log_channel_id: asString(row.mod_log_channel_id),
    alt_mod_role_id: asString(row.alt_mod_role_id),
    vpn_policy: vpn === 'allow' || vpn === 'block_verify' || vpn === 'review' ? vpn : 'review',
    min_account_age_hours: asNumber(row.min_account_age_hours, 24),
    trust_bypass_days: asNumber(row.trust_bypass_days, 365),
    auto_action_ban_evasion: asNumber(row.auto_action_ban_evasion) === 1,
    raid_mode_enabled: asNumber(row.raid_mode_enabled) === 1,
    updated_at: asNumber(row.updated_at),
  };
}

export async function getGuildConfig(db: DbClient, guildId: string): Promise<GuildConfig | null> {
  const row = await getRow(db, 'SELECT * FROM alt_guild_config WHERE guild_id = ?', [guildId]);
  return row ? rowToGuildConfig(row) : null;
}

/** Creates a config with safe defaults if none exists, preserving existing settings. */
export async function ensureGuildConfig(
  db: DbClient,
  guildId: string,
  now: number,
): Promise<GuildConfig> {
  const existing = await getGuildConfig(db, guildId);
  if (existing) return existing;
  const config: GuildConfig = {
    guild_id: guildId,
    verified_role_id: null,
    unverified_role_id: null,
    quarantine_role_id: null,
    muted_role_id: null,
    verify_channel_id: null,
    staff_alert_channel_id: null,
    mod_log_channel_id: null,
    alt_mod_role_id: null,
    ...DEFAULT_CONFIG_VALUES,
    updated_at: now,
  };
  await saveGuildConfig(db, config);
  return config;
}

export async function saveGuildConfig(db: DbClient, config: GuildConfig): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_guild_config (
            guild_id, verified_role_id, unverified_role_id, quarantine_role_id, muted_role_id,
            verify_channel_id, staff_alert_channel_id, mod_log_channel_id, alt_mod_role_id,
            vpn_policy, min_account_age_hours, trust_bypass_days, auto_action_ban_evasion,
            raid_mode_enabled, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(guild_id) DO UPDATE SET
            verified_role_id = excluded.verified_role_id,
            unverified_role_id = excluded.unverified_role_id,
            quarantine_role_id = excluded.quarantine_role_id,
            muted_role_id = excluded.muted_role_id,
            verify_channel_id = excluded.verify_channel_id,
            staff_alert_channel_id = excluded.staff_alert_channel_id,
            mod_log_channel_id = excluded.mod_log_channel_id,
            alt_mod_role_id = excluded.alt_mod_role_id,
            vpn_policy = excluded.vpn_policy,
            min_account_age_hours = excluded.min_account_age_hours,
            trust_bypass_days = excluded.trust_bypass_days,
            auto_action_ban_evasion = excluded.auto_action_ban_evasion,
            raid_mode_enabled = excluded.raid_mode_enabled,
            updated_at = excluded.updated_at`,
    args: [
      config.guild_id,
      config.verified_role_id,
      config.unverified_role_id,
      config.quarantine_role_id,
      config.muted_role_id,
      config.verify_channel_id,
      config.staff_alert_channel_id,
      config.mod_log_channel_id,
      config.alt_mod_role_id,
      config.vpn_policy,
      config.min_account_age_hours,
      config.trust_bypass_days,
      config.auto_action_ban_evasion ? 1 : 0,
      config.raid_mode_enabled ? 1 : 0,
      config.updated_at,
    ],
  });
}

export function isVpnPolicy(value: string): value is VpnPolicy {
  return value === 'review' || value === 'block_verify' || value === 'allow';
}
