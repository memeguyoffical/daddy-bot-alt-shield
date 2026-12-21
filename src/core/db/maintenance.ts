import type { DbClient } from '../types.js';
import { asNumber, asString, executeAll, getRow } from './util.js';

export interface GuildStats {
  totalIdentities: number;
  verifiedUsers: number;
  flaggedClusters: number;
  quarantinedUsers: number;
  proxycheckCallsToday: number;
}

export async function getGuildStats(db: DbClient, guildId: string): Promise<GuildStats> {
  const [total, verified, flagged, quarantined] = await Promise.all([
    getRow(db, 'SELECT COUNT(*) AS c FROM alt_identities WHERE guild_id = ?', [guildId]),
    getRow(
      db,
      `SELECT COUNT(*) AS c FROM alt_identities WHERE guild_id = ? AND status IN ('verified', 'whitelisted')`,
      [guildId],
    ),
    getRow(
      db,
      `SELECT COUNT(DISTINCT group_tag) AS c FROM alt_identities
       WHERE guild_id = ? AND confidence_tier IN ('likely_alt', 'ban_evasion')`,
      [guildId],
    ),
    getRow(
      db,
      `SELECT COUNT(*) AS c FROM alt_identities WHERE guild_id = ? AND status = 'quarantined'`,
      [guildId],
    ),
  ]);
  return {
    totalIdentities: asNumber(total?.c),
    verifiedUsers: asNumber(verified?.c),
    flaggedClusters: asNumber(flagged?.c),
    quarantinedUsers: asNumber(quarantined?.c),
    proxycheckCallsToday: 0,
  };
}

export async function findClustersForUser(
  db: DbClient,
  guildId: string,
  userId: string,
): Promise<string[]> {
  const row = await getRow(db, 'SELECT group_tag FROM alt_identities WHERE guild_id = ? AND user_id = ?', [
    guildId,
    userId,
  ]);
  const tag = asString(row?.group_tag);
  return tag ? [tag] : [];
}

/** Admin privacy purge. Removes stored identifiers, hashes, events and joins. */
export async function purgeUserData(
  db: DbClient,
  guildId: string,
  userId: string,
): Promise<{ deletedIdentity: boolean; groupTags: string[] }> {
  const identity = await getRow(
    db,
    'SELECT group_tag FROM alt_identities WHERE guild_id = ? AND user_id = ?',
    [guildId, userId],
  );
  const groupTags = identity ? [asString(identity.group_tag) ?? ''] : [];
  await executeAll(db, [
    { sql: 'DELETE FROM alt_identities WHERE guild_id = ? AND user_id = ?', args: [guildId, userId] },
    { sql: 'DELETE FROM alt_identity_signals WHERE guild_id = ? AND user_id = ?', args: [guildId, userId] },
    { sql: 'DELETE FROM alt_signal_events WHERE guild_id = ? AND user_id = ?', args: [guildId, userId] },
    {
      sql: 'DELETE FROM alt_whitelist_pairs WHERE guild_id = ? AND (user_id_a = ? OR user_id_b = ?)',
      args: [guildId, userId, userId],
    },
    { sql: 'DELETE FROM alt_banned_names WHERE guild_id = ? AND user_id = ?', args: [guildId, userId] },
    { sql: 'DELETE FROM alt_timed_actions WHERE guild_id = ? AND user_id = ?', args: [guildId, userId] },
    { sql: 'DELETE FROM alt_sync_jobs WHERE guild_id = ? AND user_id = ?', args: [guildId, userId] },
    { sql: 'DELETE FROM alt_joins WHERE guild_id = ? AND user_id = ?', args: [guildId, userId] },
  ]);
  return { deletedIdentity: Boolean(identity), groupTags };
}

/** Prunes expired short-lived data. Safe to call from cron or lazily. */
export async function cleanupExpired(db: DbClient, now: number): Promise<void> {
  await executeAll(db, [
    { sql: 'DELETE FROM alt_verify_nonces WHERE expires_at <= ?', args: [now] },
    { sql: 'DELETE FROM alt_ip_cache WHERE expires_at <= ?', args: [now] },
    { sql: 'DELETE FROM alt_rate_limits WHERE expires_at <= ?', args: [now] },
    { sql: 'DELETE FROM alt_action_selections WHERE expires_at <= ?', args: [now] },
    { sql: 'DELETE FROM alt_banned_names WHERE expires_at <= ?', args: [now] },
    { sql: 'DELETE FROM alt_joins WHERE joined_at < ?', args: [now - 3_600_000] },
    { sql: 'DELETE FROM alt_timed_actions WHERE expires_at <= ?', args: [now - 7 * 86_400_000] },
  ]);
}

/** Limits AI-style log lines from ever containing a raw identifier. */
export async function pingDatabase(db: DbClient): Promise<boolean> {
  try {
    const row = await getRow(db, 'SELECT 1 AS ok');
    return asNumber(row?.ok) === 1;
  } catch {
    return false;
  }
}
