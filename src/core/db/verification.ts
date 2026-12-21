import type { AsnFlag, DbClient } from '../types.js';
import { asNumber, asString, getRow } from './util.js';

// --- OAuth state nonces ----------------------------------------------------

export async function createNonce(
  db: DbClient,
  nonce: string,
  guildId: string,
  expiresAt: number,
): Promise<void> {
  await db.execute({
    sql: 'INSERT INTO alt_verify_nonces (nonce, guild_id, user_id, expires_at) VALUES (?, ?, NULL, ?)',
    args: [nonce, guildId, expiresAt],
  });
}

/** Atomically consumes a nonce. Expired, replayed and unknown values return null. */
export async function consumeNonce(
  db: DbClient,
  nonce: string,
  now: number,
): Promise<{ guildId: string } | null> {
  const result = await db.execute({
    sql: 'DELETE FROM alt_verify_nonces WHERE nonce = ? AND expires_at > ? RETURNING guild_id',
    args: [nonce, now],
  });
  const row = result.rows[0];
  return row ? { guildId: asString(row.guild_id) ?? '' } : null;
}

// --- Submission rate limits ------------------------------------------------

/**
 * Atomic fixed-window counter. Returns true only while count <= limit.
 * Exceeding attempts still increment, which keeps hammering locked out.
 */
export async function consumeRateLimit(
  db: DbClient,
  bucket: string,
  limit: number,
  windowMs: number,
  now: number,
): Promise<boolean> {
  const expiresAt = now + windowMs;
  const result = await db.execute({
    sql: `INSERT INTO alt_rate_limits (bucket, count, expires_at) VALUES (?, 1, ?)
          ON CONFLICT(bucket) DO UPDATE SET
            count = CASE WHEN alt_rate_limits.expires_at <= ? THEN 1 ELSE alt_rate_limits.count + 1 END,
            expires_at = CASE WHEN alt_rate_limits.expires_at <= ? THEN ? ELSE alt_rate_limits.expires_at END
          RETURNING count`,
    args: [bucket, expiresAt, now, now, expiresAt],
  });
  return asNumber(result.rows[0]?.count) <= limit;
}

// --- proxycheck cache and daily usage counter ------------------------------

export async function getIpCache(
  db: DbClient,
  ipHash: string,
  now: number,
): Promise<AsnFlag | null> {
  const row = await getRow(
    db,
    'SELECT asn_flag, expires_at FROM alt_ip_cache WHERE ip_hash = ? AND expires_at > ?',
    [ipHash, now],
  );
  if (!row) return null;
  const flag = asString(row.asn_flag);
  return flag === 'clean' || flag === 'vpn' || flag === 'proxy' || flag === 'tor' ? flag : 'unknown';
}

export async function setIpCache(
  db: DbClient,
  ipHash: string,
  asnFlag: AsnFlag,
  now: number,
  ttlMs: number,
): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_ip_cache (ip_hash, asn_flag, checked_at, expires_at) VALUES (?, ?, ?, ?)
          ON CONFLICT(ip_hash) DO UPDATE SET
            asn_flag = excluded.asn_flag, checked_at = excluded.checked_at, expires_at = excluded.expires_at`,
    args: [ipHash, asnFlag, now, now + ttlMs],
  });
}

export function usageDay(now: number): string {
  return new Date(now).toISOString().slice(0, 10);
}

export async function getDailyUsage(
  db: DbClient,
  provider: string,
  now: number,
): Promise<number> {
  const row = await getRow(db, 'SELECT calls FROM alt_api_usage WHERE day = ? AND provider = ?', [
    usageDay(now),
    provider,
  ]);
  return asNumber(row?.calls);
}

export async function incrementDailyUsage(
  db: DbClient,
  provider: string,
  now: number,
): Promise<number> {
  const result = await db.execute({
    sql: `INSERT INTO alt_api_usage (day, provider, calls) VALUES (?, ?, 1)
          ON CONFLICT(day, provider) DO UPDATE SET calls = alt_api_usage.calls + 1
          RETURNING calls`,
    args: [usageDay(now), provider],
  });
  return asNumber(result.rows[0]?.calls);
}
