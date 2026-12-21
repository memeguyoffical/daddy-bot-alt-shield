import { randomGroupTag } from '../crypto.js';
import type {
  AltIdentity,
  AsnFlag,
  ConfidenceTier,
  DbClient,
  IdentityStatus,
  ScoreMatch,
  SignalHashes,
  SqlStatement,
} from '../types.js';
import { asNumber, asNullableNumber, asString, executeAll, getRow, placeholders } from './util.js';

export function rowToIdentity(row: Record<string, unknown>): AltIdentity {
  return {
    guild_id: asString(row.guild_id) ?? '',
    user_id: asString(row.user_id) ?? '',
    ip_hash: asString(row.ip_hash),
    cookie_hash: asString(row.cookie_hash),
    fp_hash: asString(row.fp_hash),
    optional_phone_hash: asString(row.optional_phone_hash),
    asn_flag: (asString(row.asn_flag) ?? 'unknown') as AsnFlag,
    risk_score: asNumber(row.risk_score),
    confidence_tier: (asString(row.confidence_tier) ?? 'clean') as ConfidenceTier,
    group_tag: asString(row.group_tag) ?? '',
    status: (asString(row.status) ?? 'unverified') as IdentityStatus,
    account_created_at: asNumber(row.account_created_at),
    invite_code: asString(row.invite_code),
    verified_at: asNullableNumber(row.verified_at),
    last_checked_at: asNumber(row.last_checked_at),
  };
}

export async function getIdentity(
  db: DbClient,
  guildId: string,
  userId: string,
): Promise<AltIdentity | null> {
  const row = await getRow(db, 'SELECT * FROM alt_identities WHERE guild_id = ? AND user_id = ?', [
    guildId,
    userId,
  ]);
  return row ? rowToIdentity(row) : null;
}

export async function getClusterIdentities(
  db: DbClient,
  guildId: string,
  groupTag: string,
  limit = 200,
): Promise<AltIdentity[]> {
  const result = await db.execute({
    sql: `SELECT * FROM alt_identities WHERE guild_id = ? AND group_tag = ?
          ORDER BY rowid ASC LIMIT ?`,
    args: [guildId, groupTag, limit],
  });
  return result.rows.map(rowToIdentity);
}

/** Passive join: creates a pending row or resets a returning member to unverified. */
export async function upsertPendingJoin(
  db: DbClient,
  input: {
    guildId: string;
    userId: string;
    inviteCode: string | null;
    accountCreatedAt: number;
    now: number;
    groupTag?: string;
  },
): Promise<AltIdentity> {
  const groupTag = input.groupTag ?? randomGroupTag();
  const existing = await getIdentity(db, input.guildId, input.userId);
  if (!existing) {
    await db.execute({
      sql: `INSERT INTO alt_identities (
              guild_id, user_id, asn_flag, risk_score, confidence_tier, group_tag, status,
              account_created_at, invite_code, verified_at, last_checked_at
            ) VALUES (?, ?, 'unknown', 0, 'clean', ?, 'unverified', ?, ?, NULL, ?)`,
      args: [
        input.guildId,
        input.userId,
        groupTag,
        input.accountCreatedAt,
        input.inviteCode,
        input.now,
      ],
    });
  } else {
    await db.execute({
      sql: `UPDATE alt_identities SET
              status = 'unverified', verified_at = NULL, risk_score = 0,
              confidence_tier = 'clean', invite_code = COALESCE(?, invite_code),
              account_created_at = ?, last_checked_at = ?
            WHERE guild_id = ? AND user_id = ?`,
      args: [
        input.inviteCode,
        input.accountCreatedAt,
        input.now,
        input.guildId,
        input.userId,
      ],
    });
  }
  return (await getIdentity(db, input.guildId, input.userId))!;
}

export async function setIdentityStatus(
  db: DbClient,
  input: {
    guildId: string;
    userId: string;
    status: IdentityStatus;
    now: number;
    verifiedAt?: number | null;
  },
): Promise<void> {
  const verifiedClause = input.verifiedAt === undefined ? '' : ', verified_at = ?';
  const args: Array<string | number | null> = [input.status, input.now];
  if (input.verifiedAt !== undefined) args.push(input.verifiedAt);
  args.push(input.guildId, input.userId);
  await db.execute({
    sql: `UPDATE alt_identities SET status = ?, last_checked_at = ?${verifiedClause}
          WHERE guild_id = ? AND user_id = ?`,
    args,
  });
}

export async function markIdentityLeft(
  db: DbClient,
  guildId: string,
  userId: string,
  now: number,
): Promise<AltIdentity | null> {
  const existing = await getIdentity(db, guildId, userId);
  if (!existing) return null;
  if (existing.status !== 'banned') {
    await setIdentityStatus(db, { guildId, userId, status: 'left', now });
  }
  return getIdentity(db, guildId, userId);
}

export async function markIdentityBanned(
  db: DbClient,
  input: {
    guildId: string;
    userId: string;
    now: number;
    accountCreatedAt?: number;
    groupTag?: string;
  },
): Promise<AltIdentity> {
  const existing = await getIdentity(db, input.guildId, input.userId);
  if (existing) {
    await db.execute({
      sql: `UPDATE alt_identities SET status = 'banned', verified_at = NULL, last_checked_at = ?
            WHERE guild_id = ? AND user_id = ?`,
      args: [input.now, input.guildId, input.userId],
    });
  } else {
    await db.execute({
      sql: `INSERT INTO alt_identities (
              guild_id, user_id, asn_flag, risk_score, confidence_tier, group_tag, status,
              account_created_at, invite_code, verified_at, last_checked_at
            ) VALUES (?, ?, 'unknown', 0, 'ban_evasion', ?, 'banned', ?, NULL, NULL, ?)`,
      args: [
        input.guildId,
        input.userId,
        input.groupTag ?? randomGroupTag(),
        input.accountCreatedAt ?? 0,
        input.now,
      ],
    });
  }
  return (await getIdentity(db, input.guildId, input.userId))!;
}

export async function markIdentityUnbanned(
  db: DbClient,
  guildId: string,
  userId: string,
  now: number,
): Promise<void> {
  await db.execute({
    sql: `UPDATE alt_identities SET status = 'left', last_checked_at = ?
          WHERE guild_id = ? AND user_id = ? AND status = 'banned'`,
    args: [now, guildId, userId],
  });
}

export interface SaveVerificationInput {
  guildId: string;
  userId: string;
  hashes: SignalHashes;
  asnFlag: AsnFlag;
  riskScore: number;
  tier: ConfidenceTier;
  groupTag: string;
  status: IdentityStatus;
  accountCreatedAt: number;
  inviteCode: string | null;
  verifiedAt: number | null;
  now: number;
}

/** Writes the latest identity row and appends every seen hash to history, in one batch. */
export async function saveVerificationIdentity(
  db: DbClient,
  input: SaveVerificationInput,
): Promise<void> {
  const statements: SqlStatement[] = [
    {
      sql: `INSERT INTO alt_identities (
              guild_id, user_id, ip_hash, cookie_hash, fp_hash, optional_phone_hash,
              asn_flag, risk_score, confidence_tier, group_tag, status,
              account_created_at, invite_code, verified_at, last_checked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(guild_id, user_id) DO UPDATE SET
              ip_hash = COALESCE(excluded.ip_hash, alt_identities.ip_hash),
              cookie_hash = COALESCE(excluded.cookie_hash, alt_identities.cookie_hash),
              fp_hash = COALESCE(excluded.fp_hash, alt_identities.fp_hash),
              optional_phone_hash = COALESCE(excluded.optional_phone_hash, alt_identities.optional_phone_hash),
              asn_flag = excluded.asn_flag,
              risk_score = excluded.risk_score,
              confidence_tier = excluded.confidence_tier,
              group_tag = excluded.group_tag,
              status = excluded.status,
              account_created_at = excluded.account_created_at,
              invite_code = COALESCE(excluded.invite_code, alt_identities.invite_code),
              verified_at = excluded.verified_at,
              last_checked_at = excluded.last_checked_at`,
      args: [
        input.guildId,
        input.userId,
        input.hashes.ip,
        input.hashes.cookie,
        input.hashes.fp,
        input.hashes.phone,
        input.asnFlag,
        input.riskScore,
        input.tier,
        input.groupTag,
        input.status,
        input.accountCreatedAt,
        input.inviteCode,
        input.verifiedAt,
        input.now,
      ],
    },
  ];

  const entries: Array<[string, string | null]> = [
    ['ip', input.hashes.ip],
    ['cookie', input.hashes.cookie],
    ['fp', input.hashes.fp],
    ['phone', input.hashes.phone],
  ];
  for (const [kind, hash] of entries) {
    if (!hash) continue;
    statements.push({
      sql: `INSERT INTO alt_identity_signals (guild_id, user_id, kind, hash, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(guild_id, user_id, kind, hash) DO UPDATE SET last_seen_at = excluded.last_seen_at`,
      args: [input.guildId, input.userId, kind, hash, input.now, input.now],
    });
  }
  await executeAll(db, statements);
}

interface SignalLookup {
  byKey: Set<string>;
  usersByKind: Map<string, Set<string>>;
}

async function loadSignalMatches(
  db: DbClient,
  guildId: string,
  hashes: Partial<Record<'cookie' | 'fp' | 'phone' | 'ip', string | null>>,
): Promise<SignalLookup> {
  const clauses: string[] = [];
  const args: Array<string | number | null> = [guildId];
  const kinds: Array<{ kind: string; hash: string }> = [];
  for (const kind of ['cookie', 'fp', 'phone', 'ip'] as const) {
    const hash = hashes[kind];
    if (!hash) continue;
    clauses.push('(kind = ? AND hash = ?)');
    args.push(kind, hash);
    kinds.push({ kind, hash });
  }
  const byKey = new Set<string>();
  const usersByKind = new Map<string, Set<string>>();
  if (clauses.length === 0) return { byKey, usersByKind };
  const result = await db.execute({
    sql: `SELECT user_id, kind, hash FROM alt_identity_signals
          WHERE guild_id = ? AND (${clauses.join(' OR ')})`,
    args,
  });
  for (const row of result.rows) {
    const userId = asString(row.user_id)!;
    const kind = asString(row.kind)!;
    const hash = asString(row.hash)!;
    byKey.add(`${userId}:${kind}:${hash}`);
    if (!usersByKind.has(kind)) usersByKind.set(kind, new Set());
    usersByKind.get(kind)!.add(userId);
  }
  return { byKey, usersByKind };
}

function identityColumnFlags(
  identity: AltIdentity,
  hashes: SignalHashes,
  signals: SignalLookup,
): { cookie: boolean; fp: boolean; phone: boolean; ip: boolean } {
  const signalHas = (kind: string, hash: string | null) =>
    Boolean(hash && signals.byKey.has(`${identity.user_id}:${kind}:${hash}`));
  return {
    cookie: Boolean(hashes.cookie && (identity.cookie_hash === hashes.cookie || signalHas('cookie', hashes.cookie))),
    fp: Boolean(hashes.fp && (identity.fp_hash === hashes.fp || signalHas('fp', hashes.fp))),
    phone: Boolean(
      hashes.phone &&
        (identity.optional_phone_hash === hashes.phone || signalHas('phone', hashes.phone)),
    ),
    ip: Boolean(hashes.ip && (identity.ip_hash === hashes.ip || signalHas('ip', hashes.ip))),
  };
}

/**
 * Finds device/history matches and a bounded set of IP-only matches. Strong
 * matches are queried separately so a busy shared IP can never crowd out a
 * banned-device match.
 */
export async function findMatches(
  db: DbClient,
  guildId: string,
  candidateUserId: string,
  hashes: SignalHashes,
): Promise<ScoreMatch[]> {
  const strongHashes = { cookie: hashes.cookie, fp: hashes.fp, phone: hashes.phone };
  const strongSignals = await loadSignalMatches(db, guildId, strongHashes);

  const clauses: string[] = [];
  const args: Array<string | number | null> = [guildId, candidateUserId];
  if (hashes.cookie) {
    clauses.push('cookie_hash = ?');
    args.push(hashes.cookie);
  }
  if (hashes.fp) {
    clauses.push('fp_hash = ?');
    args.push(hashes.fp);
  }
  if (hashes.phone) {
    clauses.push('optional_phone_hash = ?');
    args.push(hashes.phone);
  }
  const signalUsers = new Set<string>();
  for (const set of strongSignals.usersByKind.values()) for (const id of set) signalUsers.add(id);

  const matches: ScoreMatch[] = [];
  const strongUserIds = new Set<string>();
  if (clauses.length > 0 || signalUsers.size > 0) {
    const queryArgs = [...args];
    if (signalUsers.size > 0) {
      clauses.push(`user_id IN (${placeholders(signalUsers.size)})`);
      queryArgs.push(...signalUsers);
    }
    queryArgs.push(200);
    const result = await db.execute({
      sql: `SELECT * FROM alt_identities
            WHERE guild_id = ? AND user_id <> ? AND (${clauses.join(' OR ')})
            ORDER BY CASE WHEN status = 'banned' THEN 0 ELSE 1 END, rowid DESC
            LIMIT ?`,
      args: queryArgs,
    });
    for (const row of result.rows) {
      const identity = rowToIdentity(row);
      strongUserIds.add(identity.user_id);
      const flags = identityColumnFlags(identity, hashes, strongSignals);
      matches.push({
        identity,
        match: { cookie: flags.cookie, fp: flags.fp, phone: flags.phone, ip: flags.ip },
      });
    }
  }

  if (!hashes.ip) return matches;

  // IP-only section: bounded, and excludes anyone already classified as a strong match.
  const ipSignals = await loadSignalMatches(db, guildId, { ip: hashes.ip });
  const ipClauses = ['ip_hash = ?'];
  const ipArgs: Array<string | number | null> = [guildId, candidateUserId, hashes.ip];
  const ipUsers = ipSignals.usersByKind.get('ip') ?? new Set<string>();
  if (ipUsers.size > 0) {
    ipClauses.push(`user_id IN (${placeholders(ipUsers.size)})`);
    ipArgs.push(...ipUsers);
  }
  ipArgs.push(50);
  const ipResult = await db.execute({
    sql: `SELECT * FROM alt_identities
          WHERE guild_id = ? AND user_id <> ? AND (${ipClauses.join(' OR ')})
          ORDER BY CASE WHEN status = 'banned' THEN 0 ELSE 1 END, rowid DESC
          LIMIT ?`,
    args: ipArgs,
  });
  for (const row of ipResult.rows) {
    const identity = rowToIdentity(row);
    if (strongUserIds.has(identity.user_id) || identity.user_id === candidateUserId) continue;
    const flags = identityColumnFlags(identity, hashes, ipSignals);
    matches.push({
      identity,
      match: { cookie: false, fp: false, phone: false, ip: flags.ip },
    });
  }
  return matches;
}

export async function findEarliestClusterTag(
  db: DbClient,
  guildId: string,
  tags: string[],
): Promise<string | null> {
  const unique = [...new Set(tags)].filter(Boolean);
  if (unique.length === 0) return null;
  const row = await getRow(
    db,
    `SELECT group_tag FROM alt_identities
     WHERE guild_id = ? AND group_tag IN (${placeholders(unique.length)})
     ORDER BY rowid ASC LIMIT 1`,
    [guildId, ...unique],
  );
  return row ? asString(row.group_tag) : null;
}

/** Reassigns all identities in the merged tags and returns the replaced tag names. */
export async function reassignClusters(
  db: DbClient,
  guildId: string,
  targetTag: string,
  otherTags: string[],
): Promise<string[]> {
  const tags = [...new Set(otherTags)].filter((tag) => tag && tag !== targetTag);
  if (tags.length === 0) return [];
  const args: Array<string | number | null> = [targetTag, guildId, ...tags];
  await db.execute({
    sql: `UPDATE alt_identities SET group_tag = ?
          WHERE guild_id = ? AND group_tag IN (${placeholders(tags.length)})`,
    args,
  });
  return tags;
}

export async function listClusterTagsForUser(
  db: DbClient,
  guildId: string,
  userId: string,
): Promise<{ groupTag: string | null; status: IdentityStatus | null }> {
  const identity = await getIdentity(db, guildId, userId);
  return { groupTag: identity?.group_tag ?? null, status: identity?.status ?? null };
}

export async function findBannedInviteCodeMatch(
  db: DbClient,
  guildId: string,
  inviteCode: string | null,
  bannedSince: number,
): Promise<boolean> {
  if (!inviteCode) return false;
  const row = await getRow(
    db,
    `SELECT 1 AS hit FROM alt_identities
     WHERE guild_id = ? AND status = 'banned' AND invite_code = ? AND last_checked_at >= ? LIMIT 1`,
    [guildId, inviteCode, bannedSince],
  );
  return Boolean(row);
}

export async function getRecentBannedNames(
  db: DbClient,
  guildId: string,
  now: number,
): Promise<string[]> {
  const result = await db.execute({
    sql: 'SELECT name_norm FROM alt_banned_names WHERE guild_id = ? AND expires_at > ?',
    args: [guildId, now],
  });
  return result.rows.map((row) => asString(row.name_norm)).filter((v): v is string => Boolean(v));
}

export async function setBannedName(
  db: DbClient,
  guildId: string,
  userId: string,
  nameNorm: string,
  expiresAt: number,
): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_banned_names (guild_id, user_id, name_norm, expires_at)
          VALUES (?, ?, ?, ?)
          ON CONFLICT(guild_id, user_id) DO UPDATE SET name_norm = excluded.name_norm, expires_at = excluded.expires_at`,
    args: [guildId, userId, nameNorm, expiresAt],
  });
}

export async function recordJoin(
  db: DbClient,
  guildId: string,
  userId: string,
  now: number,
): Promise<number> {
  await db.execute({
    sql: 'INSERT INTO alt_joins (guild_id, user_id, joined_at) VALUES (?, ?, ?)',
    args: [guildId, userId, now],
  });
  return countRecentJoins(db, guildId, now - 30_000, now);
}

export async function countRecentJoins(
  db: DbClient,
  guildId: string,
  since: number,
  until: number,
): Promise<number> {
  const row = await getRow(
    db,
    'SELECT COUNT(*) AS c FROM alt_joins WHERE guild_id = ? AND joined_at >= ? AND joined_at <= ?',
    [guildId, since, until],
  );
  return asNumber(row?.c);
}
