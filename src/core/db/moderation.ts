import type {
  DbClient,
  PanelRow,
  SignalCode,
  SyncJob,
  TimedAction,
  WhitelistPair,
} from '../types.js';
import { asNumber, asNullableNumber, asString, getRow } from './util.js';

export function canonicalPair(a: string, b: string): [string, string] {
  return a < b ? [a, b] : [b, a];
}

// --- Signal events ---------------------------------------------------------

export async function insertSignalEvent(
  db: DbClient,
  input: {
    guildId: string;
    userId: string;
    groupTag: string;
    signals: SignalCode[];
    riskScore: number;
    now: number;
  },
): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_signal_events (guild_id, user_id, group_tag, matched_signals, risk_score, created_at)
          VALUES (?, ?, ?, ?, ?, ?)`,
    args: [
      input.guildId,
      input.userId,
      input.groupTag,
      JSON.stringify(input.signals),
      input.riskScore,
      input.now,
    ],
  });
}

export async function getLatestSignalEvent(
  db: DbClient,
  guildId: string,
  groupTag: string,
): Promise<{ signals: SignalCode[]; riskScore: number } | null> {
  const row = await getRow(
    db,
    `SELECT matched_signals, risk_score FROM alt_signal_events
     WHERE guild_id = ? AND group_tag = ? ORDER BY id DESC LIMIT 1`,
    [guildId, groupTag],
  );
  if (!row) return null;
  let signals: SignalCode[] = [];
  try {
    const parsed = JSON.parse(asString(row.matched_signals) ?? '[]') as unknown;
    if (Array.isArray(parsed)) signals = parsed.filter((v): v is SignalCode => typeof v === 'string');
  } catch {
    signals = [];
  }
  return { signals, riskScore: asNumber(row.risk_score) };
}

// --- Alert panels ----------------------------------------------------------

export function rowToPanel(row: Record<string, unknown>): PanelRow {
  const tier = asString(row.confidence_tier);
  let signals: SignalCode[] = [];
  try {
    const parsed = JSON.parse(asString(row.signals) ?? '[]') as unknown;
    if (Array.isArray(parsed)) signals = parsed.filter((v): v is SignalCode => typeof v === 'string');
  } catch {
    signals = [];
  }
  return {
    guild_id: asString(row.guild_id) ?? '',
    group_tag: asString(row.group_tag) ?? '',
    channel_id: asString(row.channel_id) ?? '',
    message_id: asString(row.message_id) ?? '',
    page: asNumber(row.page),
    last_action: asString(row.last_action),
    tier:
      tier === 'clean' || tier === 'shared_ip' || tier === 'likely_alt' || tier === 'ban_evasion'
        ? tier
        : 'shared_ip',
    score: asNumber(row.risk_score),
    signals,
    updated_at: asNumber(row.updated_at),
  };
}

export async function getPanel(
  db: DbClient,
  guildId: string,
  groupTag: string,
): Promise<PanelRow | null> {
  const row = await getRow(db, 'SELECT * FROM alt_alert_panels WHERE guild_id = ? AND group_tag = ?', [
    guildId,
    groupTag,
  ]);
  return row ? rowToPanel(row) : null;
}

export async function listPanelsForGuild(db: DbClient, guildId: string): Promise<PanelRow[]> {
  const result = await db.execute({
    sql: 'SELECT * FROM alt_alert_panels WHERE guild_id = ?',
    args: [guildId],
  });
  return result.rows.map(rowToPanel);
}

export async function savePanel(db: DbClient, panel: PanelRow): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_alert_panels (
            guild_id, group_tag, channel_id, message_id, page, last_action,
            confidence_tier, risk_score, signals, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(guild_id, group_tag) DO UPDATE SET
            channel_id = excluded.channel_id, message_id = excluded.message_id,
            page = excluded.page, last_action = excluded.last_action,
            confidence_tier = excluded.confidence_tier, risk_score = excluded.risk_score,
            signals = excluded.signals, updated_at = excluded.updated_at`,
    args: [
      panel.guild_id,
      panel.group_tag,
      panel.channel_id,
      panel.message_id,
      panel.page,
      panel.last_action,
      panel.tier,
      panel.score,
      JSON.stringify(panel.signals),
      panel.updated_at,
    ],
  });
}

export async function updatePanelState(
  db: DbClient,
  guildId: string,
  groupTag: string,
  patch: { page?: number; lastAction?: string | null; now: number },
): Promise<void> {
  const current = await getPanel(db, guildId, groupTag);
  if (!current) return;
  if (patch.page !== undefined) current.page = patch.page;
  if (patch.lastAction !== undefined) current.last_action = patch.lastAction;
  current.updated_at = patch.now;
  await savePanel(db, current);
}

export async function deletePanel(db: DbClient, guildId: string, groupTag: string): Promise<void> {
  await db.execute({
    sql: 'DELETE FROM alt_alert_panels WHERE guild_id = ? AND group_tag = ?',
    args: [guildId, groupTag],
  });
}

// --- Whitelist -------------------------------------------------------------

export function rowToWhitelistPair(row: Record<string, unknown>): WhitelistPair {
  return {
    id: asNumber(row.id),
    guild_id: asString(row.guild_id) ?? '',
    user_id_a: asString(row.user_id_a) ?? '',
    user_id_b: asString(row.user_id_b) ?? '',
    approved_by: asString(row.approved_by) ?? '',
    reason: asString(row.reason),
    created_at: asNumber(row.created_at),
  };
}

export async function addWhitelistPair(
  db: DbClient,
  input: {
    guildId: string;
    userA: string;
    userB: string;
    approvedBy: string;
    reason: string | null;
    now: number;
  },
): Promise<void> {
  if (input.userA === input.userB) throw new Error('Cannot whitelist a user with themselves');
  const [a, b] = canonicalPair(input.userA, input.userB);
  await db.execute({
    sql: `INSERT OR IGNORE INTO alt_whitelist_pairs
            (guild_id, user_id_a, user_id_b, approved_by, reason, created_at)
          VALUES (?, ?, ?, ?, ?, ?)`,
    args: [input.guildId, a, b, input.approvedBy, input.reason, input.now],
  });
}

export async function removeWhitelistPairByUsers(
  db: DbClient,
  guildId: string,
  userA: string,
  userB: string,
): Promise<number> {
  const [a, b] = canonicalPair(userA, userB);
  const result = await db.execute({
    sql: 'DELETE FROM alt_whitelist_pairs WHERE guild_id = ? AND user_id_a = ? AND user_id_b = ?',
    args: [guildId, a, b],
  });
  return result.rowsAffected ?? 0;
}

export async function removeWhitelistPairById(
  db: DbClient,
  guildId: string,
  id: number,
): Promise<boolean> {
  const result = await db.execute({
    sql: 'DELETE FROM alt_whitelist_pairs WHERE guild_id = ? AND id = ?',
    args: [guildId, id],
  });
  return (result.rowsAffected ?? 0) > 0;
}

export async function listWhitelistPairs(
  db: DbClient,
  guildId: string,
): Promise<WhitelistPair[]> {
  const result = await db.execute({
    sql: 'SELECT * FROM alt_whitelist_pairs WHERE guild_id = ? ORDER BY id DESC LIMIT 200',
    args: [guildId],
  });
  return result.rows.map(rowToWhitelistPair);
}

export async function getWhitelistedOthers(
  db: DbClient,
  guildId: string,
  userId: string,
): Promise<string[]> {
  const result = await db.execute({
    sql: `SELECT user_id_b AS other FROM alt_whitelist_pairs WHERE guild_id = ? AND user_id_a = ?
          UNION
          SELECT user_id_a AS other FROM alt_whitelist_pairs WHERE guild_id = ? AND user_id_b = ?`,
    args: [guildId, userId, guildId, userId],
  });
  return result.rows.map((row) => asString(row.other)).filter((v): v is string => Boolean(v));
}

// --- Moderation audit ------------------------------------------------------

export async function insertModAction(
  db: DbClient,
  input: {
    guildId: string;
    groupTag: string;
    targetId: string;
    moderatorId: string;
    action: string;
    durationSec: number | null;
    reason: string | null;
    now: number;
  },
): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_mod_actions
            (guild_id, group_tag, target_id, moderator_id, action, duration_sec, reason, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    args: [
      input.guildId,
      input.groupTag,
      input.targetId,
      input.moderatorId,
      input.action,
      input.durationSec,
      input.reason,
      input.now,
    ],
  });
}

// --- Panel target selections ----------------------------------------------

export async function saveSelection(
  db: DbClient,
  input: {
    guildId: string;
    groupTag: string;
    moderatorId: string;
    targetIds: string[];
    expiresAt: number;
  },
): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_action_selections (guild_id, group_tag, moderator_id, target_ids, expires_at)
          VALUES (?, ?, ?, ?, ?)
          ON CONFLICT(guild_id, group_tag, moderator_id) DO UPDATE SET
            target_ids = excluded.target_ids, expires_at = excluded.expires_at`,
    args: [
      input.guildId,
      input.groupTag,
      input.moderatorId,
      JSON.stringify(input.targetIds),
      input.expiresAt,
    ],
  });
}

export async function deleteSelection(
  db: DbClient,
  guildId: string,
  groupTag: string,
  moderatorId: string,
): Promise<void> {
  await db.execute({
    sql: 'DELETE FROM alt_action_selections WHERE guild_id = ? AND group_tag = ? AND moderator_id = ?',
    args: [guildId, groupTag, moderatorId],
  });
}

export async function getSelection(
  db: DbClient,
  guildId: string,
  groupTag: string,
  moderatorId: string,
  now: number,
): Promise<string[] | null> {
  const row = await getRow(
    db,
    `SELECT target_ids, expires_at FROM alt_action_selections
     WHERE guild_id = ? AND group_tag = ? AND moderator_id = ?`,
    [guildId, groupTag, moderatorId],
  );
  if (!row || asNumber(row.expires_at) <= now) return null;
  try {
    const parsed = JSON.parse(asString(row.target_ids) ?? '[]') as unknown;
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : null;
  } catch {
    return null;
  }
}

// --- Timed mute actions ----------------------------------------------------

export function rowToTimedAction(row: Record<string, unknown>): TimedAction {
  return {
    id: asNumber(row.id),
    guild_id: asString(row.guild_id) ?? '',
    user_id: asString(row.user_id) ?? '',
    action: asString(row.action) ?? '',
    role_id: asString(row.role_id),
    expires_at: asNumber(row.expires_at),
    created_at: asNumber(row.created_at),
  };
}

export async function addTimedAction(
  db: DbClient,
  input: {
    guildId: string;
    userId: string;
    action: string;
    roleId: string | null;
    expiresAt: number;
    now: number;
  },
): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_timed_actions (guild_id, user_id, action, role_id, expires_at, created_at)
          VALUES (?, ?, ?, ?, ?, ?)`,
    args: [input.guildId, input.userId, input.action, input.roleId, input.expiresAt, input.now],
  });
}

export async function listDueTimedActions(
  db: DbClient,
  now: number,
  limit = 50,
): Promise<TimedAction[]> {
  const result = await db.execute({
    sql: 'SELECT * FROM alt_timed_actions WHERE expires_at <= ? ORDER BY expires_at ASC LIMIT ?',
    args: [now, limit],
  });
  return result.rows.map(rowToTimedAction);
}

export async function listTimedActionsForUser(
  db: DbClient,
  guildId: string,
  userId: string,
): Promise<TimedAction[]> {
  const result = await db.execute({
    sql: 'SELECT * FROM alt_timed_actions WHERE guild_id = ? AND user_id = ?',
    args: [guildId, userId],
  });
  return result.rows.map(rowToTimedAction);
}

export async function deleteTimedAction(db: DbClient, id: number): Promise<void> {
  await db.execute({ sql: 'DELETE FROM alt_timed_actions WHERE id = ?', args: [id] });
}

// --- Role sync retry queue -------------------------------------------------

export async function enqueueSyncJob(
  db: DbClient,
  input: {
    guildId: string;
    userId: string;
    actions: Array<{ op: 'add' | 'remove'; roleId: string }>;
    now: number;
  },
): Promise<void> {
  await db.execute({
    sql: 'INSERT INTO alt_sync_jobs (guild_id, user_id, actions, attempts, created_at) VALUES (?, ?, ?, 0, ?)',
    args: [input.guildId, input.userId, JSON.stringify(input.actions), input.now],
  });
}

export async function listSyncJobs(db: DbClient, limit = 20): Promise<SyncJob[]> {
  const result = await db.execute({
    sql: 'SELECT * FROM alt_sync_jobs ORDER BY created_at ASC LIMIT ?',
    args: [limit],
  });
  return result.rows.map((row) => ({
    id: asNumber(row.id),
    guild_id: asString(row.guild_id) ?? '',
    user_id: asString(row.user_id) ?? '',
    actions: asString(row.actions) ?? '[]',
    attempts: asNumber(row.attempts),
    created_at: asNumber(row.created_at),
  }));
}

export async function deleteSyncJob(db: DbClient, id: number): Promise<void> {
  await db.execute({ sql: 'DELETE FROM alt_sync_jobs WHERE id = ?', args: [id] });
}

export async function failSyncJob(db: DbClient, id: number, attempts: number): Promise<void> {
  if (attempts >= 10) {
    await deleteSyncJob(db, id);
    return;
  }
  await db.execute({ sql: 'UPDATE alt_sync_jobs SET attempts = ? WHERE id = ?', args: [attempts, id] });
}

// --- Persistent guild assets (verify card) ---------------------------------

export async function getGuildAsset(
  db: DbClient,
  guildId: string,
  kind: string,
): Promise<{ channelId: string; messageId: string } | null> {
  const row = await getRow(db, 'SELECT channel_id, message_id FROM alt_guild_assets WHERE guild_id = ? AND kind = ?', [
    guildId,
    kind,
  ]);
  if (!row) return null;
  return { channelId: asString(row.channel_id) ?? '', messageId: asString(row.message_id) ?? '' };
}

export async function setGuildAsset(
  db: DbClient,
  guildId: string,
  kind: string,
  channelId: string,
  messageId: string,
  now: number,
): Promise<void> {
  await db.execute({
    sql: `INSERT INTO alt_guild_assets (guild_id, kind, channel_id, message_id, updated_at)
          VALUES (?, ?, ?, ?, ?)
          ON CONFLICT(guild_id, kind) DO UPDATE SET
            channel_id = excluded.channel_id, message_id = excluded.message_id, updated_at = excluded.updated_at`,
    args: [guildId, kind, channelId, messageId, now],
  });
}
