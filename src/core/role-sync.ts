import { DiscordApiError, type DiscordRest } from './discord-api.js';
import { enqueueSyncJob } from './db/index.js';
import type { DbClient, GuildConfig, IdentityStatus } from './types.js';

export interface RoleOp {
  op: 'add' | 'remove';
  roleId: string;
}

/** Desired role changes for a stored identity status. Conflicting IDs resolve to the last intent. */
export function planOutcomeRoleOps(
  config: Pick<GuildConfig, 'verified_role_id' | 'unverified_role_id' | 'quarantine_role_id'>,
  status: IdentityStatus,
): RoleOp[] {
  const ops: RoleOp[] = [];
  const add = (roleId: string | null) => {
    if (roleId) ops.push({ op: 'add', roleId });
  };
  const remove = (roleId: string | null) => {
    if (roleId) ops.push({ op: 'remove', roleId });
  };

  if (status === 'verified' || status === 'whitelisted') {
    add(config.verified_role_id);
    remove(config.unverified_role_id);
    remove(config.quarantine_role_id);
  } else if (status === 'quarantined' && config.quarantine_role_id) {
    add(config.quarantine_role_id);
    remove(config.verified_role_id);
    remove(config.unverified_role_id);
  } else if (status === 'quarantined') {
    add(config.unverified_role_id);
    remove(config.verified_role_id);
  } else if (status === 'unverified' || status === 'flagged_shared_ip') {
    add(config.unverified_role_id);
    remove(config.verified_role_id);
    remove(config.quarantine_role_id);
  } else {
    return [];
  }

  // If the same role was scheduled for add and remove, keep the last action only.
  const deduped = new Map<string, RoleOp>();
  for (const op of ops) deduped.set(op.roleId, op);
  return [...deduped.values()];
}

export interface ApplyRoleOpsResult {
  ok: boolean;
  memberMissing: boolean;
  queued: boolean;
}

/**
 * Applies role operations sequentially. Unknown Member/404 is treated as the
 * member having left (nothing to queue). Other failures enqueue the remaining
 * operations for the bot's retry loop so a verification is never lost.
 */
export async function applyRoleOps(input: {
  discord: DiscordRest;
  db: DbClient;
  guildId: string;
  userId: string;
  ops: RoleOp[];
  reason: string;
  now: number;
  queueOnFailure?: boolean;
}): Promise<ApplyRoleOpsResult> {
  if (input.ops.length === 0) return { ok: true, memberMissing: false, queued: false };
  for (let i = 0; i < input.ops.length; i++) {
    const op = input.ops[i];
    try {
      if (op.op === 'add') await input.discord.addRole(input.guildId, input.userId, op.roleId, input.reason);
      else await input.discord.removeRole(input.guildId, input.userId, op.roleId, input.reason);
    } catch (error) {
      const missing =
        error instanceof DiscordApiError && (error.status === 404 || error.discordCode === 10007);
      if (missing) return { ok: true, memberMissing: true, queued: false };
      if (input.queueOnFailure !== false) {
        try {
          await enqueueSyncJob(input.db, {
            guildId: input.guildId,
            userId: input.userId,
            actions: input.ops.slice(i),
            now: input.now,
          });
          return { ok: false, memberMissing: false, queued: true };
        } catch {
          // fall through: caller still gets a failure result
        }
      }
      return { ok: false, memberMissing: false, queued: false };
    }
  }
  return { ok: true, memberMissing: false, queued: false };
}
