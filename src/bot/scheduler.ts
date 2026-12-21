import {
  cleanupExpired,
  deleteSyncJob,
  deleteTimedAction,
  failSyncJob,
  listDueTimedActions,
  listSyncJobs,
} from '../core/db/index.js';
import { DiscordApiError } from '../core/discord-api.js';
import { applyRoleOps, type RoleOp } from '../core/role-sync.js';
import type { BotContext } from './context.js';
import { refreshExistingPanelForUser } from './helpers.js';

function parseStoredOps(raw: string): RoleOp[] | null {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return null;
    const ops: RoleOp[] = [];
    for (const item of parsed) {
      if (!item || typeof item !== 'object') return null;
      const record = item as Record<string, unknown>;
      if ((record.op !== 'add' && record.op !== 'remove') || typeof record.roleId !== 'string') return null;
      ops.push({ op: record.op, roleId: record.roleId });
    }
    return ops;
  } catch {
    return null;
  }
}

async function processDueTimedActions(ctx: BotContext, now: number): Promise<void> {
  const due = await listDueTimedActions(ctx.db, now, 50);
  for (const action of due) {
    let retryLater = false;
    try {
      if (action.role_id) {
        await ctx.rest.removeRole(
          action.guild_id,
          action.user_id,
          action.role_id,
          'Alt protection: timed mute expired',
        );
      }
      await ctx.rest.setServerMute(action.guild_id, action.user_id, false, 'Alt protection: timed mute expired').catch(() => undefined);
    } catch (error) {
      if (error instanceof DiscordApiError && error.status >= 500) retryLater = true;
      else if (error instanceof DiscordApiError && error.status === 0) retryLater = true;
      // 403/404 mean the role or member is gone or unreachable; drop the job instead of looping forever.
    }
    if (!retryLater) await deleteTimedAction(ctx.db, action.id);
    const guild = ctx.client.guilds.cache.get(action.guild_id);
    if (guild) await refreshExistingPanelForUser(ctx, guild, action.user_id).catch(() => undefined);
  }
}

async function processSyncJobs(ctx: BotContext, now: number): Promise<void> {
  const jobs = await listSyncJobs(ctx.db, 20);
  for (const job of jobs) {
    const ops = parseStoredOps(job.actions);
    if (!ops) {
      await deleteSyncJob(ctx.db, job.id);
      continue;
    }
    const result = await applyRoleOps({
      discord: ctx.rest,
      db: ctx.db,
      guildId: job.guild_id,
      userId: job.user_id,
      ops,
      reason: 'Alt protection: deferred role sync',
      now,
      queueOnFailure: false,
    });
    if (result.ok) await deleteSyncJob(ctx.db, job.id);
    else await failSyncJob(ctx.db, job.id, job.attempts + 1);
  }
}

export async function runMaintenance(ctx: BotContext, now = Date.now()): Promise<void> {
  await processDueTimedActions(ctx, now);
  await processSyncJobs(ctx, now);
  await cleanupExpired(ctx.db, now);
}

/** Runs immediate catch-up, then once a minute. Never overlaps runs. */
export function startScheduler(ctx: BotContext, intervalMs = 60_000): () => void {
  let running = false;
  const tick = (): void => {
    if (running) return;
    running = true;
    void runMaintenance(ctx, Date.now())
      .catch(() => undefined)
      .finally(() => {
        running = false;
      });
  };
  tick();
  const timer = setInterval(tick, intervalMs);
  timer.unref?.();
  return () => clearInterval(timer);
}
