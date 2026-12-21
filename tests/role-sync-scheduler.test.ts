import { describe, expect, it } from 'vitest';
import type { Client } from 'discord.js';
import {
  addTimedAction,
  enqueueSyncJob,
  getIdentity,
  listDueTimedActions,
  listSyncJobs,
  saveVerificationIdentity,
} from '../src/core/db/index.js';
import { applyRoleOps, planOutcomeRoleOps } from '../src/core/role-sync.js';
import { runMaintenance } from '../src/bot/scheduler.js';
import type { BotContext } from '../src/bot/context.js';
import type { GuildConfig } from '../src/core/types.js';
import { createTestDb } from './helpers/db.js';
import { createDiscordMock } from './helpers/fakes.js';

const G = '111111111111111111';
const U = '222222222222222222';
const NOW = 1_800_000_000_000;

const ROLES: Pick<GuildConfig, 'verified_role_id' | 'unverified_role_id' | 'quarantine_role_id'> = {
  verified_role_id: '611111111111111111',
  unverified_role_id: '622222222222222222',
  quarantine_role_id: '633333333333333333',
};

describe('role sync planning', () => {
  it('plans role operations per outcome status', () => {
    expect(planOutcomeRoleOps(ROLES, 'verified')).toEqual([
      { op: 'add', roleId: ROLES.verified_role_id },
      { op: 'remove', roleId: ROLES.unverified_role_id },
      { op: 'remove', roleId: ROLES.quarantine_role_id },
    ]);
    expect(planOutcomeRoleOps(ROLES, 'quarantined')).toEqual([
      { op: 'add', roleId: ROLES.quarantine_role_id },
      { op: 'remove', roleId: ROLES.verified_role_id },
      { op: 'remove', roleId: ROLES.unverified_role_id },
    ]);
    // Without a quarantine role the member is held in Unverified instead.
    expect(planOutcomeRoleOps({ ...ROLES, quarantine_role_id: null }, 'quarantined')).toEqual([
      { op: 'add', roleId: ROLES.unverified_role_id },
      { op: 'remove', roleId: ROLES.verified_role_id },
    ]);
    expect(planOutcomeRoleOps(ROLES, 'unverified')).toEqual([
      { op: 'add', roleId: ROLES.unverified_role_id },
      { op: 'remove', roleId: ROLES.verified_role_id },
      { op: 'remove', roleId: ROLES.quarantine_role_id },
    ]);
    // Conflicting role IDs collapse to the last intent.
    const same = planOutcomeRoleOps(
      { verified_role_id: 'r1', unverified_role_id: 'r1', quarantine_role_id: null },
      'verified',
    );
    expect(same).toEqual([{ op: 'remove', roleId: 'r1' }]);
    expect(planOutcomeRoleOps(ROLES, 'left')).toEqual([]);
    expect(planOutcomeRoleOps(ROLES, 'banned')).toEqual([]);
  });

  it('queues only the remaining operations after a transient failure', async () => {
    const { db } = await createTestDb();
    const mock = createDiscordMock({ failRoleStatus: 500 });
    const ops = planOutcomeRoleOps(ROLES, 'quarantined');

    const result = await applyRoleOps({
      discord: mock.rest,
      db,
      guildId: G,
      userId: U,
      ops,
      reason: 'test',
      now: NOW,
    });
    expect(result).toEqual({ ok: false, memberMissing: false, queued: true });
    const jobs = await listSyncJobs(db);
    expect(jobs).toHaveLength(1);
    // The first op failed, so all three remain queued.
    expect(JSON.parse(jobs[0].actions)).toEqual(ops);
    expect(mock.calls).toHaveLength(1);
  });

  it('treats unknown member (404 / 10007) as gone and does not queue', async () => {
    const { db } = await createTestDb();
    const mock = createDiscordMock({ failRoleStatus: 404 });
    const result = await applyRoleOps({
      discord: mock.rest,
      db,
      guildId: G,
      userId: U,
      ops: planOutcomeRoleOps(ROLES, 'verified'),
      reason: 'test',
      now: NOW,
    });
    expect(result).toEqual({ ok: true, memberMissing: true, queued: false });
    expect(await listSyncJobs(db)).toEqual([]);
  });

  it('does not queue when queueOnFailure is disabled', async () => {
    const { db } = await createTestDb();
    const mock = createDiscordMock({ failRoleStatus: 500 });
    const result = await applyRoleOps({
      discord: mock.rest,
      db,
      guildId: G,
      userId: U,
      ops: planOutcomeRoleOps(ROLES, 'verified'),
      reason: 'test',
      now: NOW,
      queueOnFailure: false,
    });
    expect(result).toEqual({ ok: false, memberMissing: false, queued: false });
    expect(await listSyncJobs(db)).toEqual([]);
  });
});

describe('maintenance scheduler', () => {
  it('removes expired timed mutes, retries queued role syncs, and cleans expired rows', async () => {
    const { db } = await createTestDb();
    const mock = createDiscordMock();
    const client = { guilds: { cache: new Map() } } as unknown as Client;
    const ctx: BotContext = {
      client,
      db,
      rest: mock.rest,
      env: {
        DISCORD_BOT_TOKEN: 't',
        DISCORD_CLIENT_ID: 'c',
        DB_URL: 'libsql://unused.invalid',
        ALT_HMAC_SECRET: 'x'.repeat(40),
        VERIFY_BASE_URL: 'https://verify.example.test',
      },
      invites: { resolve: async () => null },
    };

    await saveVerificationIdentity(db, {
      guildId: G,
      userId: U,
      hashes: { ip: 'iphash', cookie: 'chash', fp: 'fhash', phone: null },
      asnFlag: 'clean',
      riskScore: 0,
      tier: 'clean',
      groupTag: 'ABCDEF',
      status: 'quarantined',
      accountCreatedAt: NOW - 1000,
      inviteCode: null,
      verifiedAt: null,
      now: NOW - 1000,
    });
    await addTimedAction(db, {
      guildId: G,
      userId: U,
      action: 'unmute',
      roleId: '644444444444444444',
      expiresAt: NOW - 1,
      now: NOW - 1000,
    });
    await addTimedAction(db, {
      guildId: G,
      userId: U,
      action: 'unmute',
      roleId: '644444444444444444',
      expiresAt: NOW + 60_000,
      now: NOW,
    });
    await enqueueSyncJob(db, {
      guildId: G,
      userId: U,
      actions: [
        { op: 'add', roleId: '611111111111111111' },
        { op: 'remove', roleId: '622222222222222222' },
      ],
      now: NOW - 500,
    });
    // Expired nonce and IP cache rows are pruned by cleanupExpired.
    await db.execute({
      sql: "INSERT INTO alt_verify_nonces (nonce, guild_id, user_id, expires_at) VALUES ('old', ?, NULL, ?)",
      args: [G, NOW - 10],
    });
    await db.execute({
      sql: "INSERT INTO alt_ip_cache (ip_hash, asn_flag, checked_at, expires_at) VALUES ('h', 'clean', ?, ?)",
      args: [NOW - 100, NOW - 10],
    });

    await runMaintenance(ctx, NOW);

    // Due timed action removed the role and was deleted; the future one remains.
    expect(mock.calls[0]).toMatchObject({
      method: 'DELETE',
      path: `/guilds/${G}/members/${U}/roles/644444444444444444`,
    });
    const remaining = await listDueTimedActions(db, NOW + 120_000);
    expect(remaining).toHaveLength(1);
    expect(remaining[0].expires_at).toBe(NOW + 60_000);

    // Sync job applied both role ops and was removed.
    expect(mock.calls.some((c) => c.method === 'PUT' && c.path.endsWith('/roles/611111111111111111'))).toBe(true);
    expect(mock.calls.some((c) => c.method === 'DELETE' && c.path.endsWith('/roles/622222222222222222'))).toBe(true);
    expect(await listSyncJobs(db)).toEqual([]);
    expect((await getIdentity(db, G, U))?.status).toBe('quarantined');

    const nonces = await db.execute('SELECT * FROM alt_verify_nonces');
    expect(nonces.rows).toHaveLength(0);
    const cache = await db.execute('SELECT * FROM alt_ip_cache');
    expect(cache.rows).toHaveLength(0);
  });
});
