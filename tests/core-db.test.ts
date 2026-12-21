import { describe, expect, it } from 'vitest';
import {
  addWhitelistPair,
  consumeNonce,
  consumeRateLimit,
  createNonce,
  deleteSelection,
  findEarliestClusterTag,
  findMatches,
  getClusterIdentities,
  getIdentity,
  getSelection,
  getWhitelistedOthers,
  listWhitelistPairs,
  markIdentityBanned,
  markIdentityLeft,
  purgeUserData,
  reassignClusters,
  removeWhitelistPairByUsers,
  saveSelection,
  saveVerificationIdentity,
  getGuildStats,
  insertSignalEvent,
} from '../src/core/db/index.js';
import type { ConfidenceTier, IdentityStatus, SignalHashes } from '../src/core/types.js';
import { createTestDb } from './helpers/db.js';

const G = 'guild1';

async function save(
  db: Awaited<ReturnType<typeof createTestDb>>['db'],
  userId: string,
  groupTag: string,
  hashes: Partial<SignalHashes>,
  status: IdentityStatus = 'verified',
  tier: ConfidenceTier = 'clean',
  now = 1000,
) {
  const full: SignalHashes = { ip: null, cookie: null, fp: null, phone: null, ...hashes };
  await saveVerificationIdentity(db, {
    guildId: G,
    userId,
    hashes: full,
    asnFlag: 'clean',
    riskScore: tier === 'clean' ? 0 : 75,
    tier,
    groupTag,
    status,
    accountCreatedAt: now - 86_400_000,
    inviteCode: null,
    verifiedAt: status === 'verified' ? now : null,
    now,
  });
}

describe('hash matching and cluster merging', () => {
  it('finds matches and merges three accounts bridged through cookie and fingerprint links', async () => {
    const { db } = await createTestDb();
    await save(db, 'A', 'AAAAAA', { cookie: 'cA', fp: 'fA', ip: 'ipA' }, 'verified', 'clean', 1);
    await save(db, 'B', 'BBBBBB', { cookie: 'cA', fp: 'fB', ip: 'ipB' }, 'verified', 'clean', 2);
    await save(db, 'C', 'CCCCCC', { cookie: 'cC', fp: 'fB', ip: 'ipC' }, 'verified', 'clean', 3);

    const matches = await findMatches(db, G, 'D', {
      cookie: 'cA',
      fp: 'fB',
      phone: null,
      ip: null,
    });
    expect(matches.map((m) => m.identity.user_id).sort()).toEqual(['A', 'B', 'C']);
    const byId = new Map(matches.map((m) => [m.identity.user_id, m.match]));
    expect(byId.get('A')).toMatchObject({ cookie: true, fp: false });
    expect(byId.get('B')).toMatchObject({ cookie: true, fp: true });
    expect(byId.get('C')).toMatchObject({ cookie: false, fp: true });

    const tags = ['DDDDDD', ...matches.map((m) => m.identity.group_tag)];
    const target = await findEarliestClusterTag(db, G, tags);
    expect(target).toBe('AAAAAA');
    const merged = await reassignClusters(db, G, 'AAAAAA', tags.filter((t) => t !== 'AAAAAA'));
    expect(merged.sort()).toEqual(['BBBBBB', 'CCCCCC', 'DDDDDD']);

    await save(db, 'D', 'AAAAAA', { cookie: 'cA', fp: 'fB' }, 'quarantined', 'likely_alt', 4);
    const cluster = await getClusterIdentities(db, G, 'AAAAAA');
    expect(cluster.map((i) => i.user_id)).toEqual(['A', 'B', 'C', 'D']);
    expect(new Set(cluster.map((i) => i.group_tag))).toEqual(new Set(['AAAAAA']));
  });

  it('keeps old device hashes in history when an account re-verifies with a new device', async () => {
    const { db } = await createTestDb();
    await save(db, 'A', 'AAAAAA', { cookie: 'old-cookie', fp: 'old-fp' }, 'verified', 'clean', 10);
    await save(db, 'A', 'AAAAAA', { cookie: 'new-cookie', fp: 'new-fp' }, 'verified', 'clean', 20);

    const matches = await findMatches(db, G, 'X', {
      cookie: 'old-cookie',
      fp: null,
      phone: null,
      ip: null,
    });
    expect(matches).toHaveLength(1);
    expect(matches[0].identity.user_id).toBe('A');
    expect(matches[0].match.cookie).toBe(true);
    expect(matches[0].identity.cookie_hash).toBe('new-cookie');
  });

  it('returns IP-only matches without marking them as device matches', async () => {
    const { db } = await createTestDb();
    await save(db, 'A', 'AAAAAA', { cookie: 'cA', fp: 'fA', ip: 'shared-ip' });
    const matches = await findMatches(db, G, 'B', {
      cookie: 'cB',
      fp: 'fB',
      phone: null,
      ip: 'shared-ip',
    });
    expect(matches).toHaveLength(1);
    expect(matches[0].match).toEqual({ cookie: false, fp: false, phone: false, ip: true });
  });

  it('never matches the candidate against its own row', async () => {
    const { db } = await createTestDb();
    await save(db, 'A', 'AAAAAA', { cookie: 'cA', fp: 'fA', ip: 'ipA' });
    const matches = await findMatches(db, G, 'A', {
      cookie: 'cA',
      fp: 'fA',
      phone: null,
      ip: 'ipA',
    });
    expect(matches).toEqual([]);
  });

  it('keeps hashes after leave and ban so returning evaders still match', async () => {
    const { db } = await createTestDb();
    await save(db, 'A', 'AAAAAA', { cookie: 'cA', fp: 'fA' }, 'verified', 'clean', 10);

    const left = await markIdentityLeft(db, G, 'A', 20);
    expect(left?.status).toBe('left');
    expect(left?.cookie_hash).toBe('cA');

    const matchesWhileLeft = await findMatches(db, G, 'B', {
      cookie: 'cA',
      fp: null,
      phone: null,
      ip: null,
    });
    expect(matchesWhileLeft[0].identity.status).toBe('left');

    const banned = await markIdentityBanned(db, { guildId: G, userId: 'A', now: 30 });
    expect(banned.status).toBe('banned');
    expect(banned.cookie_hash).toBe('cA');
    const matchesAfterBan = await findMatches(db, G, 'B', {
      cookie: null,
      fp: 'fA',
      phone: null,
      ip: null,
    });
    expect(matchesAfterBan[0].identity.status).toBe('banned');
  });
});

describe('whitelist pairs', () => {
  it('stores pairs canonically once and resolves either side', async () => {
    const { db } = await createTestDb();
    await addWhitelistPair(db, {
      guildId: G,
      userA: 'b',
      userB: 'a',
      approvedBy: 'mod',
      reason: 'siblings',
      now: 1,
    });
    await addWhitelistPair(db, {
      guildId: G,
      userA: 'a',
      userB: 'b',
      approvedBy: 'mod',
      reason: 'duplicate',
      now: 2,
    });
    const pairs = await listWhitelistPairs(db, G);
    expect(pairs).toHaveLength(1);
    expect([pairs[0].user_id_a, pairs[0].user_id_b]).toEqual(['a', 'b']);
    expect(await getWhitelistedOthers(db, G, 'a')).toEqual(['b']);
    expect(await getWhitelistedOthers(db, G, 'b')).toEqual(['a']);
    expect(await removeWhitelistPairByUsers(db, G, 'b', 'a')).toBe(1);
    expect(await listWhitelistPairs(db, G)).toEqual([]);
  });

  it('rejects self-whitelisting', async () => {
    const { db } = await createTestDb();
    await expect(
      addWhitelistPair(db, { guildId: G, userA: 'a', userB: 'a', approvedBy: 'm', reason: null, now: 1 }),
    ).rejects.toThrow();
  });
});

describe('nonces and rate limits', () => {
  it('consumes a nonce exactly once and rejects expired nonces', async () => {
    const { db } = await createTestDb();
    await createNonce(db, 'n1', G, 2000);
    await createNonce(db, 'n2', G, 500);
    expect(await consumeNonce(db, 'n1', 1000)).toEqual({ guildId: G });
    expect(await consumeNonce(db, 'n1', 1000)).toBeNull();
    expect(await consumeNonce(db, 'n2', 1000)).toBeNull();
    expect(await consumeNonce(db, 'missing', 1000)).toBeNull();
  });

  it('allows exactly the configured number of attempts in a fixed window', async () => {
    const { db } = await createTestDb();
    const results = [];
    for (let i = 0; i < 4; i++) results.push(await consumeRateLimit(db, 'k', 3, 600_000, 1000));
    expect(results).toEqual([true, true, true, false]);
    // After the window expires the bucket resets.
    expect(await consumeRateLimit(db, 'k', 3, 600_000, 601_001)).toBe(true);
  });
});

describe('panel target selections', () => {
  it('scopes selections to moderator and clears them after use', async () => {
    const { db } = await createTestDb();
    await saveSelection(db, {
      guildId: G,
      groupTag: 'AAAAAA',
      moderatorId: 'mod1',
      targetIds: ['u1', 'u2'],
      expiresAt: 2000,
    });
    await saveSelection(db, {
      guildId: G,
      groupTag: 'AAAAAA',
      moderatorId: 'mod2',
      targetIds: ['u3'],
      expiresAt: 2000,
    });

    expect(await getSelection(db, G, 'AAAAAA', 'mod1', 1000)).toEqual(['u1', 'u2']);
    expect(await getSelection(db, G, 'AAAAAA', 'mod1', 2000)).toBeNull();

    await deleteSelection(db, G, 'AAAAAA', 'mod1');
    expect(await getSelection(db, G, 'AAAAAA', 'mod1', 1000)).toBeNull();
    expect(await getSelection(db, G, 'AAAAAA', 'mod2', 1000)).toEqual(['u3']);
  });
});

describe('stats and purge', () => {
  it('reports counts and purges hashes, history, events and whitelist links', async () => {
    const { db, client } = await createTestDb();
    await save(db, 'A', 'AAAAAA', { cookie: 'cA', fp: 'fA' }, 'quarantined', 'likely_alt', 1);
    await save(db, 'B', 'AAAAAA', { cookie: 'cA', fp: 'fB' }, 'quarantined', 'likely_alt', 2);
    await save(db, 'C', 'CCCCCC', { cookie: 'cC', fp: 'fC' }, 'verified', 'clean', 3);
    await insertSignalEvent(db, {
      guildId: G,
      userId: 'A',
      groupTag: 'AAAAAA',
      signals: ['cookie_match'],
      riskScore: 55,
      now: 4,
    });
    await addWhitelistPair(db, { guildId: G, userA: 'A', userB: 'C', approvedBy: 'm', reason: null, now: 4 });

    const stats = await getGuildStats(db, G);
    expect(stats.totalIdentities).toBe(3);
    expect(stats.verifiedUsers).toBe(1);
    expect(stats.flaggedClusters).toBe(1);
    expect(stats.quarantinedUsers).toBe(2);

    const purged = await purgeUserData(db, G, 'A');
    expect(purged).toEqual({ deletedIdentity: true, groupTags: ['AAAAAA'] });
    expect(await getIdentity(db, G, 'A')).toBeNull();
    expect(await listWhitelistPairs(db, G)).toEqual([]);
    expect((await getGuildStats(db, G)).quarantinedUsers).toBe(1);

    const signals = await client.execute({
      sql: 'SELECT COUNT(*) AS c FROM alt_identity_signals WHERE user_id = ?',
      args: ['A'],
    });
    const events = await client.execute({
      sql: 'SELECT COUNT(*) AS c FROM alt_signal_events WHERE user_id = ?',
      args: ['A'],
    });
    expect(Number(signals.rows[0].c)).toBe(0);
    expect(Number(events.rows[0].c)).toBe(0);
  });
});
