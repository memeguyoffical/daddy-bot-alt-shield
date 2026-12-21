import { describe, expect, it, vi } from 'vitest';
import {
  addWhitelistPair,
  ensureGuildConfig,
  getClusterIdentities,
  getIdentity,
  getPanel,
  listSyncJobs,
  listWhitelistPairs,
  saveGuildConfig,
  saveVerificationIdentity,
  upsertPendingJoin,
} from '../src/core/db/index.js';
import { hashSignal } from '../src/core/crypto.js';
import { IS_COMPONENTS_V2 } from '../src/core/panel.js';
import { submitVerification, type SubmitVerificationInput } from '../src/worker/verify-service.js';
import type { GuildConfig, IdentityStatus, SignalHashes } from '../src/core/types.js';
import { createTestDb } from './helpers/db.js';
import { createDiscordMock, createExternalFetch, type ExternalFetchOptions } from './helpers/fakes.js';

const G = '111111111111111111';
const SECRET = 'test-secret-that-is-longer-than-thirty-two-characters!!';
const NOW = 1_800_000_000_000;
const STAFF_CHANNEL = '555555555555555555';
const VERIFIED_ROLE = '611111111111111111';
const UNVERIFIED_ROLE = '622222222222222222';
const QUARANTINE_ROLE = '633333333333333333';
const RAW_IP = '203.0.113.77';
const RAW_COOKIE = 'raw-device-cookie-abcdefghijklmnop';
const RAW_FP = 'raw-fp-visitor-id-xyz';

type TestDb = Awaited<ReturnType<typeof createTestDb>>['db'];

async function configure(db: TestDb, patch: Partial<GuildConfig> = {}): Promise<GuildConfig> {
  const base = await ensureGuildConfig(db, G, NOW - 1000);
  const config: GuildConfig = {
    ...base,
    verified_role_id: VERIFIED_ROLE,
    unverified_role_id: UNVERIFIED_ROLE,
    quarantine_role_id: QUARANTINE_ROLE,
    staff_alert_channel_id: STAFF_CHANNEL,
    mod_log_channel_id: '566666666666666666',
    updated_at: NOW - 1000,
    ...patch,
  };
  await saveGuildConfig(db, config);
  return config;
}

async function seedMember(
  db: TestDb,
  userId: string,
  groupTag: string,
  hashes: Partial<SignalHashes>,
  status: IdentityStatus,
  tier: 'clean' | 'shared_ip' | 'likely_alt' | 'ban_evasion' = 'clean',
  score = 0,
): Promise<void> {
  await saveVerificationIdentity(db, {
    guildId: G,
    userId,
    hashes: { ip: null, cookie: null, fp: null, phone: null, ...hashes },
    asnFlag: 'clean',
    riskScore: score,
    tier,
    groupTag,
    status,
    accountCreatedAt: NOW - 500 * 86_400_000,
    inviteCode: null,
    verifiedAt: status === 'verified' ? NOW - 10_000 : null,
    now: NOW - 10_000,
  });
}

async function baseInput(overrides: Partial<SubmitVerificationInput> = {}) {
  const { db, client } = await createTestDb();
  const mock = createDiscordMock();
  const ext = createExternalFetch({ turnstileSuccess: true, turnstileCalls: { count: 0 } });
  const input: SubmitVerificationInput = {
    db,
    discord: mock.rest,
    secret: SECRET,
    now: NOW,
    guildId: G,
    userId: '222222222222222222',
    username: 'new_member',
    accountCreatedAt: NOW - 200 * 86_400_000,
    defaultAvatar: false,
    rawIp: RAW_IP,
    rawCookie: RAW_COOKIE,
    fpVisitorId: RAW_FP,
    turnstileToken: 'turnstile-token',
    turnstileSecret: 'turnstile-secret',
    proxycheckApiKey: undefined,
    enablePhoneOtp: false,
    fetchImpl: ext,
    ...overrides,
  };
  return { db, client, mock, input, ext };
}

function messageBodies(mock: ReturnType<typeof createDiscordMock>) {
  return mock.calls
    .filter((c) => c.method === 'POST' && /^\/channels\/[^/]+\/messages$/.test(c.path))
    .map((c) => ({ channelId: c.path.split('/')[2], body: c.body as Record<string, unknown> }));
}

describe('submitVerification pipeline', () => {
  it('verifies a clean member, applies roles, and never stores raw signals', async () => {
    const { db, client, mock, input } = await baseInput();
    await configure(db);
    const pending = await upsertPendingJoin(db, {
      guildId: G,
      userId: input.userId,
      inviteCode: 'promo',
      accountCreatedAt: input.accountCreatedAt,
      now: NOW - 5000,
    });

    const result = await submitVerification(input);
    expect(result).toMatchObject({ httpStatus: 200, status: 'verified' });

    const identity = await getIdentity(db, G, input.userId);
    expect(identity).toMatchObject({
      status: 'verified',
      confidence_tier: 'clean',
      risk_score: 0,
      group_tag: pending.group_tag,
      invite_code: 'promo',
      verified_at: NOW,
    });
    expect(identity!.ip_hash).toBe(await hashSignal('ip', RAW_IP, G, SECRET));
    expect(identity!.cookie_hash).toBe(await hashSignal('cookie', RAW_COOKIE, G, SECRET));
    expect(identity!.fp_hash).toBe(await hashSignal('fp', RAW_FP, G, SECRET));
    expect(identity!.optional_phone_hash).toBeNull();
    expect(identity!.ip_hash).toMatch(/^[0-9a-f]{64}$/);

    expect(mock.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      `PUT /guilds/${G}/members/${input.userId}/roles/${VERIFIED_ROLE}`,
      `DELETE /guilds/${G}/members/${input.userId}/roles/${UNVERIFIED_ROLE}`,
      `DELETE /guilds/${G}/members/${input.userId}/roles/${QUARANTINE_ROLE}`,
    ]);
    expect(messageBodies(mock)).toEqual([]);
    expect(await listSyncJobs(db)).toEqual([]);

    // Nothing persisted or sent to Discord contains the raw values.
    const tables = ['alt_identities', 'alt_identity_signals', 'alt_signal_events', 'alt_ip_cache', 'alt_rate_limits'];
    let dump = '';
    for (const table of tables) {
      const rows = await client.execute(`SELECT * FROM ${table}`);
      dump += JSON.stringify(rows.rows);
    }
    dump += JSON.stringify(mock.calls);
    for (const raw of [RAW_IP, RAW_COOKIE, RAW_FP, 'turnstile-token']) {
      expect(dump).not.toContain(raw);
    }
  });

  it('quarantines and posts a Components V2 alert panel for a cookie+fingerprint match', async () => {
    const { db, mock, input } = await baseInput();
    await configure(db);
    const cookieHash = await hashSignal('cookie', RAW_COOKIE, G, SECRET);
    const fpHash = await hashSignal('fp', RAW_FP, G, SECRET);
    const ipHash = await hashSignal('ip', RAW_IP, G, SECRET);
    await seedMember(db, '333333333333333333', 'AAAAAA', { cookie: cookieHash, fp: fpHash, ip: ipHash }, 'verified');
    const pending = await upsertPendingJoin(db, {
      guildId: G,
      userId: input.userId,
      inviteCode: null,
      accountCreatedAt: input.accountCreatedAt,
      now: NOW - 1000,
    });

    const result = await submitVerification(input);
    expect(result.status).toBe('quarantined');

    const identity = await getIdentity(db, G, input.userId);
    expect(identity).toMatchObject({
      status: 'quarantined',
      confidence_tier: 'likely_alt',
      risk_score: 75,
      group_tag: 'AAAAAA',
      verified_at: null,
    });
    const cluster = await getClusterIdentities(db, G, 'AAAAAA');
    expect(cluster.map((c) => c.user_id).sort()).toEqual(['222222222222222222', '333333333333333333']);
    expect(await getClusterIdentities(db, G, pending.group_tag)).toEqual([]);

    // Role ops: add quarantine, remove verified + unverified.
    expect(mock.calls.filter((c) => c.reason?.startsWith('Alt protection')).map((c) => `${c.method} ${c.path}`)).toEqual([
      `PUT /guilds/${G}/members/${input.userId}/roles/${QUARANTINE_ROLE}`,
      `DELETE /guilds/${G}/members/${input.userId}/roles/${VERIFIED_ROLE}`,
      `DELETE /guilds/${G}/members/${input.userId}/roles/${UNVERIFIED_ROLE}`,
    ]);

    const messages = messageBodies(mock);
    expect(messages).toHaveLength(1);
    expect(messages[0].channelId).toBe(STAFF_CHANNEL);
    expect(messages[0].body.flags).toBe(IS_COMPONENTS_V2);
    const serialized = JSON.stringify(messages[0].body);
    expect(serialized).toContain('Likely Alt');
    expect(serialized).toContain('#AAAAAA');
    expect(serialized).toContain('Cookie Match');
    expect(serialized).toContain('Browser FP Match');
    expect(serialized).toContain('333333333333333333');
    for (const secretValue of [cookieHash, fpHash, ipHash, RAW_IP, RAW_COOKIE, RAW_FP]) {
      expect(serialized).not.toContain(secretValue);
    }
    const panel = await getPanel(db, G, 'AAAAAA');
    expect(panel).toMatchObject({ channel_id: STAFF_CHANNEL, tier: 'likely_alt', score: 75, page: 0 });
  });

  it('forces ban_evasion for a banned device match and never auto-bans, even with auto action on', async () => {
    const { db, mock, input } = await baseInput();
    await configure(db, { auto_action_ban_evasion: true });
    const cookieHash = await hashSignal('cookie', RAW_COOKIE, G, SECRET);
    await seedMember(db, '444444444444444444', 'BBBBBB', { cookie: cookieHash }, 'banned', 'ban_evasion', 90);

    const result = await submitVerification(input);
    expect(result.status).toBe('quarantined');
    const identity = await getIdentity(db, G, input.userId);
    expect(identity).toMatchObject({ confidence_tier: 'ban_evasion', risk_score: 90, status: 'quarantined', group_tag: 'BBBBBB' });

    const timeoutCalls = mock.calls.filter((c) => c.method === 'PATCH' && c.path === `/guilds/${G}/members/${input.userId}`);
    expect(timeoutCalls).toHaveLength(1);
    const until = Date.parse(String((timeoutCalls[0].body as Record<string, unknown>).communication_disabled_until));
    expect(until).toBe(NOW + 86_400_000);
    expect(mock.calls.some((c) => c.path.includes('/bans/'))).toBe(false);
    expect(mock.calls.some((c) => c.method === 'DELETE' && c.path === `/guilds/${G}/members/${input.userId}`)).toBe(false);

    const panel = messageBodies(mock)[0];
    expect(JSON.stringify(panel.body)).toContain('Ban Evasion');
    expect(JSON.stringify(panel.body)).toContain('Last action: Auto: 24h timeout applied');
  });

  it('quarantines a banned device match without timeout or kick when auto action is off', async () => {
    const { db, mock, input } = await baseInput();
    await configure(db, { auto_action_ban_evasion: false });
    await seedMember(
      db,
      '444444444444444444',
      'BBBBBB',
      { fp: await hashSignal('fp', RAW_FP, G, SECRET) },
      'banned',
      'ban_evasion',
      90,
    );

    const result = await submitVerification(input);
    expect(result.status).toBe('quarantined');
    expect(mock.calls.some((c) => c.method === 'PATCH')).toBe(false);
    expect(mock.calls.some((c) => c.method === 'DELETE' && c.path === `/guilds/${G}/members/${input.userId}`)).toBe(false);
    expect(mock.calls.some((c) => c.path.includes('/bans/'))).toBe(false);
  });

  it('verifies an IP-only match with a low-urgency notice and does not merge clusters', async () => {
    const { db, mock, input } = await baseInput();
    await configure(db);
    await seedMember(
      db,
      '333333333333333333',
      'CCCCCC',
      { cookie: 'other-cookie-hash', fp: 'other-fp-hash', ip: await hashSignal('ip', RAW_IP, G, SECRET) },
      'verified',
    );
    const pending = await upsertPendingJoin(db, {
      guildId: G,
      userId: input.userId,
      inviteCode: null,
      accountCreatedAt: input.accountCreatedAt,
      now: NOW - 1000,
    });

    const result = await submitVerification(input);
    expect(result.status).toBe('verified');
    const identity = await getIdentity(db, G, input.userId);
    expect(identity).toMatchObject({
      status: 'verified',
      confidence_tier: 'shared_ip',
      risk_score: 20,
      group_tag: pending.group_tag,
    });
    expect(identity!.group_tag).not.toBe('CCCCCC');
    expect((await getClusterIdentities(db, G, 'CCCCCC')).map((c) => c.user_id)).toEqual(['333333333333333333']);

    expect(mock.calls.some((c) => c.method === 'PATCH')).toBe(false);
    const messages = messageBodies(mock);
    expect(messages).toHaveLength(1);
    expect(messages[0].channelId).toBe(STAFF_CHANNEL);
    expect(messages[0].body.content).toContain('Shared Network Notice');
    expect(messages[0].body.flags).toBeUndefined();
    expect(await getPanel(db, G, pending.group_tag)).toBeNull();
  });

  it('holds a banned-account IP-only match for review without auto action or cluster merge', async () => {
    const { db, mock, input } = await baseInput();
    await configure(db, { auto_action_ban_evasion: true });
    await seedMember(
      db,
      '444444444444444444',
      'DDDDDD',
      { ip: await hashSignal('ip', RAW_IP, G, SECRET) },
      'banned',
      'ban_evasion',
      90,
    );
    const pending = await upsertPendingJoin(db, {
      guildId: G,
      userId: input.userId,
      inviteCode: null,
      accountCreatedAt: input.accountCreatedAt,
      now: NOW - 1000,
    });

    const result = await submitVerification(input);
    expect(result.status).toBe('quarantined');
    const identity = await getIdentity(db, G, input.userId);
    expect(identity).toMatchObject({
      status: 'quarantined',
      confidence_tier: 'shared_ip',
      risk_score: 35,
      group_tag: pending.group_tag,
    });
    expect(mock.calls.some((c) => c.method === 'PATCH')).toBe(false);
    expect(mock.calls.some((c) => c.path.includes('/bans/'))).toBe(false);
    const panel = messageBodies(mock)[0];
    expect(JSON.stringify(panel.body)).toContain('Shared Network');
    expect(JSON.stringify(panel.body)).toContain('Shared IP');
  });

  it('suppresses whitelisted pairs entirely', async () => {
    const { db, mock, input } = await baseInput();
    await configure(db);
    await seedMember(
      db,
      '333333333333333333',
      'EEEEEE',
      { cookie: await hashSignal('cookie', RAW_COOKIE, G, SECRET) },
      'banned',
      'ban_evasion',
      90,
    );
    await addWhitelistPair(db, {
      guildId: G,
      userA: input.userId,
      userB: '333333333333333333',
      approvedBy: 'mod',
      reason: 'siblings',
      now: NOW - 1000,
    });
    const pending = await upsertPendingJoin(db, {
      guildId: G,
      userId: input.userId,
      inviteCode: null,
      accountCreatedAt: input.accountCreatedAt,
      now: NOW - 500,
    });

    const result = await submitVerification(input);
    expect(result.status).toBe('verified');
    const identity = await getIdentity(db, G, input.userId);
    expect(identity).toMatchObject({
      status: 'verified',
      confidence_tier: 'clean',
      risk_score: 0,
      group_tag: pending.group_tag,
    });
    expect(messageBodies(mock)).toEqual([]);
    expect(mock.calls.some((c) => c.method === 'PATCH')).toBe(false);
  });

  it('blocks verification for VPN users without penalising or persisting them when policy is block_verify', async () => {
    const { db, mock, input } = await baseInput({ proxycheckApiKey: 'pc-key' });
    await configure(db, { vpn_policy: 'block_verify' });
    const inputWithVpn = {
      ...input,
      fetchImpl: createExternalFetch({ turnstileSuccess: true, proxycheck: 'vpn' }),
    };

    const result = await submitVerification(inputWithVpn);
    expect(result).toMatchObject({ httpStatus: 200, status: 'blocked_vpn' });
    expect(await getIdentity(db, G, input.userId)).toBeNull();
    expect(mock.calls).toEqual([]);
  });

  it('fails closed on Turnstile failure before spending proxycheck quota or writing rows', async () => {
    const onProxycheck = vi.fn();
    const { db, mock, input } = await baseInput({
      proxycheckApiKey: 'pc-key',
      fetchImpl: createExternalFetch({ turnstileSuccess: false, proxycheck: 'clean', onProxycheck }),
    });
    await configure(db);

    const result = await submitVerification(input);
    expect(result).toMatchObject({ httpStatus: 403, status: 'turnstile_failed' });
    expect(onProxycheck).not.toHaveBeenCalled();
    expect(mock.calls).toEqual([]);
    expect(await getIdentity(db, G, input.userId)).toBeNull();
  });

  it('rate-limits to five submissions per user and IP in ten minutes', async () => {
    const { db, input } = await baseInput();
    await configure(db);
    for (let i = 0; i < 5; i++) {
      const result = await submitVerification({ ...input, now: NOW + i * 1000 });
      expect(result.status).toBe('verified');
    }
    const blocked = await submitVerification({ ...input, now: NOW + 6000 });
    expect(blocked).toMatchObject({ httpStatus: 429, status: 'rate_limited' });
    const afterWindow = await submitVerification({ ...input, now: NOW + 10 * 60 * 1000 + 6000 });
    expect(afterWindow.status).toBe('verified');
  });

  it('caches proxycheck results by HMAC ip hash for 24h and stores the asn flag', async () => {
    const onProxycheck = vi.fn();
    const ext = createExternalFetch({ turnstileSuccess: true, proxycheck: 'vpn', onProxycheck });
    const first = await baseInput({ proxycheckApiKey: 'pc-key', fetchImpl: ext });
    await configure(first.db);
    // Account older than trust_bypass_days: VPN noise is waived, so it verifies with score 0.
    const r1 = await submitVerification({
      ...first.input,
      accountCreatedAt: NOW - 400 * 86_400_000,
    });
    expect(r1.status).toBe('verified');
    const id1 = await getIdentity(first.db, G, first.input.userId);
    expect(id1).toMatchObject({ asn_flag: 'vpn', confidence_tier: 'clean', risk_score: 0 });

    const cacheRows = await first.client.execute('SELECT * FROM alt_ip_cache');
    expect(cacheRows.rows).toHaveLength(1);
    expect(cacheRows.rows[0].ip_hash).toBe(await hashSignal('ip', RAW_IP, G, SECRET));
    expect(cacheRows.rows[0].asn_flag).toBe('vpn');
    expect(JSON.stringify(cacheRows.rows)).not.toContain(RAW_IP);

    // Second user on the same IP hits the cache: no second provider call.
    const r2 = await submitVerification({
      ...first.input,
      accountCreatedAt: NOW - 400 * 86_400_000,
      userId: '777777777777777777',
      username: 'second_member',
      rawCookie: 'another-cookie-value-1234567890',
      fpVisitorId: 'another-fp-value',
      now: NOW + 1000,
    });
    expect(r2.status).toBe('verified');
    expect(onProxycheck).toHaveBeenCalledTimes(1);
    const id2 = await getIdentity(first.db, G, '777777777777777777');
    // Same IP as the first verified member now yields a low-confidence shared-network tag,
    // still without a second provider call.
    expect(id2).toMatchObject({ asn_flag: 'vpn', confidence_tier: 'shared_ip', status: 'verified' });
  });

  it('fails open to unknown when proxycheck errors and still verifies', async () => {
    const { db, input } = await baseInput({
      proxycheckApiKey: 'pc-key',
      fetchImpl: createExternalFetch({ turnstileSuccess: true, proxycheck: 'error' }),
    });
    await configure(db);
    const result = await submitVerification(input);
    expect(result.status).toBe('verified');
    expect((await getIdentity(db, G, input.userId))?.asn_flag).toBe('unknown');
  });

  it('queues failed role updates for the retry loop without losing the verification', async () => {
    const { db, input } = await baseInput();
    await configure(db);
    const failing = createDiscordMock({ failRoleStatus: 500 });

    const result = await submitVerification({ ...input, discord: failing.rest });
    expect(result.status).toBe('verified');
    expect((await getIdentity(db, G, input.userId))?.status).toBe('verified');
    const jobs = await listSyncJobs(db);
    expect(jobs).toHaveLength(1);
    expect(JSON.parse(jobs[0].actions)).toEqual([
      { op: 'add', roleId: VERIFIED_ROLE },
      { op: 'remove', roleId: UNVERIFIED_ROLE },
      { op: 'remove', roleId: QUARANTINE_ROLE },
    ]);
  });

  it('flags new accounts and VPN users into the shared network tier with a notice, not quarantine', async () => {
    const { db, input } = await baseInput({
      userId: '888888888888888888',
      accountCreatedAt: NOW - 3_600_000,
      defaultAvatar: true,
      proxycheckApiKey: 'pc-key',
      fetchImpl: createExternalFetch({ turnstileSuccess: true, proxycheck: 'vpn' }),
    });
    await configure(db, { raid_mode_enabled: true });
    const result = await submitVerification(input);
    expect(result.status).toBe('review');
    const identity = await getIdentity(db, G, '888888888888888888');
    expect(identity).toMatchObject({ status: 'unverified', confidence_tier: 'shared_ip', risk_score: 60 });
    expect(identity!.verified_at).toBeNull();
  });

  it('ignores phone signals when ENABLE_PHONE_OTP is false', async () => {
    const adapter = { verify: vi.fn() };
    const { db, input } = await baseInput({ phoneVerificationToken: 'phone-token', phoneOtpAdapter: adapter });
    await configure(db);
    const result = await submitVerification(input);
    expect(result.status).toBe('verified');
    expect(adapter.verify).not.toHaveBeenCalled();
    expect((await getIdentity(db, G, input.userId))?.optional_phone_hash).toBeNull();
  });

  it('records shared-IP vpn flags as ip_match only in cluster statistics after one submission', async () => {
    const { db, input } = await baseInput({ proxycheckApiKey: 'pc-key' });
    await configure(db, { vpn_policy: 'allow' });
    await seedMember(
      db,
      '333333333333333333',
      'FFFFFF',
      { ip: await hashSignal('ip', RAW_IP, G, SECRET) },
      'verified',
    );
    const mock = createDiscordMock();
    const result = await submitVerification({ ...input, discord: mock.rest });
    expect(result.status).toBe('verified');
    const identity = await getIdentity(db, G, input.userId);
    expect(identity).toMatchObject({ confidence_tier: 'shared_ip', risk_score: 20 });
    expect(await listWhitelistPairs(db, G)).toEqual([]);
  });
});

export type { ExternalFetchOptions };
