import { describe, expect, it } from 'vitest';
import {
  deleteClusterPanel,
  publishVerifyCard,
  refreshClusterPanel,
  verifyUrl,
} from '../src/core/panel-service.js';
import { DiscordRest } from '../src/core/discord-api.js';
import {
  getClusterIdentities,
  getGuildAsset,
  getPanel,
  insertSignalEvent,
  saveVerificationIdentity,
} from '../src/core/db/index.js';
import { IS_COMPONENTS_V2, PANEL_PAGE_SIZE } from '../src/core/panel.js';
import { createTestDb } from './helpers/db.js';

const G = '111111111111111111';
const STAFF = '555555555555555555';
const NOW = 1_800_000_000_000;

interface MessageCall {
  method: string;
  path: string;
  body: Record<string, unknown> | null;
}

function createMessageMock(options: { failNextEditStatus?: number; failNextEditCode?: number } = {}) {
  const calls: MessageCall[] = [];
  let counter = 0;
  let failNextEdit = options.failNextEditStatus ?? 0;
  let failCode = options.failNextEditCode ?? 10008;

  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init?.method ?? 'GET').toUpperCase();
    const path = url.pathname.replace(/^\/api\/v10/, '');
    const body = typeof init?.body === 'string' ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    calls.push({ method, path, body });

    const postMatch = /^\/channels\/([^/]+)\/messages$/.exec(path);
    if (method === 'POST' && postMatch) {
      counter++;
      return new Response(JSON.stringify({ id: `8000000000000000${counter}`, channel_id: postMatch[1] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (method === 'PATCH' && /^\/channels\/[^/]+\/messages\/[^/]+$/.test(path) && failNextEdit) {
      const status = failNextEdit;
      failNextEdit = 0;
      return new Response(JSON.stringify({ code: failCode, message: 'Unknown target' }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(null, { status: 204 });
  }) as typeof fetch;

  return { calls, rest: new DiscordRest('t', 'https://discord.test/api/v10', fetchImpl) };
}

async function seedCluster(
  db: Awaited<ReturnType<typeof createTestDb>>['db'],
  tag: string,
  count: number,
): Promise<void> {
  for (let i = 0; i < count; i++) {
    const userId = `3000000000000000${String(i + 10)}`;
    await saveVerificationIdentity(db, {
      guildId: G,
      userId,
      hashes: { ip: null, cookie: `secret-cookie-hash-${i}`, fp: `secret-fp-hash-${i}`, phone: null },
      asnFlag: 'clean',
      riskScore: 0,
      tier: 'clean',
      groupTag: tag,
      status: i === 1 ? 'quarantined' : i === 2 ? 'left' : i === 3 ? 'banned' : 'verified',
      accountCreatedAt: NOW - (i + 1) * 86_400_000,
      inviteCode: i === 0 ? 'promo' : null,
      verifiedAt: i === 0 ? NOW - 5000 : null,
      now: NOW - 10000 + i,
    });
  }
}

describe('alert panel lifecycle', () => {
  it('creates a Components V2 panel, paginates, and edits the same message live', async () => {
    const { db } = await createTestDb();
    await seedCluster(db, 'AB12CD', 10);
    await insertSignalEvent(db, {
      guildId: G,
      userId: '300000000000000010',
      groupTag: 'AB12CD',
      signals: ['cookie_match', 'banned_link'],
      riskScore: 90,
      now: NOW - 100,
    });
    const mock = createMessageMock();

    const created = await refreshClusterPanel({
      db,
      discord: mock.rest,
      guildId: G,
      groupTag: 'AB12CD',
      now: NOW,
      fallbackChannelId: STAFF,
    });
    expect(created).not.toBeNull();
    expect(created!.panel).toMatchObject({
      channel_id: STAFF,
      page: 0,
      tier: 'ban_evasion',
      score: 90,
      signals: ['cookie_match', 'banned_link'],
    });
    expect(created!.payload.flags).toBe(IS_COMPONENTS_V2);
    expect(created!.payload.totalPages).toBe(Math.ceil(10 / PANEL_PAGE_SIZE));
    expect(created!.payload.page).toBe(0);
    expect(mock.calls).toHaveLength(1);
    expect(mock.calls[0].method).toBe('POST');
    expect(mock.calls[0].body!.flags).toBe(IS_COMPONENTS_V2);

    const firstBody = JSON.stringify(mock.calls[0].body);
    expect(firstBody).toContain('Ban Evasion');
    expect(firstBody).toContain('#AB12CD');
    expect(firstBody).toContain('Cookie Match');
    expect(firstBody).toContain('Banned Link');
    expect(firstBody).toContain('Quarantined');
    expect(firstBody).toContain('Left');
    expect(firstBody).toContain('Verified');
    expect(firstBody).not.toContain('secret-cookie-hash');
    expect(firstBody).not.toContain('secret-fp-hash');
    // Only the first page of accounts is rendered.
    expect(firstBody).toContain('300000000000000010');
    expect(firstBody).not.toContain('300000000000000019');

    // Second refresh (page 1) edits the same message and records the last action.
    const edited = await refreshClusterPanel({
      db,
      discord: mock.rest,
      guildId: G,
      groupTag: 'AB12CD',
      now: NOW + 5000,
      page: 1,
      lastAction: 'Timeout by <@1>: 1/1 target(s) succeeded',
    });
    expect(mock.calls).toHaveLength(2);
    expect(mock.calls[1].method).toBe('PATCH');
    expect(mock.calls[1].path).toBe(`/channels/${STAFF}/messages/${created!.panel.message_id}`);
    expect(edited!.payload.page).toBe(1);
    expect(edited!.panel).toMatchObject({
      page: 1,
      last_action: 'Timeout by <@1>: 1/1 target(s) succeeded',
      message_id: created!.panel.message_id,
      tier: 'ban_evasion',
      score: 90,
    });
    const editedBody = JSON.stringify(mock.calls[1].body);
    expect(editedBody).toContain('Last action: Timeout by <@1>');
    expect(editedBody).toContain('300000000000000019');
    expect(editedBody).not.toContain('300000000000000010');
    expect(editedBody).toContain('Page 2/2');

    // Out-of-range pages clamp to the last page.
    const clamped = await refreshClusterPanel({
      db,
      discord: mock.rest,
      guildId: G,
      groupTag: 'AB12CD',
      now: NOW + 9000,
      page: 99,
    });
    expect(clamped!.payload.page).toBe(edited!.payload.totalPages - 1);
    expect((await getPanel(db, G, 'AB12CD'))!.page).toBe(edited!.payload.totalPages - 1);
  });

  it('recreates the panel in the fallback channel when the stored channel was deleted', async () => {
    const { db } = await createTestDb();
    await seedCluster(db, 'ACDC02', 2);
    const mock = createMessageMock();
    const first = await refreshClusterPanel({
      db,
      discord: mock.rest,
      guildId: G,
      groupTag: 'ACDC02',
      now: NOW,
      fallbackChannelId: STAFF,
    });
    expect(first!.panel.channel_id).toBe(STAFF);

    // Simulate the panel channel being deleted: Discord returns 404 Unknown Channel.
    const deletedMock = createMessageMock({ failNextEditStatus: 404, failNextEditCode: 10003 });
    const fallback = '566666666666666666';
    const moved = await refreshClusterPanel({
      db,
      discord: deletedMock.rest,
      guildId: G,
      groupTag: 'ACDC02',
      now: NOW + 1000,
      fallbackChannelId: fallback,
    });

    expect(deletedMock.calls.map((c) => `${c.method} ${c.path.split('/').slice(0, 4).join('/')}`)).toEqual([
      `PATCH /channels/${STAFF}/messages`,
      `POST /channels/${fallback}/messages`,
      `DELETE /channels/${STAFF}/messages`,
    ]);
    expect(moved!.panel.channel_id).toBe(fallback);
    expect((await getPanel(db, G, 'ACDC02'))!.channel_id).toBe(fallback);
  });

  it('recreates the panel when the stored message was deleted in Discord', async () => {
    const { db } = await createTestDb();
    await seedCluster(db, 'ACDC01', 2);
    const mock = createMessageMock({ failNextEditStatus: 404 });

    const first = await refreshClusterPanel({
      db,
      discord: mock.rest,
      guildId: G,
      groupTag: 'ACDC01',
      now: NOW,
      fallbackChannelId: STAFF,
    });
    const second = await refreshClusterPanel({
      db,
      discord: mock.rest,
      guildId: G,
      groupTag: 'ACDC01',
      now: NOW + 1000,
      page: 0,
    });
    expect(mock.calls.map((c) => c.method)).toEqual(['POST', 'PATCH', 'POST']);
    expect(second!.panel.message_id).not.toBe(first!.panel.message_id);
    expect((await getPanel(db, G, 'ACDC01'))!.message_id).toBe(second!.panel.message_id);
  });

  it('does not create a panel without a fallback channel and deletes merged panels', async () => {
    const { db } = await createTestDb();
    await seedCluster(db, 'DEAD01', 1);
    const mock = createMessageMock();
    expect(
      await refreshClusterPanel({ db, discord: mock.rest, guildId: G, groupTag: 'DEAD01', now: NOW }),
    ).toBeNull();
    expect(mock.calls).toEqual([]);
    expect(await getClusterIdentities(db, G, 'DEAD01')).toHaveLength(1);

    await refreshClusterPanel({
      db,
      discord: mock.rest,
      guildId: G,
      groupTag: 'DEAD01',
      now: NOW,
      fallbackChannelId: STAFF,
    });
    const panel = (await getPanel(db, G, 'DEAD01'))!;
    await deleteClusterPanel({ db, discord: mock.rest, guildId: G, groupTag: 'DEAD01' });
    expect(mock.calls.at(-1)).toMatchObject({
      method: 'DELETE',
      path: `/channels/${STAFF}/messages/${panel.message_id}`,
    });
    expect(await getPanel(db, G, 'DEAD01')).toBeNull();
    // Deleting again is a no-op.
    const callsBefore = mock.calls.length;
    await deleteClusterPanel({ db, discord: mock.rest, guildId: G, groupTag: 'DEAD01' });
    expect(mock.calls).toHaveLength(callsBefore);
  });

  it('uses the highest stored risk when no signal event exists yet', async () => {
    const { db } = await createTestDb();
    await saveVerificationIdentity(db, {
      guildId: G,
      userId: '300000000000000099',
      hashes: { ip: null, cookie: 'h', fp: null, phone: null },
      asnFlag: 'unknown',
      riskScore: 75,
      tier: 'likely_alt',
      groupTag: 'BEEF01',
      status: 'quarantined',
      accountCreatedAt: NOW - 86_400_000,
      inviteCode: null,
      verifiedAt: null,
      now: NOW,
    });
    const mock = createMessageMock();
    const result = await refreshClusterPanel({
      db,
      discord: mock.rest,
      guildId: G,
      groupTag: 'BEEF01',
      now: NOW,
      fallbackChannelId: STAFF,
    });
    expect(result!.panel).toMatchObject({ tier: 'likely_alt', score: 75, signals: [] });
    expect(JSON.stringify(mock.calls[0].body)).toContain('Likely Alt');
  });
});

describe('verify card', () => {
  it('posts, edits, and relocates the Components V2 verify card', async () => {
    const { db } = await createTestDb();
    const mock = createMessageMock();
    expect(verifyUrl('https://verify.example.test///', G)).toBe(`https://verify.example.test/verify?guild=${G}`);

    const first = await publishVerifyCard({
      db,
      discord: mock.rest,
      guildId: G,
      channelId: STAFF,
      baseUrl: 'https://verify.example.test',
      now: NOW,
    });
    expect(mock.calls).toHaveLength(1);
    expect(mock.calls[0].method).toBe('POST');
    expect(mock.calls[0].path).toBe(`/channels/${STAFF}/messages`);
    expect(mock.calls[0].body!.flags).toBe(IS_COMPONENTS_V2);
    const body = JSON.stringify(mock.calls[0].body);
    expect(body).toContain(`https://verify.example.test/verify?guild=${G}`);
    expect(body).toContain('"style":5');
    expect(body).toContain('Verify');
    expect(await getGuildAsset(db, G, 'verify_card')).toEqual({
      channelId: STAFF,
      messageId: first.messageId,
    });

    const second = await publishVerifyCard({
      db,
      discord: mock.rest,
      guildId: G,
      channelId: STAFF,
      baseUrl: 'https://verify.example.test',
      now: NOW + 1000,
    });
    expect(second.messageId).toBe(first.messageId);
    expect(mock.calls.map((c) => c.method)).toEqual(['POST', 'PATCH']);

    const otherChannel = '577777777777777777';
    const moved = await publishVerifyCard({
      db,
      discord: mock.rest,
      guildId: G,
      channelId: otherChannel,
      baseUrl: 'https://verify.example.test',
      now: NOW + 2000,
    });
    expect(moved.messageId).not.toBe(first.messageId);
    expect(mock.calls.slice(2).map((c) => `${c.method} ${c.path}`)).toEqual([
      `POST /channels/${otherChannel}/messages`,
      `DELETE /channels/${STAFF}/messages/${first.messageId}`,
    ]);
    expect(await getGuildAsset(db, G, 'verify_card')).toEqual({
      channelId: otherChannel,
      messageId: moved.messageId,
    });
  });
});
