import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Client, Guild, GuildBan, GuildMember } from 'discord.js';

vi.mock('../src/bot/auto-setup.js', () => ({
  bootstrapGuild: vi.fn(async () => undefined),
}));

import { bootstrapGuild } from '../src/bot/auto-setup.js';
import type { BotContext } from '../src/bot/context.js';
import { onBanAdd, onMemberAdd } from '../src/bot/events.js';
import {
  addTimedAction,
  ensureGuildConfig,
  getIdentity,
  listTimedActionsForUser,
  recordJoin,
  saveGuildConfig,
  upsertPendingJoin,
} from '../src/core/db/index.js';
import { createTestDb } from './helpers/db.js';
import { createDiscordMock } from './helpers/fakes.js';

const GUILD_ID = '111111111111111111';
const USER_ID = '222222222222222222';
const MUTED_ROLE = '633333333333333333';
const UNVERIFIED_ROLE = '644444444444444444';
const NOW = 1_800_000_000_000;

function makeContext(db: BotContext['db'], rest: BotContext['rest']): BotContext {
  return {
    client: { guilds: { cache: new Map() } } as unknown as Client,
    db,
    rest,
    env: {
      DISCORD_BOT_TOKEN: 'bot-token',
      DISCORD_CLIENT_ID: 'client-id',
      DB_URL: 'libsql://unused.invalid',
      ALT_HMAC_SECRET: 'x'.repeat(40),
      VERIFY_BASE_URL: 'https://verify.example.test',
    },
    invites: { resolve: async () => null },
  };
}

function makeGuild(): Guild {
  return { id: GUILD_ID, name: 'Test Server' } as unknown as Guild;
}

const mockedBootstrap = vi.mocked(bootstrapGuild);

beforeEach(() => {
  mockedBootstrap.mockReset();
  mockedBootstrap.mockResolvedValue(undefined);
});

describe('onMemberAdd', () => {
  it('provisions the guild and continues when the first join races auto-setup', async () => {
    const { db } = await createTestDb();
    const mock = createDiscordMock();
    const ctx = makeContext(db, mock.rest);
    const guild = makeGuild();
    mockedBootstrap.mockImplementationOnce(async (bootstrapCtx, bootstrapGuildArg) => {
      const config = await ensureGuildConfig(bootstrapCtx.db, bootstrapGuildArg.id, NOW);
      config.unverified_role_id = UNVERIFIED_ROLE;
      await saveGuildConfig(bootstrapCtx.db, config);
    });
    const sent: string[] = [];
    const member = {
      id: USER_ID,
      user: { bot: false, createdTimestamp: NOW - 86_400_000 },
      guild,
      send: async (payload: { content?: string }) => {
        sent.push(payload.content ?? '');
      },
    } as unknown as GuildMember;

    await onMemberAdd(ctx, member);

    expect(mockedBootstrap).toHaveBeenCalledTimes(1);
    expect(mockedBootstrap.mock.calls[0][1]).toBe(guild);
    const identity = await getIdentity(db, GUILD_ID, USER_ID);
    expect(identity?.status).toBe('unverified');
    expect(
      mock.calls.some(
        (call) =>
          call.method === 'PUT' &&
          call.path === `/guilds/${GUILD_ID}/members/${USER_ID}/roles/${UNVERIFIED_ROLE}`,
      ),
    ).toBe(true);
    expect(sent).toHaveLength(1);
    expect(sent[0]).toContain(`https://verify.example.test/verify?guild=${GUILD_ID}`);
  });

  it('does nothing when the guild is still unconfigured after the bootstrap attempt', async () => {
    const { db } = await createTestDb();
    const mock = createDiscordMock();
    const ctx = makeContext(db, mock.rest);
    const sent: string[] = [];
    const member = {
      id: USER_ID,
      user: { bot: false, createdTimestamp: NOW - 86_400_000 },
      guild: makeGuild(),
      send: async (payload: { content?: string }) => {
        sent.push(payload.content ?? '');
      },
    } as unknown as GuildMember;

    await onMemberAdd(ctx, member);

    expect(mockedBootstrap).toHaveBeenCalledTimes(1);
    expect(await getIdentity(db, GUILD_ID, USER_ID)).toBeNull();
    expect(mock.calls).toEqual([]);
    expect(sent).toEqual([]);
  });
});

describe('onBanAdd', () => {
  it('marks the identity banned and clears pending timed mute rows', async () => {
    const { db } = await createTestDb();
    const mock = createDiscordMock();
    const ctx = makeContext(db, mock.rest);
    await ensureGuildConfig(db, GUILD_ID, NOW);
    await upsertPendingJoin(db, {
      guildId: GUILD_ID,
      userId: USER_ID,
      inviteCode: null,
      accountCreatedAt: NOW - 86_400_000,
      now: NOW,
    });
    await recordJoin(db, GUILD_ID, USER_ID, NOW);
    await addTimedAction(db, {
      guildId: GUILD_ID,
      userId: USER_ID,
      action: 'unmute',
      roleId: MUTED_ROLE,
      expiresAt: NOW + 3_600_000,
      now: NOW,
    });
    expect(await listTimedActionsForUser(db, GUILD_ID, USER_ID)).toHaveLength(1);

    const ban = {
      guild: makeGuild(),
      user: { id: USER_ID, username: 'Bad Actor', createdTimestamp: NOW - 86_400_000 },
    } as unknown as GuildBan;

    await onBanAdd(ctx, ban);

    expect((await getIdentity(db, GUILD_ID, USER_ID))?.status).toBe('banned');
    expect(await listTimedActionsForUser(db, GUILD_ID, USER_ID)).toEqual([]);
  });

  it('ignores bans in guilds that are not configured', async () => {
    const { db } = await createTestDb();
    const mock = createDiscordMock();
    const ctx = makeContext(db, mock.rest);
    const ban = {
      guild: makeGuild(),
      user: { id: USER_ID, username: 'Nobody', createdTimestamp: NOW - 86_400_000 },
    } as unknown as GuildBan;

    await onBanAdd(ctx, ban);

    expect(await getIdentity(db, GUILD_ID, USER_ID)).toBeNull();
  });
});
