import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ChannelType,
  OverwriteType,
  PermissionFlagsBits,
  type Client,
  type Guild,
  type PermissionOverwriteOptions,
} from 'discord.js';
import { getGuildAsset, getGuildConfig } from '../src/core/db/index.js';
import { DiscordRest } from '../src/core/discord-api.js';
import type { DbClient } from '../src/core/types.js';
import { bootstrapGuild } from '../src/bot/auto-setup.js';
import { registerGuildCommands } from '../src/bot/commands-register.js';
import type { BotContext } from '../src/bot/context.js';
import { provisionGuild, PROVISION_AUDIT_REASON } from '../src/bot/provisioning.js';
import { IS_COMPONENTS_V2 } from '../src/core/panel.js';
import { createTestDb } from './helpers/db.js';
import { createDiscordMock } from './helpers/fakes.js';

const GUILD_ID = '111111111111111111';
const BOT_ID = '999999999999999999';
const NOW = 1_800_000_000_000;

class FakeCollection<K, V> extends Map<K, V> {
  find(fn: (value: V, key: K, collection: this) => boolean): V | undefined {
    for (const [key, value] of this) if (fn(value, key, this)) return value;
    return undefined;
  }
}

class FakeBits {
  bits = new Set<bigint>();

  get bitfield(): bigint {
    let mask = 0n;
    for (const bit of this.bits) mask |= bit;
    return mask;
  }

  has(bit: bigint): boolean {
    return this.bits.has(bit);
  }

  add(bit: bigint): void {
    this.bits.add(bit);
  }

  delete(bit: bigint): void {
    this.bits.delete(bit);
  }
}

class FakeOverwrite {
  allow = new FakeBits();
  deny = new FakeBits();
  type?: OverwriteType;
}

class FakeOverwriteManager {
  cache = new Map<string, FakeOverwrite>();
  edits: Array<{ id: string; options: PermissionOverwriteOptions; type?: OverwriteType }> = [];
  setCalls = 0;
  failCode: string | null = null;

  private apply(target: FakeOverwrite, options: PermissionOverwriteOptions): void {
    for (const [key, value] of Object.entries(options)) {
      if (value === null || value === undefined) continue;
      const bit = PermissionFlagsBits[key as keyof typeof PermissionFlagsBits];
      if (value) {
        target.allow.add(bit);
        target.deny.delete(bit);
      } else {
        target.deny.add(bit);
        target.allow.delete(bit);
      }
    }
  }

  async set(
    overwrites: Array<{ id: string; allow?: bigint[]; deny?: bigint[]; type?: OverwriteType }>,
  ): Promise<void> {
    if (this.failCode) throw { code: this.failCode };
    this.setCalls++;
    this.cache.clear();
    for (const overwrite of overwrites) {
      const target = new FakeOverwrite();
      target.type = overwrite.type;
      for (const bit of overwrite.allow ?? []) target.allow.add(bit);
      for (const bit of overwrite.deny ?? []) target.deny.add(bit);
      this.cache.set(overwrite.id, target);
    }
  }

  async edit(
    id: string,
    options: PermissionOverwriteOptions,
    overwriteOptions?: { type?: OverwriteType },
  ): Promise<FakeChannel> {
    if (this.failCode) throw { code: this.failCode };
    this.edits.push({ id, options, type: overwriteOptions?.type });
    const target = this.cache.get(id) ?? new FakeOverwrite();
    this.cache.set(id, target);
    this.apply(target, options);
    return undefined as unknown as FakeChannel;
  }
}

class FakeChannel {
  topic: string | null = null;
  permissionOverwrites = new FakeOverwriteManager();

  constructor(
    public id: string,
    public name: string,
    public type: ChannelType,
    public viewable = true,
  ) {}

  permissionsFor(_member: unknown) {
    const viewable = this.viewable;
    return { has: (bit: bigint) => viewable || bit !== PermissionFlagsBits.ViewChannel };
  }

  isThread(): boolean {
    return false;
  }

  isTextBased(): boolean {
    return this.type === ChannelType.GuildText || this.type === ChannelType.GuildAnnouncement;
  }
}

interface FakeRole {
  id: string;
  name: string;
  position: number;
  managed: boolean;
}

interface GuildOptions {
  manageRoles?: boolean;
  manageChannels?: boolean;
  botRolePosition?: number;
  existingRoles?: Array<{ name: string; position?: number }>;
  existingChannels?: Array<{
    name: string;
    type?: ChannelType;
    viewable?: boolean;
    lockErrorCode?: string;
  }>;
}

function createFakeGuild(options: GuildOptions = {}) {
  const roles = new FakeCollection<string, FakeRole>();
  const channels = new FakeCollection<string, FakeChannel>();
  const roleCreates: string[] = [];
  const channelCreates: string[] = [];
  const everyone: FakeRole = { id: GUILD_ID, name: '@everyone', position: 0, managed: false };
  const botHighest: FakeRole = {
    id: '888888888888888888',
    name: 'Alt Bot',
    position: options.botRolePosition ?? 10,
    managed: true,
  };
  roles.set(everyone.id, everyone);
  roles.set(botHighest.id, botHighest);

  let roleCounter = 0;
  for (const existing of options.existingRoles ?? []) {
    roleCounter++;
    const id = `7000000000000000${String(roleCounter).padStart(2, '0')}`;
    roles.set(id, {
      id,
      name: existing.name,
      position: existing.position ?? botHighest.position + 1,
      managed: false,
    });
  }

  let channelCounter = 0;
  const makeChannel = (name: string, type: ChannelType, viewable = true): FakeChannel => {
    channelCounter++;
    const id = `5000000000000000${String(channelCounter).padStart(2, '0')}`;
    const channel = new FakeChannel(id, name, type, viewable);
    channels.set(id, channel);
    return channel;
  };
  for (const existing of options.existingChannels ?? []) {
    const channel = makeChannel(
      existing.name,
      existing.type ?? ChannelType.GuildText,
      existing.viewable ?? true,
    );
    channel.permissionOverwrites.failCode = existing.lockErrorCode ?? null;
  }

  const permissions = new Set<bigint>();
  if (options.manageRoles !== false) permissions.add(PermissionFlagsBits.ManageRoles);
  if (options.manageChannels !== false) permissions.add(PermissionFlagsBits.ManageChannels);
  permissions.add(PermissionFlagsBits.ModerateMembers);
  permissions.add(PermissionFlagsBits.BanMembers);

  const me = {
    id: BOT_ID,
    permissions: { has: (bit: bigint) => permissions.has(bit) },
    roles: { highest: botHighest },
  };

  const guild = {
    id: GUILD_ID,
    name: 'Test Server',
    roles: {
      everyone,
      cache: roles,
      find: (fn: (role: FakeRole) => boolean) => [...roles.values()].find(fn),
      create: async (createOptions: { name: string }) => {
        roleCounter++;
        const id = `7100000000000000${String(roleCounter).padStart(2, '0')}`;
        const role: FakeRole = { id, name: createOptions.name, position: 1, managed: false };
        roles.set(id, role);
        roleCreates.push(role.name);
        return role;
      },
    },
    channels: {
      cache: channels,
      get: (id: string) => channels.get(id),
      find: (fn: (channel: FakeChannel) => boolean) => [...channels.values()].find(fn),
      create: async (createOptions: {
        name: string;
        type?: ChannelType;
        topic?: string;
        permissionOverwrites?: Array<{ id: string; allow?: bigint[]; deny?: bigint[] }>;
      }) => {
        const channel = makeChannel(createOptions.name, createOptions.type ?? ChannelType.GuildText);
        channel.topic = createOptions.topic ?? null;
        if (createOptions.permissionOverwrites) {
          await channel.permissionOverwrites.set(createOptions.permissionOverwrites);
        }
        channelCreates.push(channel.name);
        return channel;
      },
    },
    members: { me, fetchMe: async () => me },
  } as unknown as Guild;

  return {
    guild,
    state: {
      roles,
      channels,
      roleCreates,
      channelCreates,
      role: (name: string) => [...roles.values()].find((role) => role.name === name)!,
      channel: (name: string) => [...channels.values()].find((channel) => channel.name === name)!,
    },
  };
}

function makeContext(db: DbClient, rest: DiscordRest): BotContext {
  const client = {
    user: { id: BOT_ID },
    guilds: { cache: new Map() },
  } as unknown as Client;
  return {
    client,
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

async function setup(options: GuildOptions = {}) {
  const { db, client } = await createTestDb();
  const mock = createDiscordMock();
  const { guild, state } = createFakeGuild(options);
  const ctx = makeContext(db, mock.rest);
  return { db, client, mock, guild, state, ctx };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('automatic guild provisioning', () => {
  it('creates the five roles, three channels with overwrites, channel locks and the Verify card', async () => {
    const { db, mock, guild, state, ctx } = await setup({
      existingChannels: [
        { name: 'general', type: ChannelType.GuildText },
        { name: 'voice', type: ChannelType.GuildVoice },
        { name: 'General', type: ChannelType.GuildCategory },
        { name: 'welcome', type: ChannelType.GuildAnnouncement },
        // Discord's server-hub channel type rejects permission overwrite edits.
        { name: 'server-hub', type: 20 as ChannelType },
        // A private channel the bot cannot view must be skipped, not counted as a failure.
        { name: '___hidden___', type: ChannelType.GuildText, viewable: false },
      ],
    });

    const result = await provisionGuild(ctx, guild, { now: NOW });

    expect(result.createdRoles).toEqual(['Verified', 'Unverified', 'Quarantine', 'Muted', 'Alt Moderator']);
    expect(result.createdChannels).toEqual(['verify', 'alt-staff', 'mod-log']);
    expect(result.warnings).toEqual([]);
    expect(result.cardError).toBeNull();
    expect(result.cardUrl).toBe(`https://verify.example.test/verify?guild=${GUILD_ID}`);
    expect(state.roleCreates).toEqual(['Verified', 'Unverified', 'Quarantine', 'Muted', 'Alt Moderator']);
    expect(state.channelCreates).toEqual(['verify', 'alt-staff', 'mod-log']);

    const config = (await getGuildConfig(db, GUILD_ID))!;
    expect(config).toMatchObject({
      verified_role_id: state.role('Verified').id,
      unverified_role_id: state.role('Unverified').id,
      quarantine_role_id: state.role('Quarantine').id,
      muted_role_id: state.role('Muted').id,
      alt_mod_role_id: state.role('Alt Moderator').id,
      verify_channel_id: state.channel('verify').id,
      staff_alert_channel_id: state.channel('alt-staff').id,
      mod_log_channel_id: state.channel('mod-log').id,
      vpn_policy: 'review',
      auto_action_ban_evasion: false,
      raid_mode_enabled: false,
      updated_at: NOW,
    });
    expect(result.config).toEqual(config);

    // Verify channel: public read-only for @everyone, bot can post, Quarantine hidden, Muted silenced.
    const verify = state.channel('verify');
    const verifyEveryone = verify.permissionOverwrites.cache.get(GUILD_ID)!;
    expect(verifyEveryone.allow.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    expect(verifyEveryone.allow.has(PermissionFlagsBits.ReadMessageHistory)).toBe(true);
    expect(verifyEveryone.deny.has(PermissionFlagsBits.SendMessages)).toBe(true);
    const verifyBot = verify.permissionOverwrites.cache.get(BOT_ID)!;
    expect(verifyBot.allow.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    expect(verifyBot.allow.has(PermissionFlagsBits.SendMessages)).toBe(true);
    const verifyQuarantine = verify.permissionOverwrites.cache.get(config.quarantine_role_id!)!;
    expect(verifyQuarantine.deny.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    expect(verifyQuarantine.deny.has(PermissionFlagsBits.SendMessages)).toBe(true);
    const verifyMuted = verify.permissionOverwrites.cache.get(config.muted_role_id!)!;
    expect(verifyMuted.deny.has(PermissionFlagsBits.SendMessages)).toBe(true);
    expect(verifyMuted.deny.has(PermissionFlagsBits.ViewChannel)).toBe(false);

    // Staff channel: hidden from @everyone, Alt Moderator can read and post, Quarantine/Muted denied.
    const staff = state.channel('alt-staff');
    expect(staff.permissionOverwrites.cache.get(GUILD_ID)!.deny.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    const staffMod = staff.permissionOverwrites.cache.get(config.alt_mod_role_id!)!;
    expect(staffMod.allow.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    expect(staffMod.allow.has(PermissionFlagsBits.SendMessages)).toBe(true);
    expect(staffMod.allow.has(PermissionFlagsBits.ReadMessageHistory)).toBe(true);
    const staffBot = staff.permissionOverwrites.cache.get(BOT_ID)!;
    expect(staffBot.allow.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    expect(staffBot.allow.has(PermissionFlagsBits.SendMessages)).toBe(true);
    expect(
      staff.permissionOverwrites.cache.get(config.quarantine_role_id!)!.deny.has(PermissionFlagsBits.SendMessages),
    ).toBe(true);
    expect(
      staff.permissionOverwrites.cache.get(config.muted_role_id!)!.deny.has(PermissionFlagsBits.SendMessages),
    ).toBe(true);

    // Mod log: staff can read, but Alt Moderator cannot post.
    const log = state.channel('mod-log');
    expect(log.permissionOverwrites.cache.get(GUILD_ID)!.deny.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    const logMod = log.permissionOverwrites.cache.get(config.alt_mod_role_id!)!;
    expect(logMod.allow.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    expect(logMod.allow.has(PermissionFlagsBits.ReadMessageHistory)).toBe(true);
    expect(logMod.allow.has(PermissionFlagsBits.SendMessages)).toBe(false);
    expect(log.permissionOverwrites.cache.get(BOT_ID)!.allow.has(PermissionFlagsBits.SendMessages)).toBe(true);

    // Existing channels get Quarantine/Muted deny overwrites, and only those roles were edited there.
    const quarantineId = config.quarantine_role_id!;
    const mutedId = config.muted_role_id!;
    for (const name of ['general', 'voice', 'General', 'welcome']) {
      const channel = state.channel(name);
      const edits = channel.permissionOverwrites.edits;
      expect(edits.map((edit) => edit.id).sort()).toEqual([quarantineId, mutedId].sort());
      expect(edits.every((edit) => edit.type === OverwriteType.Role)).toBe(true);
      expect(edits.find((edit) => edit.id === quarantineId)!.options.ViewChannel).toBe(false);
      expect(edits.find((edit) => edit.id === mutedId)!.options.ViewChannel).toBeUndefined();
      const quarantine = channel.permissionOverwrites.cache.get(quarantineId)!;
      const muted = channel.permissionOverwrites.cache.get(mutedId)!;
      expect(quarantine.deny.has(PermissionFlagsBits.ViewChannel)).toBe(true);
      expect(muted.deny.has(PermissionFlagsBits.ViewChannel)).toBe(false);
      if (name === 'voice') {
        expect(quarantine.deny.has(PermissionFlagsBits.Connect)).toBe(true);
        expect(quarantine.deny.has(PermissionFlagsBits.Speak)).toBe(true);
        expect(muted.deny.has(PermissionFlagsBits.Connect)).toBe(true);
        expect(muted.deny.has(PermissionFlagsBits.Speak)).toBe(true);
        expect(muted.deny.has(PermissionFlagsBits.SendMessages)).toBe(false);
      } else {
        expect(quarantine.deny.has(PermissionFlagsBits.SendMessages)).toBe(true);
        expect(muted.deny.has(PermissionFlagsBits.SendMessages)).toBe(true);
      }
    }
    expect(result.lockedOverwrites).toBe(8);
    expect(result.lockFailures).toBe(0);
    // Managed channels and unsupported channel types were not touched by the generic lock pass.
    expect(state.channel('verify').permissionOverwrites.edits).toEqual([]);
    expect(state.channel('alt-staff').permissionOverwrites.edits).toEqual([]);
    expect(state.channel('server-hub').permissionOverwrites.edits).toEqual([]);
    expect(state.channel('___hidden___').permissionOverwrites.edits).toEqual([]);

    // Verify card posted once as Components V2 to the verify channel.
    const messagePosts = mock.calls.filter((call) => call.method === 'POST' && call.path.endsWith('/messages'));
    expect(messagePosts).toHaveLength(1);
    expect(messagePosts[0].path).toBe(`/channels/${verify.id}/messages`);
    expect(messagePosts[0].body!.flags).toBe(IS_COMPONENTS_V2);
    expect(JSON.stringify(messagePosts[0].body)).toContain(
      `https://verify.example.test/verify?guild=${GUILD_ID}`,
    );
    expect(await getGuildAsset(db, GUILD_ID, 'verify_card')).toEqual({
      channelId: verify.id,
      messageId: '90000000000000001',
    });
    expect(mock.calls.every((call) => call.reason === PROVISION_AUDIT_REASON || call.reason === null)).toBe(true);
  });

  it('is idempotent on later runs and edits the existing Verify card in place', async () => {
    const { db, mock, guild, state, ctx } = await setup();
    const first = await provisionGuild(ctx, guild, { now: NOW });
    expect(first.createdRoles).toHaveLength(5);
    expect(first.createdChannels).toHaveLength(3);
    const verify = state.channel('verify');
    const editsAfterFirst = verify.permissionOverwrites.edits.length;
    const postsAfterFirst = mock.calls.filter((call) => call.method === 'POST').length;
    const roleCount = state.roles.size;
    const channelCount = state.channels.size;
    expect(editsAfterFirst).toBe(0);

    const second = await provisionGuild(ctx, guild, { now: NOW + 60_000 });
    expect(second.createdRoles).toEqual([]);
    expect(second.createdChannels).toEqual([]);
    expect(second.existingRoles).toEqual(['Verified', 'Unverified', 'Quarantine', 'Muted', 'Alt Moderator']);
    expect(second.existingChannels).toEqual(['verify', 'alt-staff', 'mod-log']);
    expect(second.lockedOverwrites).toBe(0);
    expect(second.warnings).toEqual([]);
    expect(second.cardUrl).toBe(first.cardUrl);
    expect(state.roles.size).toBe(roleCount);
    expect(state.channels.size).toBe(channelCount);
    expect(state.roleCreates).toHaveLength(5);
    expect(state.channelCreates).toHaveLength(3);
    expect(state.channel('verify').permissionOverwrites.edits).toEqual([]);
    expect(state.channel('verify').permissionOverwrites.setCalls).toBe(1);

    // The second run edited the stored card message instead of posting a new one.
    const posts = mock.calls.filter((call) => call.method === 'POST');
    expect(posts).toHaveLength(postsAfterFirst);
    const edits = mock.calls.filter((call) => call.method === 'PATCH');
    expect(edits).toHaveLength(1);
    expect(edits[0].path).toBe(`/channels/${verify.id}/messages/90000000000000001`);
    expect((await getGuildConfig(db, GUILD_ID))!.verify_channel_id).toBe(verify.id);
    expect((await getGuildAsset(db, GUILD_ID, 'verify_card'))!.messageId).toBe('90000000000000001');
  });

  it('adopts existing same-name roles and channels instead of creating duplicates, and warns about hierarchy', async () => {
    const { guild, state, ctx } = await setup({
      botRolePosition: 5,
      existingRoles: [
        { name: 'Verified', position: 6 },
        { name: 'Alt Moderator', position: 3 },
      ],
      existingChannels: [{ name: 'verify' }, { name: 'alt-staff' }],
    });

    const result = await provisionGuild(ctx, guild, { now: NOW });

    expect(state.roleCreates).toEqual(['Unverified', 'Quarantine', 'Muted']);
    expect(state.channelCreates).toEqual(['mod-log']);
    expect(result.createdRoles).toEqual(['Unverified', 'Quarantine', 'Muted']);
    expect(result.createdChannels).toEqual(['mod-log']);
    expect(result.config.verified_role_id).toBe(state.role('Verified').id);
    expect(result.config.alt_mod_role_id).toBe(state.role('Alt Moderator').id);
    expect(result.config.verify_channel_id).toBe(state.channel('verify').id);
    expect(result.config.staff_alert_channel_id).toBe(state.channel('alt-staff').id);

    // Adopted channels received managed overwrites even though they were not newly created.
    const verify = state.channel('verify');
    const staff = state.channel('alt-staff');
    expect(verify.permissionOverwrites.setCalls).toBe(1);
    expect(staff.permissionOverwrites.setCalls).toBe(1);
    expect(verify.permissionOverwrites.cache.get(GUILD_ID)!.deny.has(PermissionFlagsBits.SendMessages)).toBe(true);
    expect(staff.permissionOverwrites.cache.get(GUILD_ID)!.deny.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    expect(staff.permissionOverwrites.cache.get(result.config.alt_mod_role_id!)!.allow.has(PermissionFlagsBits.SendMessages)).toBe(true);

    // Verified sits above the bot's highest role; Alt Moderator does not.
    expect(result.warnings).toContain(
      `Move the bot's role above the "Verified" role or it cannot assign or remove it.`,
    );
    expect(result.warnings.some((warning) => warning.includes('"Alt Moderator"'))).toBe(false);
  });

  it('saves partial progress and warns when Manage Channels is missing, then finishes after permission is granted', async () => {
    const { db, mock, guild, state, ctx } = await setup({ manageChannels: false });

    const partial = await provisionGuild(ctx, guild, { now: NOW });
    expect(partial.createdRoles).toHaveLength(5);
    expect(partial.createdChannels).toEqual([]);
    expect(partial.config.verified_role_id).toBe(state.role('Verified').id);
    expect(partial.config.verify_channel_id).toBeNull();
    expect(partial.cardUrl).toBeNull();
    expect(partial.cardError).toBeNull();
    expect(partial.warnings).toContain(
      'The bot is missing Manage Channels, so it could not create the missing channels.',
    );
    expect(partial.warnings.some((warning) => warning.startsWith('Auto-setup could not finish'))).toBe(true);
    expect(mock.calls.filter((call) => call.method === 'POST')).toEqual([]);
    expect((await getGuildConfig(db, GUILD_ID))!.verify_channel_id).toBeNull();

    // Grant Manage Channels and rerun: existing roles are reused and channels are created.
    (guild.members.me as unknown as { permissions: { has(bit: bigint): boolean } }).permissions = {
      has: (bit: bigint) =>
        bit === PermissionFlagsBits.ManageRoles ||
        bit === PermissionFlagsBits.ManageChannels ||
        bit === PermissionFlagsBits.ModerateMembers ||
        bit === PermissionFlagsBits.BanMembers,
    };
    const complete = await provisionGuild(ctx, guild, { now: NOW + 1000 });
    expect(complete.createdRoles).toEqual([]);
    expect(complete.createdChannels).toEqual(['verify', 'alt-staff', 'mod-log']);
    expect(complete.cardUrl).toContain(`/verify?guild=${GUILD_ID}`);
    expect(complete.warnings).toEqual([]);
    expect(await getGuildAsset(db, GUILD_ID, 'verify_card')).not.toBeNull();
  });

  it('defers roles and channels when Manage Roles is missing, then creates them once granted', async () => {
    const { guild, state, ctx } = await setup({
      manageRoles: false,
      existingChannels: [{ name: 'general', type: ChannelType.GuildText }],
    });

    const partial = await provisionGuild(ctx, guild, { now: NOW });
    expect(partial.createdRoles).toEqual([]);
    expect(partial.createdChannels).toEqual([]);
    expect(partial.config.verified_role_id).toBeNull();
    expect(partial.config.verify_channel_id).toBeNull();
    expect(partial.warnings).toContain(
      'The bot is missing Manage Roles, so it could not create the missing roles or configure the verification channels.',
    );
    // Channels are not created without overwrites; existing channels are not touched.
    expect(state.channelCreates).toEqual([]);
    expect(state.channel('general').permissionOverwrites.edits).toEqual([]);
    expect(partial.cardUrl).toBeNull();
    expect(partial.warnings.some((warning) => warning.startsWith('Auto-setup could not finish'))).toBe(true);

    (guild.members.me as unknown as { permissions: { has(bit: bigint): boolean } }).permissions = {
      has: (bit: bigint) =>
        bit === PermissionFlagsBits.ManageRoles ||
        bit === PermissionFlagsBits.ManageChannels ||
        bit === PermissionFlagsBits.ModerateMembers ||
        bit === PermissionFlagsBits.BanMembers,
    };
    const fixed = await provisionGuild(ctx, guild, { now: NOW + 1000 });
    expect(fixed.createdRoles).toEqual(['Verified', 'Unverified', 'Quarantine', 'Muted', 'Alt Moderator']);
    expect(fixed.createdChannels).toEqual(['verify', 'alt-staff', 'mod-log']);
    expect(fixed.existingChannels).toEqual([]);
    expect(state.channel('verify').permissionOverwrites.setCalls).toBe(1);
    expect(state.channel('alt-staff').permissionOverwrites.setCalls).toBe(1);
    expect(state.channel('general').permissionOverwrites.edits).toHaveLength(2);
    expect(fixed.warnings).toEqual([]);
    expect(fixed.cardUrl).toContain(`/verify?guild=${GUILD_ID}`);
  });

  it('skips the Verify card when postCard is false and keeps existing channels unlocked on request', async () => {
    const { guild, state, ctx } = await setup({
      existingChannels: [{ name: 'general', type: ChannelType.GuildText }],
    });
    const result = await provisionGuild(ctx, guild, {
      now: NOW,
      postCard: false,
      applyChannelLocks: false,
    });
    expect(result.cardUrl).toBeNull();
    expect(result.cardError).toBeNull();
    expect(result.lockedOverwrites).toBe(0);
    expect(state.channel('general').permissionOverwrites.edits).toEqual([]);
    expect(state.channel('verify').permissionOverwrites.setCalls).toBe(1);
  });

  it('restores drifted managed overwrites on existing configured channels and avoids writes when clean', async () => {
    const { guild, state, ctx } = await setup();
    const first = await provisionGuild(ctx, guild, { now: NOW, postCard: false });
    expect(first.repairedChannels).toEqual([]);
    const config = first.config;
    const verify = state.channel('verify');
    const staff = state.channel('alt-staff');
    const log = state.channel('mod-log');
    const setCalls = () => [
      verify.permissionOverwrites.setCalls,
      staff.permissionOverwrites.setCalls,
      log.permissionOverwrites.setCalls,
    ];
    expect(setCalls()).toEqual([1, 1, 1]);

    // Drift #verify: @everyone is allowed to post again.
    await verify.permissionOverwrites.edit(GUILD_ID, { SendMessages: true });
    // Drift #alt-staff: the Alt Moderator overwrite is removed.
    staff.permissionOverwrites.cache.delete(config.alt_mod_role_id!);
    // Drift #mod-log: @everyone gains an extra permission that is not in the managed set.
    log.permissionOverwrites.cache.get(GUILD_ID)!.allow.add(PermissionFlagsBits.ManageMessages);

    const repaired = await provisionGuild(ctx, guild, { now: NOW + 60_000, postCard: false });
    expect(repaired.repairedChannels.sort()).toEqual(['alt-staff', 'mod-log', 'verify']);
    expect(repaired.createdRoles).toEqual([]);
    expect(repaired.createdChannels).toEqual([]);
    expect(repaired.lockedOverwrites).toBe(0);
    expect(repaired.warnings).toEqual([]);
    expect(setCalls()).toEqual([2, 2, 2]);

    const verifyEveryone = verify.permissionOverwrites.cache.get(GUILD_ID)!;
    expect(verifyEveryone.deny.has(PermissionFlagsBits.SendMessages)).toBe(true);
    expect(verifyEveryone.allow.has(PermissionFlagsBits.SendMessages)).toBe(false);
    const staffMod = staff.permissionOverwrites.cache.get(config.alt_mod_role_id!)!;
    expect(staffMod.allow.has(PermissionFlagsBits.ViewChannel)).toBe(true);
    expect(staffMod.allow.has(PermissionFlagsBits.SendMessages)).toBe(true);
    const logEveryone = log.permissionOverwrites.cache.get(GUILD_ID)!;
    expect(logEveryone.allow.has(PermissionFlagsBits.ManageMessages)).toBe(false);
    expect(logEveryone.deny.has(PermissionFlagsBits.ViewChannel)).toBe(true);

    // The next clean run must not rewrite any managed channel.
    const clean = await provisionGuild(ctx, guild, { now: NOW + 120_000, postCard: false });
    expect(clean.repairedChannels).toEqual([]);
    expect(clean.lockedOverwrites).toBe(0);
    expect(clean.warnings).toEqual([]);
    expect(setCalls()).toEqual([2, 2, 2]);
  });

  it('counts a failed channel lock once per overwrite', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const { guild, ctx } = await setup({
      existingChannels: [{ name: 'general', lockErrorCode: '50013' }],
    });

    const result = await provisionGuild(ctx, guild, { now: NOW, postCard: false });

    expect(result.lockFailures).toBe(2);
    expect(result.lockedOverwrites).toBe(0);
    expect(result.warnings).toContain(
      "Could not add Quarantine/Muted locks to 2 channel overwrite(s). Check the bot's Manage Roles permission and channel access.",
    );
    expect(warn).toHaveBeenCalledTimes(2);
  });
});

describe('bootstrap on startup and guild join', () => {
  it('registers guild commands and provisions the guild', async () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const { db, mock, guild, state, ctx } = await setup();

    await bootstrapGuild(ctx, guild);

    const commandCall = mock.calls.find(
      (call) => call.method === 'PUT' && call.path === `/applications/client-id/guilds/${GUILD_ID}/commands`,
    );
    expect(commandCall).toBeDefined();
    const commands = commandCall!.body as unknown as Array<{ name: string }>;
    expect(commands.map((command) => command.name)).toEqual(['alt', 'Check Alts']);
    expect((await getGuildConfig(db, GUILD_ID))?.verified_role_id).toBe(state.role('Verified').id);
    expect(await getGuildAsset(db, GUILD_ID, 'verify_card')).not.toBeNull();
    expect(warn).not.toHaveBeenCalled();
    expect(log.mock.calls.map((args) => String(args[0])).join('\n')).toContain('Auto-setup in "Test Server"');
    expect(log.mock.calls.map((args) => String(args[0])).join('\n')).toContain('Slash commands are ready');
  });

  it('still provisions when command registration fails and reports the warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
    const { db, guild, ctx } = await setup();
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.pathname.includes('/commands')) {
        return new Response(JSON.stringify({ code: 50001, message: 'Missing Access' }), {
          status: 403,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if ((init?.method ?? 'GET') === 'POST' && url.pathname.endsWith('/messages')) {
        return new Response(JSON.stringify({ id: '90000000000000002', channel_id: '1' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(null, { status: 204 });
    }) as typeof fetch;
    const failing = makeContext(db, new DiscordRest('bot-token', 'https://discord.test/api/v10', fetchImpl));

    await bootstrapGuild(failing, guild);

    expect((await getGuildConfig(db, GUILD_ID))?.verified_role_id).not.toBeNull();
    expect(await getGuildAsset(db, GUILD_ID, 'verify_card')).not.toBeNull();
    expect(warn.mock.calls.map((args) => String(args[0])).join('\n')).toContain(
      'Could not register slash commands in "Test Server"',
    );
    expect(log.mock.calls.map((args) => String(args[0])).join('\n')).toContain('Auto-setup in "Test Server"');
  });

  it('only bootstraps DISCORD_GUILD_ID when that optional allow-list is set', async () => {
    vi.spyOn(console, 'log').mockImplementation(() => undefined);
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const { db, mock, guild, ctx } = await setup();
    const restricted: BotContext = {
      ...ctx,
      env: { ...ctx.env, DISCORD_GUILD_ID: '123456789012345678' },
    };
    await bootstrapGuild(restricted, guild);
    expect(mock.calls).toEqual([]);
    expect(await getGuildConfig(db, GUILD_ID)).toBeNull();

    const allowed: BotContext = {
      ...ctx,
      env: { ...ctx.env, DISCORD_GUILD_ID: GUILD_ID },
    };
    await bootstrapGuild(allowed, guild);
    expect((await getGuildConfig(db, GUILD_ID))?.verified_role_id).not.toBeNull();
    expect(mock.calls.some((call) => call.path === `/applications/client-id/guilds/${GUILD_ID}/commands`)).toBe(true);
  });

  it('registerGuildCommands sends only the two command payloads', async () => {
    const mock = createDiscordMock();
    await registerGuildCommands(mock.rest, 'client-id', GUILD_ID);
    expect(mock.calls).toHaveLength(1);
    expect(mock.calls[0]).toMatchObject({
      method: 'PUT',
      path: `/applications/client-id/guilds/${GUILD_ID}/commands`,
    });
    const payload = mock.calls[0].body as unknown as Array<{ name: string; type?: number }>;
    expect(payload).toHaveLength(2);
    expect(payload.find((command) => command.name === 'Check Alts')?.type).toBe(2);
  });
});
