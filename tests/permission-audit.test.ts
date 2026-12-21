import { describe, expect, it } from 'vitest';
import { ChannelType, PermissionFlagsBits, type Guild } from 'discord.js';
import { auditGuildPermissions } from '../src/bot/permission-audit.js';

const GUILD = '111111111111111111';
const QUARANTINE = '633333333333333333';
const MUTED = '644444444444444444';

class Bits {
  readonly set = new Set<bigint>();

  has(bit: bigint): boolean {
    return this.set.has(bit);
  }
}

class Overwrite {
  readonly allow = new Bits();
  readonly deny = new Bits();

  constructor(options: { allow?: bigint[]; deny?: bigint[] }) {
    for (const bit of options.allow ?? []) this.allow.set.add(bit);
    for (const bit of options.deny ?? []) this.deny.set.add(bit);
  }
}

interface ChannelInput {
  id: string;
  name: string;
  type: ChannelType;
  overwrites?: Record<string, { allow?: bigint[]; deny?: bigint[] }>;
  parent?: ChannelInput;
}

interface FakeChannel {
  id: string;
  name: string;
  type: ChannelType;
  parent: FakeChannel | null;
  permissionOverwrites: { cache: Map<string, Overwrite> };
  isThread(): boolean;
}

function makeChannel(input: ChannelInput): FakeChannel {
  const cache = new Map<string, Overwrite>();
  for (const [roleId, options] of Object.entries(input.overwrites ?? {})) {
    cache.set(roleId, new Overwrite(options));
  }
  return {
    id: input.id,
    name: input.name,
    type: input.type,
    parent: null,
    permissionOverwrites: { cache },
    isThread: () => false,
  };
}

function makeGuild(
  channels: ChannelInput[],
  everyonePermissions: bigint[] = [
    PermissionFlagsBits.ViewChannel,
    PermissionFlagsBits.SendMessages,
    PermissionFlagsBits.Connect,
  ],
): Guild {
  const built = new Map<string, ReturnType<typeof makeChannel>>();
  for (const input of channels) built.set(input.id, makeChannel(input));
  for (const input of channels) {
    if (input.parent) built.get(input.id)!.parent = built.get(input.parent.id) ?? null;
  }
  return {
    id: GUILD,
    roles: {
      everyone: {
        permissions: { has: (bit: bigint) => everyonePermissions.includes(bit) },
      },
    },
    channels: { cache: built },
  } as unknown as Guild;
}

// Explicit Denied overrides on a text channel for both managed roles.
const TEXT_ROLE_LOCKS = {
  [QUARANTINE]: { deny: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages] },
  [MUTED]: { deny: [PermissionFlagsBits.SendMessages] },
};

// Explicit Denied overrides on a voice channel for both managed roles.
const VOICE_ROLE_LOCKS = {
  [QUARANTINE]: { deny: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.Connect] },
  [MUTED]: { deny: [PermissionFlagsBits.Connect] },
};

const CONFIG = { quarantine_role_id: QUARANTINE, muted_role_id: MUTED };

describe('auditGuildPermissions', () => {
  it('reports public channels where @everyone can still post or connect', () => {
    const guild = makeGuild([
      { id: '1', name: 'general', type: ChannelType.GuildText },
      { id: '2', name: 'General', type: ChannelType.GuildVoice },
      {
        id: '3',
        name: 'verify',
        type: ChannelType.GuildText,
        overwrites: {
          [GUILD]: {
            allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.ReadMessageHistory],
            deny: [PermissionFlagsBits.SendMessages],
          },
          ...TEXT_ROLE_LOCKS,
        },
      },
    ]);

    const result = auditGuildPermissions(guild, CONFIG);

    expect(result.checked).toBe(3);
    expect(result.truncated).toBe(0);
    expect(result.notes).toEqual([]);
    const general = result.findings.find((line) => line.includes('(general)'))!;
    expect(general).toContain('@everyone can **Send Messages**');
    expect(general).toContain('Quarantine lacks a Denied override for **Send Messages**');
    expect(general).toContain('Muted lacks a Denied override for **Send Messages**');
    const voice = result.findings.find((line) => line.includes('(General)'))!;
    expect(voice).toContain('@everyone can **Connect**');
    expect(voice).toContain('Quarantine lacks a Denied override for **Connect**');
    expect(voice).toContain('Muted lacks a Denied override for **Connect**');
    expect(result.findings.some((line) => line.includes('(verify)'))).toBe(false);
  });

  it('does not claim @everyone can post or connect in channels hidden from @everyone', () => {
    // Regression: the bot-created staff and log channels deny View Channel to
    // @everyone but still inherit the guild-level Send Messages/Connect bits.
    const guild = makeGuild([
      {
        id: '10',
        name: 'alt-staff',
        type: ChannelType.GuildText,
        overwrites: { [GUILD]: { deny: [PermissionFlagsBits.ViewChannel] }, ...TEXT_ROLE_LOCKS },
      },
      {
        id: '11',
        name: 'mod-log',
        type: ChannelType.GuildText,
        overwrites: { [GUILD]: { deny: [PermissionFlagsBits.ViewChannel] }, ...TEXT_ROLE_LOCKS },
      },
      {
        id: '12',
        name: 'Staff Voice',
        type: ChannelType.GuildVoice,
        overwrites: { [GUILD]: { deny: [PermissionFlagsBits.ViewChannel] }, ...VOICE_ROLE_LOCKS },
      },
    ]);

    const result = auditGuildPermissions(guild, CONFIG);

    expect(result.checked).toBe(3);
    expect(result.findings).toEqual([]);
  });

  it('inherits a hidden category denial when deciding whether @everyone can post', () => {
    const category: ChannelInput = {
      id: '20',
      name: 'Staff',
      type: ChannelType.GuildCategory,
      overwrites: { [GUILD]: { deny: [PermissionFlagsBits.ViewChannel] } },
    };
    const guild = makeGuild([
      category as unknown as ChannelInput,
      {
        id: '21',
        name: 'staff-chat',
        type: ChannelType.GuildText,
        parent: category,
        overwrites: TEXT_ROLE_LOCKS,
      },
    ]);

    const result = auditGuildPermissions(guild, CONFIG);

    // Categories are not counted as text/voice channels.
    expect(result.checked).toBe(1);
    expect(result.findings).toEqual([]);
  });

  it('still reports missing Quarantine/Muted overrides on hidden channels without blaming @everyone', () => {
    const guild = makeGuild([
      {
        id: '30',
        name: 'private-lounge',
        type: ChannelType.GuildText,
        overwrites: { [GUILD]: { deny: [PermissionFlagsBits.ViewChannel] } },
      },
    ]);

    const result = auditGuildPermissions(guild, CONFIG);

    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toContain('(private-lounge)');
    expect(result.findings[0]).not.toContain('@everyone can **Send Messages**');
    expect(result.findings[0]).toContain('Quarantine lacks a Denied override for **Send Messages**');
    expect(result.findings[0]).toContain('Muted lacks a Denied override for **Send Messages**');
  });

  it('adds notes when the role configuration is incomplete and still audits @everyone access', () => {
    const guild = makeGuild([{ id: '40', name: 'general', type: ChannelType.GuildText }]);

    const result = auditGuildPermissions(guild, { quarantine_role_id: null, muted_role_id: null });

    expect(result.notes).toEqual([
      'Quarantine role is not configured; only @everyone access was audited for it.',
      'Muted role is not configured; only @everyone access was audited for it.',
    ]);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toContain('@everyone can **Send Messages**');
    expect(result.findings[0]).not.toContain('lacks a Denied override');
  });
});
