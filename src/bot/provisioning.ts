import {
  ChannelType,
  OverwriteType,
  PermissionFlagsBits,
  type Guild,
  type OverwriteResolvable,
  type PermissionOverwriteOptions,
  type PermissionResolvable,
} from 'discord.js';
import { ensureGuildConfig, saveGuildConfig } from '../core/db/index.js';
import { publishVerifyCard } from '../core/panel-service.js';
import type { GuildConfig } from '../core/types.js';
import type { BotContext } from './context.js';

export const PROVISION_AUDIT_REASON = 'Alt protection auto-setup';

// Channel types that accept the Quarantine/Muted permission overwrites this
// module writes. Unknown or directory/hub types (for example Discord's
// server-hub, type 20) reject those edits, so the lock pass skips them.
const LOCKABLE_CHANNEL_TYPES = new Set<number>([
  ChannelType.GuildText,
  ChannelType.GuildVoice,
  ChannelType.GuildCategory,
  ChannelType.GuildAnnouncement,
  ChannelType.GuildStageVoice,
  ChannelType.GuildForum,
  ChannelType.GuildMedia,
]);

type ManagedRoleField =
  | 'verified_role_id'
  | 'unverified_role_id'
  | 'quarantine_role_id'
  | 'muted_role_id'
  | 'alt_mod_role_id';
type ManagedChannelField = 'verify_channel_id' | 'staff_alert_channel_id' | 'mod_log_channel_id';

interface RoleSpec {
  field: ManagedRoleField;
  name: string;
  color: number;
  hoist: boolean;
  mentionable: boolean;
}

const ROLE_SPECS: readonly RoleSpec[] = [
  { field: 'verified_role_id', name: 'Verified', color: 0x57f287, hoist: false, mentionable: false },
  { field: 'unverified_role_id', name: 'Unverified', color: 0x99aab5, hoist: true, mentionable: false },
  { field: 'quarantine_role_id', name: 'Quarantine', color: 0xfaa61a, hoist: true, mentionable: false },
  { field: 'muted_role_id', name: 'Muted', color: 0x4e5058, hoist: false, mentionable: false },
  { field: 'alt_mod_role_id', name: 'Alt Moderator', color: 0x5865f2, hoist: true, mentionable: false },
];

interface ChannelSpec {
  field: ManagedChannelField;
  name: string;
  topic: string;
  kind: 'verify' | 'staff' | 'log';
}

const CHANNEL_SPECS: readonly ChannelSpec[] = [
  {
    field: 'verify_channel_id',
    name: 'verify',
    topic: 'Verify your account to unlock the server.',
    kind: 'verify',
  },
  {
    field: 'staff_alert_channel_id',
    name: 'alt-staff',
    topic: 'Private alt-protection alerts and moderation panels.',
    kind: 'staff',
  },
  {
    field: 'mod_log_channel_id',
    name: 'mod-log',
    topic: 'Alt-protection moderation audit log.',
    kind: 'log',
  },
];

export interface ProvisionOptions {
  now?: number;
  /** Default true. Set false when the caller publishes the card itself. */
  postCard?: boolean;
  /** Default true. Adds Quarantine/Muted deny overwrites to existing channels where missing. */
  applyChannelLocks?: boolean;
}

export interface ProvisionResult {
  config: GuildConfig;
  createdRoles: string[];
  existingRoles: string[];
  createdChannels: string[];
  existingChannels: string[];
  /** Existing configured channels whose managed overwrites were missing or drifted. */
  repairedChannels: string[];
  lockedOverwrites: number;
  lockFailures: number;
  cardUrl: string | null;
  cardError: string | null;
  warnings: string[];
}

// --- Channel overwrites -----------------------------------------------------

const QUARANTINE_TEXT_OPTS: PermissionOverwriteOptions = {
  ViewChannel: false,
  SendMessages: false,
  AddReactions: false,
  CreatePublicThreads: false,
  CreatePrivateThreads: false,
  SendMessagesInThreads: false,
  AttachFiles: false,
};
const MUTED_TEXT_OPTS: PermissionOverwriteOptions = {
  SendMessages: false,
  AddReactions: false,
  CreatePublicThreads: false,
  CreatePrivateThreads: false,
  SendMessagesInThreads: false,
  AttachFiles: false,
};
const QUARANTINE_VOICE_OPTS: PermissionOverwriteOptions = {
  ViewChannel: false,
  Connect: false,
  Speak: false,
  Stream: false,
};
const MUTED_VOICE_OPTS: PermissionOverwriteOptions = {
  Connect: false,
  Speak: false,
  Stream: false,
};
const QUARANTINE_CATEGORY_OPTS: PermissionOverwriteOptions = {
  ...QUARANTINE_TEXT_OPTS,
  Connect: false,
  Speak: false,
};
const MUTED_CATEGORY_OPTS: PermissionOverwriteOptions = {
  ...MUTED_TEXT_OPTS,
  Connect: false,
  Speak: false,
};

function deniedBits(options: PermissionOverwriteOptions): bigint[] {
  const bits: bigint[] = [];
  for (const key of Object.keys(options) as Array<keyof typeof PermissionFlagsBits>) {
    if (options[key] === false) bits.push(PermissionFlagsBits[key]);
  }
  return bits;
}

const BITS = {
  quarantineText: deniedBits(QUARANTINE_TEXT_OPTS),
  mutedText: deniedBits(MUTED_TEXT_OPTS),
  quarantineVoice: deniedBits(QUARANTINE_VOICE_OPTS),
  mutedVoice: deniedBits(MUTED_VOICE_OPTS),
  quarantineCategory: deniedBits(QUARANTINE_CATEGORY_OPTS),
  mutedCategory: deniedBits(MUTED_CATEGORY_OPTS),
};

const VERIFY_EVERYONE_ALLOW = [
  PermissionFlagsBits.ViewChannel,
  PermissionFlagsBits.ReadMessageHistory,
];
const VERIFY_EVERYONE_DENY = [
  PermissionFlagsBits.SendMessages,
  PermissionFlagsBits.AddReactions,
  PermissionFlagsBits.CreatePublicThreads,
  PermissionFlagsBits.CreatePrivateThreads,
  PermissionFlagsBits.SendMessagesInThreads,
  PermissionFlagsBits.AttachFiles,
];
const BOT_CHANNEL_ALLOW = [
  PermissionFlagsBits.ViewChannel,
  PermissionFlagsBits.SendMessages,
  PermissionFlagsBits.EmbedLinks,
  PermissionFlagsBits.ReadMessageHistory,
  PermissionFlagsBits.AttachFiles,
];

/** Overwrites for the three channels the bot manages. Requires resolved role IDs. */
export function buildManagedOverwrites(
  guild: Guild,
  config: Pick<GuildConfig, 'quarantine_role_id' | 'muted_role_id' | 'alt_mod_role_id'>,
  botUserId: string,
  kind: 'verify' | 'staff' | 'log',
): OverwriteResolvable[] {
  const overwrites: OverwriteResolvable[] = [];
  const quarantine = config.quarantine_role_id;
  const muted = config.muted_role_id;
  const altMod = config.alt_mod_role_id;

  if (kind === 'verify') {
    overwrites.push(
      {
        id: guild.roles.everyone.id,
        type: OverwriteType.Role,
        allow: VERIFY_EVERYONE_ALLOW,
        deny: VERIFY_EVERYONE_DENY,
      },
      { id: botUserId, type: OverwriteType.Member, allow: BOT_CHANNEL_ALLOW },
    );
    if (quarantine) {
      overwrites.push({ id: quarantine, type: OverwriteType.Role, deny: BITS.quarantineText });
    }
    if (muted) {
      overwrites.push({ id: muted, type: OverwriteType.Role, deny: BITS.mutedText });
    }
    return overwrites;
  }

  overwrites.push(
    { id: guild.roles.everyone.id, type: OverwriteType.Role, deny: [PermissionFlagsBits.ViewChannel] },
    { id: botUserId, type: OverwriteType.Member, allow: BOT_CHANNEL_ALLOW },
  );
  if (altMod) {
    overwrites.push({
      id: altMod,
      type: OverwriteType.Role,
      allow:
        kind === 'staff'
          ? [
              PermissionFlagsBits.ViewChannel,
              PermissionFlagsBits.SendMessages,
              PermissionFlagsBits.EmbedLinks,
              PermissionFlagsBits.ReadMessageHistory,
              PermissionFlagsBits.AttachFiles,
              PermissionFlagsBits.AddReactions,
            ]
          : [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.ReadMessageHistory],
    });
  }
  // Keep the read-only audit clean for these channels too.
  if (quarantine) {
    overwrites.push({
      id: quarantine,
      type: OverwriteType.Role,
      deny: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages],
    });
  }
  if (muted) {
    overwrites.push({
      id: muted,
      type: OverwriteType.Role,
      deny: [PermissionFlagsBits.SendMessages],
    });
  }
  return overwrites;
}

interface OverwriteLike {
  allow: { has(bit: bigint): boolean; bitfield?: bigint | number };
  deny: { has(bit: bigint): boolean; bitfield?: bigint | number };
  type?: OverwriteType | number;
}

interface DesiredOverwrite {
  id: string;
  type?: OverwriteType | number;
  allow?: bigint[];
  deny?: bigint[];
}

interface LockableChannel {
  id: string;
  name: string;
  type: ChannelType;
  permissionsFor?(member: unknown): { has(permission: bigint): boolean } | null;
  permissionOverwrites: {
    cache: Map<string, OverwriteLike>;
    set(overwrites: OverwriteResolvable[], reason?: string): Promise<unknown>;
    edit(
      roleId: string,
      options: PermissionOverwriteOptions,
      overwriteOptions?: { reason?: string; type?: OverwriteType },
    ): Promise<unknown>;
  };
}

function lockOptionsFor(
  channelType: ChannelType,
  role: 'quarantine' | 'muted',
): { options: PermissionOverwriteOptions; bits: bigint[] } {
  const isVoice = channelType === ChannelType.GuildVoice || channelType === ChannelType.GuildStageVoice;
  const isCategory = channelType === ChannelType.GuildCategory;
  if (role === 'quarantine') {
    if (isVoice) return { options: QUARANTINE_VOICE_OPTS, bits: BITS.quarantineVoice };
    if (isCategory) return { options: QUARANTINE_CATEGORY_OPTS, bits: BITS.quarantineCategory };
    return { options: QUARANTINE_TEXT_OPTS, bits: BITS.quarantineText };
  }
  if (isVoice) return { options: MUTED_VOICE_OPTS, bits: BITS.mutedVoice };
  if (isCategory) return { options: MUTED_CATEGORY_OPTS, bits: BITS.mutedCategory };
  return { options: MUTED_TEXT_OPTS, bits: BITS.mutedText };
}

function alreadyLocked(channel: LockableChannel, roleId: string, bits: bigint[]): boolean {
  const existing = channel.permissionOverwrites.cache.get(roleId);
  if (!existing) return false;
  return bits.every((bit) => existing.deny.has(bit));
}

function fieldMask(field: { bitfield?: bigint | number }): bigint | null {
  if (typeof field.bitfield === 'bigint') return field.bitfield;
  if (typeof field.bitfield === 'number') return BigInt(field.bitfield);
  return null;
}

function bitsMask(bits: bigint[] | undefined): bigint {
  return (bits ?? []).reduce((mask, bit) => mask | bit, 0n);
}

/**
 * Exact comparison of the managed overwrites the bot owns on its three
 * channels. Extra allowed bits or a missing/wrong overwrite count as drift.
 */
function managedOverwritesMatch(channel: LockableChannel, desired: OverwriteResolvable[]): boolean {
  for (const raw of desired) {
    const want = raw as unknown as DesiredOverwrite;
    if (!want || typeof want.id !== 'string') continue;
    const have = channel.permissionOverwrites.cache.get(want.id);
    if (!have) return false;
    if (want.type !== undefined && have.type !== undefined && have.type !== want.type) return false;
    const haveAllow = fieldMask(have.allow);
    const haveDeny = fieldMask(have.deny);
    if (haveAllow !== null && haveDeny !== null) {
      if (haveAllow !== bitsMask(want.allow) || haveDeny !== bitsMask(want.deny)) return false;
      continue;
    }
    // Minimal test doubles may only expose `.has()`; still require every intended bit.
    if (!(want.allow ?? []).every((bit) => have.allow.has(bit))) return false;
    if (!(want.deny ?? []).every((bit) => have.deny.has(bit))) return false;
  }
  return true;
}

async function applyManagedOverwrites(
  guild: Guild,
  channel: LockableChannel,
  config: GuildConfig,
  botUserId: string,
  kind: 'verify' | 'staff' | 'log',
): Promise<'unchanged' | 'repaired' | 'failed'> {
  const desired = buildManagedOverwrites(guild, config, botUserId, kind);
  if (managedOverwritesMatch(channel, desired)) return 'unchanged';
  try {
    await channel.permissionOverwrites.set(desired, PROVISION_AUDIT_REASON);
    return 'repaired';
  } catch {
    return 'failed';
  }
}

function addWarning(warnings: string[], message: string): void {
  if (!warnings.includes(message)) warnings.push(message);
}

/**
 * Creates missing roles and channels, saves the guild config, adds missing
 * Quarantine/Muted deny overwrites to other channels, and posts the Verify card.
 * Every step is idempotent so it can run on each startup and on guild join.
 */
export async function provisionGuild(
  ctx: BotContext,
  guild: Guild,
  options: ProvisionOptions = {},
): Promise<ProvisionResult> {
  const now = options.now ?? Date.now();
  const warnings: string[] = [];
  const createdRoles: string[] = [];
  const existingRoles: string[] = [];
  const createdChannels: string[] = [];
  const existingChannels: string[] = [];
  const repairedChannels: string[] = [];
  const config: GuildConfig = { ...(await ensureGuildConfig(ctx.db, guild.id, now)) };
  let changed = false;

  const me = guild.members.me ?? (await guild.members.fetchMe().catch(() => null));
  const canManageRoles = Boolean(me?.permissions.has(PermissionFlagsBits.ManageRoles));
  const canManageChannels = Boolean(me?.permissions.has(PermissionFlagsBits.ManageChannels));
  const botUserId = me?.id ?? ctx.client.user?.id ?? '';

  // --- Roles: reuse configured, adopt same-name, otherwise create. ---
  for (const spec of ROLE_SPECS) {
    const currentId = config[spec.field];
    const current = currentId ? guild.roles.cache.get(currentId) : undefined;
    if (current) {
      existingRoles.push(current.name);
      continue;
    }
    if (currentId) {
      config[spec.field] = null;
      changed = true;
    }
    const byName = guild.roles.cache.find(
      (role) => role.name === spec.name && !role.managed && role.id !== guild.id,
    );
    if (byName) {
      config[spec.field] = byName.id;
      existingRoles.push(byName.name);
      changed = true;
      continue;
    }
    if (!canManageRoles) continue;
    try {
      const role = await guild.roles.create({
        name: spec.name,
        colors: { primaryColor: spec.color },
        hoist: spec.hoist,
        mentionable: spec.mentionable,
        permissions: [],
        reason: PROVISION_AUDIT_REASON,
      });
      config[spec.field] = role.id;
      createdRoles.push(role.name);
      changed = true;
    } catch {
      addWarning(
        warnings,
        `Could not create the "${spec.name}" role. Check the bot's Manage Roles permission and role hierarchy.`,
      );
    }
  }
  if (!canManageRoles && ROLE_SPECS.some((spec) => !config[spec.field])) {
    addWarning(
      warnings,
      'The bot is missing Manage Roles, so it could not create the missing roles or configure the verification channels.',
    );
  }

  // --- Channels: reuse configured, adopt same-name, otherwise create. ---
  for (const spec of CHANNEL_SPECS) {
    const currentId = config[spec.field];
    const current = currentId ? guild.channels.cache.get(currentId) : undefined;
    if (current && current.isTextBased() && !current.isThread()) {
      existingChannels.push(current.name);
      if (canManageRoles && botUserId) {
        const outcome = await applyManagedOverwrites(
          guild,
          current as unknown as LockableChannel,
          config,
          botUserId,
          spec.kind,
        );
        if (outcome === 'repaired') repairedChannels.push(current.name);
        else if (outcome === 'failed') {
          addWarning(
            warnings,
            `Could not restore permissions on the existing #${current.name} channel. Check Manage Roles and channel access.`,
          );
        }
      }
      continue;
    }
    if (currentId) {
      config[spec.field] = null;
      changed = true;
    }
    // New or adopted channels need overwrites, which require Manage Roles. Without it,
    // leave them unconfigured so the next run with permissions sets them up properly.
    if (!canManageRoles || !botUserId) continue;
    const byName = guild.channels.cache.find(
      (channel) => channel.isTextBased() && !channel.isThread() && channel.name === spec.name,
    );
    if (byName) {
      config[spec.field] = byName.id;
      existingChannels.push(byName.name);
      changed = true;
      const outcome = await applyManagedOverwrites(
        guild,
        byName as unknown as LockableChannel,
        config,
        botUserId,
        spec.kind,
      );
      if (outcome === 'failed') {
        addWarning(
          warnings,
          `Could not set permissions on the existing #${byName.name} channel. Check Manage Roles and channel access.`,
        );
      }
      continue;
    }
    if (!canManageChannels) continue;
    try {
      const created = await guild.channels.create({
        name: spec.name,
        type: ChannelType.GuildText,
        topic: spec.topic,
        permissionOverwrites: buildManagedOverwrites(guild, config, botUserId, spec.kind),
        reason: PROVISION_AUDIT_REASON,
      });
      config[spec.field] = created.id;
      createdChannels.push(created.name);
      changed = true;
    } catch {
      addWarning(
        warnings,
        `Could not create the "#${spec.name}" channel. Check the bot's Manage Channels permission.`,
      );
    }
  }
  if (!canManageChannels && CHANNEL_SPECS.some((spec) => !config[spec.field])) {
    addWarning(warnings, 'The bot is missing Manage Channels, so it could not create the missing channels.');
  }

  if (changed) {
    config.updated_at = now;
    await saveGuildConfig(ctx.db, config);
  }

  // --- Hierarchy warnings for every configured managed role. ---
  if (me) {
    for (const spec of ROLE_SPECS) {
      const roleId = config[spec.field];
      const role = roleId ? guild.roles.cache.get(roleId) : undefined;
      if (role && role.position >= me.roles.highest.position) {
        addWarning(
          warnings,
          `Move the bot's role above the "${role.name}" role or it cannot assign or remove it.`,
        );
      }
    }
  } else {
    addWarning(warnings, 'Could not inspect the bot member; make sure the bot has Manage Roles and Manage Channels.');
  }

  // --- Quarantine/Muted deny overwrites on the rest of the server. ---
  let lockedOverwrites = 0;
  let lockFailures = 0;
  const lockRoles: Array<{ id: string | null; role: 'quarantine' | 'muted' }> = [
    { id: config.quarantine_role_id, role: 'quarantine' },
    { id: config.muted_role_id, role: 'muted' },
  ];
  const hasLockRoles = lockRoles.some((entry) => Boolean(entry.id));
  if (options.applyChannelLocks !== false && hasLockRoles) {
    if (!canManageRoles) {
      addWarning(warnings, 'The bot is missing Manage Roles, so Quarantine/Muted channel locks were not applied.');
    } else {
      const managedIds = new Set(
        [config.verify_channel_id, config.staff_alert_channel_id, config.mod_log_channel_id].filter(
          (id): id is string => Boolean(id),
        ),
      );
      const all = [...guild.channels.cache.values()];
      const lockable: LockableChannel[] = [];
      for (const channel of all) {
        if (managedIds.has(channel.id)) continue;
        const candidate = channel as unknown as Partial<LockableChannel> & {
          id: string;
          isThread(): boolean;
        };
        if (candidate.isThread()) continue;
        if (!LOCKABLE_CHANNEL_TYPES.has(channel.type)) continue;
        if (!candidate.permissionOverwrites) continue;
        // Private channels the bot cannot view reject overwrite edits with
        // Missing Access (50001); leave them alone instead of warning.
        if (me && typeof candidate.permissionsFor === 'function') {
          const perms = candidate.permissionsFor(me);
          if (perms && !perms.has(PermissionFlagsBits.ViewChannel)) continue;
        }
        lockable.push(candidate as LockableChannel);
      }
      // Categories first so synced children inherit the new overwrites.
      lockable.sort(
        (a, b) =>
          Number(b.type === ChannelType.GuildCategory) - Number(a.type === ChannelType.GuildCategory),
      );
      for (const channel of lockable) {
        for (const entry of lockRoles) {
          if (!entry.id) continue;
          const { options: overwriteOptions, bits } = lockOptionsFor(channel.type, entry.role);
          if (alreadyLocked(channel, entry.id, bits)) continue;
          try {
            await channel.permissionOverwrites.edit(entry.id, overwriteOptions, {
              reason: PROVISION_AUDIT_REASON,
              type: OverwriteType.Role,
            });
            lockedOverwrites++;
          } catch (error) {
            lockFailures++;
            const code =
              error && typeof error === 'object' && 'code' in error
                ? String((error as { code?: unknown }).code)
                : 'unknown';
            if (code === '50001') continue; // channel became inaccessible mid-run
            console.warn(
              `[alt] Channel lock failed in "${channel.name}" (type ${channel.type}): Discord error code ${code}.`,
            );
          }
        }
      }
      if (lockFailures > 0) {
        addWarning(
          warnings,
          `Could not add Quarantine/Muted locks to ${lockFailures} channel overwrite(s). Check the bot's Manage Roles permission and channel access.`,
        );
      }
    }
  }

  // --- Verify card. ---
  let cardUrl: string | null = null;
  let cardError: string | null = null;
  if (options.postCard !== false && config.verify_channel_id) {
    try {
      const card = await publishVerifyCard({
        db: ctx.db,
        discord: ctx.rest,
        guildId: guild.id,
        channelId: config.verify_channel_id,
        baseUrl: ctx.env.VERIFY_BASE_URL,
        now,
      });
      cardUrl = card.url;
    } catch {
      cardError =
        'Could not post the Verify card in the verify channel. Check the bot has View Channel, Send Messages, and Embed Links there.';
      addWarning(warnings, cardError);
    }
  }

  if (
    ROLE_SPECS.some((spec) => !config[spec.field]) ||
    CHANNEL_SPECS.some((spec) => !config[spec.field])
  ) {
    addWarning(
      warnings,
      'Auto-setup could not finish every role and channel. Grant Manage Roles and Manage Channels, move the bot role above the managed roles, then run /alt setup or restart the bot.',
    );
  }

  return {
    config,
    createdRoles,
    existingRoles,
    createdChannels,
    existingChannels,
    repairedChannels,
    lockedOverwrites,
    lockFailures,
    cardUrl,
    cardError,
    warnings,
  };
}

const inFlight = new Map<string, Promise<ProvisionResult | null>>();

/** Best-effort startup/join wrapper. Never throws and never runs twice at once per guild. */
export function autoProvisionGuild(
  ctx: BotContext,
  guild: Guild,
): Promise<ProvisionResult | null> {
  const running = inFlight.get(guild.id);
  if (running) return running;
  const task = (async (): Promise<ProvisionResult | null> => {
    try {
      return await provisionGuild(ctx, guild);
    } catch {
      console.error(
        `[alt] Auto-setup failed in "${guild.name}". Check the database connection and bot permissions, then run /alt setup.`,
      );
      return null;
    } finally {
      inFlight.delete(guild.id);
    }
  })();
  inFlight.set(guild.id, task);
  return task;
}

export type { PermissionResolvable };
