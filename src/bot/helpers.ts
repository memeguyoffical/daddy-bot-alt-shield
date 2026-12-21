import {
  MessageFlags,
  PermissionFlagsBits,
  type Guild,
  type GuildMember,
  type InteractionEditReplyOptions,
  type InteractionReplyOptions,
  type RepliableInteraction,
} from 'discord.js';
import {
  deleteTimedAction,
  getClusterIdentities,
  getGuildConfig,
  getPanel,
  listClusterTagsForUser,
  listTimedActionsForUser,
} from '../core/db/index.js';
import { clampText, PANEL_PAGE_SIZE } from '../core/panel.js';
import { refreshClusterPanel, type RefreshPanelResult } from '../core/panel-service.js';
import { guardAltAction, type AltActor, type AltTarget } from '../core/permissions.js';
import type { GuildConfig } from '../core/types.js';
import type { BotContext } from './context.js';

/** Drops pending timed-mute expiry rows after a ban, release, or manual unmute. */
export async function clearTimedActions(ctx: BotContext, guildId: string, userId: string): Promise<void> {
  const rows = await listTimedActionsForUser(ctx.db, guildId, userId);
  for (const row of rows) await deleteTimedAction(ctx.db, row.id);
}

export async function fetchMember(guild: Guild, userId: string): Promise<GuildMember | null> {
  const cached = guild.members.cache.get(userId);
  if (cached) return cached;
  try {
    return await guild.members.fetch(userId);
  } catch {
    return null;
  }
}

export interface ActorResult {
  actor: AltActor;
  member: GuildMember;
  botHighestRolePosition: number;
  guild: Guild;
}

export async function loadActor(
  ctx: BotContext,
  guild: Guild,
  userId: string,
  config: GuildConfig | null,
): Promise<ActorResult | null> {
  const member = await fetchMember(guild, userId);
  if (!member) return null;
  const me = guild.members.me ?? (await guild.members.fetchMe().catch(() => null));
  const actor: AltActor = {
    id: userId,
    isOwner: guild.ownerId === userId,
    highestRolePosition: member.roles.highest.position,
    hasAltRole: Boolean(config?.alt_mod_role_id && member.roles.cache.has(config.alt_mod_role_id)),
    permissions: {
      moderateMembers: member.permissions.has(PermissionFlagsBits.ModerateMembers),
      banMembers: member.permissions.has(PermissionFlagsBits.BanMembers),
      manageGuild: member.permissions.has(PermissionFlagsBits.ManageGuild),
      administrator: member.permissions.has(PermissionFlagsBits.Administrator),
    },
  };
  return {
    actor,
    member,
    botHighestRolePosition: me?.roles.highest.position ?? 0,
    guild,
  };
}

export function targetFromMember(guild: Guild, member: GuildMember): AltTarget {
  return {
    id: member.id,
    isOwner: guild.ownerId === member.id,
    highestRolePosition: member.roles.highest.position,
  };
}

export function dummyTarget(): AltTarget {
  return { id: '0', isOwner: false, highestRolePosition: -1 };
}

export async function replyEphemeral(
  interaction: RepliableInteraction,
  content: string,
): Promise<void> {
  const payload: InteractionReplyOptions = {
    content: clampText(content, 1900),
    flags: MessageFlags.Ephemeral,
    allowedMentions: { parse: [] },
  };
  try {
    if (interaction.deferred || interaction.replied) await interaction.followUp(payload);
    else await interaction.reply(payload);
  } catch {
    // Interaction may have expired; nothing else to do.
  }
}

export async function editEphemeral(
  interaction: RepliableInteraction,
  payload: string | InteractionEditReplyOptions,
): Promise<void> {
  try {
    if (interaction.deferred || interaction.replied) {
      await interaction.editReply(
        typeof payload === 'string'
          ? { content: clampText(payload, 1900), allowedMentions: { parse: [] } }
          : payload,
      );
    } else {
      await interaction.reply({
        content: typeof payload === 'string' ? clampText(payload, 1900) : undefined,
        flags: MessageFlags.Ephemeral,
        allowedMentions: { parse: [] },
      });
    }
  } catch {
    // Interaction token may have expired.
  }
}

export interface RefreshOptions {
  config?: GuildConfig | null;
  page?: number;
  lastAction?: string | null;
  fallbackChannelId?: string | null;
  now?: number;
}

/**
 * Refreshes a cluster panel with live timeout/mute state for the visible page.
 * With no existing panel, only creates one when fallbackChannelId is provided.
 */
export async function refreshPanelInGuild(
  ctx: BotContext,
  guild: Guild,
  groupTag: string,
  options: RefreshOptions = {},
  now = options.now ?? Date.now(),
): Promise<RefreshPanelResult | null> {
  const config = options.config ?? (await getGuildConfig(ctx.db, guild.id));
  const existing = await getPanel(ctx.db, guild.id, groupTag);
  const fallback = options.fallbackChannelId ?? config?.staff_alert_channel_id ?? null;
  if (!existing?.channel_id && !fallback) return null;

  const identities = await getClusterIdentities(ctx.db, guild.id, groupTag);
  if (identities.length === 0) return null;
  const totalPages = Math.max(1, Math.ceil(identities.length / PANEL_PAGE_SIZE));
  const page = Math.min(Math.max(0, options.page ?? existing?.page ?? 0), totalPages - 1);
  const visible = identities.slice(page * PANEL_PAGE_SIZE, (page + 1) * PANEL_PAGE_SIZE);

  const liveStatuses: Record<string, string> = {};
  await Promise.all(
    visible.map(async ({ user_id }) => {
      const member = await fetchMember(guild, user_id);
      if (!member) return;
      if (
        member.communicationDisabledUntilTimestamp &&
        member.communicationDisabledUntilTimestamp > now
      ) {
        liveStatuses[user_id] = 'Timed Out';
      } else if (config?.muted_role_id && member.roles.cache.has(config.muted_role_id)) {
        liveStatuses[user_id] = 'Muted';
      }
    }),
  );

  return refreshClusterPanel({
    db: ctx.db,
    discord: ctx.rest,
    guildId: guild.id,
    groupTag,
    now,
    liveStatuses,
    page,
    lastAction: options.lastAction,
    fallbackChannelId: fallback,
  });
}

export async function refreshExistingPanelForUser(
  ctx: BotContext,
  guild: Guild,
  userId: string,
): Promise<void> {
  const { groupTag } = await listClusterTagsForUser(ctx.db, guild.id, userId);
  if (!groupTag) return;
  try {
    await refreshPanelInGuild(ctx, guild, groupTag);
  } catch {
    // A missing panel/channel or permission loss must not break event handling.
  }
}

export interface StaffGuardResult {
  ok: boolean;
  reason: string;
  actor?: AltActor;
  member?: GuildMember;
  config: GuildConfig | null;
  botHighestRolePosition: number;
}

export async function authorizeStaff(
  ctx: BotContext,
  guild: Guild,
  userId: string,
  action: Parameters<typeof guardAltAction>[0]['action'],
): Promise<StaffGuardResult> {
  const config = await getGuildConfig(ctx.db, guild.id);
  const loaded = await loadActor(ctx, guild, userId, config);
  if (!loaded) {
    return { ok: false, reason: 'Could not resolve your server membership.', config, botHighestRolePosition: 0 };
  }
  const guard = guardAltAction({
    action,
    actor: loaded.actor,
    target: dummyTarget(),
    botHighestRolePosition: loaded.botHighestRolePosition,
    guildOwnerId: guild.ownerId,
  });
  return {
    ok: guard.ok,
    reason: guard.reason,
    actor: loaded.actor,
    member: loaded.member,
    config,
    botHighestRolePosition: loaded.botHighestRolePosition,
  };
}

export async function sendModLog(
  ctx: BotContext,
  config: GuildConfig | null,
  content: string,
): Promise<void> {
  if (!config?.mod_log_channel_id) return;
  await ctx.rest
    .createMessage(config.mod_log_channel_id, {
      content: clampText(content, 1900),
      allowed_mentions: { parse: [] },
    })
    .catch(() => undefined);
}

export function normalizeGroupTag(value: string): string {
  return value
    .trim()
    .replace(/^#/, '')
    .replace(/[^A-Za-z0-9]/g, '')
    .toUpperCase()
    .slice(0, 12);
}

export const GUARD_MESSAGES = {
  notConfigured: 'Alt protection is not configured yet. A server administrator must run /alt setup first.',
  noSelection: 'Select at least one target in the panel menu first, then click the action button.',
  selectionExpired: 'Your target selection expired. Pick the accounts again, then choose an action.',
};
