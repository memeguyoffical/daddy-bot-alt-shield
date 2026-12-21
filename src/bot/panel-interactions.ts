import {
  ActionRowBuilder,
  MessageFlags,
  ModalBuilder,
  TextInputBuilder,
  TextInputStyle,
  type ButtonInteraction,
  type Guild,
  type GuildMember,
  type ModalSubmitInteraction,
  type StringSelectMenuInteraction,
} from 'discord.js';
import {
  addTimedAction,
  addWhitelistPair,
  deleteSelection,
  getClusterIdentities,
  getIdentity,
  getPanel,
  getSelection,
  insertModAction,
  markIdentityBanned,
  saveSelection,
  setBannedName,
  setIdentityStatus,
} from '../core/db/index.js';
import { clampText } from '../core/panel.js';
import { guardAltAction, type AltActor, type AltAction } from '../core/permissions.js';
import { applyRoleOps, planOutcomeRoleOps, type RoleOp } from '../core/role-sync.js';
import { normalizeUsername } from '../core/scoring.js';
import type { GuildConfig } from '../core/types.js';
import type { BotContext } from './context.js';
import {
  authorizeStaff,
  clearTimedActions,
  editEphemeral,
  fetchMember,
  GUARD_MESSAGES,
  loadActor,
  normalizeGroupTag,
  refreshPanelInGuild,
  replyEphemeral,
  sendModLog,
  targetFromMember,
} from './helpers.js';

type PanelAction = 'timeout' | 'mute' | 'release' | 'ban' | 'whitelist';

const PANEL_ACTIONS: PanelAction[] = ['timeout', 'mute', 'release', 'ban', 'whitelist'];
const SELECTION_TTL_MS = 10 * 60 * 1000;
const BANNED_NAME_TTL_MS = 30 * 86_400_000;

const DURATIONS: Record<string, { ms: number; sec: number }> = {
  '10m': { ms: 600_000, sec: 600 },
  '1h': { ms: 3_600_000, sec: 3600 },
  '24h': { ms: 86_400_000, sec: 86_400 },
  '7d': { ms: 604_800_000, sec: 604_800 },
  '28d': { ms: 2_419_200_000, sec: 2_419_200 },
};

const ACTION_LABEL: Record<PanelAction, string> = {
  timeout: 'Timeout',
  mute: 'Mute',
  release: 'Unmute / Release',
  ban: 'Ban',
  whitelist: 'Whitelist',
};

const ACTION_GUARD: Record<PanelAction, AltAction> = {
  timeout: 'timeout',
  mute: 'mute',
  release: 'release',
  ban: 'ban',
  whitelist: 'whitelist',
};

const DELETE_SECONDS: Record<string, 0 | 86400 | 604800> = {
  '0': 0,
  '86400': 86400,
  '604800': 604800,
};

interface DurationValue {
  ms: number;
  sec: number;
  label: string;
}

function parseRequiredDuration(raw: string): DurationValue | null {
  const key = raw.trim().toLowerCase();
  const value = DURATIONS[key];
  return value ? { ...value, label: key } : null;
}

function cleanReason(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const cleaned = clampText(raw, 300);
  return cleaned.length ? cleaned : null;
}

function isPanelAction(value: string): value is PanelAction {
  return (PANEL_ACTIONS as string[]).includes(value);
}

// --- Select menu: remember a moderator-scoped target set -------------------

export async function handleSelectInteraction(
  ctx: BotContext,
  interaction: StringSelectMenuInteraction,
): Promise<void> {
  const guild = interaction.guild;
  if (!guild) return replyEphemeral(interaction, 'This panel can only be used inside a server.');
  const parts = interaction.customId.split(':');
  if (parts[0] !== 'alt' || parts[1] !== 'select' || !parts[2]) return;
  const groupTag = normalizeGroupTag(parts[2]);

  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'panel');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);

  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  const identities = await getClusterIdentities(ctx.db, guild.id, groupTag);
  if (identities.length === 0) return editEphemeral(interaction, 'This cluster no longer exists.');
  const identityIds = new Set(identities.map((i) => i.user_id));
  const selected = new Set<string>();

  if (interaction.values.includes('all')) {
    for (const identity of identities) {
      if (identity.status === 'left' || identity.status === 'banned') continue;
      const member = await fetchMember(guild, identity.user_id);
      if (member) selected.add(identity.user_id);
    }
  }
  for (const value of interaction.values) {
    if (value !== 'all' && identityIds.has(value)) selected.add(value);
  }

  if (selected.size === 0) {
    return editEphemeral(interaction, 'No active members in this cluster could be selected.');
  }
  const targetIds = [...selected].slice(0, 25);
  await saveSelection(ctx.db, {
    guildId: guild.id,
    groupTag,
    moderatorId: interaction.user.id,
    targetIds,
    expiresAt: Date.now() + SELECTION_TTL_MS,
  });
  const mentions = targetIds.map((id) => `<@${id}>`).join(', ');
  return editEphemeral(
    interaction,
    `Selected **${targetIds.length}** target(s): ${mentions}\nNow click an action button on the panel within 10 minutes. Bans/timeouts require confirmation.`,
  );
}

// --- Buttons ---------------------------------------------------------------

export async function handlePanelButton(
  ctx: BotContext,
  interaction: ButtonInteraction,
): Promise<void> {
  const guild = interaction.guild;
  if (!guild) return replyEphemeral(interaction, 'This panel can only be used inside a server.');
  const parts = interaction.customId.split(':');
  if (parts[0] !== 'alt') return;

  if (parts[1] === 'page') {
    const groupTag = normalizeGroupTag(parts[2] ?? '');
    const page = Number.parseInt(parts[3] ?? '0', 10);
    if (!Number.isFinite(page) || page < 0) return;
    const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'panel');
    if (!auth.ok) return replyEphemeral(interaction, auth.reason);
    await interaction.deferUpdate();
    try {
      const result = await refreshPanelInGuild(ctx, guild, groupTag, {
        config: auth.config,
        page,
      });
      if (!result) {
        await interaction
          .followUp({ content: 'That panel no longer exists. Use /alt panel or /alt group to reopen it.', flags: MessageFlags.Ephemeral })
          .catch(() => undefined);
      }
    } catch {
      await interaction
        .followUp({ content: 'Could not refresh the panel. Check the bot can edit messages in this channel.', flags: MessageFlags.Ephemeral })
        .catch(() => undefined);
    }
    return;
  }

  if (parts[1] !== 'act' || !parts[2] || !parts[3]) return;
  const action = parts[2];
  if (!isPanelAction(action)) return;
  const groupTag = normalizeGroupTag(parts[3]);
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, ACTION_GUARD[action]);
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  if (!auth.config) return replyEphemeral(interaction, GUARD_MESSAGES.notConfigured);

  const now = Date.now();
  const selection = await getSelection(ctx.db, guild.id, groupTag, interaction.user.id, now);
  if (!selection || selection.length === 0) return replyEphemeral(interaction, GUARD_MESSAGES.noSelection);

  if (action === 'release') {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
    const summary = await executeBatch(ctx, {
      guild,
      groupTag,
      actor: auth.actor!,
      botHighestRolePosition: auth.botHighestRolePosition,
      moderatorId: interaction.user.id,
      config: auth.config,
      action,
      targetIds: selection,
      reason: null,
      duration: null,
      now,
    });
    return editEphemeral(interaction, summary);
  }

  try {
    await interaction.showModal(buildActionModal(action, groupTag));
  } catch {
    // Interaction expired before the modal could be shown.
  }
}

function input(
  customId: string,
  label: string,
  options: { required?: boolean; placeholder?: string; paragraph?: boolean; maxLength?: number } = {},
): TextInputBuilder {
  const builder = new TextInputBuilder()
    .setCustomId(customId)
    .setLabel(label)
    .setStyle(options.paragraph ? TextInputStyle.Paragraph : TextInputStyle.Short)
    .setRequired(options.required ?? true);
  if (options.placeholder) builder.setPlaceholder(options.placeholder);
  if (options.maxLength) builder.setMaxLength(options.maxLength);
  return builder;
}

function buildActionModal(action: Exclude<PanelAction, 'release'>, groupTag: string): ModalBuilder {
  const modal = new ModalBuilder()
    .setCustomId(`alt:modal:${action}:${groupTag}`)
    .setTitle(
      action === 'timeout'
        ? 'Timeout Member'
        : action === 'mute'
          ? 'Mute Member'
          : action === 'ban'
            ? 'Confirm Ban'
            : 'Whitelist Accounts',
    );

  if (action === 'timeout') {
    modal.addComponents(
      new ActionRowBuilder<TextInputBuilder>().addComponents(
        input('duration', 'Duration (10m, 1h, 24h, 7d, 28d)', { placeholder: '1h', maxLength: 8 }),
      ),
      new ActionRowBuilder<TextInputBuilder>().addComponents(
        input('reason', 'Reason (optional)', { required: false, paragraph: true, maxLength: 300 }),
      ),
    );
  } else if (action === 'mute') {
    modal.addComponents(
      new ActionRowBuilder<TextInputBuilder>().addComponents(
        input('duration', 'Duration (optional, blank = until manual unmute)', {
          required: false,
          placeholder: '10m, 1h, 24h, or 7d',
          maxLength: 8,
        }),
      ),
      new ActionRowBuilder<TextInputBuilder>().addComponents(
        input('reason', 'Reason (optional)', { required: false, paragraph: true, maxLength: 300 }),
      ),
    );
  } else if (action === 'ban') {
    modal.addComponents(
      new ActionRowBuilder<TextInputBuilder>().addComponents(
        input('reason', 'Reason (optional)', { required: false, paragraph: true, maxLength: 300 }),
      ),
      new ActionRowBuilder<TextInputBuilder>().addComponents(
        input('delete_seconds', 'Delete messages: 0, 86400, or 604800', {
          placeholder: '0',
          maxLength: 6,
        }),
      ),
      new ActionRowBuilder<TextInputBuilder>().addComponents(
        input('confirm', 'Type BAN to confirm', { placeholder: 'BAN', maxLength: 8 }),
      ),
    );
  } else {
    modal.addComponents(
      new ActionRowBuilder<TextInputBuilder>().addComponents(
        input('reason', 'Reason (optional)', { required: false, paragraph: true, maxLength: 300 }),
      ),
    );
  }
  return modal;
}

// --- Modal submissions -----------------------------------------------------

export async function handlePanelModal(
  ctx: BotContext,
  interaction: ModalSubmitInteraction,
): Promise<void> {
  const guild = interaction.guild;
  if (!guild) return replyEphemeral(interaction, 'This panel can only be used inside a server.');
  const parts = interaction.customId.split(':');
  if (parts[0] !== 'alt' || parts[1] !== 'modal' || !parts[2] || !parts[3]) return;
  const action = parts[2];
  if (!isPanelAction(action) || action === 'release') return;
  const groupTag = normalizeGroupTag(parts[3]);
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, ACTION_GUARD[action]);
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  if (!auth.config) return replyEphemeral(interaction, GUARD_MESSAGES.notConfigured);
  const config = auth.config;

  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  const now = Date.now();
  const selection = await getSelection(ctx.db, guild.id, groupTag, interaction.user.id, now);
  if (!selection || selection.length === 0) return editEphemeral(interaction, GUARD_MESSAGES.selectionExpired);

  const field = (id: string): string => {
    try {
      return interaction.fields.getTextInputValue(id);
    } catch {
      return '';
    }
  };

  const reason = cleanReason(field('reason'));
  let duration: DurationValue | null = null;
  let deleteSeconds: 0 | 86400 | 604800 | undefined;

  if (action === 'timeout') {
    duration = parseRequiredDuration(field('duration'));
    if (!duration) {
      return editEphemeral(interaction, 'Invalid duration. Choose one of: `10m`, `1h`, `24h`, `7d`, or `28d`. No action was taken.');
    }
  } else if (action === 'mute') {
    const raw = field('duration').trim();
    if (raw.length > 0) {
      duration = parseRequiredDuration(raw);
      if (!duration) {
        return editEphemeral(interaction, 'Invalid duration. Leave it blank, or use `10m`, `1h`, `24h`, or `7d`. No action was taken.');
      }
    }
  } else if (action === 'ban') {
    if (field('confirm').trim().toUpperCase() !== 'BAN') {
      return editEphemeral(interaction, 'Ban not confirmed. Type `BAN` exactly in the confirmation field. No action was taken.');
    }
    const seconds = DELETE_SECONDS[field('delete_seconds').trim()];
    if (seconds === undefined) {
      return editEphemeral(interaction, 'Invalid message deletion value. Use `0`, `86400`, or `604800`. No action was taken.');
    }
    deleteSeconds = seconds;
  }

  const summary = await executeBatch(ctx, {
    guild,
    groupTag,
    actor: auth.actor!,
    botHighestRolePosition: auth.botHighestRolePosition,
    moderatorId: interaction.user.id,
    config,
    action,
    targetIds: selection,
    duration,
    reason,
    deleteSeconds,
    now,
  });
  return editEphemeral(interaction, summary);
}

// --- Batch execution -------------------------------------------------------

interface BatchInput {
  guild: Guild;
  groupTag: string;
  actor: AltActor;
  botHighestRolePosition: number;
  moderatorId: string;
  config: GuildConfig;
  action: PanelAction;
  targetIds: string[];
  duration: DurationValue | null;
  reason: string | null;
  deleteSeconds?: 0 | 86400 | 604800;
  now: number;
}

interface TargetOutcome {
  userId: string;
  ok: boolean;
  detail: string;
}

async function logModeration(
  ctx: BotContext,
  config: GuildConfig,
  input: {
    guildId: string;
    groupTag: string;
    action: string;
    targetId: string;
    moderatorId: string;
    durationSec: number | null;
    reason: string | null;
    now: number;
    detail: string;
  },
): Promise<void> {
  await insertModAction(ctx.db, {
    guildId: input.guildId,
    groupTag: input.groupTag,
    targetId: input.targetId,
    moderatorId: input.moderatorId,
    action: input.action,
    durationSec: input.durationSec,
    reason: input.reason,
    now: input.now,
  });
  const lines = [
    `**Alt moderation — ${input.action}**`,
    `Moderator: <@${input.moderatorId}>`,
    `Target: <@${input.targetId}> (cluster #${input.groupTag})`,
    input.durationSec ? `Duration: ${input.durationSec}s` : null,
    `Detail: ${input.detail}`,
    `Reason: ${input.reason ?? 'None provided'}`,
  ].filter(Boolean);
  await sendModLog(ctx, config, lines.join('\n'));
}

async function executeBatch(ctx: BotContext, batch: BatchInput): Promise<string> {
  const { guild, groupTag, actor, config, action, moderatorId, now } = batch;
  const identities = await getClusterIdentities(ctx.db, guild.id, groupTag);
  const identityById = new Map(identities.map((identity) => [identity.user_id, identity]));
  const outcomes: TargetOutcome[] = [];
  const touched: string[] = [];

  for (const targetId of batch.targetIds) {
    const identity = identityById.get(targetId);
    if (!identity) {
      outcomes.push({ userId: targetId, ok: false, detail: 'This account is no longer in the cluster.' });
      continue;
    }
    const member = await fetchMember(guild, targetId);
    if (!member) {
      outcomes.push({ userId: targetId, ok: false, detail: 'This account is not currently in the server.' });
      continue;
    }
    const guard = guardAltAction({
      action: ACTION_GUARD[action],
      actor,
      target: targetFromMember(guild, member),
      botHighestRolePosition: batch.botHighestRolePosition,
      guildOwnerId: guild.ownerId,
    });
    if (!guard.ok) {
      outcomes.push({ userId: targetId, ok: false, detail: guard.reason });
      continue;
    }

    const result = await performAction(ctx, batch, member, identity.group_tag);
    outcomes.push({ userId: targetId, ok: result.ok, detail: result.detail });
    if (result.ok) touched.push(targetId);
  }

  const succeeded = outcomes.filter((o) => o.ok).length;
  if (touched.length > 0) {
    // A moderator's selected targets are single-use. Clearing after any
    // successful action prevents repeat clicks (especially one-click
    // Unmute / Release) from re-running on the same accounts by accident.
    await deleteSelection(ctx.db, guild.id, groupTag, moderatorId).catch(() => undefined);
    const summary = `${ACTION_LABEL[action]} by <@${moderatorId}>: ${succeeded}/${batch.targetIds.length} target(s) succeeded`;
    try {
      await refreshPanelInGuild(ctx, guild, groupTag, { config, lastAction: summary, now });
    } catch {
      // The action itself succeeded; panel refresh is best-effort.
    }
  }

  const lines = [`**${ACTION_LABEL[action]} — ${succeeded}/${batch.targetIds.length} succeeded**`];
  for (const outcome of outcomes.slice(0, 15)) {
    lines.push(
      `${outcome.ok ? '✅' : '❌'} <@${outcome.userId}> — ${clampText(outcome.detail, 180)}`,
    );
  }
  if (outcomes.length > 15) lines.push(`…and ${outcomes.length - 15} more result(s).`);
  return lines.join('\n');
}

async function performAction(
  ctx: BotContext,
  batch: BatchInput,
  member: GuildMember,
  groupTag: string,
): Promise<{ ok: boolean; detail: string }> {
  const { guild, config, actor, action, moderatorId, reason, duration, now } = batch;
  const auditReason = `Alt panel: ${action} by ${moderatorId}${reason ? ` — ${reason}` : ''}`;

  try {
    if (action === 'timeout') {
      await ctx.rest.timeoutMember(guild.id, member.id, now + duration!.ms, auditReason);
      await logModeration(ctx, config, {
        guildId: guild.id,
        groupTag,
        action: 'timeout',
        targetId: member.id,
        moderatorId,
        durationSec: duration!.sec,
        reason,
        now,
        detail: `Timed out for ${duration!.label}`,
      });
      return { ok: true, detail: `Timed out for ${duration!.label}` };
    }

    if (action === 'mute') {
      if (!config.muted_role_id) return { ok: false, detail: 'Muted role is not configured. Run /alt setup.' };
      await ctx.rest.addRole(guild.id, member.id, config.muted_role_id, auditReason);
      await ctx.rest.setServerMute(guild.id, member.id, true, auditReason).catch(() => undefined);
      await clearTimedActions(ctx, guild.id, member.id);
      if (duration) {
        await addTimedAction(ctx.db, {
          guildId: guild.id,
          userId: member.id,
          action: 'unmute',
          roleId: config.muted_role_id,
          expiresAt: now + duration.ms,
          now,
        });
      }
      await logModeration(ctx, config, {
        guildId: guild.id,
        groupTag,
        action: 'mute',
        targetId: member.id,
        moderatorId,
        durationSec: duration?.sec ?? null,
        reason,
        now,
        detail: duration ? `Muted for ${duration.label}` : 'Muted until manual unmute',
      });
      return { ok: true, detail: duration ? `Muted for ${duration.label}` : 'Muted until manual unmute' };
    }

    if (action === 'release') {
      let roleOps: RoleOp[] = [];
      if (config.muted_role_id) roleOps.push({ op: 'remove', roleId: config.muted_role_id });
      roleOps = roleOps.concat(planOutcomeRoleOps(config, 'verified'));
      const applied = await applyRoleOps({
        discord: ctx.rest,
        db: ctx.db,
        guildId: guild.id,
        userId: member.id,
        ops: roleOps,
        reason: auditReason,
        now,
        queueOnFailure: false,
      });
      if (!applied.ok) return { ok: false, detail: 'Could not update roles (missing permission or role hierarchy).' };
      await ctx.rest.timeoutMember(guild.id, member.id, null, auditReason).catch(() => undefined);
      await ctx.rest.setServerMute(guild.id, member.id, false, auditReason).catch(() => undefined);
      await clearTimedActions(ctx, guild.id, member.id);
      await setIdentityStatus(ctx.db, { guildId: guild.id, userId: member.id, status: 'verified', now, verifiedAt: now });
      await logModeration(ctx, config, {
        guildId: guild.id,
        groupTag,
        action: 'release',
        targetId: member.id,
        moderatorId,
        durationSec: null,
        reason,
        now,
        detail: 'Timeout and mute cleared; verified role restored',
      });
      return { ok: true, detail: 'Timeout/mute cleared and verified role restored' };
    }

    if (action === 'ban') {
      const seconds = batch.deleteSeconds ?? 0;
      await ctx.rest.banMember(guild.id, member.id, seconds, auditReason);
      await markIdentityBanned(ctx.db, {
        guildId: guild.id,
        userId: member.id,
        now,
        accountCreatedAt: member.user.createdTimestamp,
        groupTag,
      });
      const normalized = normalizeUsername(member.user.username);
      if (normalized) {
        await setBannedName(ctx.db, guild.id, member.id, normalized, now + BANNED_NAME_TTL_MS);
      }
      await clearTimedActions(ctx, guild.id, member.id);
      const deletionLabel =
        seconds === 0 ? 'messages kept' : seconds === 86400 ? 'deleted messages from last 24h' : 'deleted messages from last 7d';
      await logModeration(ctx, config, {
        guildId: guild.id,
        groupTag,
        action: 'ban',
        targetId: member.id,
        moderatorId,
        durationSec: null,
        reason,
        now,
        detail: `Banned (${deletionLabel})`,
      });
      return { ok: true, detail: `Banned (${deletionLabel})` };
    }

    if (action === 'whitelist') {
      let roleOps: RoleOp[] = [];
      if (config.muted_role_id) roleOps.push({ op: 'remove', roleId: config.muted_role_id });
      roleOps = roleOps.concat(planOutcomeRoleOps(config, 'verified'));
      const applied = await applyRoleOps({
        discord: ctx.rest,
        db: ctx.db,
        guildId: guild.id,
        userId: member.id,
        ops: roleOps,
        reason: auditReason,
        now,
        queueOnFailure: false,
      });
      if (!applied.ok) return { ok: false, detail: 'Could not update roles (missing permission or role hierarchy).' };

      const cluster = await getClusterIdentities(ctx.db, guild.id, groupTag);
      let pairs = 0;
      for (const other of cluster) {
        if (other.user_id === member.id) continue;
        await addWhitelistPair(ctx.db, {
          guildId: guild.id,
          userA: member.id,
          userB: other.user_id,
          approvedBy: moderatorId,
          reason,
          now,
        });
        pairs++;
      }
      await ctx.rest.timeoutMember(guild.id, member.id, null, auditReason).catch(() => undefined);
      await ctx.rest.setServerMute(guild.id, member.id, false, auditReason).catch(() => undefined);
      await clearTimedActions(ctx, guild.id, member.id);
      await setIdentityStatus(ctx.db, { guildId: guild.id, userId: member.id, status: 'whitelisted', now, verifiedAt: now });
      await logModeration(ctx, config, {
        guildId: guild.id,
        groupTag,
        action: 'whitelist',
        targetId: member.id,
        moderatorId,
        durationSec: null,
        reason,
        now,
        detail: `Released and whitelisted against ${pairs} linked account(s)`,
      });
      return { ok: true, detail: `Released, verified and whitelisted (${pairs} pair(s) suppressed)` };
    }
  } catch {
    return { ok: false, detail: 'Discord rejected the action (missing permission, hierarchy, or member left).' };
  }
  return { ok: false, detail: 'Unknown action.' };
}

export type { AltActor };
