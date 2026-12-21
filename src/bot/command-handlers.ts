import {
  MessageFlags,
  PermissionFlagsBits,
  type ChatInputCommandInteraction,
  type Guild,
  type GuildMember,
  type User,
  type UserContextMenuCommandInteraction,
} from 'discord.js';
import {
  addWhitelistPair,
  ensureGuildConfig,
  findClustersForUser,
  getClusterIdentities,
  getDailyUsage,
  getGuildConfig,
  getGuildStats,
  getIdentity,
  getPanel,
  getWhitelistedOthers,
  listWhitelistPairs,
  purgeUserData,
  removeWhitelistPairByUsers,
  saveGuildConfig,
  getGuildAsset,
} from '../core/db/index.js';
import { publishVerifyCard, deleteClusterPanel } from '../core/panel-service.js';
import { clampText } from '../core/panel.js';
import type { GuildConfig, VpnPolicy } from '../core/types.js';
import type { BotContext } from './context.js';
import {
  authorizeStaff,
  editEphemeral,
  refreshPanelInGuild,
  replyEphemeral,
} from './helpers.js';
import { auditGuildPermissions } from './permission-audit.js';
import { provisionGuild, type ProvisionResult } from './provisioning.js';
import { isVpnPolicy } from '../core/db/config.js';

function roleMention(id: string | null): string {
  return id ? `<@&${id}>` : 'Not set';
}

function channelMention(id: string | null): string {
  return id ? `<#${id}>` : 'Not set';
}

function configSummary(config: GuildConfig): string {
  return [
    `**Verified role:** ${roleMention(config.verified_role_id)}`,
    `**Unverified role:** ${roleMention(config.unverified_role_id)}`,
    `**Quarantine role:** ${roleMention(config.quarantine_role_id)}`,
    `**Muted role:** ${roleMention(config.muted_role_id)}`,
    `**Alt moderator role:** ${roleMention(config.alt_mod_role_id)}`,
    `**Verify channel:** ${channelMention(config.verify_channel_id)}`,
    `**Staff alert channel:** ${channelMention(config.staff_alert_channel_id)}`,
    `**Mod log channel:** ${channelMention(config.mod_log_channel_id)}`,
    `**VPN policy:** \`${config.vpn_policy}\` • **Min account age:** ${config.min_account_age_hours}h • **Trust bypass:** ${config.trust_bypass_days}d`,
    `**Auto action on ban evasion:** ${config.auto_action_ban_evasion ? 'ON (24h timeout, or kick fallback; never auto-ban)' : 'OFF'} • **Raid mode:** ${config.raid_mode_enabled ? 'ON' : 'OFF'}`,
  ].join('\n');
}

async function deferEphemeral(interaction: ChatInputCommandInteraction): Promise<void> {
  if (!interaction.deferred && !interaction.replied) {
    await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  }
}

async function handleSetup(
  ctx: BotContext,
  guild: Guild,
  interaction: ChatInputCommandInteraction,
): Promise<void> {
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'config');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  await deferEphemeral(interaction);
  const now = Date.now();
  const config: GuildConfig = { ...(auth.config ?? (await ensureGuildConfig(ctx.db, guild.id, now))) };

  const rolePairs = [
    ['verified_role', 'verified_role_id'],
    ['unverified_role', 'unverified_role_id'],
    ['quarantine_role', 'quarantine_role_id'],
    ['muted_role', 'muted_role_id'],
    ['alt_mod_role', 'alt_mod_role_id'],
  ] as const;
  for (const [option, field] of rolePairs) {
    const role = interaction.options.getRole(option, false);
    if (!role) continue;
    if (role.id === guild.id) {
      return editEphemeral(interaction, `The @everyone role cannot be used for **${option}**. Nothing was saved.`);
    }
    (config as unknown as Record<string, string | null>)[field] = role.id;
  }

  const channelPairs = [
    ['verify_channel', 'verify_channel_id'],
    ['staff_alert_channel', 'staff_alert_channel_id'],
    ['mod_log_channel', 'mod_log_channel_id'],
  ] as const;
  for (const [option, field] of channelPairs) {
    const chosen = interaction.options.getChannel(option, false);
    if (!chosen) continue;
    const channel = guild.channels.cache.get(chosen.id);
    if (!channel || !channel.isTextBased() || channel.isThread()) {
      return editEphemeral(interaction, `**${option}** must be a server text or announcement channel. Nothing was saved.`);
    }
    (config as unknown as Record<string, string | null>)[field] = chosen.id;
  }

  const vpn = interaction.options.getString('vpn_policy', false);
  if (vpn !== null && isVpnPolicy(vpn)) config.vpn_policy = vpn as VpnPolicy;
  const minAge = interaction.options.getInteger('min_account_age_hours', false);
  if (minAge !== null) config.min_account_age_hours = minAge;
  const trustDays = interaction.options.getInteger('trust_bypass_days', false);
  if (trustDays !== null) config.trust_bypass_days = trustDays;
  const autoAction = interaction.options.getBoolean('auto_action_ban_evasion', false);
  if (autoAction !== null) config.auto_action_ban_evasion = autoAction;
  config.updated_at = now;
  await saveGuildConfig(ctx.db, config);

  // Create any missing roles/channels and add Quarantine/Muted channel locks. Bare /alt setup works too.
  let provision: ProvisionResult;
  try {
    provision = await provisionGuild(ctx, guild, { now, postCard: false, applyChannelLocks: true });
  } catch {
    return editEphemeral(
      interaction,
      'Configuration was saved, but automatic role/channel setup failed. Check the database connection and bot permissions, then run /alt setup again.',
    );
  }
  const effective = provision.config;

  const warnings: string[] = [...provision.warnings];
  const me = guild.members.me ?? (await guild.members.fetchMe().catch(() => null));
  if (me) {
    if (!me.permissions.has(PermissionFlagsBits.ModerateMembers)) {
      warnings.push('The bot is missing **Timeout Members** permission; timeouts and auto action will fail.');
    }
    if (!me.permissions.has(PermissionFlagsBits.BanMembers)) {
      warnings.push('The bot is missing **Ban Members** permission; panel bans will fail.');
    }
  }
  if (effective.auto_action_ban_evasion) {
    warnings.push('Auto action is ON: high-confidence ban evasion gets a 24h timeout (or kick fallback), never a ban.');
  }
  if (
    effective.verified_role_id &&
    effective.unverified_role_id &&
    effective.verified_role_id === effective.unverified_role_id
  ) {
    warnings.push('Verified and Unverified roles are the same role.');
  }

  const autoParts: string[] = [];
  if (provision.createdRoles.length > 0) {
    autoParts.push(`roles ${provision.createdRoles.map((name) => `\`${name}\``).join(', ')}`);
  }
  if (provision.createdChannels.length > 0) {
    autoParts.push(`channels ${provision.createdChannels.map((name) => `#${name}`).join(', ')}`);
  }
  const repairedNote =
    provision.repairedChannels.length > 0
      ? ` Restored permissions on ${provision.repairedChannels.map((name) => `#${name}`).join(', ')}.`
      : '';
  const autoNote =
    (autoParts.length > 0
      ? `Created ${autoParts.join(' and ')}.${provision.lockedOverwrites > 0 ? ` Applied ${provision.lockedOverwrites} Quarantine/Muted channel lock(s).` : ''}`
      : provision.lockedOverwrites > 0
        ? `Applied ${provision.lockedOverwrites} Quarantine/Muted channel lock(s) to existing channels.`
        : 'All roles and channels were already in place.') + repairedNote;

  let cardNote = 'Not requested.';
  const postOption = interaction.options.getBoolean('post_verify_card', false);
  const shouldPost = postOption === null ? true : postOption;
  if (shouldPost) {
    if (!effective.verify_channel_id) {
      cardNote = 'No verify channel is available yet. Grant Manage Channels, then run `/alt setup` again.';
    } else {
      try {
        const card = await publishVerifyCard({
          db: ctx.db,
          discord: ctx.rest,
          guildId: guild.id,
          channelId: effective.verify_channel_id,
          baseUrl: ctx.env.VERIFY_BASE_URL,
          now,
        });
        cardNote = `Posted/updated in <#${card.channelId}>: ${card.url}`;
      } catch {
        cardNote = 'Could not post the Verify card. Check the bot has View Channel, Send Messages, and Embed Links there.';
      }
    }
  }

  await editEphemeral(
    interaction,
    `**Alt protection configuration saved.**\n**Auto-setup:** ${autoNote}\n${configSummary(effective)}\n**Verify card:** ${cardNote}${
      warnings.length ? `\n\n**Warnings**\n${warnings.map((w) => `- ${w}`).join('\n')}` : ''
    }`,
  );
}

async function openPanelForUser(
  ctx: BotContext,
  guild: Guild,
  actorId: string,
  targetUser: User,
  reply: (content: string) => Promise<void>,
): Promise<void> {
  const auth = await authorizeStaff(ctx, guild, actorId, 'panel');
  if (!auth.ok) return reply(auth.reason);
  if (!auth.config) return reply('Alt protection is not configured yet. Run /alt setup first.');
  const identity = await getIdentity(ctx.db, guild.id, targetUser.id);
  if (!identity) return reply(`No verification record exists for <@${targetUser.id}> yet.`);
  try {
    const result = await refreshPanelInGuild(ctx, guild, identity.group_tag, {
      config: auth.config,
      fallbackChannelId: auth.config.staff_alert_channel_id,
    });
    if (!result) {
      return reply('No staff alert channel is configured. Ask an administrator to set `staff_alert_channel` with /alt setup.');
    }
    return reply(
      `Panel opened in <#${result.panel.channel_id}>: https://discord.com/channels/${guild.id}/${result.panel.channel_id}/${result.panel.message_id}`,
    );
  } catch {
    return reply('Could not open the panel. Check the bot can View Channel, Send Messages, and Embed Links in the staff alert channel.');
  }
}

async function handleGroupCommand(
  ctx: BotContext,
  guild: Guild,
  interaction: ChatInputCommandInteraction,
): Promise<void> {
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'panel');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  if (!auth.config) return replyEphemeral(interaction, 'Alt protection is not configured yet. Run /alt setup first.');
  await deferEphemeral(interaction);
  const tag = interaction.options
    .getString('tag', true)
    .trim()
    .replace(/^#/, '')
    .replace(/[^A-Za-z0-9]/g, '')
    .toUpperCase();
  const identities = await getClusterIdentities(ctx.db, guild.id, tag);
  if (identities.length === 0) return editEphemeral(interaction, `No cluster was found with tag **#${clampText(tag, 12)}**.`);
  try {
    const result = await refreshPanelInGuild(ctx, guild, tag, {
      config: auth.config,
      fallbackChannelId: auth.config.staff_alert_channel_id,
    });
    if (!result) {
      return editEphemeral(interaction, 'No staff alert channel is configured. Set `staff_alert_channel` with /alt setup.');
    }
    return editEphemeral(
      interaction,
      `Panel opened in <#${result.panel.channel_id}>: https://discord.com/channels/${guild.id}/${result.panel.channel_id}/${result.panel.message_id}`,
    );
  } catch {
    return editEphemeral(interaction, 'Could not open the panel. Check the bot can View Channel, Send Messages, and Embed Links in the staff alert channel.');
  }
}

async function handleStats(
  ctx: BotContext,
  guild: Guild,
  interaction: ChatInputCommandInteraction,
): Promise<void> {
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'stats');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  const now = Date.now();
  const stats = await getGuildStats(ctx.db, guild.id);
  const usage = await getDailyUsage(ctx.db, 'proxycheck', now);
  const config = auth.config;
  await replyEphemeral(
    interaction,
    [
      '**Alt protection statistics**',
      `Verified/whitelisted users: **${stats.verifiedUsers}**`,
      `Tracked identities: **${stats.totalIdentities}**`,
      `Flagged clusters: **${stats.flaggedClusters}**`,
      `Currently quarantined: **${stats.quarantinedUsers}**`,
      `proxycheck.io calls today: **${usage}/1000** (cache + 24h TTL; fails open to unknown when exhausted)`,
      `Raid mode: **${config?.raid_mode_enabled ? 'ON' : 'OFF'}** • Auto action on ban evasion: **${config?.auto_action_ban_evasion ? 'ON' : 'OFF'}**`,
    ].join('\n'),
  );
}

async function handleRaid(
  ctx: BotContext,
  guild: Guild,
  interaction: ChatInputCommandInteraction,
): Promise<void> {
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'config');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  const mode = interaction.options.getString('mode', true);
  const now = Date.now();
  const config = { ...(auth.config ?? (await ensureGuildConfig(ctx.db, guild.id, now))) };
  config.raid_mode_enabled = mode === 'on';
  config.updated_at = now;
  await saveGuildConfig(ctx.db, config);
  await replyEphemeral(
    interaction,
    `Raid mode is now **${config.raid_mode_enabled ? 'ON' : 'OFF'}**.${
      config.raid_mode_enabled
        ? ' Low-confidence shared-network verifications are held in Unverified for staff review, and join bursts add risk.'
        : ' Normal verification thresholds apply again.'
    }`,
  );
}

async function handleWhitelist(
  ctx: BotContext,
  guild: Guild,
  interaction: ChatInputCommandInteraction,
  sub: string,
): Promise<void> {
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'whitelist_manage');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  const now = Date.now();
  if (sub === 'add') {
    const a = interaction.options.getUser('user_a', true);
    const b = interaction.options.getUser('user_b', true);
    if (a.id === b.id) return replyEphemeral(interaction, 'Pick two different accounts to whitelist.');
    const reason = interaction.options.getString('reason', false);
    await addWhitelistPair(ctx.db, {
      guildId: guild.id,
      userA: a.id,
      userB: b.id,
      approvedBy: interaction.user.id,
      reason: reason ? clampText(reason, 200) : null,
      now,
    });
    return replyEphemeral(
      interaction,
      `Whitelisted <@${a.id}> and <@${b.id}>. Future matches between this pair will be ignored. This does not release existing quarantine roles — use the panel's **Whitelist** button for that.`,
    );
  }
  if (sub === 'remove') {
    const a = interaction.options.getUser('user_a', true);
    const b = interaction.options.getUser('user_b', true);
    const removed = await removeWhitelistPairByUsers(ctx.db, guild.id, a.id, b.id);
    return replyEphemeral(
      interaction,
      removed > 0
        ? `Removed the whitelist pair <@${a.id}> ↔ <@${b.id}>.`
        : 'No whitelist pair exists for those two accounts.',
    );
  }
  const pairs = await listWhitelistPairs(ctx.db, guild.id);
  if (pairs.length === 0) return replyEphemeral(interaction, 'No whitelisted pairs are configured.');
  const lines = pairs
    .slice(0, 20)
    .map(
      (pair) =>
        `#${pair.id} <@${pair.user_id_a}> ↔ <@${pair.user_id_b}>${pair.reason ? ` — ${clampText(pair.reason, 80)}` : ''} (by <@${pair.approved_by}>)`,
    );
  return replyEphemeral(
    interaction,
    `**Whitelisted pairs** (${pairs.length}${pairs.length > 20 ? ', showing first 20' : ''})\n${lines.join('\n')}`,
  );
}

async function handlePurge(
  ctx: BotContext,
  guild: Guild,
  interaction: ChatInputCommandInteraction,
): Promise<void> {
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'purge');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  await deferEphemeral(interaction);
  const userId = interaction.options.getString('user_id', true).trim();
  if (!/^\d{17,20}$/.test(userId)) return editEphemeral(interaction, '`user_id` must be a valid Discord user ID (17–20 digits).');
  const result = await purgeUserData(ctx.db, guild.id, userId);
  for (const tag of result.groupTags) {
    try {
      const refreshed = await refreshPanelInGuild(ctx, guild, tag, { config: auth.config });
      if (!refreshed) {
        const panel = await getPanel(ctx.db, guild.id, tag);
        if (panel) await deleteClusterPanel({ db: ctx.db, discord: ctx.rest, guildId: guild.id, groupTag: tag });
      }
    } catch {
      // Purge already succeeded; panel cleanup is best-effort.
    }
  }
  return editEphemeral(
    interaction,
    result.deletedIdentity
      ? `Purged stored identity, hashes, event history and whitelist links for user ID \`${userId}\`. ${result.groupTags.length} cluster panel(s) refreshed. Moderation audit action rows are retained without hashes.`
      : `No stored alt identity was found for user ID \`${userId}\`. Related events/links, if any, were removed.`,
  );
}

async function handleCheckPerms(
  ctx: BotContext,
  guild: Guild,
  interaction: ChatInputCommandInteraction,
): Promise<void> {
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'check_perms');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  const audit = auditGuildPermissions(
    guild,
    auth.config ?? { quarantine_role_id: null, muted_role_id: null },
    12,
  );
  const lines: string[] = [
    '**Channel permission audit (read-only — nothing was changed)**',
    `Checked ${audit.checked} text/voice channels.`,
    ...audit.notes.map((note) => `Note: ${note}`),
  ];
  if (audit.findings.length === 0) {
    lines.push('No gaps found for the configured roles.');
  } else {
    lines.push(...audit.findings);
    if (audit.truncated > 0) lines.push(`…and **${audit.truncated}** more channel(s) with gaps.`);
    lines.push('Fix these manually in Channel Settings → Permissions: deny @everyone Send Messages/Connect (or restrict access to verified roles) and add explicit Denied overrides for Quarantine and Muted.');
  }
  return replyEphemeral(interaction, lines.join('\n'));
}

export async function handleAltCommand(
  ctx: BotContext,
  interaction: ChatInputCommandInteraction,
): Promise<void> {
  const guild = interaction.guild;
  if (!guild) return replyEphemeral(interaction, 'This command can only be used inside a server.');
  const group = interaction.options.getSubcommandGroup(false);
  const sub = interaction.options.getSubcommand(true);

  if (group === 'whitelist') return handleWhitelist(ctx, guild, interaction, sub);
  switch (sub) {
    case 'setup':
      return handleSetup(ctx, guild, interaction);
    case 'panel': {
      const target = interaction.options.getUser('user', true);
      const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'panel');
      if (!auth.ok) return replyEphemeral(interaction, auth.reason);
      await deferEphemeral(interaction);
      return openPanelForUser(ctx, guild, interaction.user.id, target, async (message) => {
        await editEphemeral(interaction, message);
      });
    }
    case 'group':
      return handleGroupCommand(ctx, guild, interaction);
    case 'stats':
      return handleStats(ctx, guild, interaction);
    case 'raid':
      return handleRaid(ctx, guild, interaction);
    case 'purge':
      return handlePurge(ctx, guild, interaction);
    case 'check-perms':
      return handleCheckPerms(ctx, guild, interaction);
    default:
      return replyEphemeral(interaction, 'Unknown /alt subcommand.');
  }
}

export async function handleCheckAltsContext(
  ctx: BotContext,
  interaction: UserContextMenuCommandInteraction,
): Promise<void> {
  const guild = interaction.guild;
  if (!guild) return replyEphemeral(interaction, 'This command can only be used inside a server.');
  const target = interaction.targetUser;
  if (!target) return replyEphemeral(interaction, 'Could not resolve the selected user.');
  const auth = await authorizeStaff(ctx, guild, interaction.user.id, 'panel');
  if (!auth.ok) return replyEphemeral(interaction, auth.reason);
  await interaction.deferReply({ flags: MessageFlags.Ephemeral });
  return openPanelForUser(ctx, guild, interaction.user.id, target, async (message) => {
    await editEphemeral(interaction, message);
  });
}

export type { GuildMember };
