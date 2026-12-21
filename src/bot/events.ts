import { Events, type Client, type GuildBan, type GuildMember, type Invite, type PartialGuildMember } from 'discord.js';
import {
  enqueueSyncJob,
  getGuildConfig,
  markIdentityBanned,
  markIdentityLeft,
  markIdentityUnbanned,
  recordJoin,
  setBannedName,
  upsertPendingJoin,
} from '../core/db/index.js';
import { normalizeUsername } from '../core/scoring.js';
import { bootstrapGuild } from './auto-setup.js';
import type { BotContext } from './context.js';
import { clearTimedActions, refreshExistingPanelForUser } from './helpers.js';

const BANNED_NAME_TTL_MS = 30 * 86_400_000;

export async function onMemberAdd(ctx: BotContext, member: GuildMember): Promise<void> {
  if (member.user.bot) return;
  const guild = member.guild;
  let config = await getGuildConfig(ctx.db, guild.id);
  if (!config) {
    // A join right after the bot is invited can race with first-time auto-setup.
    await bootstrapGuild(ctx, guild).catch(() => undefined);
    config = await getGuildConfig(ctx.db, guild.id);
  }
  if (!config) return;
  const now = Date.now();
  const inviteCode = await ctx.invites.resolve(guild.id).catch(() => null);
  await upsertPendingJoin(ctx.db, {
    guildId: guild.id,
    userId: member.id,
    inviteCode,
    accountCreatedAt: member.user.createdTimestamp,
    now,
  });
  await recordJoin(ctx.db, guild.id, member.id, now);

  if (config.unverified_role_id) {
    try {
      await ctx.rest.addRole(guild.id, member.id, config.unverified_role_id, 'Alt protection: pending verification');
    } catch {
      await enqueueSyncJob(ctx.db, {
        guildId: guild.id,
        userId: member.id,
        actions: [{ op: 'add', roleId: config.unverified_role_id }],
        now,
      }).catch(() => undefined);
    }
  }

  const url = `${ctx.env.VERIFY_BASE_URL}/verify?guild=${guild.id}`;
  const channelHint = config.verify_channel_id ? ` or open <#${config.verify_channel_id}>` : '';
  await member
    .send({
      content: `To access the server, please verify your account: ${url}${channelHint}`,
    })
    .catch(() => undefined);
}

async function onMemberRemove(ctx: BotContext, member: GuildMember | PartialGuildMember): Promise<void> {
  const updated = await markIdentityLeft(ctx.db, member.guild.id, member.id, Date.now());
  if (updated) await refreshExistingPanelForUser(ctx, member.guild, member.id);
}

export async function onBanAdd(ctx: BotContext, ban: GuildBan): Promise<void> {
  const guild = ban.guild;
  const config = await getGuildConfig(ctx.db, guild.id);
  if (!config) return;
  const now = Date.now();
  await markIdentityBanned(ctx.db, {
    guildId: guild.id,
    userId: ban.user.id,
    now,
    accountCreatedAt: ban.user.createdTimestamp,
  });
  await clearTimedActions(ctx, guild.id, ban.user.id).catch(() => undefined);
  const normalized = normalizeUsername(ban.user.username);
  if (normalized) {
    await setBannedName(ctx.db, guild.id, ban.user.id, normalized, now + BANNED_NAME_TTL_MS);
  }
  await refreshExistingPanelForUser(ctx, guild, ban.user.id);
}

async function onBanRemove(ctx: BotContext, ban: GuildBan): Promise<void> {
  await markIdentityUnbanned(ctx.db, ban.guild.id, ban.user.id, Date.now());
  await refreshExistingPanelForUser(ctx, ban.guild, ban.user.id);
}

export function registerBotEvents(ctx: BotContext & { client: Client }): void {
  // Inviting the bot is the only admin action needed: register commands and create roles/channels.
  ctx.client.on(Events.GuildCreate, (guild) => {
    void bootstrapGuild(ctx, guild).catch(() => undefined);
  });
  ctx.client.on(Events.GuildMemberAdd, (member) => {
    void onMemberAdd(ctx, member).catch(() => undefined);
  });
  ctx.client.on(Events.GuildMemberRemove, (member) => {
    void onMemberRemove(ctx, member).catch(() => undefined);
  });
  ctx.client.on(Events.GuildBanAdd, (ban) => {
    void onBanAdd(ctx, ban).catch(() => undefined);
  });
  ctx.client.on(Events.GuildBanRemove, (ban) => {
    void onBanRemove(ctx, ban).catch(() => undefined);
  });
  ctx.client.on(Events.InviteCreate, (invite: Invite) => {
    void ctx.invites.onInviteCreate?.(invite).catch(() => undefined);
  });
  ctx.client.on(Events.InviteDelete, (invite: Invite) => {
    ctx.invites.onInviteDelete?.(invite);
  });
}
